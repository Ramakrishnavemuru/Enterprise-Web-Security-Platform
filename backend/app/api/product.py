"""Product-facing aggregate, profile, and report endpoints."""

import base64
from datetime import datetime, timezone
import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.core.auth import current_user, bearer, check_password, hash_password
from app.core.config import settings
from app.models.entities import User, Project, Target, ScanJob, Finding, GeneratedReport
from app.schemas.api import (
    UserOut,
    TargetOut,
    ScanOut,
    FindingOut,
    ProfileUpdate,
    ReportCreate,
    ReportOut,
)
from app.api.routes import owned_project, owned_scan, audit
from app.scanners.nmap import availability
from app.services.analytics import overview
from app.reports.data import collect_report_data, ALLOWED_STATUSES
from app.reports.pdf import generate_pdf

api = APIRouter(prefix="/api/v1")


@api.get("/dashboard/overview")
def dashboard_overview(
    user: User = Depends(current_user), db: Session = Depends(get_db)
):
    return overview(db, user)


@api.get("/targets", response_model=list[TargetOut])
def all_targets(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    project_id: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    q = (
        select(Target)
        .join(Project, Target.project_id == Project.id)
        .where(Target.archived_at.is_(None), Project.archived_at.is_(None))
    )
    if user.role != "admin":
        q = q.where(Project.owner_id == user.id)
    if project_id:
        q = q.where(Project.id == project_id)
    return db.scalars(
        q.order_by(Target.created_at.desc()).offset(offset).limit(limit)
    ).all()


@api.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def project_scans(
    project_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    owned_project(db, project_id, user)
    return db.scalars(
        select(ScanJob)
        .join(Target, ScanJob.target_id == Target.id)
        .where(Target.project_id == project_id)
        .order_by(ScanJob.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()


@api.get("/findings")
def list_findings(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    project_id: str | None = None,
    target_id: str | None = None,
    severity: str | None = None,
    finding_status: str | None = None,
    verification_status: str | None = None,
    search: str | None = Query(None, max_length=120),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    q = select(Finding).join(Project, Finding.project_id == Project.id)
    if user.role != "admin":
        q = q.where(Project.owner_id == user.id)
    if project_id:
        q = q.where(Finding.project_id == project_id)
    if target_id:
        q = q.where(Finding.target_id == target_id)
    if severity:
        q = q.where(Finding.severity == severity)
    if finding_status:
        q = q.where(Finding.finding_status == finding_status)
    if verification_status:
        q = q.where(Finding.verification_status == verification_status)
    if search:
        term = f"%{search.strip()}%"
        q = q.where(
            or_(
                Finding.title.ilike(term),
                Finding.description.ilike(term),
                Finding.endpoint_url.ilike(term),
            )
        )
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    items = db.scalars(
        q.order_by(Finding.priority.desc(), Finding.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "items": [
            FindingOut.model_validate(item).model_dump(mode="json") for item in items
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@api.put("/users/me")
def update_profile(
    body: ProfileUpdate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if body.email is None and body.new_password is None and body.display_name is None:
        raise HTTPException(422, "No profile changes supplied")
    changing_credentials = body.email is not None or body.new_password is not None
    if changing_credentials:
        if not body.current_password or not check_password(
            body.current_password, user.password_hash
        ):
            raise HTTPException(403, "Current password required")
        if body.email:
            email = body.email.lower()
            duplicate = db.scalar(
                select(User).where(User.email == email, User.id != user.id)
            )
            if duplicate:
                raise HTTPException(409, "Email already registered")
            user.email = email
        if body.new_password:
            user.password_hash = hash_password(body.new_password)
        user.token_version += 1
    if body.display_name is not None:
        user.display_name = body.display_name.strip() or None
    audit(db, user, "user.profile_update", user.id)
    db.commit()
    db.refresh(user)
    return {
        "user": UserOut.model_validate(user).model_dump(mode="json"),
        "reauthenticate": changing_credentials,
    }


@api.get("/auth/session")
def session_status(
    credentials: HTTPAuthorizationCredentials = Depends(bearer),
    user: User = Depends(current_user),
):
    payload = jwt.decode(
        credentials.credentials, settings.jwt_secret, algorithms=["HS256"]
    )
    return {
        "user_id": user.id,
        "expires_at": datetime.fromtimestamp(payload["exp"], timezone.utc),
        "logout_revokes_all_sessions": True,
    }


@api.get("/scanner/settings")
def scanner_settings(user: User = Depends(current_user)):
    return {
        "nmap_installed": availability()["available"],
        "lab_hosts": [x.strip() for x in settings.lab_hosts.split(",") if x.strip()],
        "lab_ports": [int(x) for x in settings.lab_ports.split(",") if x.strip()],
        "defaults": {
            "max_requests": 20,
            "max_concurrency": 2,
            "requests_per_second": 2,
            "request_timeout": 5,
            "nmap_timeout": 30,
            "max_response_bytes": 65536,
        },
        "limits": {
            "max_requests": 100,
            "max_concurrency": 4,
            "requests_per_second": 5,
            "request_timeout": 15,
            "nmap_timeout": 120,
            "max_response_bytes": 262144,
        },
    }


@api.post("/reports", response_model=ReportOut, status_code=201)
def create_report(
    body: ReportCreate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    project = owned_project(db, body.project_id, user)
    statuses = set(body.finding_statuses)
    if statuses - ALLOWED_STATUSES:
        raise HTTPException(422, "Unsupported finding status filter")
    if body.scan_id:
        scan = owned_scan(db, body.scan_id, user)
        if scan.target.project_id != project.id:
            raise HTTPException(422, "Scan is outside project")
    data = collect_report_data(
        db, project, scan_id=body.scan_id, statuses=statuses, title=body.title
    )
    pdf = generate_pdf(data)
    report = GeneratedReport(
        project_id=project.id,
        scan_id=body.scan_id,
        generated_by=user.id,
        title=body.title,
        format="pdf",
        content=base64.b64encode(pdf).decode("ascii"),
        filters={"finding_statuses": sorted(statuses)},
        summary={
            "scans": len(data["scans"]),
            "targets": len(data["targets"]),
            "services": len(data["services"]),
            "endpoints": len(data["endpoints"]),
            "findings": len(data["findings"]),
            "confirmed": data["verification"].get("confirmed", 0),
            "potential": data["verification"].get("potential", 0),
        },
    )
    db.add(report)
    db.flush()
    audit(db, user, "report.create", report.id)
    db.commit()
    db.refresh(report)
    return report


def owned_report(db, report_id, user):
    report = db.get(GeneratedReport, report_id)
    if not report:
        raise HTTPException(404, "Report not found")
    if report.project_id:
        owned_project(db, report.project_id, user)
    elif report.scan_id:
        owned_scan(db, report.scan_id, user)
    else:
        raise HTTPException(403, "Report has no ownership reference")
    return report


@api.get("/reports", response_model=list[ReportOut])
def reports(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    project_id: str | None = None,
    scan_id: str | None = None,
    finding_status: str | None = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    q = select(GeneratedReport).join(Project, GeneratedReport.project_id == Project.id)
    if user.role != "admin":
        q = q.where(Project.owner_id == user.id)
    if project_id:
        q = q.where(GeneratedReport.project_id == project_id)
    if scan_id:
        q = q.where(GeneratedReport.scan_id == scan_id)
    rows = db.scalars(q.order_by(GeneratedReport.created_at.desc())).all()
    if finding_status:
        rows = [
            r
            for r in rows
            if finding_status in (r.filters or {}).get("finding_statuses", [])
        ]
    return rows[offset : offset + limit]


@api.get("/reports/{report_id}", response_model=ReportOut)
def report_detail(
    report_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    return owned_report(db, report_id, user)


@api.get("/reports/{report_id}/download")
def download_report(
    report_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    report = owned_report(db, report_id, user)
    if report.format != "pdf":
        raise HTTPException(415, "Report format unavailable")
    content = base64.b64decode(report.content, validate=True)
    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="security-report-{report.id}.pdf"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
