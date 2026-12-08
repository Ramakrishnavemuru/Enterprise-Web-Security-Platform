from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Body, Request
from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.models.entities import (
    User,
    Project,
    Target,
    ScanJob,
    Finding,
    AuditLog,
    DiscoveredService,
    DiscoveredEndpoint,
    ScanEvidence,
    FindingHistory,
    OpenAPISpec,
)
from app.schemas.api import (
    Register,
    Login,
    UserOut,
    Token,
    ProjectIn,
    ProjectOut,
    TargetIn,
    TargetOut,
    ScanOut,
    FindingOut,
    ServiceOut,
    EndpointOut,
    EvidenceOut,
    HistoryOut,
)
from app.core.auth import (
    hash_password,
    check_password,
    token_for,
    current_user,
    admin_only,
)
from app.scanners.scope import validate_target
from app.schemas.scanning import ScanConfig, FindingUpdate
from app.services.scan_config import prepare_config, public_config
from app.services.findings import record, update_status
from app.scanners.nmap import availability
from app.scanners.discovery import extract_openapi, minimal_spec
from app.scanners.imports import parse_burp_xml, parse_zap_json, MAX_IMPORT
from fastapi.responses import PlainTextResponse
import json

api = APIRouter(prefix="/api/v1")


def audit(db, user, action, resource):
    db.add(AuditLog(actor_id=user.id, action=action, resource_id=resource))


def owned_project(db, project_id, user):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    if project.owner_id != user.id and user.role != "admin":
        raise HTTPException(403, "Project access denied")
    return project


def owned_target(db, target_id, user):
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    owned_project(db, target.project_id, user)
    return target


def owned_scan(db, scan_id, user):
    scan = db.get(ScanJob, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    owned_target(db, scan.target_id, user)
    return scan


@api.get("/health")
def health():
    return {"status": "ok"}


@api.post("/auth/register", response_model=UserOut, status_code=201)
def register(body: Register, db: Session = Depends(get_db)):
    if db.scalar(select(User).where(User.email == body.email.lower())):
        raise HTTPException(409, "Email already registered")
    user = User(
        email=body.email.lower(),
        password_hash=hash_password(body.password),
        role="analyst",
    )
    db.add(user)
    db.flush()
    audit(db, user, "user.register", user.id)
    db.commit()
    db.refresh(user)
    return user


@api.post("/auth/login", response_model=Token)
def login(body: Login, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if not user or not check_password(body.password, user.password_hash):
        raise HTTPException(401, "Invalid credentials")
    audit(db, user, "user.login", user.id)
    db.commit()
    return Token(access_token=token_for(user))


@api.post("/auth/logout")
def logout(user: User = Depends(current_user), db: Session = Depends(get_db)):
    user.token_version += 1
    audit(db, user, "user.logout", user.id)
    db.commit()
    return {"status": "logged out"}


@api.get("/users/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user


@api.get("/users", response_model=list[UserOut])
def users(
    user: User = Depends(admin_only),
    db: Session = Depends(get_db),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    return db.scalars(
        select(User).order_by(User.created_at).offset(offset).limit(limit)
    ).all()


@api.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(
    body: ProjectIn, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    obj = Project(owner_id=user.id, **body.model_dump())
    db.add(obj)
    db.flush()
    audit(db, user, "project.create", obj.id)
    db.commit()
    db.refresh(obj)
    return obj


@api.get("/projects", response_model=list[ProjectOut])
def projects(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    q = select(Project).order_by(Project.created_at.desc()).offset(offset).limit(limit)
    q = q.where(Project.archived_at.is_(None))
    if user.role != "admin":
        q = q.where(Project.owner_id == user.id)
    return db.scalars(q).all()


@api.get("/projects/{project_id}", response_model=ProjectOut)
def project(
    project_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    return owned_project(db, project_id, user)


@api.put("/projects/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: str,
    body: ProjectIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    obj = owned_project(db, project_id, user)
    if obj.archived_at:
        raise HTTPException(409, "Project is archived")
    obj.name = body.name
    obj.description = body.description
    audit(db, user, "project.update", obj.id)
    db.commit()
    return obj


@api.delete("/projects/{project_id}")
def delete_project(
    project_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    obj = owned_project(db, project_id, user)
    if obj.archived_at:
        raise HTTPException(409, "Project already archived")
    obj.archived_at = datetime.now(timezone.utc)
    audit(db, user, "project.archive", project_id)
    db.commit()
    return {"status": "archived"}


@api.post("/projects/{project_id}/targets", response_model=TargetOut, status_code=201)
def create_target(
    project_id: str,
    body: TargetIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    project = owned_project(db, project_id, user)
    if project.archived_at:
        raise HTTPException(409, "Project is archived")
    if not body.authorization_acknowledged:
        raise HTTPException(422, "Authorization acknowledgment required")
    validate_target(
        body.url, body.permitted_hosts, body.permitted_ports, body.permitted_paths
    )
    obj = Target(project_id=project_id, **body.model_dump())
    db.add(obj)
    db.flush()
    audit(db, user, "target.create", obj.id)
    db.commit()
    db.refresh(obj)
    return obj


@api.get("/projects/{project_id}/targets", response_model=list[TargetOut])
def targets(
    project_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    owned_project(db, project_id, user)
    return db.scalars(
        select(Target)
        .where(Target.project_id == project_id, Target.archived_at.is_(None))
        .order_by(Target.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()


@api.put("/targets/{target_id}", response_model=TargetOut)
def update_target(
    target_id: str,
    body: TargetIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    obj = owned_target(db, target_id, user)
    if obj.archived_at or obj.project.archived_at:
        raise HTTPException(409, "Target or project is archived")
    if not body.authorization_acknowledged:
        raise HTTPException(422, "Authorization acknowledgment required")
    validate_target(
        body.url, body.permitted_hosts, body.permitted_ports, body.permitted_paths
    )
    has_history = db.scalar(
        select(func.count(ScanJob.id)).where(ScanJob.target_id == obj.id)
    )
    if has_history:
        obj.archived_at = datetime.now(timezone.utc)
        replacement = Target(project_id=obj.project_id, **body.model_dump())
        db.add(replacement)
        db.flush()
        audit(db, user, "target.version", replacement.id)
        db.commit()
        db.refresh(replacement)
        return replacement
    for key, value in body.model_dump().items():
        setattr(obj, key, value)
    audit(db, user, "target.update", obj.id)
    db.commit()
    return obj


@api.delete("/targets/{target_id}")
def delete_target(
    target_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    obj = owned_target(db, target_id, user)
    if obj.archived_at:
        raise HTTPException(409, "Target already archived")
    obj.archived_at = datetime.now(timezone.utc)
    audit(db, user, "target.archive", target_id)
    db.commit()
    return {"status": "archived"}


@api.post("/targets/{target_id}/scans", response_model=ScanOut, status_code=201)
def create_scan(
    target_id: str,
    body: ScanConfig | None = Body(None),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    target = owned_target(db, target_id, user)
    if target.archived_at or target.project.archived_at:
        raise HTTPException(409, "Target or project is archived")
    validate_target(
        target.url,
        target.permitted_hosts,
        target.permitted_ports,
        target.permitted_paths,
    )
    config = prepare_config(target, body) if body is not None else None
    obj = ScanJob(
        target_id=target.id,
        created_by=user.id,
        status="pending",
        progress=0,
        logs=[],
        config=config,
    )
    db.add(obj)
    db.flush()
    audit(db, user, "scan.create", obj.id)
    db.commit()
    db.refresh(obj)
    return obj


@api.get("/scans", response_model=list[ScanOut])
def scans(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: str | None = None,
    project_id: str | None = None,
    target_id: str | None = None,
    search: str | None = Query(None, max_length=120),
    sort: str = "newest",
):
    if status and status not in {
        "pending",
        "running",
        "completed",
        "failed",
        "cancelled",
    }:
        raise HTTPException(422, "Invalid scan status")
    if sort not in {"newest", "oldest", "status"}:
        raise HTTPException(422, "Invalid sort order")
    q = (
        select(ScanJob)
        .join(Target, ScanJob.target_id == Target.id)
        .join(Project, Target.project_id == Project.id)
    )
    if user.role != "admin":
        q = q.where(Project.owner_id == user.id)
    if status:
        q = q.where(ScanJob.status == status)
    if project_id:
        q = q.where(Project.id == project_id)
    if target_id:
        q = q.where(Target.id == target_id)
    if search:
        term = f"%{search.strip()}%"
        q = q.where(
            or_(
                ScanJob.id.ilike(term), Target.url.ilike(term), Project.name.ilike(term)
            )
        )
    if sort == "status":
        q = q.order_by(ScanJob.status.asc(), ScanJob.created_at.desc())
    else:
        q = q.order_by(
            ScanJob.created_at.desc() if sort == "newest" else ScanJob.created_at.asc()
        )
    return db.scalars(q.offset(offset).limit(limit)).all()


@api.get("/scans/{scan_id}", response_model=ScanOut)
def scan(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    return owned_scan(db, scan_id, user)


@api.post("/scans/{scan_id}/cancel", response_model=ScanOut)
def cancel(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    obj = owned_scan(db, scan_id, user)
    if obj.status not in ("pending", "running"):
        raise HTTPException(409, "Scan already finished")
    obj.status = "cancelled"
    obj.finished_at = datetime.now(timezone.utc)
    obj.logs = obj.logs + ["Cancelled by user"]
    audit(db, user, "scan.cancel", obj.id)
    db.commit()
    return obj


@api.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
def findings(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    owned_scan(db, scan_id, user)
    return db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()


@api.get("/scanner/capabilities")
def scanner_capabilities(user: User = Depends(current_user)):
    return {
        "nmap": availability()["available"],
        "http_analysis": True,
        "openapi_import": True,
        "auth_tests": True,
        "controlled_probes": True,
        "burp_xml_import": True,
        "zap_json_import": True,
    }


@api.get("/scans/{scan_id}/configuration")
def scan_configuration(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    return public_config(owned_scan(db, scan_id, user).config)


@api.post("/targets/{target_id}/openapi")
async def import_openapi(
    target_id: str,
    request: Request,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    target = owned_target(db, target_id, user)
    raw = await read_limited(request, MAX_IMPORT)
    try:
        payload = json.loads(raw)
        spec = payload.get("specification", payload)
        endpoints = extract_openapi(spec, target)
        cleaned = minimal_spec(spec)
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(422, str(exc)[:200])
    current = db.scalar(select(OpenAPISpec).where(OpenAPISpec.target_id == target.id))
    if current:
        current.specification = cleaned
    else:
        db.add(OpenAPISpec(target_id=target.id, specification=cleaned))
    audit(db, user, "openapi.import", target.id)
    db.commit()
    return {"target_id": target.id, "endpoints": len(endpoints)}


async def read_limited(request: Request, limit: int):
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > limit:
            raise HTTPException(413, "Import exceeds size limit")
    return bytes(data)


@api.get("/scans/{scan_id}/services", response_model=list[ServiceOut])
def services(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    owned_scan(db, scan_id, user)
    return db.scalars(
        select(DiscoveredService)
        .where(DiscoveredService.scan_id == scan_id)
        .order_by(DiscoveredService.port)
    ).all()


@api.get("/scans/{scan_id}/endpoints", response_model=list[EndpointOut])
def endpoints(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    owned_scan(db, scan_id, user)
    return db.scalars(
        select(DiscoveredEndpoint)
        .where(DiscoveredEndpoint.scan_id == scan_id)
        .order_by(DiscoveredEndpoint.url)
    ).all()


@api.get("/scans/{scan_id}/evidence", response_model=list[EvidenceOut])
def evidence(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    owned_scan(db, scan_id, user)
    return db.scalars(select(ScanEvidence).where(ScanEvidence.scan_id == scan_id)).all()


@api.get("/findings/{finding_id}", response_model=FindingOut)
def finding_detail(
    finding_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    owned_scan(db, finding.scan_id, user)
    return finding


@api.get("/findings/{finding_id}/evidence", response_model=list[EvidenceOut])
def finding_evidence(
    finding_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    finding_detail(finding_id, user, db)
    return db.scalars(
        select(ScanEvidence).where(ScanEvidence.finding_id == finding_id)
    ).all()


@api.get("/findings/{finding_id}/history", response_model=list[HistoryOut])
def finding_history(
    finding_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    finding_detail(finding_id, user, db)
    return db.scalars(
        select(FindingHistory)
        .where(FindingHistory.finding_id == finding_id)
        .order_by(FindingHistory.created_at)
    ).all()


@api.put("/findings/{finding_id}/status", response_model=FindingOut)
def set_finding_status(
    finding_id: str,
    body: FindingUpdate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    finding = finding_detail(finding_id, user, db)
    if (
        body.finding_status == "confirmed" and body.verification_status != "verified"
    ) or (
        body.finding_status == "false_positive"
        and body.verification_status != "rejected"
    ):
        raise HTTPException(422, "Verification status does not match finding status")
    update_status(
        db,
        finding,
        user,
        status=body.finding_status,
        verification=body.verification_status,
        note=body.note,
    )
    audit(db, user, "finding.status", finding.id)
    db.commit()
    db.refresh(finding)
    return finding


@api.get("/projects/{project_id}/findings", response_model=list[FindingOut])
def project_findings(
    project_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    owned_project(db, project_id, user)
    return db.scalars(
        select(Finding)
        .where(Finding.project_id == project_id)
        .order_by(Finding.priority.desc(), Finding.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()


@api.get("/scans/compare/{older_id}/{newer_id}")
def compare_scans(
    older_id: str,
    newer_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    old = owned_scan(db, older_id, user)
    new = owned_scan(db, newer_id, user)
    if old.target_id != new.target_id:
        raise HTTPException(422, "Scans must have the same target")
    if old.status != "completed" or new.status != "completed":
        raise HTTPException(409, "Both scans must be completed")
    old_set = {
        f.fingerprint: f
        for f in db.scalars(select(Finding).where(Finding.scan_id == old.id))
        if f.fingerprint
    }
    new_set = {
        f.fingerprint: f
        for f in db.scalars(select(Finding).where(Finding.scan_id == new.id))
        if f.fingerprint
    }
    return {
        "older_id": old.id,
        "newer_id": new.id,
        "new": [new_set[k].id for k in sorted(new_set.keys() - old_set.keys())],
        "recurring": [new_set[k].id for k in sorted(new_set.keys() & old_set.keys())],
        "not_observed": [
            old_set[k].id for k in sorted(old_set.keys() - new_set.keys())
        ],
    }


@api.get("/scans/{scan_id}/request-export", response_class=PlainTextResponse)
def request_export(
    scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    scan = owned_scan(db, scan_id, user)
    endpoints = db.scalars(
        select(DiscoveredEndpoint).where(DiscoveredEndpoint.scan_id == scan_id)
    ).all()
    if not endpoints:
        endpoints = [DiscoveredEndpoint(url=scan.target.url, method="GET")]
    lines = []
    for item in endpoints[:100]:
        from urllib.parse import urlsplit

        parsed = urlsplit(item.url)
        lines += [
            f"### {item.source or 'authorized endpoint'}",
            f"{item.method} {parsed.path or '/'}{'?' + parsed.query if parsed.query else ''} HTTP/1.1",
            f"Host: {parsed.hostname}:{parsed.port}",
            "",
            "",
        ]
    return "\n".join(lines)


@api.post("/scans/{scan_id}/imports/{tool}")
async def import_tool_findings(
    scan_id: str,
    tool: str,
    request: Request,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    scan = owned_scan(db, scan_id, user)
    if tool not in ("burp", "zap"):
        raise HTTPException(404, "Unsupported import format")
    raw = await read_limited(request, MAX_IMPORT)
    try:
        items = (
            parse_burp_xml(raw, scan.target)
            if tool == "burp"
            else parse_zap_json(raw, scan.target)
        )
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(422, str(exc)[:200])
    for item in items:
        record(db, scan, **item)
    audit(db, user, f"{tool}.import", scan.id)
    db.commit()
    return {"imported": len(items), "scan_id": scan.id}


@api.get("/targets/{target_id}", response_model=TargetOut)
def get_target(
    target_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    return owned_target(db, target_id, user)
