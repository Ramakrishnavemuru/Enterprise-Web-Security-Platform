from datetime import datetime, timedelta, timezone
from sqlalchemy import select, func, case
from app.models.entities import (
    Project,
    Target,
    ScanJob,
    Finding,
    FindingHistory,
    DiscoveredService,
)

ACTIVE = ("pending", "running")


def overview(db, user):
    def owned(stmt):
        return stmt if user.role == "admin" else stmt.where(Project.owner_id == user.id)

    active_project = Project.archived_at.is_(None)
    project_total = (
        db.scalar(owned(select(func.count(Project.id)).where(active_project))) or 0
    )
    target_total = (
        db.scalar(
            owned(
                select(func.count(Target.id))
                .join(Project)
                .where(
                    active_project,
                    Target.archived_at.is_(None),
                    Target.authorization_acknowledged.is_(True),
                )
            )
        )
        or 0
    )
    scan_counts = dict(
        db.execute(
            owned(
                select(ScanJob.status, func.count(ScanJob.id))
                .select_from(ScanJob)
                .join(Target, ScanJob.target_id == Target.id)
                .join(Project, Target.project_id == Project.id)
                .where(active_project)
                .group_by(ScanJob.status)
            )
        ).all()
    )
    finding_rows = db.execute(
        owned(
            select(Finding.severity, Finding.finding_status, func.count(Finding.id))
            .select_from(Finding)
            .join(Project, Finding.project_id == Project.id)
            .where(active_project)
            .group_by(Finding.severity, Finding.finding_status)
        )
    ).all()
    severity = {}
    total_findings = confirmed = high = 0
    for sev, status, count in finding_rows:
        severity[sev] = severity.get(sev, 0) + count
        total_findings += count
        if status == "confirmed":
            confirmed += count
        if sev in ("high", "critical"):
            high += count
    recent = db.execute(
        owned(
            select(
                ScanJob.id,
                ScanJob.target_id,
                Target.url,
                Project.name,
                ScanJob.status,
                ScanJob.progress,
                ScanJob.created_at,
            )
            .select_from(ScanJob)
            .join(Target, ScanJob.target_id == Target.id)
            .join(Project, Target.project_id == Project.id)
            .where(active_project)
            .order_by(ScanJob.created_at.desc())
            .limit(8)
        )
    ).all()
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    trend = db.execute(
        owned(
            select(func.date(Finding.created_at), func.count(Finding.id))
            .select_from(Finding)
            .join(Project, Finding.project_id == Project.id)
            .where(active_project, Finding.created_at >= cutoff)
            .group_by(func.date(Finding.created_at))
            .order_by(func.date(Finding.created_at))
        )
    ).all()
    completed = db.execute(
        owned(
            select(func.date(ScanJob.finished_at), func.count(ScanJob.id))
            .select_from(ScanJob)
            .join(Target, ScanJob.target_id == Target.id)
            .join(Project, Target.project_id == Project.id)
            .where(
                active_project,
                ScanJob.status == "completed",
                ScanJob.finished_at >= cutoff,
            )
            .group_by(func.date(ScanJob.finished_at))
            .order_by(func.date(ScanJob.finished_at))
        )
    ).all()
    category = db.execute(
        owned(
            select(Finding.owasp, func.count(Finding.id))
            .select_from(Finding)
            .join(Project, Finding.project_id == Project.id)
            .where(active_project)
            .group_by(Finding.owasp)
            .order_by(func.count(Finding.id).desc())
            .limit(8)
        )
    ).all()
    services = db.execute(
        owned(
            select(DiscoveredService.service_name, func.count(DiscoveredService.id))
            .select_from(DiscoveredService)
            .join(ScanJob, DiscoveredService.scan_id == ScanJob.id)
            .join(Target, ScanJob.target_id == Target.id)
            .join(Project, Target.project_id == Project.id)
            .where(active_project)
            .group_by(DiscoveredService.service_name)
            .order_by(func.count(DiscoveredService.id).desc())
            .limit(8)
        )
    ).all()
    history = db.execute(
        owned(
            select(
                func.date(FindingHistory.created_at),
                func.sum(case((FindingHistory.action == "detected", 1), else_=0)),
                func.sum(case((FindingHistory.new_status == "resolved", 1), else_=0)),
            )
            .select_from(FindingHistory)
            .join(Finding, FindingHistory.finding_id == Finding.id)
            .join(Project, Finding.project_id == Project.id)
            .where(active_project, FindingHistory.created_at >= cutoff)
            .group_by(func.date(FindingHistory.created_at))
            .order_by(func.date(FindingHistory.created_at))
        )
    ).all()
    risk = db.execute(
        owned(
            select(
                Target.id,
                Target.url,
                func.count(Finding.id),
                func.coalesce(func.max(Finding.priority), 0),
            )
            .select_from(Target)
            .join(Project, Target.project_id == Project.id)
            .outerjoin(Finding, Finding.target_id == Target.id)
            .where(active_project, Target.archived_at.is_(None))
            .group_by(Target.id, Target.url)
            .order_by(
                func.coalesce(func.max(Finding.priority), 0).desc(),
                func.count(Finding.id).desc(),
            )
            .limit(8)
        )
    ).all()
    return {
        "metrics": {
            "total_projects": project_total,
            "authorized_targets": target_total,
            "completed_scans": scan_counts.get("completed", 0),
            "active_scans": sum(scan_counts.get(s, 0) for s in ACTIVE),
            "total_findings": total_findings,
            "confirmed_vulnerabilities": confirmed,
            "high_severity_findings": high,
        },
        "recent_scans": [
            {
                "id": r.id,
                "target_id": r.target_id,
                "url": r.url,
                "project": r.name,
                "status": r.status,
                "progress": r.progress,
                "created_at": r.created_at,
            }
            for r in recent
        ],
        "severity_distribution": [
            {"name": k, "value": v} for k, v in sorted(severity.items())
        ],
        "vulnerability_trend": [{"date": str(d), "count": n} for d, n in trend],
        "scan_completion_history": [{"date": str(d), "count": n} for d, n in completed],
        "findings_by_category": [
            {"name": c or "Unclassified", "value": n} for c, n in category
        ],
        "service_breakdown": [
            {"name": s or "Unknown", "value": n} for s, n in services
        ],
        "new_vs_resolved": [
            {"date": str(d), "new": int(n or 0), "resolved": int(r or 0)}
            for d, n, r in history
        ],
        "target_risk": [
            {"id": i, "url": u, "findings": n, "priority": p} for i, u, n, p in risk
        ],
    }
