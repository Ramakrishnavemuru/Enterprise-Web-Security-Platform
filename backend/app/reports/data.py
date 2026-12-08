from collections import Counter, defaultdict
from datetime import datetime, timezone
from sqlalchemy import select
from app.models.entities import (
    Target,
    ScanJob,
    DiscoveredEndpoint,
    DiscoveredService,
    Finding,
    ScanEvidence,
)

ALLOWED_STATUSES = {
    "potential",
    "confirmed",
    "false_positive",
    "resolved",
    "accepted_risk",
}


def collect_report_data(
    db, project, *, scan_id=None, statuses=None, title="Security assessment"
):
    statuses = set(statuses or ALLOWED_STATUSES)
    targets = db.scalars(
        select(Target)
        .where(Target.project_id == project.id)
        .order_by(Target.created_at)
    ).all()
    scans_query = (
        select(ScanJob)
        .join(Target, ScanJob.target_id == Target.id)
        .where(Target.project_id == project.id)
        .order_by(ScanJob.created_at)
    )
    if scan_id:
        scans_query = scans_query.where(ScanJob.id == scan_id)
    scans = db.scalars(scans_query).all()
    ids = [scan.id for scan in scans]
    services = db.scalars(
        select(DiscoveredService)
        .where(DiscoveredService.scan_id.in_(ids))
        .order_by(DiscoveredService.host, DiscoveredService.port)
    ).all()
    endpoints = db.scalars(
        select(DiscoveredEndpoint)
        .where(DiscoveredEndpoint.scan_id.in_(ids))
        .order_by(DiscoveredEndpoint.url)
    ).all()
    findings = db.scalars(
        select(Finding)
        .where(Finding.scan_id.in_(ids), Finding.finding_status.in_(statuses))
        .order_by(Finding.priority.desc(), Finding.created_at)
    ).all()
    evidence = db.scalars(
        select(ScanEvidence)
        .where(ScanEvidence.finding_id.in_([f.id for f in findings]))
        .order_by(ScanEvidence.created_at)
    ).all()
    by_finding = defaultdict(list)
    for item in evidence:
        by_finding[item.finding_id].append(item)
    severity = Counter(f.severity for f in findings)
    verification = Counter(f.finding_status or "potential" for f in findings)
    return {
        "title": title,
        "generated_at": datetime.now(timezone.utc),
        "project": project,
        "targets": targets,
        "scans": scans,
        "services": services,
        "endpoints": endpoints,
        "findings": findings,
        "evidence": by_finding,
        "severity": severity,
        "verification": verification,
        "statuses": sorted(statuses),
        "scan_id": scan_id,
    }
