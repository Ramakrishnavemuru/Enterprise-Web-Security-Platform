import hashlib
import re
from datetime import datetime, timezone
from sqlalchemy import select
from app.models.entities import Finding, ScanEvidence, FindingHistory

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STATUSES = {"potential", "confirmed", "false_positive", "resolved", "accepted_risk"}
OWASP_BY_RULE = {
    "missing_csp": "A05:2021 Security Misconfiguration",
    "missing_x_content_type_options": "A05:2021 Security Misconfiguration",
    "missing_referrer_policy": "A05:2021 Security Misconfiguration",
    "missing_hsts": "A05:2021 Security Misconfiguration",
    "server_version_disclosure": "A05:2021 Security Misconfiguration",
    "cors_reflect_credentials": "A05:2021 Security Misconfiguration",
    "cors_wildcard_credentials": "A05:2021 Security Misconfiguration",
    "method_configuration": "A05:2021 Security Misconfiguration",
    "missing_authentication": "A07:2021 Identification and Authentication Failures",
    "invalid_token_accepted": "A07:2021 Identification and Authentication Failures",
    "session_survives_logout": "A07:2021 Identification and Authentication Failures",
    "suspected_bola": "A01:2021 Broken Access Control",
    "suspected_role_bypass": "A01:2021 Broken Access Control",
    "sql_error_signal": "A03:2021 Injection",
    "xss_reflection_signal": "A03:2021 Injection",
}


def priority_for(severity, confidence, status):
    score = SEVERITY.get(severity, 0) * 20 + {"low": 0, "medium": 5, "high": 10}.get(
        confidence, 0
    )
    if status == "confirmed":
        score += 10
    if status in ("false_positive", "resolved"):
        score = 0
    return score


def rule_for_title(title):
    title = title.lower()
    if "content security policy" in title or "csp" in title:
        return "missing_csp"
    if "x-content-type-options" in title or "content type options" in title:
        return "missing_x_content_type_options"
    if "referrer-policy" in title or "referrer policy" in title:
        return "missing_referrer_policy"
    return re.sub(r"[^a-z0-9]+", "_", title).strip("_")[:100]


def fingerprint(target_id, endpoint_url, rule, parameter=""):
    value = "\x1f".join([target_id, endpoint_url.split("#")[0], rule, parameter])
    return hashlib.sha256(value.encode()).hexdigest()


def record(
    db,
    job,
    *,
    rule,
    title,
    description,
    severity="low",
    confidence="medium",
    endpoint_url=None,
    source="http_analysis",
    evidence=None,
    cwe=None,
    owasp=None,
    impact="",
    remediation="",
    parameter="",
):
    if severity not in SEVERITY:
        raise ValueError("Unknown severity")
    owasp = owasp or OWASP_BY_RULE.get(rule)
    if not impact:
        impact = (
            "Potential data access outside intended permissions if confirmed."
            if rule in ("suspected_bola", "suspected_role_bypass")
            else "Potential browser or application exposure depends on context and manual validation."
            if rule
            in ("sql_error_signal", "xss_reflection_signal", "cors_reflect_credentials")
            else "Configuration may reduce defense in depth; exploitability is not established."
        )
    url = endpoint_url or job.target.url
    fp = fingerprint(job.target_id, url, rule, parameter)
    existing = db.scalar(
        select(Finding).where(Finding.scan_id == job.id, Finding.fingerprint == fp)
    )
    now = datetime.now(timezone.utc)
    if existing:
        sources = set(existing.sources or [])
        sources.add(source)
        existing.sources = sorted(sources)
        existing.last_observed = now
        if SEVERITY[severity] > SEVERITY.get(existing.severity, 0):
            existing.severity = severity
        finding = existing
    else:
        previous = db.scalar(
            select(Finding)
            .where(Finding.target_id == job.target_id, Finding.fingerprint == fp)
            .order_by(Finding.created_at)
            .limit(1)
        )
        finding = Finding(
            scan_id=job.id,
            project_id=job.target.project_id,
            target_id=job.target_id,
            endpoint_url=url,
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            cwe=cwe,
            owasp=owasp,
            impact=impact,
            remediation=remediation,
            detection_source=source,
            sources=[source],
            verification_status="unverified",
            finding_status="potential",
            fingerprint=fp,
            first_discovered=previous.first_discovered or previous.created_at
            if previous
            else now,
            last_observed=now,
            priority=priority_for(severity, confidence, "potential"),
        )
        db.add(finding)
        db.flush()
        db.add(
            FindingHistory(
                finding_id=finding.id, action="detected", new_status="potential"
            )
        )
    finding.priority = priority_for(
        finding.severity, finding.confidence, finding.finding_status
    )
    if evidence is not None:
        db.add(
            ScanEvidence(
                scan_id=job.id, finding_id=finding.id, kind=source, data=evidence
            )
        )
    db.flush()
    return finding


def update_status(db, finding, actor, *, status, verification, note):
    if status not in STATUSES:
        raise ValueError("Invalid finding status")
    old = finding.finding_status
    finding.finding_status = status
    finding.verification_status = verification
    finding.priority = priority_for(finding.severity, finding.confidence, status)
    db.add(
        FindingHistory(
            finding_id=finding.id,
            actor_id=actor.id,
            action="status_changed",
            old_status=old,
            new_status=status,
            note=note,
        )
    )
    db.flush()
