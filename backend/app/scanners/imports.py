import base64
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit, urlunsplit
from app.scanners.scope import validate_target
from app.services.findings import rule_for_title

MAX_IMPORT = 1_000_000


def _within(url, target):
    parsed, _ = validate_target(
        url, target.permitted_hosts, target.permitted_ports, target.permitted_paths
    )
    base = urlsplit(target.url)
    if (parsed.scheme, parsed.hostname, parsed.port) != (
        base.scheme,
        base.hostname,
        base.port,
    ):
        raise ValueError("Imported issue outside target origin")
    return url


def _sanitize_http(value):
    # Avoid storing credentials or cookie values from imported tool evidence.
    return re.sub(
        r"(?im)^(Authorization|Cookie|Set-Cookie|Proxy-Authorization):.*$",
        r"\1: [redacted]",
        value,
    )[:4096]


def parse_burp_xml(raw: bytes, target):
    if (
        len(raw) > MAX_IMPORT
        or b"<!DOCTYPE" in raw.upper()
        or b"<!ENTITY" in raw.upper()
    ):
        raise ValueError("Burp XML too large or unsafe")
    root = ET.fromstring(raw)
    if root.tag != "issues":
        raise ValueError("Expected Burp issues XML")
    findings = []
    for issue in root.findall("issue")[:100]:
        title = (issue.findtext("name") or "Imported Burp issue")[:255]
        path = issue.findtext("path") or "/"
        host = issue.findtext("host") or ""
        target_base = urlsplit(target.url)
        if host.startswith("http"):
            parsed = urlsplit(host)
            origin = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
        else:
            origin = urlunsplit((target_base.scheme, target_base.netloc, "", "", ""))
        url = _within(origin + path, target)
        severity = (issue.findtext("severity") or "Information").lower()
        severity = {"information": "info", "informational": "info"}.get(
            severity, severity
        )
        if severity not in {"info", "low", "medium", "high", "critical"}:
            severity = "info"
        evidence = {}
        for tag in ("request", "response"):
            element = issue.find(f".//{tag}")
            if element is not None and element.text:
                value = element.text
                if element.get("base64") == "true":
                    value = base64.b64decode(value, validate=True).decode(
                        "utf-8", "replace"
                    )
                evidence[tag] = _sanitize_http(value)
        findings.append(
            {
                "rule": rule_for_title(title),
                "title": title,
                "description": (
                    issue.findtext("issueBackground")
                    or "Imported Burp issue; validate manually."
                )[:2000],
                "severity": severity,
                "confidence": {
                    "certain": "high",
                    "firm": "medium",
                    "tentative": "low",
                }.get((issue.findtext("confidence") or "").lower(), "medium"),
                "source": "burp_import",
                "endpoint_url": url,
                "evidence": evidence,
                "remediation": (issue.findtext("remediationBackground") or "")[:2000],
            }
        )
    return findings


def parse_zap_json(raw: bytes, target):
    if len(raw) > MAX_IMPORT:
        raise ValueError("ZAP report too large")
    obj = json.loads(raw)
    alerts = obj.get("alerts", [])
    if not isinstance(alerts, list) or len(alerts) > 100:
        raise ValueError("Invalid ZAP alerts")
    findings = []
    for alert in alerts:
        if not isinstance(alert, dict):
            raise ValueError("Invalid alert")
        url = _within(str(alert.get("url", "")), target)
        title = str(alert.get("name", "ZAP alert"))[:255]
        risk = str(alert.get("risk", "informational")).lower()
        severity = {"informational": "info"}.get(risk, risk)
        if severity not in {"info", "low", "medium", "high", "critical"}:
            severity = "info"
        findings.append(
            {
                "rule": rule_for_title(title),
                "title": title,
                "description": str(
                    alert.get("description", "Imported ZAP alert; validate manually.")
                )[:2000],
                "severity": severity,
                "confidence": {"high": "high", "medium": "medium", "low": "low"}.get(
                    str(alert.get("confidence", "")).lower(), "medium"
                ),
                "source": "zap_import",
                "endpoint_url": url,
                "evidence": {
                    "parameter": str(alert.get("param", ""))[:80],
                    "evidence": _sanitize_http(str(alert.get("evidence", "")))[:1000],
                },
                "remediation": str(alert.get("solution", ""))[:2000],
                "parameter": str(alert.get("param", ""))[:80],
                "cwe": f"CWE-{int(alert['cweid'])}"
                if str(alert.get("cweid", "")).isdigit()
                else None,
            }
        )
    return findings
