import re
import secrets
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

SQL_ERROR = re.compile(
    r'(SQL syntax|sqlite3\.OperationalError|near ["\'].*["\']: syntax error|PostgreSQL.*ERROR|mysql_fetch|ORA-\d{5})',
    re.I,
)


def _url(target, path, parameter, value):
    base = urlsplit(target.url)
    route = urlsplit(path)
    params = parse_qsl(route.query, keep_blank_values=True)
    params = [(k, v) for k, v in params if k != parameter]
    params.append((parameter, value))
    return urlunsplit((base.scheme, base.netloc, route.path, urlencode(params), ""))


async def run(client, target, inputs):
    checks = []
    findings = []
    for item in inputs:
        kind = item["kind"]
        path = item["path"]
        param = item["parameter"]
        baseline = await client.request(
            "GET", _url(target, path, param, "baseline"), read_body=True
        )
        marker = (
            "'" if kind == "sql_error" else f"<phase2-xss-probe-{secrets.token_hex(5)}>"
        )
        probe = await client.request(
            "GET", _url(target, path, param, marker), read_body=True
        )
        body = probe["body"].decode("utf-8", "replace")
        base_body = baseline["body"].decode("utf-8", "replace")
        record = {
            "kind": kind,
            "path": path,
            "parameter": param,
            "baseline_status": baseline["status_code"],
            "probe_status": probe["status_code"],
            "truncated": probe["truncated"],
        }
        checks.append(record)
        if kind == "sql_error":
            match = SQL_ERROR.search(body)
            if match and not SQL_ERROR.search(base_body):
                findings.append(
                    {
                        "rule": "sql_error_signal",
                        "title": "SQL error signal needs manual review",
                        "description": "A controlled quote probe produced a database error pattern absent from baseline. This alone does not confirm SQL injection.",
                        "severity": "low",
                        "confidence": "low",
                        "source": "controlled_probe",
                        "endpoint_url": _url(target, path, param, ""),
                        "parameter": param,
                        "cwe": "CWE-89",
                        "evidence": {**record, "matched_pattern": match.group(0)[:80]},
                        "remediation": "Review query construction; use parameterized queries and confirm with a dedicated local lab test.",
                    }
                )
        elif marker in body and marker not in base_body:
            findings.append(
                {
                    "rule": "xss_reflection_signal",
                    "title": "HTML reflection needs manual review",
                    "description": "A harmless HTML-like marker was reflected. Reflection alone does not confirm cross-site scripting.",
                    "severity": "low",
                    "confidence": "low",
                    "source": "controlled_probe",
                    "endpoint_url": _url(target, path, param, ""),
                    "parameter": param,
                    "cwe": "CWE-79",
                    "evidence": {**record, "marker": marker, "reflected": True},
                    "remediation": "Review output encoding in context and confirm exploitability manually in the local lab.",
                }
            )
    return checks, findings
