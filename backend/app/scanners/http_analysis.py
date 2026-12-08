import asyncio
import re
from urllib.parse import urljoin, urlsplit

ORIGIN = "https://scanner-origin.invalid"


def _finding(
    rule,
    title,
    description,
    *,
    severity="low",
    confidence="high",
    evidence=None,
    cwe=None,
    owasp=None,
    impact="",
    remediation="",
):
    return dict(
        rule=rule,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        source="http_analysis",
        evidence=evidence or {},
        cwe=cwe,
        owasp=owasp,
        impact=impact,
        remediation=remediation,
    )


async def analyze(client, target):
    result = await client.request("GET", target.url)
    headers = {k.lower(): v for k, v in result["headers"].items()}
    status = result["status_code"]
    metadata = {
        "url": target.url,
        "status_code": status,
        "content_type": headers.get("content-type"),
        "server": headers.get("server"),
        "redirect_location": headers.get("location") if 300 <= status < 400 else None,
        "checked": "HTTP security analysis",
    }
    findings = []
    for header, rule, title, remediation in [
        (
            "content-security-policy",
            "missing_csp",
            "Content Security Policy missing",
            "Define a restrictive Content-Security-Policy after testing application requirements.",
        ),
        (
            "x-content-type-options",
            "missing_x_content_type_options",
            "X-Content-Type-Options missing",
            "Set X-Content-Type-Options: nosniff.",
        ),
        (
            "referrer-policy",
            "missing_referrer_policy",
            "Referrer-Policy missing",
            "Set a Referrer-Policy suitable for the application.",
        ),
    ]:
        if header not in headers:
            findings.append(
                _finding(
                    rule,
                    title,
                    f"{header} was absent from this response; review whether it should be configured.",
                    evidence={"status_code": status, "missing_header": header},
                    remediation=remediation,
                )
            )
    if (
        urlsplit(target.url).scheme == "https"
        and "strict-transport-security" not in headers
    ):
        findings.append(
            _finding(
                "missing_hsts",
                "HSTS missing",
                "HTTPS response omitted Strict-Transport-Security.",
                evidence={"status_code": status},
                remediation="Set an appropriate Strict-Transport-Security policy.",
            )
        )
    cookies = result.get("set_cookies", [])
    for index, cookie in enumerate(cookies):
        attrs = {
            part.strip().split("=", 1)[0].lower() for part in cookie.split(";")[1:]
        }
        for attr in ("secure", "httponly", "samesite"):
            if attr not in attrs:
                findings.append(
                    _finding(
                        f"cookie_missing_{attr}_{index}",
                        f"Cookie missing {attr} attribute",
                        f"A response cookie omitted {attr}; review its use and threat model.",
                        confidence="medium",
                        evidence={"cookie_index": index, "missing_attribute": attr},
                        remediation=f"Consider the {attr} cookie attribute where appropriate.",
                    )
                )
    server = headers.get("server", "")
    if re.search(r"\d+\.\d+", server):
        findings.append(
            _finding(
                "server_version_disclosure",
                "Server version disclosed",
                "The Server header appears to disclose a product version.",
                severity="info",
                confidence="medium",
                evidence={"server": server[:120]},
                remediation="Remove unnecessary version information from Server headers.",
            )
        )
    if 300 <= status < 400 and headers.get("location"):
        location = urljoin(target.url, headers["location"])
        parsed = urlsplit(location)
        base = urlsplit(target.url)
        if (parsed.scheme, parsed.hostname, parsed.port) != (
            base.scheme,
            base.hostname,
            base.port,
        ):
            findings.append(
                _finding(
                    "out_of_scope_redirect",
                    "Redirect leaves authorized origin",
                    "The response points to a different origin. The scanner did not follow it.",
                    severity="info",
                    evidence={"status_code": status, "location": location[:512]},
                    remediation="Review redirect destination and authorization scope.",
                )
            )
    options, cors = await asyncio.gather(
        client.request("OPTIONS", target.url),
        client.request("GET", target.url, headers={"Origin": ORIGIN}),
    )
    allow = options["headers"].get("allow", "")
    if any(
        method in {x.strip().upper() for x in allow.split(",")}
        for method in ("PUT", "DELETE", "TRACE")
    ):
        findings.append(
            _finding(
                "method_configuration",
                "HTTP methods need review",
                "The Allow header advertises methods that may require access controls.",
                severity="info",
                confidence="medium",
                evidence={"allow": allow[:200]},
                remediation="Verify method authorization on each route.",
            )
        )
    acao = cors["headers"].get("access-control-allow-origin", "")
    acc = cors["headers"].get("access-control-allow-credentials", "").lower()
    if acao == ORIGIN and acc == "true":
        findings.append(
            _finding(
                "cors_reflect_credentials",
                "CORS reflects arbitrary origin with credentials",
                "A test origin was accepted while credentialed CORS is enabled. Validate impact manually.",
                severity="medium",
                confidence="medium",
                evidence={
                    "origin": ORIGIN,
                    "allow_origin": acao,
                    "allow_credentials": acc,
                },
                cwe="CWE-942",
                remediation="Use an explicit trusted origin allowlist and review credential use.",
            )
        )
    elif acao == "*" and acc == "true":
        findings.append(
            _finding(
                "cors_wildcard_credentials",
                "CORS wildcard with credentials",
                "The response combines wildcard origin and credential allowance; review CORS configuration.",
                severity="low",
                evidence={"allow_origin": acao, "allow_credentials": acc},
                remediation="Avoid wildcard origin with credentialed CORS.",
            )
        )
    return metadata, findings
