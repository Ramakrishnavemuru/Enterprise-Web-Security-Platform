from urllib.parse import urlsplit, urlunsplit
from app.core.secret_store import decrypt_token

DENIED = {401, 403, 404}


def _url(target, path):
    base = urlsplit(target.url)
    route = urlsplit(path)
    return urlunsplit((base.scheme, base.netloc, route.path, route.query, ""))


def _finding(rule, title, description, path, evidence, *, severity="medium", cwe=None):
    return {
        "rule": rule,
        "title": title,
        "description": description,
        "severity": severity,
        "confidence": "medium",
        "source": "auth_tests",
        "endpoint_url": path,
        "evidence": evidence,
        "cwe": cwe,
        "remediation": "Verify authentication and object ownership on the server for this route.",
    }


async def run(client, target, configured):
    a = decrypt_token(configured["account_a_token"])
    b = decrypt_token(configured["account_b_token"])
    protected = _url(target, configured["protected_path"])
    own = _url(target, configured["own_resource_path"])
    other = _url(target, configured["other_resource_path"])
    findings = []
    checks = []

    async def check(name, url, token=None, method="GET"):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        result = await client.request(method, url, headers=headers)
        checks.append({"check": name, "url": url, "status_code": result["status_code"]})
        return result["status_code"]

    unauth = await check("protected_without_token", protected)
    if unauth not in DENIED:
        findings.append(
            _finding(
                "missing_authentication",
                "Protected route accessible without token",
                "The configured protected route returned a non-denial response without credentials.",
                protected,
                {"check": "protected_without_token", "status_code": unauth},
                cwe="CWE-306",
            )
        )
    invalid = await check("protected_invalid_token", protected, "invalid-lab-token")
    if invalid not in DENIED:
        findings.append(
            _finding(
                "invalid_token_accepted",
                "Invalid test token accepted",
                "The configured protected route returned a non-denial response with an invalid test token.",
                protected,
                {"check": "protected_invalid_token", "status_code": invalid},
                cwe="CWE-287",
            )
        )
    await check("protected_valid_a", protected, a)
    own_a = await check("own_resource_a", own, a)
    own_b = await check("own_resource_b", other, b)
    cross = await check("b_resource_with_a", other, a)
    if (
        own_a in range(200, 300)
        and own_b in range(200, 300)
        and cross in range(200, 300)
    ):
        findings.append(
            _finding(
                "suspected_bola",
                "Suspected BOLA/IDOR access",
                "Account A received a success response for the explicitly configured account B resource. Compare returned data and intended permissions manually.",
                other,
                {"a_own_status": own_a, "b_own_status": own_b, "a_to_b_status": cross},
                severity="high",
                cwe="CWE-639",
            )
        )
    if configured.get("role_restricted_path"):
        role = _url(target, configured["role_restricted_path"])
        for label, token, expected in [
            ("a", a, configured["role_a_allowed"]),
            ("b", b, configured["role_b_allowed"]),
        ]:
            code = await check(f"role_{label}", role, token)
            if not expected and code in range(200, 300):
                findings.append(
                    _finding(
                        "suspected_role_bypass",
                        f"Suspected role bypass for account {label.upper()}",
                        "The configured lower privilege account received a success response on a restricted route.",
                        role,
                        {"account": label, "status_code": code},
                        cwe="CWE-863",
                    )
                )
    if configured.get("logout_path"):
        logout = _url(target, configured["logout_path"])
        code = await check("logout_a", logout, a, "POST")
        after = await check("protected_after_logout", protected, a)
        if code in range(200, 300) and after in range(200, 300):
            findings.append(
                _finding(
                    "session_survives_logout",
                    "Session may remain active after logout",
                    "The configured token still received a success response after logout. Confirm application token semantics manually.",
                    protected,
                    {"logout_status": code, "after_logout_status": after},
                    cwe="CWE-613",
                )
            )
    return checks, findings
