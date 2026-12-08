import json
from urllib.parse import urlsplit, parse_qs
from app.db.session import SessionLocal
from app.models.entities import ScanEvidence, ScanJob
from app.services.worker import process_one

P = "/api/v1"


def setup_lab(client, auth):
    pid = client.post(
        P + "/projects", headers=auth, json={"name": "Phase 2 lab", "description": ""}
    ).json()["id"]
    tid = client.post(
        P + f"/projects/{pid}/targets",
        headers=auth,
        json={
            "url": "http://127.0.0.1:8765/",
            "permitted_hosts": ["127.0.0.1"],
            "permitted_ports": [8765],
            "permitted_paths": ["/"],
            "authorization_acknowledged": True,
        },
    ).json()["id"]
    return pid, tid


def test_full_pipeline_persistence_import_status_and_comparison(
    client, auth, monkeypatch
):
    pid, tid = setup_lab(client, auth)
    spec = {
        "paths": {
            "/search": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
            "/items/{id}": {"get": {}},
        }
    }
    r = client.post(
        P + f"/targets/{tid}/openapi", headers=auth, json={"specification": spec}
    )
    assert r.status_code == 200, r.text
    assert r.json()["endpoints"] == 2

    async def fake_request(self, method, url, headers=None, read_body=False):
        q = parse_qs(urlsplit(url).query).get("q", [""])[0]
        body = (b"SQL syntax error" if q == "'" else q.encode()) if read_body else b""
        return {
            "status_code": 200,
            "headers": {"server": "Lab/1.0", "allow": "GET, OPTIONS"},
            "set_cookies": [],
            "body": body,
            "truncated": False,
            "url": url,
        }

    monkeypatch.setattr(
        "app.scanners.http_client.ScopedHTTPClient.request", fake_request
    )
    config = {
        "nmap": False,
        "http_analysis": True,
        "endpoint_discovery": True,
        "probes": [
            {"path": "/search", "parameter": "q", "kind": "sql_error"},
            {"path": "/search", "parameter": "q", "kind": "xss_reflection"},
        ],
    }
    r = client.post(P + f"/targets/{tid}/scans", headers=auth, json=config)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert process_one()
    scan = client.get(P + f"/scans/{sid}", headers=auth).json()
    assert (
        scan["status"] == "completed" and scan["result"]["request_count"] == 0
    )  # fake bypassed counter
    assert scan["result"]["modules"]["endpoint_discovery"]["endpoints"] == 2
    endpoints = client.get(P + f"/scans/{sid}/endpoints", headers=auth).json()
    assert {(e["method"], e["url"].split(":8765")[-1]) for e in endpoints} >= {
        ("GET", "/search"),
        ("GET", "/items/{id}"),
    }
    findings = client.get(P + f"/scans/{sid}/findings", headers=auth).json()
    assert any(f["title"] == "Content Security Policy missing" for f in findings)
    assert any(f["title"] == "SQL error signal needs manual review" for f in findings)
    assert all(
        f["finding_status"] == "potential" and f["verification_status"] == "unverified"
        for f in findings
    )
    assert client.get(P + f"/scans/{sid}/services", headers=auth).json() == []
    evidence = client.get(P + f"/scans/{sid}/evidence", headers=auth).json()
    assert len(evidence) >= 3
    fid = findings[0]["id"]
    r = client.put(
        P + f"/findings/{fid}/status",
        headers=auth,
        json={
            "finding_status": "confirmed",
            "verification_status": "verified",
            "note": "Validated in owned lab",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["priority"] >= findings[0]["priority"]
    assert len(client.get(P + f"/findings/{fid}/history", headers=auth).json()) == 2
    assert client.get(P + f"/findings/{fid}/evidence", headers=auth).status_code == 200
    assert (
        client.get(P + f"/scans/{sid}/request-export", headers=auth).status_code == 200
    )
    assert (
        client.get(P + f"/scans/{sid}/configuration", headers=auth).json()[
            "auth_tests_configured"
        ]
        is False
    )
    with SessionLocal() as db:
        assert db.get(ScanJob, sid).status == "completed"
        assert db.query(ScanEvidence).filter_by(scan_id=sid).count() == len(evidence)
    # A second scan shares fingerprints but retains its own records for comparison.
    sid2 = client.post(P + f"/targets/{tid}/scans", headers=auth, json=config).json()[
        "id"
    ]
    assert process_one()
    comparison = client.get(P + f"/scans/compare/{sid}/{sid2}", headers=auth)
    assert comparison.status_code == 200, comparison.text
    assert len(comparison.json()["recurring"]) >= 1
    burp = b"<issues><issue><name>Content Security Policy (CSP) Header Not Set</name><host>http://127.0.0.1:8765</host><path>/</path><severity>Low</severity><requestresponse><request>GET / HTTP/1.1\nAuthorization: secret</request></requestresponse></issue></issues>"
    r = client.post(
        P + f"/scans/{sid2}/imports/burp",
        headers={**auth, "Content-Type": "application/xml"},
        content=burp,
    )
    assert r.status_code == 200, r.text
    assert r.json()["imported"] == 1
    csp = [
        f
        for f in client.get(P + f"/scans/{sid2}/findings", headers=auth).json()
        if f["title"] == "Content Security Policy missing"
    ]
    assert len(csp) == 1 and "burp_import" in csp[0]["sources"]
    texts = json.dumps(
        client.get(P + f"/findings/{csp[0]['id']}/evidence", headers=auth).json()
    )
    assert "Authorization: [redacted]" in texts and "Authorization: secret" not in texts


def test_config_scope_and_ownership(client, auth):
    _, tid = setup_lab(client, auth)
    r = client.post(
        P + f"/targets/{tid}/scans",
        headers=auth,
        json={"nmap": True, "permitted_ports": [22]},
    )
    assert r.status_code == 422
    r = client.post(
        P + f"/targets/{tid}/scans",
        headers=auth,
        json={
            "probes": [
                {"path": "//evil.example", "parameter": "q", "kind": "sql_error"}
            ]
        },
    )
    assert r.status_code == 422
    r = client.post(
        P + f"/targets/{tid}/scans",
        headers=auth,
        json={
            "auth_tests": {
                "account_a_token": "a-token-secret",
                "account_b_token": "b-token-secret",
                "protected_path": "/protected",
                "own_resource_path": "/a",
                "other_resource_path": "/b",
            }
        },
    )
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert "token" not in json.dumps(
        client.get(P + f"/scans/{sid}", headers=auth).json()
    )
    assert "token" not in json.dumps(
        client.get(P + f"/scans/{sid}/configuration", headers=auth).json()
    )
    client.post(
        P + "/auth/register",
        json={"email": "other@example.com", "password": "longsecurepassword"},
    )
    token = client.post(
        P + "/auth/login",
        json={"email": "other@example.com", "password": "longsecurepassword"},
    ).json()["access_token"]
    other = {"Authorization": "Bearer " + token}
    assert client.get(P + f"/scans/{sid}/endpoints", headers=other).status_code == 403
    assert client.get(P + f"/scans/{sid}/evidence", headers=other).status_code == 403


def test_partial_failure_preserves_results(client, auth, monkeypatch):
    _, tid = setup_lab(client, auth)

    def fake_nmap(*a, **k):
        return [
            {
                "port": 8765,
                "protocol": "tcp",
                "service_name": "http",
                "product": "Lab",
                "version": "1.0",
            }
        ]

    async def fail_request(*a, **k):
        raise TimeoutError("lab timeout")

    monkeypatch.setattr("app.scanners.nmap.scan", fake_nmap)
    monkeypatch.setattr(
        "app.scanners.http_client.ScopedHTTPClient.request", fail_request
    )
    sid = client.post(
        P + f"/targets/{tid}/scans",
        headers=auth,
        json={"nmap": True, "http_analysis": True, "endpoint_discovery": False},
    ).json()["id"]
    assert process_one()
    result = client.get(P + f"/scans/{sid}", headers=auth).json()
    assert (
        result["status"] == "completed"
        and result["result"]["partial_failures"][0]["module"] == "http_analysis"
    )
    assert (
        client.get(P + f"/scans/{sid}/services", headers=auth).json()[0]["product"]
        == "Lab"
    )


def test_running_scan_cancelled_and_no_late_results(client, auth, monkeypatch):
    import threading
    import time
    from app.scanners.http_client import ScanCancelled

    _, tid = setup_lab(client, auth)
    entered = threading.Event()

    def slow_nmap(target, ports, *, cancelled, timeout):
        entered.set()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if cancelled():
                raise ScanCancelled()
            time.sleep(0.01)
        raise TimeoutError("test timeout")

    monkeypatch.setattr("app.scanners.nmap.scan", slow_nmap)
    response = client.post(
        P + f"/targets/{tid}/scans",
        headers=auth,
        json={"nmap": True, "http_analysis": False, "endpoint_discovery": False},
    )
    assert response.status_code == 201, response.text
    sid = response.json()["id"]
    thread = threading.Thread(target=process_one)
    thread.start()
    assert entered.wait(1)
    response = client.post(P + f"/scans/{sid}/cancel", headers=auth)
    assert response.status_code == 200, response.text
    thread.join(timeout=3)
    assert not thread.is_alive()
    result = client.get(P + f"/scans/{sid}", headers=auth).json()
    assert result["status"] == "cancelled" and result["result"] is None
