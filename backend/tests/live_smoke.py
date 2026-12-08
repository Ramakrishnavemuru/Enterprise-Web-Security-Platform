"""Run with the fixture on :8765 and platform API on :8000."""

import sqlite3
import time
import uuid
import httpx

base = "http://127.0.0.1:8000/api/v1"
with httpx.Client(timeout=20) as client:
    assert client.get(base + "/health").status_code == 200
    assert client.get("http://127.0.0.1:5173/").status_code == 200
    email = f"phase2-{uuid.uuid4().hex[:8]}@example.com"
    assert (
        client.post(
            base + "/auth/register",
            json={"email": email, "password": "verifiedpassword123"},
        ).status_code
        == 201
    )
    response = client.post(
        base + "/auth/login", json={"email": email, "password": "verifiedpassword123"}
    )
    assert response.status_code == 200, response.text
    headers = {"Authorization": "Bearer " + response.json()["access_token"]}
    response = client.post(
        base + "/projects",
        headers=headers,
        json={"name": "Phase 2 smoke lab", "description": "Authorized fixture"},
    )
    assert response.status_code == 201, response.text
    project_id = response.json()["id"]
    response = client.post(
        base + f"/projects/{project_id}/targets",
        headers=headers,
        json={
            "url": "http://127.0.0.1:8765/",
            "permitted_hosts": ["127.0.0.1"],
            "permitted_ports": [8765],
            "permitted_paths": ["/"],
            "authorization_acknowledged": True,
        },
    )
    assert response.status_code == 201, response.text
    target_id = response.json()["id"]
    spec = client.get("http://127.0.0.1:8765/openapi.json").json()
    response = client.post(
        base + f"/targets/{target_id}/openapi",
        headers=headers,
        json={"specification": spec},
    )
    assert response.status_code == 200, response.text
    config = {
        "nmap": True,
        "http_analysis": True,
        "endpoint_discovery": True,
        "permitted_ports": [8765],
        "nmap_timeout": 60,
        "max_requests": 30,
        "auth_tests": {
            "account_a_token": "lab-a-token",
            "account_b_token": "lab-b-token",
            "protected_path": "/protected",
            "own_resource_path": "/users/a",
            "other_resource_path": "/users/b",
            "role_restricted_path": "/admin",
            "role_a_allowed": False,
            "role_b_allowed": True,
            "logout_path": "/logout",
        },
        "probes": [
            {"path": "/sql", "parameter": "q", "kind": "sql_error"},
            {"path": "/reflect", "parameter": "q", "kind": "xss_reflection"},
        ],
    }
    response = client.post(
        base + f"/targets/{target_id}/scans", headers=headers, json=config
    )
    assert response.status_code == 201, response.text
    scan_id = response.json()["id"]
    deadline = time.monotonic() + 90
    while True:
        response = client.get(base + f"/scans/{scan_id}", headers=headers)
        assert response.status_code == 200, response.text
        job = response.json()
        if job["status"] in ("completed", "failed", "cancelled"):
            break
        if time.monotonic() > deadline:
            raise TimeoutError(job)
        time.sleep(0.5)
    services = client.get(base + f"/scans/{scan_id}/services", headers=headers).json()
    endpoints = client.get(base + f"/scans/{scan_id}/endpoints", headers=headers).json()
    findings = client.get(base + f"/scans/{scan_id}/findings", headers=headers).json()
    evidence = client.get(base + f"/scans/{scan_id}/evidence", headers=headers).json()
    persisted = (
        sqlite3.connect("security_platform.db")
        .execute("select status from scan_jobs where id=?", (scan_id,))
        .fetchone()
    )
    print(
        {
            "scan_id": scan_id,
            "status": job["status"],
            "modules": job["result"]["modules"],
            "services": len(services),
            "endpoints": len(endpoints),
            "findings": len(findings),
            "finding_titles": [f["title"] for f in findings],
            "evidence": len(evidence),
            "persisted": persisted,
        }
    )
    assert job["status"] == "completed" and not job["result"]["partial_failures"]
    assert len(services) >= 1 and len(endpoints) >= 8 and len(evidence) >= 3
    assert job["result"]["modules"]["auth_tests"]["checks"] >= 8
    assert {
        "SQL error signal needs manual review",
        "HTML reflection needs manual review",
    } <= {f["title"] for f in findings}
    assert persisted == ("completed",)
