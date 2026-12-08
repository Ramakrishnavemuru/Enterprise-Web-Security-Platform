from io import BytesIO
from pypdf import PdfReader
from app.db.session import SessionLocal
from app.models.entities import ScanJob, Target, GeneratedReport
from app.services.findings import record
from tests.test_phase2_api import setup_lab, P


def test_dashboard_findings_and_pdf_report(client, auth):
    pid, tid = setup_lab(client, auth)
    response = client.post(P + f"/targets/{tid}/scans", headers=auth)
    assert response.status_code == 201, response.text
    sid = response.json()["id"]
    with SessionLocal() as db:
        scan = db.get(ScanJob, sid)
        scan.status = "completed"
        scan.progress = 100
        scan.result = {"checked": "HTTP metadata only"}
        record(
            db,
            scan,
            rule="missing_csp",
            title="Content Security Policy missing",
            description="Header absent",
            evidence={"missing_header": "content-security-policy"},
            remediation="Configure a policy.",
        )
        db.commit()
    r = client.get(P + "/dashboard/overview", headers=auth)
    assert r.status_code == 200, r.text
    metrics = r.json()["metrics"]
    assert metrics == {
        "total_projects": 1,
        "authorized_targets": 1,
        "completed_scans": 1,
        "active_scans": 0,
        "total_findings": 1,
        "confirmed_vulnerabilities": 0,
        "high_severity_findings": 0,
    }
    assert r.json()["severity_distribution"] == [{"name": "low", "value": 1}]
    r = client.get(P + "/findings?severity=low&search=Content", headers=auth)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1 and len(r.json()["items"]) == 1
    fid = r.json()["items"][0]["id"]
    r = client.put(
        P + f"/findings/{fid}/status",
        headers=auth,
        json={
            "finding_status": "confirmed",
            "verification_status": "verified",
            "note": "Checked in local lab",
        },
    )
    assert r.status_code == 200, r.text
    assert (
        client.get(P + "/dashboard/overview", headers=auth).json()["metrics"][
            "confirmed_vulnerabilities"
        ]
        == 1
    )
    r = client.post(
        P + "/reports",
        headers=auth,
        json={
            "project_id": pid,
            "scan_id": sid,
            "title": "Lab assessment",
            "finding_statuses": ["confirmed"],
        },
    )
    assert r.status_code == 201, r.text
    report_id = r.json()["id"]
    assert r.json()["summary"]["confirmed"] == 1
    assert (
        client.get(
            P + "/reports?project_id=" + pid + "&finding_status=confirmed", headers=auth
        ).json()[0]["id"]
        == report_id
    )
    pdf = client.get(P + f"/reports/{report_id}/download", headers=auth)
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    reader = PdfReader(BytesIO(pdf.content))
    assert len(reader.pages) >= 2
    text = " ".join(page.extract_text() or "" for page in reader.pages)
    assert (
        "Executive summary" in text
        and "Content Security Policy missing" in text
        and "Final security assessment" in text
    )
    with SessionLocal() as db:
        assert db.get(GeneratedReport, report_id).content.startswith("JVBER")
    client.post(
        P + "/auth/register",
        json={"email": "outsider@example.com", "password": "longsecurepassword"},
    )
    token = client.post(
        P + "/auth/login",
        json={"email": "outsider@example.com", "password": "longsecurepassword"},
    ).json()["access_token"]
    assert (
        client.get(
            P + f"/reports/{report_id}/download",
            headers={"Authorization": "Bearer " + token},
        ).status_code
        == 403
    )


def test_project_target_archive_and_scope_version(client, auth):
    pid, tid = setup_lab(client, auth)
    assert len(client.get(P + "/targets", headers=auth).json()) == 1
    sid = client.post(P + f"/targets/{tid}/scans", headers=auth).json()["id"]
    body = {
        "url": "http://127.0.0.1:8766/new",
        "permitted_hosts": ["127.0.0.1"],
        "permitted_ports": [8766],
        "permitted_paths": ["/new"],
        "authorization_acknowledged": True,
    }
    r = client.put(P + f"/targets/{tid}", headers=auth, json=body)
    assert r.status_code == 200, r.text
    replacement = r.json()["id"]
    assert replacement != tid
    assert client.get(P + f"/scans/{sid}", headers=auth).status_code == 200
    with SessionLocal() as db:
        assert db.get(Target, tid).url == "http://127.0.0.1:8765/"
        assert db.get(Target, tid).archived_at is not None
    assert [t["id"] for t in client.get(P + "/targets", headers=auth).json()] == [
        replacement
    ]
    assert client.post(P + f"/targets/{tid}/scans", headers=auth).status_code == 409
    assert client.delete(P + f"/targets/{replacement}", headers=auth).status_code == 200
    assert client.get(P + "/targets", headers=auth).json() == []
    assert client.delete(P + f"/projects/{pid}", headers=auth).status_code == 200
    assert client.get(P + "/projects", headers=auth).json() == []
    assert client.get(P + f"/scans/{sid}", headers=auth).status_code == 200


def test_profile_session_and_scanner_settings(client, auth):
    r = client.get(P + "/auth/session", headers=auth)
    assert r.status_code == 200 and r.json()["logout_revokes_all_sessions"]
    r = client.get(P + "/scanner/settings", headers=auth)
    assert r.status_code == 200 and 8765 in r.json()["lab_ports"]
    r = client.put(P + "/users/me", headers=auth, json={"display_name": "Lab Analyst"})
    assert r.status_code == 200 and r.json()["user"]["display_name"] == "Lab Analyst"
    assert r.json()["reauthenticate"] is False
    assert (
        client.put(
            P + "/users/me",
            headers=auth,
            json={"new_password": "newsecurepassword123", "current_password": "wrong"},
        ).status_code
        == 403
    )
    r = client.put(
        P + "/users/me",
        headers=auth,
        json={
            "new_password": "newsecurepassword123",
            "current_password": "longsecurepassword",
        },
    )
    assert r.status_code == 200 and r.json()["reauthenticate"] is True
    assert client.get(P + "/users/me", headers=auth).status_code == 401
    assert (
        client.post(
            P + "/auth/login",
            json={"email": "one@example.com", "password": "newsecurepassword123"},
        ).status_code
        == 200
    )
