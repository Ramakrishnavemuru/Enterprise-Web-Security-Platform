from app.db.session import SessionLocal
from app.models.entities import ScanJob, User, DiscoveredEndpoint
from app.services.worker import process_one

PREFIX = "/api/v1"


def project(client, auth):
    r = client.post(
        f"{PREFIX}/projects",
        headers=auth,
        json={"name": "Lab", "description": "Authorized lab"},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def target(client, auth, pid):
    r = client.post(
        f"{PREFIX}/projects/{pid}/targets",
        headers=auth,
        json={
            "url": "http://127.0.0.1:8765/",
            "permitted_hosts": ["127.0.0.1"],
            "permitted_ports": [8765],
            "permitted_paths": ["/"],
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_auth_and_logout(client, auth):
    assert (
        client.get(f"{PREFIX}/users/me", headers=auth).json()["email"]
        == "one@example.com"
    )
    with SessionLocal() as db:
        user = db.query(User).first()
        assert user.password_hash != "longsecurepassword"
        assert user.role == "analyst"
    assert client.post(f"{PREFIX}/auth/logout", headers=auth).status_code == 200
    assert client.get(f"{PREFIX}/users/me", headers=auth).status_code == 401


def test_scope_rejects_unsafe_urls(client, auth):
    pid = project(client, auth)
    for url in [
        "https://127.0.0.1:8765/",
        "http://evil.example:8765/",
        "http://user:pass@127.0.0.1:8765/",
        "http://127.0.0.1:9999/",
    ]:
        r = client.post(
            f"{PREFIX}/projects/{pid}/targets",
            headers=auth,
            json={
                "url": url,
                "permitted_hosts": ["127.0.0.1"],
                "permitted_ports": [8765],
                "permitted_paths": ["/"],
                "authorization_acknowledged": True,
            },
        )
        assert r.status_code == 422, (url, r.text)


def test_ownership_and_scan_lifecycle(client, auth, monkeypatch):
    pid = project(client, auth)
    tid = target(client, auth, pid)
    client.post(
        f"{PREFIX}/auth/register",
        json={"email": "two@example.com", "password": "longsecurepassword"},
    )
    login = client.post(
        f"{PREFIX}/auth/login",
        json={"email": "two@example.com", "password": "longsecurepassword"},
    ).json()
    h2 = {"Authorization": f"Bearer {login['access_token']}"}
    assert client.get(f"{PREFIX}/projects/{pid}", headers=h2).status_code == 403

    async def fake(_):
        return {
            "url": "http://127.0.0.1:8765/",
            "status_code": 200,
            "content_type": "text/plain",
            "server": "test",
            "redirect_location": None,
            "checked": "HTTP metadata only",
        }

    monkeypatch.setattr("app.services.worker.check_metadata", fake)
    r = client.post(f"{PREFIX}/targets/{tid}/scans", headers=auth)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert client.get(f"{PREFIX}/scans/{sid}", headers=h2).status_code == 403
    process_one()
    result = client.get(f"{PREFIX}/scans/{sid}", headers=auth).json()
    assert result["status"] == "completed" and result["result"]["status_code"] == 200
    assert client.get(f"{PREFIX}/scans/{sid}/findings", headers=auth).json() == []
    with SessionLocal() as db:
        assert db.get(ScanJob, sid).status == "completed"
        assert db.query(DiscoveredEndpoint).filter_by(scan_id=sid).count() == 1
    r = client.post(f"{PREFIX}/targets/{tid}/scans", headers=auth)
    sid2 = r.json()["id"]
    assert (
        client.post(f"{PREFIX}/scans/{sid2}/cancel", headers=auth).json()["status"]
        == "cancelled"
    )
