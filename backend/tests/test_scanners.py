import asyncio
import json
from types import SimpleNamespace
from urllib.parse import urlsplit, parse_qs
import pytest
from fastapi import HTTPException
from app.scanners import nmap, discovery, http_analysis, auth_tests, probes
from app.scanners.http_client import ScopedHTTPClient, ScanCancelled, RequestLimit
from app.core.secret_store import encrypt_token


@pytest.fixture
def target():
    return SimpleNamespace(
        url="http://127.0.0.1:8765/",
        permitted_hosts=["127.0.0.1"],
        permitted_ports=[8765],
        permitted_paths=["/"],
    )


def test_nmap_parse_and_safe_args(target, monkeypatch):
    xml = '<nmaprun><host><ports><port protocol="tcp" portid="8765"><state state="open"/><service name="http" product="Lab" version="1.0"/></port></ports></host></nmaprun>'
    assert nmap.parse_xml(xml)[0]["product"] == "Lab"
    calls = []

    class FakePopen:
        returncode = 0

        def __init__(self, args, **kwargs):
            calls.append(args)

        def communicate(self, timeout=None):
            return xml, ""

        def poll(self):
            return 0

    monkeypatch.setattr(nmap.shutil, "which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(nmap.subprocess, "Popen", FakePopen)
    assert nmap.scan(target, [8765])[0]["port"] == 8765
    assert calls[0][-1] == "127.0.0.1" and calls[0][calls[0].index("-p") + 1] == "8765"
    with pytest.raises(ValueError):
        nmap.scan(target, [22])
    with pytest.raises(nmap.NmapFailed):
        nmap.parse_xml("<!DOCTYPE foo><nmaprun/>")


def test_nmap_cancel_and_timeout(target, monkeypatch):
    class Slow:
        def __init__(self, *a, **k):
            self.stopped = False

        def communicate(self, timeout=None):
            if self.stopped:
                return "", ""
            raise nmap.subprocess.TimeoutExpired("nmap", timeout)

        def poll(self):
            return 0 if self.stopped else None

        def terminate(self):
            self.stopped = True

        def kill(self):
            self.stopped = True

    monkeypatch.setattr(nmap.shutil, "which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(nmap.subprocess, "Popen", Slow)
    with pytest.raises(ScanCancelled):
        nmap.scan(target, [8765], cancelled=lambda: True)
    with pytest.raises(TimeoutError):
        nmap.scan(target, [8765], timeout=0.01)


def test_openapi_scope_dedup(target):
    spec = {
        "paths": {
            "/items": {
                "get": {"parameters": [{"name": "q", "in": "query"}]},
                "post": {},
            },
            "/items/{id}": {"get": {}},
        }
    }
    rows = discovery.extract_openapi(spec, target)
    assert len(rows) == 3 and rows[0]["query_parameters"] == ["q"]
    assert len(discovery.extract_openapi(discovery.minimal_spec(spec), target)) == 3
    with pytest.raises(ValueError):
        discovery.extract_openapi({"paths": {"//evil.example/x": {"get": {}}}}, target)
    with pytest.raises(ValueError):
        discovery.extract_openapi(
            {"servers": [{"url": "http://evil.example"}], "paths": {}}, target
        )


class FakeHTTP:
    def __init__(self, kind="insecure"):
        self.kind = kind
        self.calls = []

    async def request(self, method, url, headers=None, read_body=False):
        self.calls.append((method, url, headers))
        if self.kind == "secure":
            h = {
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin",
                "server": "lab",
                "allow": "GET, OPTIONS",
            }
        else:
            h = {
                "server": "Lab/1.0",
                "allow": "GET, PUT, DELETE",
                "access-control-allow-origin": "https://scanner-origin.invalid",
                "access-control-allow-credentials": "true",
            }
        if self.kind == "auth":
            path = urlsplit(url).path
            token = (headers or {}).get("Authorization", "").replace("Bearer ", "")
            if path == "/logout":
                self.logged = True
                status = 200
            elif path == "/protected":
                status = (
                    200
                    if token in ("a-token-secret", "b-token-secret")
                    and not getattr(self, "logged", False)
                    else 401
                )
            elif path == "/a":
                status = 200 if token == "a-token-secret" else 403
            elif path == "/b":
                status = (
                    200
                    if token == "b-token-secret"
                    or getattr(self, "bola", False)
                    and token == "a-token-secret"
                    else 403
                )
            elif path == "/admin":
                status = 200 if token == "b-token-secret" else 403
            else:
                status = 404
            return {
                "status_code": status,
                "headers": {},
                "body": b"",
                "truncated": False,
                "set_cookies": [],
            }
        if self.kind == "probe":
            q = parse_qs(urlsplit(url).query)
            value = q.get("q", [""])[0]
            if value == "'":
                body = b"sqlite3.OperationalError: SQL syntax error"
            else:
                body = value.encode()
            return {"status_code": 200, "headers": {}, "body": body, "truncated": False}
        return {
            "status_code": 200,
            "headers": h,
            "body": b"",
            "truncated": False,
            "set_cookies": [],
        }


def test_http_analysis_positive_and_negative(target):
    metadata, items = asyncio.run(http_analysis.analyze(FakeHTTP(), target))
    assert metadata["status_code"] == 200
    rules = {i["rule"] for i in items}
    assert {
        "missing_csp",
        "missing_x_content_type_options",
        "missing_referrer_policy",
        "cors_reflect_credentials",
        "server_version_disclosure",
    } <= rules
    _, secure = asyncio.run(http_analysis.analyze(FakeHTTP("secure"), target))
    assert secure == []


def test_auth_and_idor_positive_negative(target):
    cfg = {
        "account_a_token": encrypt_token("a-token-secret"),
        "account_b_token": encrypt_token("b-token-secret"),
        "protected_path": "/protected",
        "own_resource_path": "/a",
        "other_resource_path": "/b",
        "role_restricted_path": "/admin",
        "role_a_allowed": False,
        "role_b_allowed": True,
        "logout_path": "/logout",
    }
    client = FakeHTTP("auth")
    checks, findings = asyncio.run(auth_tests.run(client, target, cfg))
    assert len(checks) >= 8 and findings == []
    client = FakeHTTP("auth")
    client.bola = True
    _, findings = asyncio.run(auth_tests.run(client, target, cfg))
    assert any(
        f["rule"] == "suspected_bola" and f["severity"] == "high" for f in findings
    )


def test_controlled_probes_are_only_potential(target):
    checks, findings = asyncio.run(
        probes.run(
            FakeHTTP("probe"),
            target,
            [
                {"kind": "sql_error", "path": "/search", "parameter": "q"},
                {"kind": "xss_reflection", "path": "/search", "parameter": "q"},
            ],
        )
    )
    assert len(checks) == 2
    assert {f["rule"] for f in findings} == {
        "sql_error_signal",
        "xss_reflection_signal",
    }
    assert all(f["confidence"] == "low" for f in findings)


def test_scoped_client_limits(target, monkeypatch):
    class Response:
        status_code = 200
        headers = __import__("httpx").Headers({"content-type": "text/plain"})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            pass

        async def aiter_bytes(self):
            yield b"0123456789"

    class Client:
        def stream(self, *a, **k):
            return Response()

        async def aclose(self):
            pass

    async def execute():
        async with ScopedHTTPClient(
            target, max_requests=1, requests_per_second=5, max_response_bytes=1024
        ) as client:
            client._client = Client()
            result = await client.request("GET", target.url, read_body=True)
            assert result["body"] == b"0123456789" and not result["truncated"]
            with pytest.raises(RequestLimit):
                await client.request("GET", target.url)

    asyncio.run(execute())


def test_probe_negative_signals(target):
    class NoSignal:
        async def request(self, method, url, headers=None, read_body=False):
            return {
                "status_code": 200,
                "headers": {},
                "body": b"SQL syntax error",
                "truncated": False,
            }

    _, findings = asyncio.run(
        probes.run(
            NoSignal(),
            target,
            [
                {"kind": "sql_error", "path": "/sql", "parameter": "q"},
                {"kind": "xss_reflection", "path": "/reflect", "parameter": "q"},
            ],
        )
    )
    assert findings == []


def test_zap_import_and_scope(target):
    from app.scanners.imports import parse_zap_json

    raw = json.dumps(
        {
            "alerts": [
                {
                    "name": "Referrer-Policy missing",
                    "url": "http://127.0.0.1:8765/",
                    "risk": "Low",
                    "evidence": "header absent",
                }
            ]
        }
    ).encode()
    parsed = parse_zap_json(raw, target)
    assert (
        parsed[0]["source"] == "zap_import"
        and parsed[0]["rule"] == "missing_referrer_policy"
    )
    with pytest.raises(HTTPException):
        parse_zap_json(
            json.dumps({"alerts": [{"url": "http://evil.example:8765/"}]}).encode(),
            target,
        )


def test_http_absolute_timeout_and_response_cap(target):
    import httpx

    class Response:
        status_code = 200
        headers = httpx.Headers({"content-type": "text/plain"})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            pass

        async def aiter_bytes(self):
            yield b"x" * 2048

    class Client:
        def stream(self, *a, **k):
            return Response()

        async def aclose(self):
            pass

    async def run_cap():
        async with ScopedHTTPClient(
            target, max_response_bytes=1024, requests_per_second=5
        ) as client:
            client._client = Client()
            result = await client.request("GET", target.url, read_body=True)
            assert result["truncated"] and len(result["body"]) == 1024

    asyncio.run(run_cap())

    class SlowResponse(Response):
        async def __aenter__(self):
            await asyncio.sleep(1)
            return self

    class SlowClient(Client):
        def stream(self, *a, **k):
            return SlowResponse()

    async def run_timeout():
        async with ScopedHTTPClient(
            target, timeout=0.5, requests_per_second=5
        ) as client:
            client._client = SlowClient()
            with pytest.raises(TimeoutError):
                await client.request("GET", target.url)

    asyncio.run(run_timeout())
