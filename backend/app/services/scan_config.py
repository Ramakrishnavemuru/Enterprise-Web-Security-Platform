from urllib.parse import urlsplit, urlunsplit
from fastapi import HTTPException
from app.core.secret_store import encrypt_token
from app.scanners.scope import validate_target


def scoped_path(target, path):
    if (
        not path.startswith("/")
        or path.startswith("//")
        or any(x in path for x in ("#", "{", "}", "\\"))
    ):
        raise HTTPException(422, "Configured test path must be a fixed local path")
    base = urlsplit(target.url)
    route = urlsplit(path)
    if route.scheme or route.netloc or route.fragment:
        raise HTTPException(422, "Configured path is outside target origin")
    url = urlunsplit((base.scheme, base.netloc, route.path, route.query, ""))
    validate_target(
        url, target.permitted_hosts, target.permitted_ports, target.permitted_paths
    )
    return url


def prepare_config(target, body):
    config = body.model_dump()
    allowed_ports = set(target.permitted_ports)
    if any(p not in allowed_ports for p in config["permitted_ports"]):
        raise HTTPException(422, "Nmap ports must be permitted on the target")
    if body.auth_tests:
        for key in (
            "protected_path",
            "own_resource_path",
            "other_resource_path",
            "role_restricted_path",
            "logout_path",
        ):
            value = getattr(body.auth_tests, key)
            if value:
                scoped_path(target, value)
        config["auth_tests"]["account_a_token"] = encrypt_token(
            body.auth_tests.account_a_token
        )
        config["auth_tests"]["account_b_token"] = encrypt_token(
            body.auth_tests.account_b_token
        )
    for probe in body.probes:
        scoped_path(target, probe.path)
    return config


def public_config(config):
    if config is None:
        return {"mode": "phase1_metadata"}
    result = {k: v for k, v in config.items() if k != "auth_tests"}
    result["auth_tests_configured"] = bool(config.get("auth_tests"))
    return result
