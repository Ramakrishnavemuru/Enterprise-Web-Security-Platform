from urllib.parse import urlsplit, urlunsplit
from app.scanners.scope import validate_target

METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def extract_openapi(spec: dict, target, *, limit=100):
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise ValueError("OpenAPI paths object required")
    if len(spec["paths"]) > limit:
        raise ValueError("Too many OpenAPI paths")
    base = urlsplit(target.url)
    origin = urlunsplit((base.scheme, base.netloc, "", "", ""))
    for server in spec.get("servers", []):
        if not isinstance(server, dict) or not isinstance(server.get("url"), str):
            raise ValueError("Invalid OpenAPI server")
        url = server["url"]
        if url.startswith("http"):
            parsed = urlsplit(url)
            if (parsed.scheme, parsed.hostname, parsed.port) != (
                base.scheme,
                base.hostname,
                base.port,
            ):
                raise ValueError("OpenAPI server is outside target origin")
    found = {}
    for path, item in spec["paths"].items():
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path.startswith("//")
            or not isinstance(item, dict)
        ):
            raise ValueError("Invalid OpenAPI path")
        url = origin + path
        validate_target(
            url, target.permitted_hosts, target.permitted_ports, target.permitted_paths
        )
        common = item.get("parameters", [])
        for method, operation in item.items():
            if method.lower() not in METHODS:
                continue
            if not isinstance(operation, dict):
                raise ValueError("Invalid OpenAPI operation")
            params = common + operation.get("parameters", [])
            query = sorted(
                {
                    p.get("name")
                    for p in params
                    if isinstance(p, dict)
                    and p.get("in") == "query"
                    and isinstance(p.get("name"), str)
                }
            )
            key = (url, method.upper())
            found[key] = {
                "url": url,
                "method": method.upper(),
                "query_parameters": query,
                "source": "openapi",
                "status_code": None,
            }
            if len(found) > limit:
                raise ValueError("Too many OpenAPI operations")
    return list(found.values())


def minimal_spec(spec: dict):
    """Persist only route names and parameter names, never examples or security material."""
    paths = {}
    for path, item in spec["paths"].items():
        clean = {}
        if isinstance(item, dict):
            for method, operation in item.items():
                if method.lower() in METHODS and isinstance(operation, dict):
                    clean[method.lower()] = {
                        "parameters": [
                            {"name": p.get("name"), "in": p.get("in")}
                            for p in operation.get("parameters", [])
                            if isinstance(p, dict) and p.get("in") == "query"
                        ]
                    }
                elif method == "parameters":
                    clean["parameters"] = [
                        {"name": p.get("name"), "in": p.get("in")}
                        for p in operation
                        if isinstance(p, dict) and p.get("in") == "query"
                    ]
        paths[path] = clean
    return {"paths": paths}
