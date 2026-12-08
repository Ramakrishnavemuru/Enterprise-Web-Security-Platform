import httpx
from app.scanners.scope import validate_target


async def check_metadata(target):
    parsed, address = validate_target(
        target.url,
        target.permitted_hosts,
        target.permitted_ports,
        target.permitted_paths,
    )
    host = f"[{address}]" if address.version == 6 else str(address)
    pinned = parsed._replace(netloc=f"{host}:{parsed.port}").geturl()
    headers = {
        "Host": f"{parsed.hostname}:{parsed.port}",
        "User-Agent": "AuthorizedLabMetadataCheck/1.0",
    }
    async with httpx.AsyncClient(
        follow_redirects=False, trust_env=False, timeout=5.0
    ) as client:
        async with client.stream("GET", pinned, headers=headers) as response:
            metadata = {
                "url": target.url,
                "status_code": response.status_code,
                "content_type": response.headers.get("content-type"),
                "server": response.headers.get("server"),
                "redirect_location": response.headers.get("location")
                if response.is_redirect
                else None,
                "checked": "HTTP metadata only",
            }
    return metadata
