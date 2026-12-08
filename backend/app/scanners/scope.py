import ipaddress
import socket
from urllib.parse import urlsplit, unquote
from fastapi import HTTPException
from app.core.config import settings


def validate_target(
    url: str, hosts: list[str], ports: list[int], paths: list[str]
) -> tuple:
    if url != url.strip() or any(ord(ch) < 32 or ch == chr(92) for ch in url):
        raise HTTPException(422, "Invalid URL characters")
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise HTTPException(422, "Malformed URL")
    if (
        parsed.scheme != "http"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise HTTPException(422, "Only credential-free HTTP lab URLs are supported")
    try:
        port = parsed.port
    except ValueError:
        raise HTTPException(422, "Invalid port")
    if (
        port is None
        or port not in ports
        or port not in {int(p) for p in settings.lab_ports.split(",")}
    ):
        raise HTTPException(422, "Port is outside the configured lab scope")
    allowed = {h.strip().lower() for h in settings.lab_hosts.split(",")}
    if (
        not hosts
        or any(h.lower() not in allowed for h in hosts)
        or parsed.hostname.lower() not in {h.lower() for h in hosts}
    ):
        raise HTTPException(422, "Host is outside the configured lab scope")
    decoded = parsed.path
    for _ in range(3):
        next_path = unquote(decoded)
        if next_path == decoded:
            break
        decoded = next_path
    if any(segment == ".." for segment in decoded.split("/")) or chr(92) in decoded:
        raise HTTPException(422, "URL path traversal is not permitted")
    if not paths or any(
        not p.startswith("/") or ".." in p or "?" in p or "#" in p for p in paths
    ):
        raise HTTPException(422, "Invalid permitted path")
    if not any(
        p == "/" or decoded == p or decoded.startswith(p.rstrip("/") + "/")
        for p in paths
    ):
        raise HTTPException(422, "URL path is outside the permitted paths")
    try:
        addresses = {
            ipaddress.ip_address(info[4][0])
            for info in socket.getaddrinfo(
                parsed.hostname, port, type=socket.SOCK_STREAM
            )
        }
    except (socket.gaierror, ValueError):
        raise HTTPException(422, "Host cannot be resolved")
    if not addresses or any(not ip.is_loopback for ip in addresses):
        raise HTTPException(422, "Only loopback lab addresses are allowed")
    return parsed, sorted(addresses, key=lambda ip: ip.version)[0]
