import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from app.scanners.http_client import ScanCancelled
from app.scanners.scope import validate_target


class NmapUnavailable(Exception):
    pass


class NmapFailed(Exception):
    pass


def availability():
    path = shutil.which("nmap")
    return {"available": bool(path), "path": path}


def parse_xml(raw: str):
    if len(raw) > 2_000_000 or "<!ENTITY" in raw.upper():
        raise NmapFailed("Unsafe Nmap XML output")
    if "<!DOCTYPE" in raw.upper():
        if (
            raw.upper().count("<!DOCTYPE") != 1
            or "<!DOCTYPE NMAPRUN>" not in raw.upper()
        ):
            raise NmapFailed("Unsafe Nmap XML output")
        raw = raw.replace("<!DOCTYPE nmaprun>", "").replace("<!DOCTYPE NMAPRUN>", "")
    root = ET.fromstring(raw)
    results = []
    for host in root.findall("host"):
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            results.append(
                {
                    "port": int(port.get("portid")),
                    "protocol": port.get("protocol", "tcp"),
                    "service_name": service.get("name")
                    if service is not None
                    else None,
                    "product": service.get("product") if service is not None else None,
                    "version": service.get("version") if service is not None else None,
                }
            )
    return results


def scan(target, ports: list[int], *, cancelled=lambda: False, timeout=30):
    executable = shutil.which("nmap")
    if not executable:
        raise NmapUnavailable("Nmap is not installed")
    parsed, address = validate_target(
        target.url,
        target.permitted_hosts,
        target.permitted_ports,
        target.permitted_paths,
    )
    allowed = sorted(set(target.permitted_ports))
    ports = sorted(set(ports or [parsed.port]))
    if not ports or any(p not in allowed or p < 1 or p > 65535 for p in ports):
        raise ValueError("Nmap ports must be explicitly permitted on the target")
    # No user-controlled flags or shell interpolation. The numeric address is DNS pinned.
    args = [
        executable,
        "-sT",
        "-sV",
        "--version-light",
        "-Pn",
        "-n",
        "--max-retries",
        "1",
        "--max-rate",
        "10",
        "-p",
        ",".join(map(str, ports)),
        "-oX",
        "-",
        str(address),
    ]
    proc = subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancelled():
                raise ScanCancelled()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Nmap timed out")
            try:
                stdout, stderr = proc.communicate(timeout=min(0.2, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
        if proc.returncode != 0:
            raise NmapFailed(
                stderr.strip()[:500] or f"Nmap exit code {proc.returncode}"
            )
        return parse_xml(stdout)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.communicate(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
