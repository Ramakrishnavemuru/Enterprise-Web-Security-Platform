import asyncio
import time
import httpx
from app.scanners.scope import validate_target


class ScanCancelled(Exception):
    pass


class RequestLimit(Exception):
    pass


class ScopedHTTPClient:
    def __init__(
        self,
        target,
        *,
        max_requests=20,
        max_concurrency=2,
        requests_per_second=2.0,
        timeout=5.0,
        max_response_bytes=65536,
        cancelled=lambda: False,
    ):
        self.target = target
        self.max_requests = max_requests
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.cancelled = cancelled
        self.interval = 1 / requests_per_second
        self._last = 0.0
        self._count = 0
        self._lock = asyncio.Lock()
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._client = httpx.AsyncClient(
            follow_redirects=False, trust_env=False, timeout=timeout
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self._client.aclose()

    @property
    def request_count(self):
        return self._count

    async def request(self, method: str, url: str, *, headers=None, read_body=False):
        if method not in ("GET", "HEAD", "OPTIONS", "POST"):
            raise ValueError("Method is outside the scanner allowlist")
        parsed, address = validate_target(
            url,
            self.target.permitted_hosts,
            self.target.permitted_ports,
            self.target.permitted_paths,
        )
        base, _ = validate_target(
            self.target.url,
            self.target.permitted_hosts,
            self.target.permitted_ports,
            self.target.permitted_paths,
        )
        if parsed.hostname != base.hostname or parsed.port != base.port:
            raise ValueError("Endpoint differs from the authorized target origin")
        if self.cancelled():
            raise ScanCancelled()
        async with self._semaphore:
            async with self._lock:
                if self._count >= self.max_requests:
                    raise RequestLimit()
                wait = self.interval - (time.monotonic() - self._last)
                if wait > 0:
                    await asyncio.sleep(wait)
                if self.cancelled():
                    raise ScanCancelled()
                self._count += 1
                self._last = time.monotonic()
            pinned_host = f"[{address}]" if address.version == 6 else str(address)
            pinned_url = parsed._replace(netloc=f"{pinned_host}:{parsed.port}").geturl()
            safe_headers = {
                "Host": f"{parsed.hostname}:{parsed.port}",
                "User-Agent": "AuthorizedLabScanner/2.0",
            }
            if headers:
                safe_headers.update(headers)

            async def send():
                async with self._client.stream(
                    method, pinned_url, headers=safe_headers
                ) as response:
                    data = bytearray()
                    truncated = False
                    if read_body:
                        async for chunk in response.aiter_bytes():
                            if self.cancelled():
                                raise ScanCancelled()
                            if len(data) + len(chunk) > self.max_response_bytes:
                                data.extend(
                                    chunk[: self.max_response_bytes - len(data)]
                                )
                                truncated = True
                                break
                            data.extend(chunk)
                    return {
                        "status_code": response.status_code,
                        "headers": dict(response.headers),
                        "set_cookies": response.headers.get_list("set-cookie"),
                        "body": bytes(data),
                        "truncated": truncated,
                        "url": url,
                    }

            return await asyncio.wait_for(send(), timeout=self.timeout)
