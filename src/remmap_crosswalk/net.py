"""SSRF-protected HTTPS fetcher using Python stdlib only."""

from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
from typing import Iterable
from urllib.parse import urlparse

DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "api.github.com",
        "raw.githubusercontent.com",
        "genai-security-project.github.io",
        "remmap.com",
    }
)

MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB safety cap
MAX_REDIRECTS = 3


class UnsafeURLError(ValueError):
    """Raised when a URL fails HTTPS, host allowlist, or SSRF IP checks."""


def _is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return True


def _build_ssl_context() -> ssl.SSLContext:
    cafile = os.environ.get("SSL_CERT_FILE")
    if cafile and os.path.isfile(cafile):
        return ssl.create_default_context(cafile=cafile)
    ctx = ssl.create_default_context()
    # macOS python.org builds often lack bundled root CAs unless /etc/ssl/cert.pem is loaded.
    if os.path.isfile("/etc/ssl/cert.pem") and not ctx.get_ca_certs():
        ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")
    return ctx


def validate_and_resolve_url(
    url: str,
    allowed_hosts: Iterable[str] | None = DEFAULT_ALLOWED_HOSTS,
) -> tuple[str, int, str, str]:
    """Validate HTTPS URL, optional host allowlist, and resolve to a public IP.

    Returns (hostname, port, path_and_query, pinned_ip).
    """
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UnsafeURLError(f"Only HTTPS URLs are permitted, got scheme={parsed.scheme!r}")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise UnsafeURLError("URL must include a hostname")
    if parsed.username or parsed.password:
        raise UnsafeURLError("Embedded credentials in URL are not permitted")
    if allowed_hosts is not None:
        allowed_set = {h.lower() for h in allowed_hosts}
        if hostname not in allowed_set:
            raise UnsafeURLError(f"Host {hostname!r} is not in the allowed upstream hosts list")

    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"DNS resolution failed for {hostname!r}: {exc}") from exc

    if not infos:
        raise UnsafeURLError(f"No DNS records returned for {hostname!r}")

    pinned_ip: str | None = None
    for family, _socktype, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if not _is_public_ip(ip_str):
            raise UnsafeURLError(
                f"Blocked SSRF target: {hostname!r} resolved to non-public IP {ip_str}"
            )
        if pinned_ip is None:
            pinned_ip = ip_str

    assert pinned_ip is not None
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return hostname, port, path, pinned_ip


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a pre-validated IP while preserving TLS SNI."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_text(
    url: str,
    *,
    timeout: float = 25.0,
    allowed_hosts: Iterable[str] | None = DEFAULT_ALLOWED_HOSTS,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> str:
    """Fetch UTF-8 text from an HTTPS URL with DNS-pinned SSRF protection."""
    current_url = url
    ctx = _build_ssl_context()
    for _ in range(MAX_REDIRECTS + 1):
        hostname, port, path, pinned_ip = validate_and_resolve_url(
            current_url, allowed_hosts=allowed_hosts
        )
        conn = _PinnedHTTPSConnection(
            host=hostname,
            port=port,
            pinned_ip=pinned_ip,
            timeout=timeout,
            context=ctx,
        )
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Host": hostname,
                    "User-Agent": "remmap-crosswalk/0.1.0 (+https://remmap.com)",
                    "Accept": "application/json, text/plain, */*",
                },
            )
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise RuntimeError(f"HTTP {resp.status} without Location for {current_url}")
                current_url = loc
                continue
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status} fetching {current_url}")
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise RuntimeError(f"Response exceeded {max_bytes} bytes for {current_url}")
            return data.decode("utf-8", errors="replace")
        finally:
            conn.close()
    raise RuntimeError(f"Too many redirects fetching {url}")
