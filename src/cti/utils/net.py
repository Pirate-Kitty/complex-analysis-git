"""SSRF-guarded HTTP fetch for user-supplied URLs.

This is the only place in `cti` that fetches an arbitrary, user-supplied URL
over the network (used by the report-ingestion pipeline). Everything else in
this codebase either reads local files or calls an explicitly-configured LLM
backend, so this module carries the SSRF-prevention responsibility on its own.

Known residual risk, accepted for v1: there is a DNS-rebinding TOCTOU gap
between the hostname check in `_validate_url` and the connection `httpx`
actually makes -- an attacker-controlled DNS record could resolve to a public
IP for our check and a private IP a moment later for the real connection.
Closing this fully would require resolving once and connecting to that literal
IP with the `Host` header set. That's out of scope for a CLI tool an analyst
runs against a URL they chose (not an internet-facing service); revisit if
this is ever exposed to less-trusted input.
"""

from __future__ import annotations

import ipaddress
import socket

import httpx

_ALLOWED_SCHEMES = {"http", "https"}
_MAX_RESPONSE_BYTES = 5 * 1024 * 1024
_TIMEOUT = 10.0
_MAX_REDIRECTS = 3
_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


class UnsafeURLError(ValueError):
    """Raised when a URL (or a redirect target) fails SSRF safety checks."""


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _validate_url(url: httpx.URL) -> None:
    """Scheme allowlist + resolve hostname + reject any resolved address in a
    blocked range (RFC1918, loopback, link-local incl. the 169.254.169.254
    cloud metadata address, multicast, reserved, unspecified -- IPv4 and IPv6).

    Called for every redirect hop, not just the original URL -- validating
    only the first URL and then letting the HTTP client follow redirects
    automatically is the classic SSRF bypass (a public-looking URL that 302s
    to an internal address).
    """
    if url.scheme not in _ALLOWED_SCHEMES:
        raise UnsafeURLError(f"Scheme {url.scheme!r} is not allowed (http/https only)")

    host = url.host
    if not host:
        raise UnsafeURLError("URL has no host")

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"Could not resolve host: {host}") from exc

    for _family, _type, _proto, _canonname, sockaddr in infos:
        addr = sockaddr[0]
        ip = ipaddress.ip_address(addr)
        if _is_blocked_ip(ip):
            raise UnsafeURLError(
                f"Resolved address {addr} for host {host!r} is in a blocked range"
            )


def fetch_url_safely(url: str) -> str:
    """Fetch `url` with SSRF guards, a response-size cap, and a timeout.

    Raises UnsafeURLError for policy violations (blocked scheme/address, too
    many redirects, response too large) and httpx.HTTPError for network-level
    failures (connection errors, non-2xx status after the redirect chain).
    """
    current = httpx.URL(url)

    with httpx.Client(follow_redirects=False, timeout=_TIMEOUT) as client:
        for _ in range(_MAX_REDIRECTS + 1):
            _validate_url(current)

            with client.stream("GET", current) as response:
                if response.status_code in _REDIRECT_STATUS_CODES:
                    location = response.headers.get("location")
                    if not location:
                        raise UnsafeURLError("Redirect response missing Location header")
                    current = current.join(location)
                    continue

                response.raise_for_status()

                content_length = response.headers.get("content-length")
                if content_length is not None and int(content_length) > _MAX_RESPONSE_BYTES:
                    raise UnsafeURLError("Response exceeds size cap")

                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > _MAX_RESPONSE_BYTES:
                        raise UnsafeURLError("Response exceeds size cap")
                    chunks.append(chunk)

                body = b"".join(chunks)
                encoding = response.encoding or "utf-8"
                return body.decode(encoding, errors="replace")

    raise UnsafeURLError("Too many redirects")
