import socket

import httpx
import pytest
import respx

from cti.utils.net import UnsafeURLError, fetch_url_safely

# 8.8.8.8 is used below purely as an arbitrary non-private mock DNS answer --
# every HTTP call in these tests is intercepted by respx, so this address is
# never actually dialed.
_PUBLIC_IP = "8.8.8.8"


def _fake_getaddrinfo(addr_map: dict[str, str]):
    def _fake(host, port, *args, **kwargs):
        if host not in addr_map:
            raise socket.gaierror(f"no mock DNS entry for {host}")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr_map[host], 0))]

    return _fake


def test_blocked_scheme_rejected() -> None:
    with pytest.raises(UnsafeURLError, match="Scheme"):
        fetch_url_safely("ftp://report.example/report.html")


def test_hostname_resolving_to_private_ip_rejected(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.utils.net.socket.getaddrinfo",
        _fake_getaddrinfo({"internal.example": "10.0.0.5"}),
    )
    with pytest.raises(UnsafeURLError, match="blocked range"):
        fetch_url_safely("http://internal.example/report.html")


def test_hostname_resolving_to_cloud_metadata_ip_rejected(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.utils.net.socket.getaddrinfo",
        _fake_getaddrinfo({"metadata.example": "169.254.169.254"}),
    )
    with pytest.raises(UnsafeURLError, match="blocked range"):
        fetch_url_safely("http://metadata.example/report.html")


def test_hostname_resolving_to_loopback_rejected(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.utils.net.socket.getaddrinfo",
        _fake_getaddrinfo({"loopback.example": "127.0.0.1"}),
    )
    with pytest.raises(UnsafeURLError, match="blocked range"):
        fetch_url_safely("http://loopback.example/report.html")


@respx.mock
def test_redirect_to_blocked_ip_is_rejected(monkeypatch) -> None:
    """Proves per-hop re-validation: the original URL resolves to a public
    address, but the redirect target resolves to a blocked one."""
    monkeypatch.setattr(
        "cti.utils.net.socket.getaddrinfo",
        _fake_getaddrinfo(
            {"public.example": _PUBLIC_IP, "internal.example": "127.0.0.1"}
        ),
    )
    respx.get("http://public.example/redirect").mock(
        return_value=httpx.Response(
            302, headers={"location": "http://internal.example/secret"}
        )
    )

    with pytest.raises(UnsafeURLError, match="blocked range"):
        fetch_url_safely("http://public.example/redirect")


@respx.mock
def test_oversized_response_rejected(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.utils.net.socket.getaddrinfo",
        _fake_getaddrinfo({"public.example": _PUBLIC_IP}),
    )
    big_body = b"x" * (5 * 1024 * 1024 + 1)
    respx.get("http://public.example/report.html").mock(
        return_value=httpx.Response(200, content=big_body)
    )

    with pytest.raises(UnsafeURLError, match="size cap"):
        fetch_url_safely("http://public.example/report.html")


@respx.mock
def test_happy_path_returns_text(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.utils.net.socket.getaddrinfo",
        _fake_getaddrinfo({"public.example": _PUBLIC_IP}),
    )
    respx.get("http://public.example/report.html").mock(
        return_value=httpx.Response(200, text="<html><body>hello world</body></html>")
    )

    text = fetch_url_safely("http://public.example/report.html")

    assert "hello world" in text
