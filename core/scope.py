"""Target Scope Guard — từ chối mọi thứ ngoài phạm vi lab đã khai báo."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

import config


class ScopeError(ValueError):
    """URL nằm ngoài phạm vi được phép."""


def _parse_cidrs() -> list[ipaddress._BaseNetwork]:
    return [ipaddress.ip_network(c, strict=False) for c in config.ALLOWED_CIDRS]


_NETWORKS: list[ipaddress._BaseNetwork] = _parse_cidrs()


def _ip_allowed(ip: ipaddress._BaseAddress) -> bool:
    if ip.is_loopback:
        return config.ALLOW_LOOPBACK
    return any(ip in net for net in _NETWORKS if net.version == ip.version)


def _resolve_all(host: str) -> list[ipaddress._BaseAddress]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    out: list[ipaddress._BaseAddress] = []
    seen: set = set()
    for family, _type, _proto, _canon, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            ip = ipaddress.ip_address(sockaddr[0])
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
    return out


def validate_url(url: str) -> None:
    """Kiểm tra scheme, port, host, DNS IPv4/IPv6 + CIDR. Raise ScopeError nếu sai."""
    parsed = urlparse(url)
    if parsed.scheme not in config.ALLOWED_SCHEMES:
        raise ScopeError(f"scheme {parsed.scheme!r} not allowed")
    if not parsed.hostname:
        raise ScopeError("missing hostname")

    host = parsed.hostname
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if port not in config.ALLOWED_PORTS:
        raise ScopeError(f"port {port} not allowed")

    if config.ALLOWED_HOSTS:
        allowed_hosts = {h.lower() for h in config.ALLOWED_HOSTS}
        if host.lower() not in allowed_hosts:
            raise ScopeError(f"hostname {host!r} not in ALLOWED_HOSTS")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if literal is not None:
        if not _ip_allowed(literal):
            raise ScopeError(f"IP {literal} not in allowed CIDRs")
        return

    try:
        resolved = _resolve_all(host)
    except socket.gaierror as exc:
        raise ScopeError(f"DNS resolution failed for {host!r}: {exc}") from exc
    if not resolved:
        raise ScopeError(f"no addresses returned for {host!r}")
    for ip in resolved:
        if not _ip_allowed(ip):
            raise ScopeError(f"resolved {ip} for {host!r} outside allowed CIDRs")


def validate_redirect(url: str, base_url: str | None = None) -> None:
    """Redirect Location đi theo cùng quy tắc scope; hỗ trợ Location tương đối."""
    if base_url:
        from urllib.parse import urljoin

        url = urljoin(base_url, url)
    validate_url(url)