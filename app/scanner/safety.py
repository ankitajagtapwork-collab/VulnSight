"""Safe-networking helpers: URL validation and SSRF protection."""
import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_PORTS = {None, 80, 443, 8080, 8443}


class UnsafeTargetError(ValueError):
    """Raised when a URL or its resolved address is not safe to scan."""


def normalise_url(raw):
    raw = (raw or "").strip()
    if not raw:
        raise UnsafeTargetError("Please enter a website URL.")
    if len(raw) > 2048:
        raise UnsafeTargetError("The URL is too long.")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlparse(raw)
    if parts.scheme not in ("http", "https"):
        raise UnsafeTargetError("Only http:// and https:// URLs are allowed.")
    if not parts.hostname:
        raise UnsafeTargetError("The URL has no valid hostname.")
    if parts.username or parts.password:
        raise UnsafeTargetError("URLs containing credentials are not allowed.")
    try:
        port = parts.port
    except ValueError:
        raise UnsafeTargetError("The URL contains an invalid port.")
    if port not in ALLOWED_PORTS:
        raise UnsafeTargetError("Only ports 80, 443, 8080 and 8443 are allowed.")
    return raw


def is_public_ip(value):
    try:
        addr = ipaddress.ip_address(str(value).split("%")[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def resolve_public(host):
    """Resolve a hostname and return its IPs, but only if ALL are public."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise UnsafeTargetError(f"The hostname '{host}' could not be resolved (DNS failure).")
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise UnsafeTargetError(f"No IP address found for '{host}'.")
    for ip in ips:
        if not is_public_ip(ip):
            raise UnsafeTargetError(
                f"'{host}' resolves to {ip}, which is not a public internet address. "
                "Private, loopback and internal addresses are blocked."
            )
    return ips