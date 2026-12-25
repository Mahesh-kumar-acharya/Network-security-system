# SSRF protection: validate every URL (and every redirect hop) before the
# scanner fetches it. Only public http/https origins are allowed.
import ipaddress
import socket
from urllib.parse import urlparse


class SSRFBlocked(Exception):
    """Raised when a URL targets a private/loopback/metadata or non-http resource."""


ALLOWED_SCHEMES = ("http", "https")
BLOCKED_HOSTNAMES = {
    "metadata.google.internal", "metadata.goog",
    "instance-data", "169.254.169.254",
}


def _ip_to_check(hostname: str):
    """Return an ipaddress object if hostname is a literal IP, else None."""
    try:
        return ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return None


def is_private_ip(ip) -> bool:
    """True if the IP is private, loopback, link-local, reserved or multicast."""
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
        or ip.is_multicast or ip.is_unspecified
        # AWS/GCP/Azure metadata endpoints live in the link-local block
        or (ip.version == 4 and str(ip).startswith("169.254."))
    )


def assert_url_safe(url: str) -> None:
    """Raise SSRFBlocked if this URL may not be fetched by the scanner.

    Checks the scheme, literal-IP hosts, and resolves DNS to check that the
    destination is a public address.
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFBlocked(f"scheme '{parsed.scheme or 'none'}' not allowed (only http/https)")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SSRFBlocked("no hostname in URL")

    if hostname in BLOCKED_HOSTNAMES or hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".internal"):
        raise SSRFBlocked(f"host '{hostname}' is not allowed")

    literal = _ip_to_check(hostname)
    if literal is not None:
        if is_private_ip(literal):
            raise SSRFBlocked(f"IP {literal} is a private/loopback/link-local address")
        return

    # hostname: resolve and check every returned address
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except Exception as e:
        raise SSRFBlocked(f"DNS resolution failed for {hostname}: {e.__class__.__name__}")
    for family, _, _, _, sockaddr in infos:
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if is_private_ip(ip):
            raise SSRFBlocked(f"{hostname} resolves to private/link-local address {ip}")


def check_redirect_safe(from_url: str, location: str) -> str:
    """Validate a redirect hop and return the absolute URL to follow."""
    next_url = location if "://" in location else None
    if next_url is None:
        parsed = urlparse(from_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        next_url = location if location.startswith("/") else base + "/" + location
    assert_url_safe(next_url)
    return next_url
