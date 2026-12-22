"""SSRF protection, URL validation, domain allowlisting, and safe HTTP client."""

import ipaddress
import socket
from typing import Iterable, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.core.config import get_settings


class SSRFValidationError(ValueError):
    """Raised when a URL violates SSRF, scope, or domain allowlist policies."""


CLOUD_METADATA_NETS = [
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
]

BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "instance-data",
}

LOCAL_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
}


def _is_local_hostname(hostname: str) -> bool:
    h = hostname.lower().rstrip(".")
    return h in LOCAL_HOSTNAMES or h.endswith(".localhost")


def _host_matches_allowlist(hostname: str, allowed_domains: Iterable[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for raw in allowed_domains:
        domain = raw.strip().lower().rstrip(".")
        if not domain:
            continue
        if host == domain or host.endswith(f".{domain}"):
            return True
    return False


def validate_target_url(
    url: str,
    *,
    allow_local_lab: bool = False,
    allowed_domains: Optional[Iterable[str]] = None,
    resolve_dns: bool = True,
    require_dns: bool = True,
) -> str:
    """Validate URL syntax, scheme, domain allowlist, and resolved IP addresses.

    Blocks loopback, RFC1918 private, link-local (including cloud metadata 169.254/16),
    multicast, unspecified, and reserved IP ranges by default.
    Loopback/local addresses are ONLY allowed when `allow_local_lab=True` AND the
    `host:port` matches `settings.lab_allowed_host_set`.
    """
    if not url or not isinstance(url, str):
        raise SSRFValidationError("Target URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise SSRFValidationError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")

    if not parsed.hostname:
        raise SSRFValidationError("URL must contain a valid hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in URLs are prohibited.")

    hostname = parsed.hostname.lower()
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    host_port = f"{hostname}:{port}"

    if allowed_domains is not None:
        domains_list = [d for d in allowed_domains if d and d.strip()]
        if domains_list and not _host_matches_allowlist(hostname, domains_list):
            raise SSRFValidationError(
                f"Host '{hostname}' is outside the target's allowlisted domains."
            )

    settings = get_settings()
    is_explicit_lab_host = allow_local_lab and (host_port in settings.lab_allowed_host_set)

    if hostname.rstrip(".") in BLOCKED_METADATA_HOSTS:
        raise SSRFValidationError(f"Access to cloud metadata host '{hostname}' is strictly blocked.")

    if _is_local_hostname(hostname) and not is_explicit_lab_host:
        raise SSRFValidationError(
            f"SSRF Guard blocked local hostname '{host_port}'. "
            "Only explicitly allowlisted local lab hosts may use loopback addresses."
        )

    # Check literal IP first
    ips_to_check: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        ips_to_check.append(ipaddress.ip_address(hostname))
    except ValueError:
        if resolve_dns:
            try:
                addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
                for info in addr_infos:
                    raw_ip = info[4][0].split("%")[0]
                    ips_to_check.append(ipaddress.ip_address(raw_ip))
            except socket.gaierror as exc:
                if require_dns:
                    raise SSRFValidationError(f"DNS resolution failed for host '{hostname}': {exc}") from exc

    for ip_obj in ips_to_check:
        for meta_net in CLOUD_METADATA_NETS:
            if ip_obj in meta_net:
                raise SSRFValidationError(
                    f"Access to link-local / cloud metadata address ({ip_obj}) is strictly blocked."
                )
        if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
            raise SSRFValidationError(f"Access to non-routable IP address ({ip_obj}) is blocked.")
        if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
            if not is_explicit_lab_host:
                raise SSRFValidationError(
                    f"SSRF Guard blocked private/loopback IP ({ip_obj}) for '{host_port}'. "
                    "Only explicitly allowlisted local lab hosts may use loopback/private addresses."
                )

    return cleaned


async def safe_http_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    allow_local_lab: bool = False,
    allowed_domains: Optional[Iterable[str]] = None,
    headers: Optional[dict[str, str]] = None,
    params: Optional[dict[str, str]] = None,
    json_body: Optional[dict] = None,
    max_redirects: int = 3,
) -> httpx.Response:
    """Execute an HTTP request with pre-flight SSRF validation and safe redirect checks."""
    current_url = validate_target_url(
        url,
        allow_local_lab=allow_local_lab,
        allowed_domains=allowed_domains,
    )
    current_method = method.upper()

    for _ in range(max_redirects + 1):
        response = await client.request(
            method=current_method,
            url=current_url,
            headers=headers,
            params=params,
            json=json_body,
            follow_redirects=False,
        )
        if response.is_redirect and "location" in response.headers:
            next_url = urljoin(current_url, response.headers["location"])
            current_url = validate_target_url(
                next_url,
                allow_local_lab=allow_local_lab,
                allowed_domains=allowed_domains,
            )
            if response.status_code in {301, 302, 303} and current_method not in {"GET", "HEAD"}:
                current_method = "GET"
            params = None
            json_body = None
            continue
        return response

    raise SSRFValidationError("Exceeded maximum safe redirect limit.")
