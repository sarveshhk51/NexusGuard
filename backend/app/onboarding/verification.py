"""
Safe URL validation and SSRF-hardened domain ownership verification.
"""

import ipaddress
import os
import re
import socket
import subprocess
from typing import Tuple
from urllib.parse import urlparse
import httpx

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _is_forbidden_ip(ip_str: str, *, allow_loopback: bool) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if ip_obj.is_loopback:
        return not allow_loopback

    return (
        ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_and_normalize_site_url(raw_url: str) -> Tuple[str, str, bool]:
    """
    Validate a customer website URL.
    Enforces HTTPS for all non-local domains; permits HTTP only for localhost/127.0.0.1 in local dev.
    Rejects embedded credentials and unsafe private/metadata IP literals.
    Returns (normalized_origin_url, domain, is_local).
    """
    trimmed = (raw_url or "").strip()
    if not trimmed:
        raise ValueError("Website URL is required.")

    parsed = urlparse(trimmed)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError("Website URL must start with https:// (or http:// for localhost only).")

    if parsed.username or parsed.password:
        raise ValueError("Website URL must not include embedded credentials.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("Website URL must include a valid domain or hostname.")

    _is_prod = (
        os.getenv("ENVIRONMENT", "").strip().lower() == "production"
        or os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
        or os.getenv("VERCEL", "").strip().lower() in ("1", "true", "yes")
    )
    allow_local_http = os.getenv(
        "ALLOW_LOCAL_HTTP_ONBOARDING",
        "false" if _is_prod else "true",
    ).lower() == "true"
    is_local = host in LOCAL_HOSTS

    if scheme == "http" and not (is_local and allow_local_http):
        raise ValueError("HTTPS is required for all non-local websites.")

    # Reject raw IP addresses outside explicit local testing
    try:
        ipaddress.ip_address(host)
        if not (is_local and allow_local_http):
            raise ValueError("Register a verified domain name rather than a raw IP address.")
    except ValueError as exc:
        if "Register a verified domain" in str(exc):
            raise
        if not is_local and not HOSTNAME_RE.match(host):
            raise ValueError("Website hostname format is invalid.")

    netloc = host if parsed.port is None else f"{host}:{parsed.port}"
    return f"{scheme}://{netloc}", host, is_local


def _ensure_safe_resolved_host(domain: str, *, allow_loopback: bool) -> None:
    try:
        addr_info = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve domain '{domain}': {exc}") from exc

    if not addr_info:
        raise ValueError(f"No DNS records found for '{domain}'.")

    for entry in addr_info:
        resolved_ip = entry[4][0]
        if _is_forbidden_ip(resolved_ip, allow_loopback=allow_loopback):
            raise ValueError(
                f"Domain '{domain}' resolves to a restricted/internal address ({resolved_ip})."
            )


def check_dns_txt_challenge(domain: str, expected_token: str) -> Tuple[bool, str]:
    """Verify _nexusguard-challenge.<domain> TXT record contains nexusguard-verify=<token>."""
    if domain in LOCAL_HOSTS:
        return False, "DNS TXT verification is not available for localhost; use well-known file verification."

    if not HOSTNAME_RE.match(domain):
        return False, "Invalid domain name for DNS lookup."

    challenge_host = f"_nexusguard-challenge.{domain}"
    expected_value = f"nexusguard-verify={expected_token}"

    try:
        proc = subprocess.run(
            ["nslookup", "-type=TXT", challenge_host],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        output = f"{proc.stdout}\n{proc.stderr}"
        if expected_value in output:
            return True, f"Verified DNS TXT record on {challenge_host}."
        return (
            False,
            f"TXT record '{expected_value}' was not found on {challenge_host}. DNS propagation may still be in progress.",
        )
    except FileNotFoundError:
        # Container environments (e.g. Render Python) often omit nslookup; fall back to DoH JSON lookup
        try:
            with httpx.Client(timeout=4.0, follow_redirects=False) as client:
                resp = client.get(
                    "https://dns.google/resolve",
                    params={"name": challenge_host, "type": "TXT"},
                    headers={"Accept": "application/dns-json"},
                )
                if resp.status_code == 200:
                    answers = resp.json().get("Answer", []) or []
                    for ans in answers:
                        if expected_value in str(ans.get("data", "")):
                            return True, f"Verified DNS TXT record on {challenge_host}."
            return (
                False,
                f"TXT record '{expected_value}' was not found on {challenge_host}. DNS propagation may still be in progress.",
            )
        except Exception as exc:
            return False, f"DNS TXT check failed: {exc}"
    except Exception as exc:
        return False, f"DNS TXT check failed: {exc}"


def check_well_known_challenge(origin_url: str, domain: str, expected_token: str) -> Tuple[bool, str]:
    """
    Fetch <origin_url>/.well-known/nexusguard-verification.txt with SSRF protections
    (no redirects, private/metadata IP block, strict timeout, bounded read).
    """
    is_local = domain in LOCAL_HOSTS
    try:
        _ensure_safe_resolved_host(domain, allow_loopback=is_local)
    except ValueError as exc:
        return False, str(exc)

    expected_value = f"nexusguard-verify={expected_token}"
    challenge_url = f"{origin_url}/.well-known/nexusguard-verification.txt"

    try:
        with httpx.Client(timeout=4.0, follow_redirects=False) as client:
            resp = client.get(challenge_url, headers={"User-Agent": "NexusGuard-Verifier/1.0"})
            if resp.status_code != 200:
                return (
                    False,
                    f"Verification file returned HTTP {resp.status_code} at {challenge_url}.",
                )
            body = resp.text[:1024].strip()
            if expected_value in body:
                return True, f"Verified ownership file at {challenge_url}."
            return (
                False,
                f"Verification file at {challenge_url} does not contain expected token.",
            )
    except Exception as exc:
        return False, f"Could not reach {challenge_url}: {exc}"


def ensure_safe_outbound_url(raw_url: str) -> str:
    """Validate and SSRF-check an outbound target URL (blocks private/metadata IPs)."""
    origin_url, host, is_local = validate_and_normalize_site_url(raw_url)
    _ensure_safe_resolved_host(host, allow_loopback=is_local)
    return origin_url


def resolve_site_target_base_url(site) -> str:
    """
    Resolve the server-to-server base URL for a monitored site.
    Supports optional manually-configured EMPLOYEE_PORTAL_URL, or validates site.demo_test_base_url
    (preserving any path prefix such as '/demo') / site.url with SSRF protections.
    """
    bound_portal = os.getenv("EMPLOYEE_PORTAL_URL", "").strip().rstrip("/")
    if site.is_authorized_demo_lab and not site.demo_test_base_url and bound_portal:
        parsed = urlparse(bound_portal)
        if (parsed.scheme or "").lower() in ("http", "https") and parsed.netloc:
            return bound_portal
    raw_target = (site.demo_test_base_url or site.url or "").strip()
    origin_url = ensure_safe_outbound_url(raw_target)
    parsed_path = (urlparse(raw_target).path or "").rstrip("/")
    if site.demo_test_base_url and parsed_path:
        return f"{origin_url}{parsed_path}"
    return origin_url


def verify_domain_challenge(site) -> Tuple[bool, str]:
    """Run domain verification for a MonitoredSite using its configured method."""
    if site.verification_method == "dns_txt":
        return check_dns_txt_challenge(site.domain, site.verification_token)
    return check_well_known_challenge(site.url, site.domain, site.verification_token)
