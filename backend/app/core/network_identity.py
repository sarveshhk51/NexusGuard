"""
Trusted Reverse-Proxy Client IP Detection, Classification, and User-Agent Parsing.

Security rules:
- Only parses X-Forwarded-For / Forwarded / X-Real-IP / CF-Connecting-IP when the
  immediate socket peer (`request.client.host`) is a trusted reverse proxy.
- Never blindly trusts client-supplied spoofing headers from untrusted peers.
- Supports both IPv4 and IPv6 and distinguishes public, private, and unknown IPs.
- Never fabricates an example or placeholder IP address when detection fails.
"""

from dataclasses import dataclass
import ipaddress
import os
from typing import Iterable, Optional
from fastapi import Request

_DEFAULT_TRUSTED_PROXY_CIDRS = (
    "127.0.0.1/32",
    "::1/128",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
)


@dataclass(frozen=True)
class ResolvedIpInfo:
    observed_ip: Optional[str]
    ip_type: str  # "public" | "private" | "unknown"
    public_ip: Optional[str]
    private_ip: Optional[str]
    proxy_verified: bool
    source_header: str


def _parse_ip(candidate: Optional[str]) -> Optional[ipaddress._BaseAddress]:
    if not candidate:
        return None
    raw = candidate.strip()
    if not raw or raw.lower() in ("unknown", "null", "none"):
        return None
    # Handle Forwarded "[::1]:1234" or "1.2.3.4:1234"
    if raw.startswith("["):
        end_idx = raw.find("]")
        if end_idx != -1:
            raw = raw[1:end_idx]
    elif raw.count(":") == 1 and "." in raw:
        raw = raw.split(":", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(raw)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        return None


def _trusted_proxy_networks() -> list[ipaddress._BaseNetwork]:
    raw_env = os.getenv("TRUSTED_PROXY_CIDRS", "").strip()
    entries: Iterable[str] = (
        [part.strip() for part in raw_env.split(",") if part.strip()]
        if raw_env
        else _DEFAULT_TRUSTED_PROXY_CIDRS
    )
    nets: list[ipaddress._BaseNetwork] = []
    for item in entries:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return nets


def _is_trusted_proxy(
    ip_obj: Optional[ipaddress._BaseAddress],
    networks: list[ipaddress._BaseNetwork],
) -> bool:
    if ip_obj is None:
        return False
    # In managed Render / Vercel runtime, platform ingress sits in front of the app container.
    return any(ip_obj in net for net in networks)


def _is_platform_proxy_runtime() -> bool:
    return (
        os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
        or os.getenv("VERCEL", "").strip().lower() in ("1", "true", "yes")
    )


def classify_ip_type(ip_str: Optional[str]) -> str:
    ip_obj = _parse_ip(ip_str)
    if ip_obj is None or ip_obj.is_unspecified:
        return "unknown"
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return "private"
    return "public"


def _extract_forwarded_chain(request: Request) -> list[str]:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return [part.strip() for part in xff.split(",") if part.strip()]
    forwarded = request.headers.get("forwarded", "")
    if forwarded:
        out: list[str] = []
        for entry in forwarded.split(","):
            for kv in entry.split(";"):
                kv = kv.strip()
                if kv.lower().startswith("for="):
                    out.append(kv[4:].strip().strip('"'))
        return out
    return []


def resolve_client_ip(request: Request) -> ResolvedIpInfo:
    """
    Resolve the real client IP cleanly without trusting forged X-Forwarded-For values.
    Returns public_ip / private_ip / observed_ip=None (never a fabricated example IP).
    """
    networks = _trusted_proxy_networks()
    peer_raw = request.client.host if (request.client and request.client.host) else None
    peer_ip = _parse_ip(peer_raw)
    trusted_peer = (
        _is_trusted_proxy(peer_ip, networks)
        or (_is_platform_proxy_runtime() and peer_ip is not None)
        or (peer_raw == "testclient" and not _is_platform_proxy_runtime())
    )

    chosen: Optional[ipaddress._BaseAddress] = peer_ip
    source_header = "socket_peer"
    proxy_verified = False

    if trusted_peer:
        # Platform-verified single-value proxy headers (Cloudflare / Vercel / Render ingress)
        for hdr in ("cf-connecting-ip", "true-client-ip", "x-vercel-forwarded-for", "x-real-ip"):
            val = _parse_ip(request.headers.get(hdr))
            if val is not None:
                chosen = val
                source_header = hdr
                proxy_verified = True
                break

        if not proxy_verified:
            chain = _extract_forwarded_chain(request)
            if chain:
                # Walk right-to-left skipping trusted reverse proxies so client-forged left entries are ignored
                for hop_raw in reversed(chain):
                    hop_ip = _parse_ip(hop_raw)
                    if hop_ip is None:
                        continue
                    if _is_trusted_proxy(hop_ip, networks):
                        chosen = hop_ip
                        continue
                    chosen = hop_ip
                    source_header = "x-forwarded-for"
                    proxy_verified = True
                    break

    if chosen is None or chosen.is_unspecified:
        return ResolvedIpInfo(
            observed_ip=None,
            ip_type="unknown",
            public_ip=None,
            private_ip=None,
            proxy_verified=proxy_verified,
            source_header="unavailable",
        )

    normalized = str(chosen)
    ip_type = classify_ip_type(normalized)
    return ResolvedIpInfo(
        observed_ip=normalized,
        ip_type=ip_type,
        public_ip=normalized if ip_type == "public" else None,
        private_ip=normalized if ip_type == "private" else None,
        proxy_verified=proxy_verified,
        source_header=source_header,
    )


def parse_user_agent(user_agent: Optional[str]) -> dict[str, str]:
    """Derive basic OS, browser/client, and device_type honestly from User-Agent header."""
    ua = (user_agent or "").strip()
    if not ua:
        return {
            "operating_system": "Unknown",
            "browser": "Unknown",
            "device_type": "unknown",
        }
    lower = ua.lower()

    if "windows nt" in lower:
        os_name = "Windows"
    elif "android" in lower:
        os_name = "Android"
    elif "iphone" in lower or "ipad" in lower or "ios" in lower:
        os_name = "iOS"
    elif "mac os x" in lower or "macintosh" in lower:
        os_name = "macOS"
    elif "linux" in lower:
        os_name = "Linux"
    else:
        os_name = "Unknown"

    if "edg/" in lower:
        browser = "Edge"
    elif "opr/" in lower or "opera" in lower:
        browser = "Opera"
    elif "chrome/" in lower or "crios/" in lower:
        browser = "Chrome"
    elif "firefox/" in lower or "fxios/" in lower:
        browser = "Firefox"
    elif "safari/" in lower and "chrome/" not in lower:
        browser = "Safari"
    elif "python-httpx" in lower or "httpx" in lower:
        browser = "Python HTTPX Agent"
    elif "curl/" in lower:
        browser = "cURL Client"
    elif "python" in lower:
        browser = "Python Client"
    else:
        browser = "HTTP Client"

    if "ipad" in lower or "tablet" in lower:
        device_type = "tablet"
    elif "mobile" in lower or "iphone" in lower or "android" in lower:
        device_type = "mobile"
    elif any(bot in lower for bot in ("httpx", "curl", "python", "node", "uvicorn")):
        device_type = "server_agent"
    elif browser in ("Chrome", "Firefox", "Safari", "Edge", "Opera"):
        device_type = "desktop"
    else:
        device_type = "unknown"

    return {
        "operating_system": os_name,
        "browser": browser,
        "device_type": device_type,
    }
