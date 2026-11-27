"""Security guardrails: SSRF protection, IP pinning, URL allowlisting, SS58 validation, and secret redaction."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import socket
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import unquote, urlparse

import httpcore
import httpx

from .contract import join_operation_url, manifest_operation_endpoints
from .models import ManifestEndpoint, ServiceManifest

ResolverFn = Callable[[str, int], list[str]]

_BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
# Deprecated IPv6 site-local range: not reported as private by ``ipaddress``, but never a public target.
_SITE_LOCAL_NETWORK = ipaddress.ip_network("fec0::/10")
_DEFAULT_ALLOWED_PORTS = frozenset({443})

# Bittensor uses the generic Substrate SS58 network prefix 42 (addresses start with "5").
BITTENSOR_SS58_PREFIX = 42

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}

_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "x-bittensor-signature",
        "x-gamma-signature",
        "x-api-key",
        "api-key",
        "cookie",
        "set-cookie",
    }
)
_SENSITIVE_HEADER_SUBSTRINGS = (
    "auth",
    "token",
    "secret",
    "signature",
    "cookie",
    "password",
    "credential",
    "api-key",
    "apikey",
    "session",
)

_HEX_SECRET_RE = re.compile(r"(0x)?[0-9a-fA-F]{64,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_AUTH_HEADER_RE = re.compile(
    r"(?i)([\"']?(?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?"
    r"(?:(?:bearer|basic|token|digest|btauth(?:/\d+)?)\s+)?)"
    r"[^\r\n,;\"']+"
)
_QUOTED_SECRET_RE = re.compile(
    r"(?i)([\"']?(?:password|passwd|passphrase|secret|mnemonic|seed|private[_-]?key|api[_-]?key|"
    r"signature|access[_-]?token|refresh[_-]?token|session[_-]?token)[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*')"
)
_UNQUOTED_MNEMONIC_RE = re.compile(r"(?i)((?:mnemonic|seed)\s*[:=]\s*)(?:[a-z]{3,12}(?:\s+[a-z]{3,12}){5,23})")
_UNQUOTED_SECRET_RE = re.compile(
    r"(?i)((?:password|passwd|passphrase|secret|mnemonic|seed|private[_-]?key|api[_-]?key|"
    r"signature|access[_-]?token|refresh[_-]?token|session[_-]?token)\s*[:=]\s*)"
    r"[^\s,;\"']+"
)


class SSRFBlockedError(ValueError):
    """Raised when a target URL violates HTTPS, manifest allowlist, port, or IP safety rules."""


def is_valid_ss58_address(address: str) -> bool:
    """Verify a Bittensor SS58 address: prefix 42, 32-byte public key, and Blake2b-512 checksum."""
    if not isinstance(address, str) or not (46 <= len(address) <= 48):
        return False
    if any(ch not in _BASE58_MAP for ch in address):
        return False

    num = 0
    for ch in address:
        num = num * 58 + _BASE58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading_zeros = len(address) - len(address.lstrip("1"))
    decoded = b"\x00" * leading_zeros + raw

    # 1-byte prefix (42) + 32-byte public key + 2-byte Blake2b checksum = 35 bytes.
    # Other Substrate networks (e.g. Polkadot prefix 0, Kusama 2, or 2-byte prefixes) are rejected.
    if len(decoded) != 35 or decoded[0] != BITTENSOR_SS58_PREFIX:
        return False

    checksum = hashlib.blake2b(b"SS58PRE" + decoded[:-2], digest_size=64).digest()[:2]
    return decoded[-2:] == checksum


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)


def is_forbidden_ip(ip_str: str) -> bool:
    """Return True if an IP address is private, loopback, link-local, CGNAT, or otherwise non-global."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr in _SITE_LOCAL_NETWORK:
        return True

    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname to a deduplicated list of IP address strings."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        ip = str(sockaddr[0])
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips


def validate_provider_url(
    url: str,
    *,
    allowed_hosts: set[str] | frozenset[str] | list[str],
    resolver: ResolverFn | None = None,
    allowed_ports: Iterable[int] = _DEFAULT_ALLOWED_PORTS,
) -> tuple[str, list[str]]:
    """Validate that ``url`` is HTTPS, allowlisted by the manifest, on an allowed port, and public-IP only.

    Returns ``(normalized_url, resolved_ips)``.
    """
    if not url or _has_control_or_whitespace(url):
        raise SSRFBlockedError("Provider URL contains invalid whitespace or control characters.")

    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError(f"Only HTTPS provider URLs are permitted; got scheme {parsed.scheme!r}.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Userinfo credentials in provider URL are forbidden.")
    if parsed.fragment:
        raise SSRFBlockedError("URL fragments are not permitted in provider requests.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("Provider URL is missing a hostname.")

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(f"Blocked local/internal hostname: {hostname!r}.")

    # Reject literal IP addresses that are non-global before allowlist/DNS
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if is_forbidden_ip(hostname):
            raise SSRFBlockedError(f"Blocked private or non-global IP literal: {hostname!r}.")

    normalized_allowlist = {h.strip().lower().rstrip(".") for h in allowed_hosts if h.strip()}
    if hostname not in normalized_allowlist:
        raise SSRFBlockedError(
            f"Host {hostname!r} is not in the manifest allowlist for this service ({sorted(normalized_allowlist)})."
        )

    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise SSRFBlockedError("Provider URL contains an invalid port.") from exc

    allowed_port_set = frozenset(allowed_ports)
    if port not in allowed_port_set:
        raise SSRFBlockedError(
            f"Port {port} is not permitted for provider requests (allowed: {sorted(allowed_port_set)})."
        )

    resolve_fn = resolver or default_dns_resolver
    try:
        resolved_ips = resolve_fn(hostname, port)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {hostname!r}: {exc}") from exc

    if not resolved_ips:
        raise SSRFBlockedError(f"DNS resolution returned no addresses for {hostname!r}.")

    for ip in resolved_ips:
        if is_forbidden_ip(ip):
            raise SSRFBlockedError(f"SSRF blocked: {hostname!r} resolved to forbidden IP {ip!r}.")

    return url, resolved_ips


async def resolve_provider_target_async(
    manifest: ServiceManifest,
    path: str,
    *,
    source: str | None = None,
    resolver: ResolverFn | None = None,
    allowed_ports: Iterable[int] = _DEFAULT_ALLOWED_PORTS,
) -> tuple[str, str, list[str]]:
    """Async ``resolve_provider_target`` that runs blocking DNS resolution off the event loop."""
    return await asyncio.to_thread(
        resolve_provider_target,
        manifest,
        path,
        source=source,
        resolver=resolver,
        allowed_ports=allowed_ports,
    )


def validate_request_path(path: str) -> None:
    if not path or not path.startswith("/"):
        raise SSRFBlockedError("Request path must start with '/'.")
    if _has_control_or_whitespace(path) or "#" in path or "\\" in path:
        raise SSRFBlockedError("Request path contains invalid whitespace, control, backslash, or fragment characters.")
    if path.startswith("//"):
        raise SSRFBlockedError("Request path contains forbidden scheme-relative prefix.")

    path_only = path.split("?", 1)[0]
    lowered_path = path_only.lower()
    if "%2f" in lowered_path or "%5c" in lowered_path or "%00" in lowered_path:
        raise SSRFBlockedError("Request path contains forbidden percent-encoded slash or null byte.")

    # Check raw segments and up to 2 rounds of percent-decoding for traversal or dot-segments
    candidate = path_only
    for _ in range(3):
        if "\\" in candidate or _has_control_or_whitespace(candidate):
            raise SSRFBlockedError("Request path decodes to forbidden backslash or control characters.")
        segments = candidate.split("/")
        if any(seg in {".", ".."} for seg in segments):
            raise SSRFBlockedError("Request path contains forbidden dot-segment or traversal sequence.")
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded


def select_provider_endpoint(manifest: ServiceManifest, source: str | None) -> ManifestEndpoint | None:
    """First verified HTTPS endpoint among those backing an operation with this ``source`` (``None`` if none)."""
    for ep in manifest_operation_endpoints(manifest.endpoints, source):
        if ep.verified and urlparse(ep.url).scheme.lower() == "https":
            return ep
    return None


def provider_url(base_url: str, path: str) -> str:
    """Endpoint base URL plus request path; a query is kept unchanged."""
    path_only, separator, query = path.partition("?")
    return f"{join_operation_url(base_url, path_only)}{separator}{query}"


def resolve_provider_target(
    manifest: ServiceManifest,
    path: str,
    *,
    source: str | None = None,
    resolver: ResolverFn | None = None,
    allowed_ports: Iterable[int] = _DEFAULT_ALLOWED_PORTS,
) -> tuple[str, str, list[str]]:
    """Build and SSRF-validate the full provider URL and canonical signed request target.

    ``source`` is the source of the documented operation and selects the eligible endpoints;
    at least one of them must be a **verified** HTTPS API endpoint.
    Returns ``(full_url, request_target, resolved_ips)`` where ``request_target`` matches
    the exact wire ``raw_path`` sent by ``httpx`` for ``btauth/1`` signing.
    """
    validate_request_path(path)

    endpoint = select_provider_endpoint(manifest, source)
    if endpoint is None:
        raise SSRFBlockedError(
            f"Service {manifest.service_id!r} has no verified HTTPS API/OpenAPI endpoint in its manifest "
            f"for operation source {source!r}."
        )

    parsed_base = urlparse(endpoint.url.rstrip("/"))
    if parsed_base.query or parsed_base.fragment:
        raise SSRFBlockedError("Manifest endpoint base URL must not contain query or fragment components.")

    base_path = parsed_base.path.rstrip("/")
    if base_path:
        validate_request_path(base_path)

    full_url = provider_url(endpoint.url, path)
    validated_url, resolved_ips = validate_provider_url(
        full_url,
        allowed_hosts=manifest.allowed_https_hosts,
        resolver=resolver,
        allowed_ports=allowed_ports,
    )

    canonical_url = httpx.URL(validated_url)
    canonical_request_target = canonical_url.raw_path.decode("ascii")
    return str(canonical_url), canonical_request_target, resolved_ips


class PinnedDNSNetworkBackend(httpcore.AsyncNetworkBackend):
    """httpcore network backend that pins TCP connections to pre-validated public IPs.

    Preserves the original hostname for TLS SNI, X.509 certificate hostname
    verification, and the HTTP ``Host`` header, eliminating DNS rebinding TOCTOU.
    """

    def __init__(
        self,
        *,
        inner: httpcore.AsyncNetworkBackend,
        pinned_host: str,
        pinned_port: int,
        pinned_ips: Iterable[str],
    ) -> None:
        normalized_host = pinned_host.strip().lower().rstrip(".")
        validated_ips = tuple(pinned_ips)
        if not normalized_host or not validated_ips:
            raise SSRFBlockedError("PinnedDNSNetworkBackend requires a hostname and at least one validated IP.")
        for ip in validated_ips:
            if is_forbidden_ip(ip):
                raise SSRFBlockedError(f"Refusing to pin forbidden IP address {ip!r}.")
        self._inner = inner
        self._pinned_host = normalized_host
        self._pinned_port = pinned_port
        self._pinned_ips = validated_ips

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        normalized = host.strip().lower().rstrip(".")
        if normalized != self._pinned_host or port != self._pinned_port:
            raise SSRFBlockedError(
                f"Blocked unpinned connection target {host!r}:{port} "
                f"(pinned to {self._pinned_host!r}:{self._pinned_port})."
            )

        last_exc: Exception | None = None
        for ip in self._pinned_ips:
            try:
                return await self._inner.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except OSError as exc:
                last_exc = exc

        raise OSError(f"Failed to connect to pinned IP(s) for {self._pinned_host!r}: {last_exc}") from last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("Unix domain socket connections are forbidden.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def create_pinned_transport(
    *,
    hostname: str,
    port: int,
    resolved_ips: list[str],
) -> httpx.AsyncHTTPTransport:
    """Create an ``httpx.AsyncHTTPTransport`` with ``trust_env=False`` and IP pinning."""
    transport = httpx.AsyncHTTPTransport(verify=True, trust_env=False)
    pool = getattr(transport, "_pool", None)
    inner_backend = getattr(pool, "_network_backend", None)
    if not isinstance(inner_backend, httpcore.AsyncNetworkBackend):
        raise RuntimeError("Unable to install pinned DNS backend on httpx AsyncHTTPTransport.")
    pool._network_backend = PinnedDNSNetworkBackend(  # type: ignore[union-attr]
        inner=inner_backend,
        pinned_host=hostname,
        pinned_port=port,
        pinned_ips=resolved_ips,
    )
    return transport


def redact_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    """Return a copy of HTTP headers with all auth/signature/token/cookie values redacted."""
    redacted: dict[str, str] = {}
    for key, value in headers.items():
        lowered = key.lower()
        if lowered in _SENSITIVE_HEADER_NAMES or any(sub in lowered for sub in _SENSITIVE_HEADER_SUBSTRINGS):
            redacted[key] = "[REDACTED]"
        else:
            redacted[key] = redact_text(str(value))
    return redacted


def redact_text(text: str) -> str:
    """Redact hex keys/signatures, JWTs, Authorization credentials, quoted/JSON secrets, and mnemonics."""
    result = _HEX_SECRET_RE.sub("[REDACTED_HEX]", text)
    result = _JWT_RE.sub("[REDACTED_JWT]", result)
    result = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", result)
    result = _QUOTED_SECRET_RE.sub(r'\1"[REDACTED]"', result)
    result = _UNQUOTED_MNEMONIC_RE.sub(r"\1[REDACTED]", result)
    result = _UNQUOTED_SECRET_RE.sub(r"\1[REDACTED]", result)
    return result
