"""Read-only client for the entertao.com discovery registry.

Strictly discovery-only: never sends wallet keys, API keys, or payment
credentials to entertao.com.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from typing import Any, TypeVar
from urllib.parse import quote, urlparse

import httpx
from pydantic import ValidationError

from . import __version__
from .config import DEFAULT_HTTP_TIMEOUT_SECONDS, DEFAULT_REGISTRY_BASE_URL, MAX_RESPONSE_BYTES
from .contract import API_ENDPOINT_KINDS
from .models import (
    AccessOptionSummary,
    CompareItem,
    CompareProductsResult,
    GammaRequirement,
    ManifestAccessMethod,
    ManifestEndpoint,
    ManifestOperation,
    ManifestSetupStep,
    SearchServicesResult,
    ServiceManifest,
    ServiceSummary,
)
from .security import redact_text

_VALID_SERVICE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_VALID_PAYMENT_METHODS = frozenset({"gamma", "x402", "card", "crypto", "free", "invoice", "token", "any", ""})
_COMPARE_PAYMENT_METHODS = frozenset({"card", "crypto", "x402", "gamma", "free", "invoice", "token"})
_COMPARE_SORTS = frozenset({"recommended", "cheapest", "fastest"})
_COMPARE_UNITS = frozenset(
    {
        "usd_per_1m_input_tokens",
        "usd_per_1m_output_tokens",
        "usd_per_gpu_hour",
        "usd_per_1k_requests",
        "usd_per_gb_month",
        "usd_per_second",
        "usd_per_month",
        "usd_per_unit",
    }
)
_COMPARE_MAX_LIMIT = 20
_T = TypeVar("_T")
# Only these callability statuses count as a verified endpoint ("reachable" is not proof of a working API).
_VERIFIED_CONNECTION_STATUSES = frozenset({"verified", "endpoint_verified"})


class RegistryError(RuntimeError):
    """Structured error from the entertao.com registry."""

    def __init__(self, message: str, *, code: str = "REGISTRY_ERROR", status_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def validate_service_id(service_id: str) -> str:
    """Validate a product slug or on-chain service UUID before interpolating into a URL."""
    cleaned = service_id.strip()
    if not cleaned or ".." in cleaned or not _VALID_SERVICE_ID_RE.match(cleaned):
        raise ValueError(
            "Invalid service_id: must be a product slug (e.g. 'desearch') or UUID "
            "containing only letters, digits, '.', '_', or '-'."
        )
    return cleaned


def is_uuid(value: str) -> bool:
    """Return True if value matches canonical UUID format."""
    return bool(_UUID_RE.match(value))


def _extract_https_hosts(endpoints: list[ManifestEndpoint]) -> list[str]:
    """Return unique lowercase hostnames from verified HTTPS API manifest endpoints."""
    hosts: list[str] = []
    seen: set[str] = set()
    for ep in endpoints:
        if not ep.verified or ep.kind not in API_ENDPOINT_KINDS:
            continue
        parsed = urlparse(ep.url)
        if parsed.scheme.lower() == "https" and parsed.hostname:
            host = parsed.hostname.lower().rstrip(".")
            if host not in seen:
                seen.add(host)
                hosts.append(host)
    return hosts


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _safe_service_id(candidate: Any, fallback: str) -> str:
    if isinstance(candidate, str):
        try:
            return validate_service_id(candidate)
        except ValueError:
            pass
    return fallback


def _parse_product_summary(raw: dict[str, Any]) -> ServiceSummary:
    check = _as_dict(raw.get("check"))
    access = _as_dict(raw.get("access"))
    execution = _as_dict(raw.get("execution"))
    raw_exec = execution.get("executable")
    raw_basis = raw.get("pricing_basis")

    options: list[AccessOptionSummary] = []
    for opt in access.get("options") or []:
        if isinstance(opt, dict) and isinstance(opt.get("method"), str):
            options.append(AccessOptionSummary.model_validate(opt))

    gamma_targets: list[GammaRequirement] = []
    gamma_block = _as_dict(access.get("gamma"))
    for target in gamma_block.get("targets") or []:
        if isinstance(target, dict):
            gamma_targets.append(GammaRequirement.model_validate(target))

    payment_methods = [str(m) for m in (raw.get("payment_methods") or []) if m]
    for opt in options:
        if opt.method not in payment_methods:
            payment_methods.append(opt.method)

    return ServiceSummary(
        slug=str(raw.get("slug", "")),
        name=str(raw.get("name", "")),
        tagline=raw.get("tagline"),
        category=raw.get("category"),
        netuid=raw.get("netuid"),
        subnet_name=raw.get("subnet_name"),
        verification_status=str(check.get("status") or "unchecked"),
        api_available=bool(raw.get("api_available", False)),
        api_base_urls=[str(u) for u in (raw.get("api_base_urls") or []) if u],
        docs_url=raw.get("docs_url"),
        openapi_url=raw.get("openapi_url"),
        mcp_url=raw.get("mcp_url"),
        auth=raw.get("auth"),
        pricing=raw.get("pricing"),
        pricing_basis=raw_basis if isinstance(raw_basis, str) else None,
        executable=raw_exec if isinstance(raw_exec, bool) else None,
        preferred_access=[str(x) for x in (execution.get("preferred_access") or []) if x],
        payment_methods=payment_methods,
        subnet_gamma_enabled=bool(raw.get("subnet_gamma_enabled", False)),
        access_options=options,
        gamma_targets=gamma_targets,
    )


def _parse_product_manifest(payload: dict[str, Any], requested_id: str) -> ServiceManifest:
    item = payload.get("item")
    if not isinstance(item, dict):
        raise RegistryError("Malformed manifest response from entertao.com", code="MALFORMED_RESPONSE")

    service = _as_dict(item.get("service"))
    endpoints = [
        ManifestEndpoint.model_validate(ep)
        for ep in (item.get("endpoints") or [])
        if isinstance(ep, dict) and ep.get("url")
    ]
    operations = [
        ManifestOperation.model_validate(op)
        for op in (item.get("operations") or [])
        if isinstance(op, dict) and op.get("method") and op.get("path")
    ]
    access_methods: list[ManifestAccessMethod] = []
    gamma_reqs: list[GammaRequirement] = []
    for entry in item.get("access") or []:
        if isinstance(entry, dict) and entry.get("type"):
            parsed_entry = ManifestAccessMethod.model_validate(entry)
            access_methods.append(parsed_entry)
            if parsed_entry.gamma is not None:
                gamma_reqs.append(parsed_entry.gamma)

    setup_steps = [
        ManifestSetupStep.model_validate(step)
        for step in (item.get("setup") or [])
        if isinstance(step, dict) and step.get("description")
    ]
    execution = _as_dict(item.get("execution"))
    network = str(service.get("network") or item.get("network") or "finney").strip().lower() or "finney"

    return ServiceManifest(
        service_id=_safe_service_id(service.get("id"), requested_id),
        name=str(service.get("name") or requested_id),
        kind=str(service.get("kind") or "product"),
        network=network,
        netuid=service.get("netuid"),
        capability=service.get("capability"),
        interface=service.get("interface"),
        manifest_version=item.get("manifest_version"),
        endpoints=endpoints,
        allowed_https_hosts=_extract_https_hosts(endpoints),
        operations_total=int(item.get("operations_total") or len(operations)),
        operations_truncated=bool(item.get("operations_truncated", False)),
        operations=operations,
        access_methods=access_methods,
        gamma_requirements=gamma_reqs,
        setup_steps=setup_steps,
        executable=bool(execution.get("executable", False)),
        preferred_access=[str(x) for x in (execution.get("preferred_access") or []) if x],
        provider_status=execution.get("provider_status"),
        safety_notes=[str(s) for s in (execution.get("safety") or []) if s],
        source_endpoint="products",
    )


def _parse_service_connection_fallback(payload: dict[str, Any], requested_id: str) -> ServiceManifest:
    """Normalize /v1/services/{uuid}/connection into ServiceManifest."""
    item = payload.get("item")
    if not isinstance(item, dict):
        raise RegistryError("Malformed service connection response from entertao.com", code="MALFORMED_RESPONSE")

    endpoints: list[ManifestEndpoint] = []
    for ep in item.get("endpoints") or []:
        if isinstance(ep, dict) and ep.get("base_url"):
            status = str(ep.get("callability_status") or "")
            endpoints.append(
                ManifestEndpoint(
                    url=str(ep["base_url"]),
                    kind=str(ep.get("kind") or "api"),
                    source="chain",
                    verified=status in _VERIFIED_CONNECTION_STATUSES,
                    checked_at=ep.get("last_checked_at"),
                )
            )

    access_methods: list[ManifestAccessMethod] = []
    gamma_reqs: list[GammaRequirement] = []
    network = str(item.get("network") or "finney").strip().lower() or "finney"
    for pm in item.get("payment_methods") or []:
        if not isinstance(pm, dict):
            continue
        pm_type = str(pm.get("type") or "")
        if not pm_type:
            continue
        gamma_req: GammaRequirement | None = None
        if pm_type == "gamma":
            pm_netuid = pm.get("netuid")
            resolved_netuid = pm_netuid if pm_netuid is not None else item.get("netuid")
            signature_scheme = pm.get("signature_scheme") or pm.get("signature")
            gamma_req = GammaRequirement(
                netuid=resolved_netuid,
                network=str(pm.get("network") or network).strip().lower() or network,
                service_id=_safe_service_id(item.get("service_id"), requested_id),
                service_hotkey=pm.get("service_hotkey") or pm.get("receiver_hotkey"),
                spender_hotkey=pm.get("spender_hotkey"),
                max_spend_gamma=(str(pm["max_spend_gamma"]) if pm.get("max_spend_gamma") is not None else None),
                signature_scheme=signature_scheme,
                mode="btauth_signed" if signature_scheme == "btauth/1" else "payment_only",
            )
            gamma_reqs.append(gamma_req)
        access_methods.append(
            ManifestAccessMethod(
                type=pm_type,
                source="chain",
                gamma=gamma_req,
            )
        )

    allowed_hosts = _extract_https_hosts(endpoints)
    return ServiceManifest(
        service_id=_safe_service_id(item.get("service_id"), requested_id),
        name=str(item.get("name") or requested_id),
        kind="onchain_service",
        network=network,
        netuid=item.get("netuid"),
        endpoints=endpoints,
        allowed_https_hosts=allowed_hosts,
        access_methods=access_methods,
        gamma_requirements=gamma_reqs,
        # The connection record carries no validated execution manifest or operations list, so it is
        # discovery-only: call_gamma_service refuses it. Use the product manifest (slug) to execute.
        executable=False,
        safety_notes=[
            "Loaded from on-chain service connection record; treat provider metadata as untrusted data.",
            "Not executable via entertao-mcp: no validated execution manifest or operations list.",
        ],
        source_endpoint="services_connection",
    )


def _validated(build: Callable[[], _T]) -> _T:
    """Run a response parser, mapping pydantic validation failures to a MALFORMED_RESPONSE RegistryError."""
    try:
        return build()
    except ValidationError as exc:
        raise RegistryError(
            f"Malformed response from entertao.com ({exc.error_count()} invalid field(s)).",
            code="MALFORMED_RESPONSE",
        ) from None


class EntertaoRegistryClient:
    """Async read-only client for the entertao.com discovery API."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_REGISTRY_BASE_URL,
        timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self._transport = transport

    def _build_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(self.timeout_seconds),
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": f"entertao-mcp/{__version__}",
                "Accept": "application/json",
                # Never accept compressed bodies: max_response_bytes must bound the decoded size.
                "Accept-Encoding": "identity",
            },
            transport=self._transport,
        )

    async def _get_json(self, path: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            async with asyncio.timeout(self.timeout_seconds), self._build_client() as client:
                async with client.stream("GET", path, params=params) as response:
                    chunks: list[bytes] = []
                    total_bytes = 0
                    async for chunk in response.aiter_bytes():
                        total_bytes += len(chunk)
                        if total_bytes > self.max_response_bytes:
                            raise RegistryError(
                                f"Registry response exceeded max size of {self.max_response_bytes} bytes.",
                                code="RESPONSE_TOO_LARGE",
                                status_code=response.status_code,
                            )
                        chunks.append(chunk)

                    raw_body = b"".join(chunks)
                    status_code = response.status_code
                    retry_after = response.headers.get("Retry-After")
        except RegistryError:
            raise
        except TimeoutError:
            raise RegistryError(
                f"entertao.com request exceeded the overall deadline of {self.timeout_seconds}s.",
                code="REGISTRY_TIMEOUT",
            ) from None
        except httpx.HTTPError as exc:
            raise RegistryError(
                f"entertao.com request failed: {redact_text(str(exc))}",
                code="REGISTRY_NETWORK_ERROR",
            ) from None

        if status_code == 429:
            hint = f" Retry after {retry_after}s." if retry_after else ""
            raise RegistryError(
                f"entertao.com rate limit reached.{hint}",
                code="RATE_LIMITED",
                status_code=429,
            )

        if status_code >= 400:
            code = "NOT_FOUND" if status_code == 404 else "REGISTRY_HTTP_ERROR"
            message = f"entertao.com returned HTTP {status_code}"
            try:
                err_json = httpx.Response(status_code, content=raw_body).json()
                if isinstance(err_json, dict) and isinstance(err_json.get("error"), dict):
                    code = str(err_json["error"].get("code") or code)
                    message = redact_text(str(err_json["error"].get("message") or message))
            except ValueError:
                pass
            raise RegistryError(message, code=code, status_code=status_code)

        try:
            parsed = httpx.Response(status_code, content=raw_body).json()
        except ValueError as exc:
            raise RegistryError(
                "entertao.com returned non-JSON response.",
                code="INVALID_JSON",
                status_code=status_code,
            ) from exc

        if not isinstance(parsed, dict):
            raise RegistryError("Unexpected JSON payload type from entertao.com.", code="MALFORMED_RESPONSE")
        return parsed

    async def search_services(
        self,
        query: str,
        *,
        payment_method: str = "gamma",
        verified_only: bool = True,
        limit: int = 10,
    ) -> SearchServicesResult:
        """Query entertao.com /v1/products and return validated ServiceSummary items."""
        cleaned_payment = payment_method.strip().lower()
        if cleaned_payment not in _VALID_PAYMENT_METHODS:
            raise ValueError(
                f"Unsupported payment_method {payment_method!r}. "
                f"Expected one of: {', '.join(sorted(m for m in _VALID_PAYMENT_METHODS if m))}."
            )
        bounded_limit = max(1, min(int(limit), 50))
        params: dict[str, Any] = {
            "include": "access",
            "limit": bounded_limit,
        }
        cleaned_query = query.strip()
        if cleaned_query:
            params["q"] = cleaned_query
        if cleaned_payment and cleaned_payment != "any":
            params["payment"] = cleaned_payment
        if verified_only:
            params["verified"] = "true"

        payload = await self._get_json("/v1/products", params=params)
        raw_items = payload.get("items")
        if not isinstance(raw_items, list):
            raise RegistryError("Malformed search response: missing items list.", code="MALFORMED_RESPONSE")

        services = [_parse_product_summary(item) for item in raw_items if isinstance(item, dict)]
        total = int(payload.get("total", len(services)))
        return SearchServicesResult(
            query=cleaned_query,
            payment_method=cleaned_payment or "any",
            verified_only=verified_only,
            total=total,
            services=services,
            data_mode=str(payload.get("data_mode") or "live"),
        )

    async def get_service_manifest(
        self,
        service_id: str,
        *,
        operations_limit: int = 20,
    ) -> ServiceManifest:
        """Fetch and validate a service manifest by product slug, with UUID fallback."""
        validated_id = validate_service_id(service_id)
        bounded_limit = max(1, min(int(operations_limit), 50))
        encoded_id = quote(validated_id, safe="")

        try:
            payload = await self._get_json(
                f"/v1/products/{encoded_id}/manifest",
                params={"limit": bounded_limit},
            )
            return _validated(lambda: _parse_product_manifest(payload, validated_id))
        except RegistryError as exc:
            if exc.status_code == 404 and is_uuid(validated_id):
                conn_payload = await self._get_json(f"/v1/services/{encoded_id}/connection")
                return _validated(lambda: _parse_service_connection_fallback(conn_payload, validated_id))
            raise

    async def compare_products(
        self,
        *,
        q: str | None = None,
        category: str | None = None,
        unit: str | None = None,
        payment: str | None = None,
        verified: bool = False,
        free_tier: bool = False,
        sort: str = "recommended",
        limit: int = 10,
    ) -> CompareProductsResult:
        """Query entertao.com /v1/compare and return validated, provider-stated price comparisons."""
        cleaned_sort = sort.strip().lower() if sort else "recommended"
        if cleaned_sort not in _COMPARE_SORTS:
            raise ValueError(f"Unsupported sort {sort!r}. Expected one of: {', '.join(sorted(_COMPARE_SORTS))}.")
        cleaned_unit = unit.strip().lower() if unit and unit.strip() else None
        if cleaned_unit is not None and cleaned_unit not in _COMPARE_UNITS:
            raise ValueError(f"Unsupported unit {unit!r}. Expected one of: {', '.join(sorted(_COMPARE_UNITS))}.")
        if cleaned_sort == "cheapest" and cleaned_unit is None:
            raise ValueError(
                "sort='cheapest' requires a unit (prices in different units cannot be compared). "
                f"Expected one of: {', '.join(sorted(_COMPARE_UNITS))}."
            )
        cleaned_payment = payment.strip().lower() if payment and payment.strip() else None
        if cleaned_payment is not None and cleaned_payment not in _COMPARE_PAYMENT_METHODS:
            raise ValueError(
                f"Unsupported payment {payment!r}. Expected one of: {', '.join(sorted(_COMPARE_PAYMENT_METHODS))}."
            )
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _COMPARE_MAX_LIMIT:
            raise ValueError(f"limit must be between 1 and {_COMPARE_MAX_LIMIT}.")
        cleaned_q = q.strip() if q else ""
        if len(cleaned_q) > 200:
            raise ValueError("q must be at most 200 characters.")
        cleaned_category = category.strip() if category and category.strip() else None

        params: dict[str, Any] = {"sort": cleaned_sort, "limit": int(limit)}
        if cleaned_q:
            params["q"] = cleaned_q
        if cleaned_category:
            params["category"] = cleaned_category
        if cleaned_unit:
            params["unit"] = cleaned_unit
        if cleaned_payment:
            params["payment"] = cleaned_payment
        if verified:
            params["verified"] = "true"
        if free_tier:
            params["free_tier"] = "true"

        payload = await self._get_json("/v1/compare", params=params)
        raw_items = payload.get("items")
        if not isinstance(raw_items, list):
            raise RegistryError("Malformed compare response: missing items list.", code="MALFORMED_RESPONSE")

        items = _validated(lambda: [CompareItem.model_validate(item) for item in raw_items if isinstance(item, dict)])
        raw_unit = payload.get("unit")
        return CompareProductsResult(
            data_mode=str(payload.get("data_mode") or "live"),
            sort=str(payload.get("sort") or cleaned_sort),
            unit=raw_unit if isinstance(raw_unit, str) else None,
            price_note=str(payload.get("price_note") or ""),
            total=int(payload.get("total", len(items))),
            items=items,
        )
