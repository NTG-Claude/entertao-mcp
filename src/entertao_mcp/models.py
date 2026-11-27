"""Pydantic v2 models for entertao.com discovery and manifest responses."""

from __future__ import annotations

import math
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

COMPARE_NOTICE = (
    "Prices and product metadata are provider-stated, untrusted data researched by entertao.com; "
    "verify with the provider before paying. entertao.com does not sell, proxy, or guarantee these services."
)


class GammaRequirement(BaseModel):
    """On-chain Gamma configuration for a service."""

    model_config = ConfigDict(extra="ignore")

    netuid: int | None = None
    network: str | None = None
    service_id: str | None = None
    service_name: str | None = None
    service_hotkey: str | None = None
    spender_hotkey: str | None = None
    max_spend_gamma: str | None = None
    signature_scheme: str | None = None
    mode: str | None = None
    link: str | None = None


class AccessOptionSummary(BaseModel):
    """One access or payment method reported by entertao.com."""

    model_config = ConfigDict(extra="ignore")

    method: str
    source: str | None = None
    instructions: str | None = None
    url: str | None = None


class ServiceSummary(BaseModel):
    """Normalized summary of a service returned by search_services."""

    model_config = ConfigDict(extra="ignore")

    slug: str
    name: str
    tagline: str | None = None
    category: str | None = None
    netuid: int | None = None
    subnet_name: str | None = None
    verification_status: str = "unchecked"
    api_available: bool = False
    api_base_urls: list[str] = Field(default_factory=list)
    docs_url: str | None = None
    openapi_url: str | None = None
    mcp_url: str | None = None
    auth: str | None = None
    pricing: str | None = None
    pricing_basis: str | None = None
    executable: bool | None = None
    preferred_access: list[str] = Field(default_factory=list)
    payment_methods: list[str] = Field(default_factory=list)
    subnet_gamma_enabled: bool = False
    access_options: list[AccessOptionSummary] = Field(default_factory=list)
    gamma_targets: list[GammaRequirement] = Field(default_factory=list)


class SearchServicesResult(BaseModel):
    """Structured result for the search_services MCP tool."""

    query: str
    payment_method: str
    verified_only: bool
    total: int
    services: list[ServiceSummary] = Field(default_factory=list)
    data_mode: str = "live"


class ManifestEndpoint(BaseModel):
    """One endpoint declared in a service manifest."""

    model_config = ConfigDict(extra="ignore")

    url: str
    kind: str = "api"
    source: str | None = None
    verified: bool = False
    checked_at: str | None = None
    openapi_fallback: bool | None = None


class ManifestOperation(BaseModel):
    """Compact summary of an OpenAPI operation in a manifest.

    Mirrors the entertao.com manifest contract: ``safety`` is one of read, compute, write,
    unknown, destructive, sensitive; ``completeness`` is complete or partial; and
    ``auto_executable`` is entertao.com's own verdict (missing means false). ``source`` selects the
    endpoint and the applicable access entries. All of it is untrusted data that only narrows what
    entertao-mcp will call automatically (see ``call_gamma_service``).
    """

    model_config = ConfigDict(extra="ignore")

    operation_id: str | None = None
    method: str
    path: str
    summary: str | None = None
    source: str | None = None
    safety: str | None = Field(default=None, validation_alias=AliasChoices("safety", "safety_class"))
    completeness: str | None = None
    auto_executable: bool | None = None
    input_schema: dict[str, Any] | None = None


class ManifestAccessMethod(BaseModel):
    """One access method described in a service manifest."""

    model_config = ConfigDict(extra="ignore")

    type: str
    runtime_support: str | None = None
    source: str | None = None
    applies_to: list[str] | None = None
    note: str | None = None
    key_location: dict[str, Any] | None = None
    credential_env: str | None = None
    gamma: GammaRequirement | None = None


class ManifestSetupStep(BaseModel):
    """One setup step from a service manifest."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    for_access: str | None = Field(default=None, alias="for")
    description: str
    url: str | None = None
    involves_money: bool = False


class ServiceManifest(BaseModel):
    """Validated service manifest returned by get_service_manifest."""

    model_config = ConfigDict(extra="ignore")

    service_id: str
    name: str
    kind: str = "product"
    network: str = "finney"
    netuid: int | None = None
    capability: str | None = None
    interface: str | None = None
    manifest_version: str | None = None
    endpoints: list[ManifestEndpoint] = Field(default_factory=list)
    allowed_https_hosts: list[str] = Field(default_factory=list)
    operations_total: int = 0
    operations_truncated: bool = False
    operations: list[ManifestOperation] = Field(default_factory=list)
    access_methods: list[ManifestAccessMethod] = Field(default_factory=list)
    gamma_requirements: list[GammaRequirement] = Field(default_factory=list)
    setup_steps: list[ManifestSetupStep] = Field(default_factory=list)
    executable: bool = False
    preferred_access: list[str] = Field(default_factory=list)
    provider_status: str | None = None
    safety_notes: list[str] = Field(default_factory=list)
    source_endpoint: str = "products"


class PricingUnit(BaseModel):
    """One provider-stated price point (USD) from /v1/compare."""

    model_config = ConfigDict(extra="ignore")

    label: str
    unit: str
    amount_usd: float
    source_url: str | None = None

    @field_validator("amount_usd")
    @classmethod
    def _validate_amount(cls, value: float) -> float:
        if isinstance(value, bool) or not math.isfinite(value) or value < 0:
            raise ValueError("amount_usd must be a finite, non-negative number")
        return value


class CompareItem(BaseModel):
    """One product row returned by /v1/compare."""

    model_config = ConfigDict(extra="ignore")

    slug: str
    name: str
    netuid: int | None = None
    category: str | None = None
    tagline: str | None = None
    verified: bool = False
    check_status: str = "unchecked"
    executable: bool = False
    operation_count: int = 0
    base_latency_ms: int | None = None
    free_tier: bool | None = None
    keyless: bool = False
    keyless_free: bool = False
    auth: str | None = None
    payment_methods: list[str] = Field(default_factory=list)
    onchain_payment_methods: list[str] = Field(default_factory=list)
    pricing_text: str | None = None
    pricing_basis: str | None = None
    price_status: str = "not_stated"
    pricing_units: list[PricingUnit] = Field(default_factory=list)
    matched_price: PricingUnit | None = None
    pricing_url: str | None = None
    access_url: str | None = None
    researched_at: str | None = None
    last_checked_at: str | None = None


class CompareProductsResult(BaseModel):
    """Structured result for the compare_products MCP tool."""

    data_mode: str = "live"
    sort: str
    unit: str | None = None
    price_note: str = ""
    total: int = 0
    items: list[CompareItem] = Field(default_factory=list)
    notice: str = COMPARE_NOTICE
