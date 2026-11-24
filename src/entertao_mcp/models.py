"""Pydantic v2 models for entertao.com discovery and manifest responses."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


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


class ManifestOperation(BaseModel):
    """Compact summary of an OpenAPI operation in a manifest."""

    model_config = ConfigDict(extra="ignore")

    operation_id: str | None = None
    method: str
    path: str
    summary: str | None = None
    safety_class: str | None = None
    input_schema: dict[str, Any] | None = None


class ManifestAccessMethod(BaseModel):
    """One access method described in a service manifest."""

    model_config = ConfigDict(extra="ignore")

    type: str
    runtime_support: str | None = None
    source: str | None = None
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
