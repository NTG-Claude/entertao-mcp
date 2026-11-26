"""Opt-in, strictly read-only contract tests against the live entertao.com ``/v1`` API.

Run before a release to catch drift between the registry and ``entertao_mcp.models``.
Only discovery GETs are issued: nothing is signed or minted, no provider is called, and no wallet is touched.

The registry parsers fill missing fields with defaults, so "it parsed" does not prove the contract holds.
These tests therefore also require such fields to be populated, per item or somewhere in the result set.
"""

from __future__ import annotations

import math
import os

import pytest

from entertao_mcp.registry import EntertaoRegistryClient, RegistryError

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.getenv("ENTERTAO_RUN_LIVE_TESTS") != "1",
        reason="Set ENTERTAO_RUN_LIVE_TESTS=1 to run live contract tests against entertao.com",
    ),
]

PREFERRED_MANIFEST_SLUG = "nodexo"


@pytest.fixture
def client() -> EntertaoRegistryClient:
    return EntertaoRegistryClient(base_url=os.getenv("ENTERTAO_BASE_URL", "https://entertao.com"))


def _assert_positive_amount(amount: float) -> None:
    assert math.isfinite(amount) and amount > 0, f"amount_usd must be finite and positive, got {amount!r}"


async def test_live_search_services_contract(client: EntertaoRegistryClient) -> None:
    result = await client.search_services("", payment_method="any", verified_only=False, limit=5)

    assert result.data_mode == "live"
    assert result.services, "search returned no services"
    assert len(result.services) <= 5
    assert result.total >= len(result.services)
    for service in result.services:
        assert service.slug
        assert service.name

    # Defaulted fields: all of them empty across the page means a renamed or dropped key.
    assert any(s.netuid is not None for s in result.services)
    assert any(s.category for s in result.services)
    assert any(s.verification_status != "unchecked" for s in result.services)
    assert any(s.api_available for s in result.services)
    assert any(s.api_base_urls for s in result.services)
    assert any(s.docs_url for s in result.services)
    assert any(s.pricing for s in result.services)
    assert any(s.payment_methods for s in result.services)
    assert any(s.access_options for s in result.services), "include=access returned no access options"
    assert any(s.executable is True for s in result.services), "include=access returned no executable service"
    assert any(s.preferred_access for s in result.services), "include=access returned no preferred_access"


async def test_live_compare_products_contract(client: EntertaoRegistryClient) -> None:
    result = await client.compare_products(category="compute", unit="usd_per_gpu_hour", sort="cheapest", limit=5)

    assert result.data_mode == "live"
    assert result.sort == "cheapest"
    assert result.unit == "usd_per_gpu_hour"
    assert result.price_note
    assert result.items, "compare returned no items"
    assert result.total >= len(result.items)
    for item in result.items:
        assert item.slug
        assert item.name
        assert item.category == "compute"
        for price in item.pricing_units:
            _assert_positive_amount(price.amount_usd)

    # matched_price is null for products without a price in the unit; those must not lead a "cheapest" sort.
    assert result.items[0].matched_price is not None, "cheapest result has no matched_price"
    matched = [item.matched_price for item in result.items if item.matched_price is not None]
    for price in matched:
        assert price.unit == "usd_per_gpu_hour"
        _assert_positive_amount(price.amount_usd)
    amounts = [price.amount_usd for price in matched]
    assert amounts == sorted(amounts), f"cheapest sort is not ascending: {amounts}"

    assert any(item.check_status != "unchecked" for item in result.items)
    assert any(item.payment_methods for item in result.items)


async def test_live_product_manifest_contract(client: EntertaoRegistryClient) -> None:
    slug = PREFERRED_MANIFEST_SLUG
    try:
        manifest = await client.get_service_manifest(slug)
    except RegistryError as exc:
        if exc.status_code != 404:
            raise
        search = await client.search_services("", payment_method="any", verified_only=True, limit=1)
        assert search.services, "no product available for the manifest fallback"
        slug = search.services[0].slug
        manifest = await client.get_service_manifest(slug)

    assert manifest.source_endpoint == "products"
    assert manifest.service_id == slug
    assert manifest.name
    assert manifest.kind == "product"
    assert manifest.network == "finney"
    assert manifest.netuid is not None
    # A new manifest version must be reviewed against the models before a release.
    assert manifest.manifest_version == "1"
    assert manifest.endpoints, "manifest has no endpoints"
    for endpoint in manifest.endpoints:
        assert endpoint.url.startswith("https://"), endpoint.url
    if any(ep.verified and ep.kind in {"api", "openapi"} for ep in manifest.endpoints):
        assert manifest.allowed_https_hosts
    assert manifest.access_methods
    # Both come from the "execution" block, which the parser would otherwise default silently.
    assert manifest.provider_status
    assert manifest.safety_notes


async def test_live_gamma_or_onchain_discovery_contract(client: EntertaoRegistryClient) -> None:
    result = await client.search_services("", payment_method="gamma", verified_only=False, limit=5)

    # Zero matches is a valid registry state; whatever is returned must parse.
    assert result.data_mode == "live"
    assert result.payment_method == "gamma"
    assert result.total >= len(result.services)
    for service in result.services:
        assert service.slug
        assert service.name
        assert "gamma" in service.payment_methods
        for target in service.gamma_targets:
            assert target.netuid is not None
            assert target.service_id
            assert target.service_hotkey

    # Gamma targets drive paid calls, so also check one such manifest (and its operations) when present.
    with_target = next((s for s in result.services if s.gamma_targets), None)
    if with_target is None:
        return
    manifest = await client.get_service_manifest(with_target.slug, operations_limit=5)
    assert manifest.gamma_requirements, f"{with_target.slug} lists gamma targets but its manifest has none"
    for requirement in manifest.gamma_requirements:
        assert requirement.netuid is not None
        assert requirement.service_hotkey
        # signature_scheme may be null: the on-chain record then publishes none ("payment_only").
        assert requirement.mode in {"btauth_signed", "payment_only"}
        assert (requirement.mode == "btauth_signed") == (requirement.signature_scheme == "btauth/1")
    assert manifest.operations_total >= len(manifest.operations)
    if manifest.operations:
        assert any(op.operation_id for op in manifest.operations)
        assert any(op.safety for op in manifest.operations)
        assert any(op.completeness for op in manifest.operations)
