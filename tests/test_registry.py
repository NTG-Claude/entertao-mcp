"""Unit tests for the read-only entertao.com registry client and config."""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Any

import httpx
import pytest

from entertao_mcp.config import Settings
from entertao_mcp.registry import EntertaoRegistryClient, RegistryError, validate_service_id

SAMPLE_PRODUCTS_RESPONSE: dict[str, Any] = {
    "data_mode": "live",
    "total": 1,
    "items": [
        {
            "slug": "desearch",
            "name": "Desearch",
            "tagline": "Live AI, web, and X search APIs",
            "category": "search",
            "netuid": 22,
            "subnet_name": "Desearch",
            "docs_url": "https://desearch.ai/docs",
            "api_available": True,
            "api_base_urls": ["https://api.desearch.ai"],
            "openapi_url": "https://api.desearch.ai/openapi.json",
            "mcp_url": "https://mcp.desearch.ai/mcp",
            "auth": "api_key",
            "pricing": "Pay as you go",
            "pricing_basis": "per_model",
            "payment_methods": ["card", "crypto"],
            "subnet_gamma_enabled": True,
            "check": {"status": "verified"},
            "execution": {"executable": True, "preferred_access": ["api_key", "gamma"]},
            "access": {
                "options": [
                    {
                        "method": "gamma",
                        "source": "chain",
                        "instructions": "On-chain Gamma record confirmed.",
                        "url": None,
                    }
                ],
                "gamma": {
                    "stated_by_provider": False,
                    "docs_url": None,
                    "targets": [
                        {
                            "service_id": "e003f92a-2041-4b3f-afc3-8c2d6f699813",
                            "service_name": "Desearch",
                            "netuid": 22,
                            "service_hotkey": "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP",
                            "spender_hotkey": None,
                            "max_spend_gamma": None,
                            "signature_scheme": "btauth/1",
                        }
                    ],
                },
            },
        }
    ],
}

SAMPLE_MANIFEST_RESPONSE: dict[str, Any] = {
    "data_mode": "live",
    "item": {
        "manifest_version": "1",
        "service": {
            "kind": "product",
            "id": "desearch",
            "name": "Desearch",
            "netuid": 22,
            "capability": "search",
            "interface": "openapi",
        },
        "endpoints": [
            {
                "url": "https://api.desearch.ai",
                "kind": "api",
                "source": "openapi",
                "verified": True,
                "checked_at": "2026-11-24T08:22:21.847Z",
            },
            {
                "url": "http://insecure.example.com",
                "kind": "api",
                "source": "unverified",
                "verified": False,
            },
        ],
        "operations": [
            {
                "operation_id": "web_search",
                "method": "POST",
                "path": "/desearch/ai/search/links/web",
                "summary": "AI Web Search",
                "safety": "read",
                "completeness": "complete",
                "auto_executable": True,
                "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}},
            }
        ],
        "operations_total": 90,
        "operations_truncated": True,
        "access": [
            {
                "type": "gamma",
                "runtime_support": "supported",
                "source": "chain",
                "note": "Gamma accepted on netuid 22.",
                "gamma": {
                    "netuid": 22,
                    "service_hotkey": "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP",
                    "signature_scheme": "btauth/1",
                    "mode": "btauth_signed",
                    "link": "same_endpoint",
                },
            }
        ],
        "setup": [
            {
                "id": "gamma_mint",
                "for": "gamma",
                "description": "Mint gamma credit locally.",
                "url": "https://desearch.ai/docs",
                "involves_money": True,
            }
        ],
        "execution": {
            "executable": True,
            "preferred_access": ["gamma"],
            "provider_status": "reachable",
            "safety": ["Never send keys to entertao."],
        },
    },
}

SAMPLE_CONNECTION_RESPONSE: dict[str, Any] = {
    "data_mode": "live",
    "item": {
        "service_id": "e003f92a-2041-4b3f-afc3-8c2d6f699813",
        "name": "Desearch On-Chain",
        "netuid": 22,
        "endpoints": [
            {
                "kind": "openapi",
                "base_url": "https://api.desearch.ai",
                "callability_status": "endpoint_verified",
                "last_checked_at": "2026-11-24T08:22:21.847Z",
            }
        ],
        "payment_methods": [
            {
                "type": "gamma",
                "netuid": 22,
                "service_hotkey": "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP",
                "signature_scheme": "btauth/1",
                "max_spend_gamma": "1.50",
            }
        ],
    },
}


def test_settings_defaults_are_testnet_and_guarded(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "BT_NETWORK",
        "ENTERTAO_MAX_MINT_USD",
        "ENTERTAO_DAILY_CAP_USD",
        "ENTERTAO_AUTO_MINT",
        "ENTERTAO_REGISTRY_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = Settings.from_env()
    assert settings.bt_network == "test"
    assert settings.max_mint_usd == Decimal("2.00")
    assert settings.daily_cap_usd == Decimal("5.00")
    assert settings.auto_mint is False
    assert settings.registry_base_url == "https://entertao.com"


def test_settings_rejects_http_registry_and_unknown_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENTERTAO_REGISTRY_URL", "http://entertao.com")
    with pytest.raises(ValueError, match="https://"):
        Settings.from_env()

    monkeypatch.delenv("ENTERTAO_REGISTRY_URL")
    monkeypatch.setenv("BT_NETWORK", "mainnet-invalid")
    with pytest.raises(ValueError, match="BT_NETWORK"):
        Settings.from_env()


@pytest.mark.parametrize(
    "bad_id",
    ["", "   ", "../etc/passwd", "desearch/../../x", "a b", "foo?bar=1", "foo#frag"],
)
def test_validate_service_id_rejects_traversal_and_unsafe_chars(bad_id: str) -> None:
    with pytest.raises(ValueError, match="Invalid service_id"):
        validate_service_id(bad_id)


async def test_search_services_builds_query_and_parses_gamma_targets() -> None:
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200, json=SAMPLE_PRODUCTS_RESPONSE)

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    result = await client.search_services("web search", payment_method="gamma", verified_only=True)

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.url.path == "/v1/products"
    assert req.url.params["q"] == "web search"
    assert req.url.params["payment"] == "gamma"
    assert req.url.params["verified"] == "true"
    assert req.url.params["include"] == "access"
    assert "entertao-mcp/" in req.headers["User-Agent"]

    assert result.total == 1
    assert len(result.services) == 1
    svc = result.services[0]
    assert svc.slug == "desearch"
    assert svc.netuid == 22
    assert svc.verification_status == "verified"
    assert svc.executable is True
    assert svc.preferred_access == ["api_key", "gamma"]
    assert svc.pricing_basis == "per_model"
    assert "gamma" in svc.payment_methods
    assert len(svc.gamma_targets) == 1
    assert svc.gamma_targets[0].service_hotkey == "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP"
    assert svc.gamma_targets[0].signature_scheme == "btauth/1"


async def test_search_services_rejects_unknown_payment_method() -> None:
    client = EntertaoRegistryClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={})))
    with pytest.raises(ValueError, match="Unsupported payment_method"):
        await client.search_services("search", payment_method="wire_transfer")


async def test_get_service_manifest_by_slug_extracts_https_hosts_only() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/products/desearch/manifest"
        return httpx.Response(200, json=SAMPLE_MANIFEST_RESPONSE)

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    manifest = await client.get_service_manifest("desearch")

    assert manifest.service_id == "desearch"
    assert manifest.netuid == 22
    assert manifest.source_endpoint == "products"
    assert manifest.allowed_https_hosts == ["api.desearch.ai"]
    assert manifest.operations_total == 90
    assert manifest.operations_truncated is True
    assert len(manifest.operations) == 1
    assert manifest.operations[0].path == "/desearch/ai/search/links/web"
    assert len(manifest.gamma_requirements) == 1
    assert manifest.gamma_requirements[0].signature_scheme == "btauth/1"


async def test_manifest_preserves_applies_to_and_compare_preserves_price_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/products/chutes/manifest":
            return httpx.Response(
                200,
                json={
                    "data_mode": "live",
                    "item": {
                        **SAMPLE_MANIFEST_RESPONSE["item"],
                        "service": {**SAMPLE_MANIFEST_RESPONSE["item"]["service"], "id": "chutes", "name": "Chutes"},
                        "access": [
                            {
                                "type": "api_key",
                                "runtime_support": "supported",
                                "source": "openapi",
                                "applies_to": ["openapi"],
                                "key_location": {"in": "header", "name": "X-API-Key"},
                            },
                            {
                                "type": "bearer",
                                "runtime_support": "supported",
                                "source": "openai_standard",
                                "applies_to": ["openai_standard"],
                            },
                        ],
                    },
                },
            )
        if request.url.path == "/v1/compare":
            return httpx.Response(
                200,
                json={
                    "data_mode": "live",
                    "sort": "cheapest",
                    "unit": "usd_per_1m_input_tokens",
                    "price_note": "Prices are provider-stated.",
                    "total": 2,
                    "items": [
                        {
                            "slug": "chutes",
                            "name": "Chutes",
                            "verified": True,
                            "executable": True,
                            "pricing_basis": "per_model",
                            "price_status": "stated",
                            "matched_price": {
                                "label": "Qwen input",
                                "unit": "usd_per_1m_input_tokens",
                                "amount_usd": 0.039,
                                "source_url": "https://llm.chutes.ai/v1/models",
                            },
                        },
                        {
                            "slug": "fugal",
                            "name": "Fugal",
                            "verified": True,
                            "executable": True,
                            "pricing_basis": "per_model",
                            "price_status": "per_model_see_pricing_url",
                            "matched_price": None,
                        },
                    ],
                },
            )
        return httpx.Response(404)

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    manifest = await client.get_service_manifest("chutes")
    assert [(a.type, a.applies_to) for a in manifest.access_methods] == [
        ("api_key", ["openapi"]),
        ("bearer", ["openai_standard"]),
    ]

    cmp = await client.compare_products(category="inference", unit="usd_per_1m_input_tokens", sort="cheapest")
    assert [(i.slug, i.price_status, i.pricing_basis) for i in cmp.items] == [
        ("chutes", "stated", "per_model"),
        ("fugal", "per_model_see_pricing_url", "per_model"),
    ]


async def test_get_service_manifest_falls_back_to_connection_for_uuid() -> None:
    uuid_id = "e003f92a-2041-4b3f-afc3-8c2d6f699813"
    paths_seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths_seen.append(request.url.path)
        if request.url.path == f"/v1/products/{uuid_id}/manifest":
            return httpx.Response(
                404,
                json={"error": {"code": "NOT_FOUND", "message": "Product not found"}},
            )
        if request.url.path == f"/v1/services/{uuid_id}/connection":
            return httpx.Response(200, json=SAMPLE_CONNECTION_RESPONSE)
        raise AssertionError(f"Unexpected path: {request.url.path}")

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    manifest = await client.get_service_manifest(uuid_id)

    assert paths_seen == [
        f"/v1/products/{uuid_id}/manifest",
        f"/v1/services/{uuid_id}/connection",
    ]
    assert manifest.source_endpoint == "services_connection"
    assert manifest.service_id == uuid_id
    assert manifest.netuid == 22
    assert manifest.allowed_https_hosts == ["api.desearch.ai"]
    assert manifest.gamma_requirements[0].max_spend_gamma == "1.50"


async def test_get_service_manifest_404_for_slug_does_not_fallback() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            404,
            json={"error": {"code": "NOT_FOUND", "message": "No such product"}},
        )

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    with pytest.raises(RegistryError) as exc_info:
        await client.get_service_manifest("nonexistent-slug")

    assert exc_info.value.code == "NOT_FOUND"
    assert exc_info.value.status_code == 404


async def test_registry_handles_rate_limit_and_oversized_response() -> None:
    rate_client = EntertaoRegistryClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(429, headers={"Retry-After": "12"}, text="Too Many Requests")
        )
    )
    with pytest.raises(RegistryError) as rate_exc:
        await rate_client.search_services("llm")
    assert rate_exc.value.code == "RATE_LIMITED"
    assert "12s" in str(rate_exc.value)

    huge_payload = json.dumps({"items": ["x" * 2048]}).encode("utf-8")
    size_client = EntertaoRegistryClient(
        max_response_bytes=512,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=huge_payload)),
    )
    with pytest.raises(RegistryError) as size_exc:
        await size_client.search_services("llm")
    assert size_exc.value.code == "RESPONSE_TOO_LARGE"


SAMPLE_COMPARE_RESPONSE: dict[str, Any] = {
    "data_mode": "live",
    "sort": "cheapest",
    "unit": "usd_per_1m_input_tokens",
    "price_note": "Provider-stated prices; verify before paying.",
    "total": 2,
    "items": [
        {
            "slug": "chutes",
            "name": "Chutes",
            "netuid": 64,
            "category": "inference",
            "tagline": "Serverless AI compute",
            "verified": True,
            "check_status": "verified",
            "base_latency_ms": 120,
            "free_tier": True,
            "keyless": False,
            "auth": "api_key",
            "payment_methods": ["card", "crypto"],
            "pricing_text": "From $0.10 / 1M input tokens",
            "pricing_units": [
                {
                    "label": "Llama input",
                    "unit": "usd_per_1m_input_tokens",
                    "amount_usd": 0.1,
                    "source_url": "https://chutes.ai/pricing",
                }
            ],
            "matched_price": {
                "label": "Llama input",
                "unit": "usd_per_1m_input_tokens",
                "amount_usd": 0.1,
                "source_url": "https://chutes.ai/pricing",
            },
            "pricing_url": "https://chutes.ai/pricing",
            "access_url": "https://chutes.ai",
            "researched_at": "2026-11-20T10:00:00Z",
            "last_checked_at": "2026-11-24T08:22:21.847Z",
        },
        {
            "slug": "no-price",
            "name": "No Price",
            "netuid": None,
            "category": "inference",
            "tagline": None,
            "verified": False,
            "check_status": "unchecked",
            "base_latency_ms": None,
            "free_tier": None,
            "keyless": True,
            "auth": "none",
            "payment_methods": [],
            "pricing_text": None,
            "pricing_units": [],
            "matched_price": None,
            "pricing_url": None,
            "access_url": None,
            "researched_at": "2026-11-20T10:00:00Z",
            "last_checked_at": None,
        },
    ],
}


async def test_compare_products_serializes_query_and_parses_items() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json=SAMPLE_COMPARE_RESPONSE)

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    result = await client.compare_products(
        q=" llama ",
        category="inference",
        unit="usd_per_1m_input_tokens",
        payment="card",
        verified=True,
        free_tier=True,
        sort="cheapest",
        limit=5,
    )

    assert len(captured) == 1
    req = captured[0]
    assert req.method == "GET"
    assert req.url.path == "/v1/compare"
    assert dict(req.url.params) == {
        "q": "llama",
        "category": "inference",
        "unit": "usd_per_1m_input_tokens",
        "payment": "card",
        "verified": "true",
        "free_tier": "true",
        "sort": "cheapest",
        "limit": "5",
    }
    assert "Authorization" not in req.headers

    assert result.total == 2
    assert result.unit == "usd_per_1m_input_tokens"
    assert result.items[0].slug == "chutes"
    assert result.items[0].matched_price is not None
    assert result.items[0].matched_price.amount_usd == 0.1
    assert result.items[0].pricing_units[0].source_url == "https://chutes.ai/pricing"
    assert "untrusted" in result.notice


async def test_compare_products_defaults_omit_optional_params() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={**SAMPLE_COMPARE_RESPONSE, "sort": "recommended", "unit": None})

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    result = await client.compare_products()

    assert dict(captured[0].url.params) == {"sort": "recommended", "limit": "10"}
    assert result.unit is None


async def test_compare_products_preserves_null_matched_price() -> None:
    client = EntertaoRegistryClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=SAMPLE_COMPARE_RESPONSE))
    )
    result = await client.compare_products(unit="usd_per_1m_input_tokens")
    assert result.items[1].matched_price is None
    assert result.items[1].base_latency_ms is None
    assert result.items[1].free_tier is None
    assert result.model_dump(mode="json")["items"][1]["matched_price"] is None


async def test_compare_products_cheapest_without_unit_fails_before_http() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=SAMPLE_COMPARE_RESPONSE)

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError, match="requires a unit"):
        await client.compare_products(sort="cheapest")
    assert calls == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"sort": "popular"},
        {"unit": "usd_per_banana"},
        {"payment": "wire_transfer"},
        {"limit": 0},
        {"limit": 21},
        {"q": "x" * 201},
    ],
)
async def test_compare_products_rejects_invalid_inputs_before_http(kwargs: dict[str, Any]) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=SAMPLE_COMPARE_RESPONSE)

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError):
        await client.compare_products(**kwargs)
    assert calls == []


async def test_compare_products_rejects_malformed_response() -> None:
    client = EntertaoRegistryClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"total": 0})))
    with pytest.raises(RegistryError) as exc_info:
        await client.compare_products()
    assert exc_info.value.code == "MALFORMED_RESPONSE"
