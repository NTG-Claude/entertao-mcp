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
            "payment_methods": ["card", "crypto"],
            "subnet_gamma_enabled": True,
            "check": {"status": "verified"},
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
                "safety_class": "read",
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
                    "mode": "signed_direct",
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
                "callability_status": "reachable",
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
