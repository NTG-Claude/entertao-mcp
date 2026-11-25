"""Tests for Phase 2 read-only MCP tools registered on FastMCP."""

from __future__ import annotations

import httpx
import pytest

from entertao_mcp import server
from entertao_mcp.registry import EntertaoRegistryClient
from tests.test_registry import SAMPLE_COMPARE_RESPONSE, SAMPLE_MANIFEST_RESPONSE, SAMPLE_PRODUCTS_RESPONSE


@pytest.fixture(autouse=True)
def _reset_registry_client():
    yield
    server.configure_registry_client(None)


async def test_fastmcp_registers_readonly_tools() -> None:
    tools = await server.mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert "search_services" in tool_names
    assert "get_service_manifest" in tool_names
    assert "compare_products" in tool_names


async def test_mcp_search_services_tool_returns_validated_dict() -> None:
    mock_client = EntertaoRegistryClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=SAMPLE_PRODUCTS_RESPONSE))
    )
    server.configure_registry_client(mock_client)

    result = await server.search_services(query="search", payment_method="gamma", verified_only=True)
    assert result["query"] == "search"
    assert result["payment_method"] == "gamma"
    assert result["verified_only"] is True
    assert result["services"][0]["slug"] == "desearch"
    assert result["services"][0]["netuid"] == 22


async def test_mcp_get_service_manifest_tool_returns_validated_dict() -> None:
    mock_client = EntertaoRegistryClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=SAMPLE_MANIFEST_RESPONSE))
    )
    server.configure_registry_client(mock_client)

    result = await server.get_service_manifest(service_id="desearch")
    assert result["service_id"] == "desearch"
    assert result["allowed_https_hosts"] == ["api.desearch.ai"]
    assert result["gamma_requirements"][0]["signature_scheme"] == "btauth/1"


async def test_mcp_compare_products_tool_is_read_only_get() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json=SAMPLE_COMPARE_RESPONSE)

    server.configure_registry_client(EntertaoRegistryClient(transport=httpx.MockTransport(handler)))

    result = await server.compare_products(unit="usd_per_1m_input_tokens", sort="cheapest", limit=2)
    assert [r.method for r in captured] == ["GET"]
    assert captured[0].url.path == "/v1/compare"
    assert result["items"][0]["slug"] == "chutes"
    assert result["items"][1]["matched_price"] is None
    assert "untrusted" in result["notice"]


async def test_mcp_compare_products_cheapest_without_unit_raises_value_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        pytest.fail("no HTTP call expected")

    server.configure_registry_client(EntertaoRegistryClient(transport=httpx.MockTransport(handler)))
    with pytest.raises(ValueError, match="requires a unit"):
        await server.compare_products(sort="cheapest")
