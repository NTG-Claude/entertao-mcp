"""Cross-runtime conformance (Python side).

Fixtures: packages/shared/fixtures/conformance/ (see its README). The TypeScript side is
packages/agent-runtime/tests/conformance.test.ts and reads the same files.
No network: registry, provider, DNS and signer are in-memory.

Known divergences are reported as XFAIL (never as passed); CONFORMANCE_STRICT=1 makes them fail.
"""

from __future__ import annotations

import json
import os
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest

from entertao_mcp.audit import UsageAuditLog
from entertao_mcp.config import Settings
from entertao_mcp.gamma import GammaDeposit
from entertao_mcp.models import ManifestEndpoint, ServiceManifest
from entertao_mcp.provider import ProviderCallError, call_gamma_service
from entertao_mcp.registry import EntertaoRegistryClient
from entertao_mcp.security import SSRFBlockedError, resolve_provider_target, validate_provider_url
from tests.test_security_suite import FakeGammaAdapter

_PACKAGES = Path(__file__).resolve().parents[2]
_FIXTURES = _PACKAGES / "shared" / "fixtures" / "conformance"
if not (_PACKAGES / "shared").is_dir():
    # The published standalone mirror of entertao-mcp has no shared package; in the monorepo a missing file fails.
    pytest.skip("conformance fixtures live in the entertao monorepo", allow_module_level=True)

PUBLIC_IP = "93.184.216.34"


def _load(name: str) -> dict[str, Any]:
    data = json.loads((_FIXTURES / name).read_text(encoding="utf-8"))
    assert data["conformance_version"] == 1
    return data


URLS = _load("url-joining.json")
SCOPING = _load("access-scoping.json")
POLICY = _load("execution-policy.json")


def _cases(items: list[dict[str, Any]]) -> Any:
    assert items, "empty fixture list"
    return pytest.mark.parametrize("case", items, ids=[c["id"] for c in items])


def _conform(case: dict[str, Any], actual: str) -> None:
    """Required outcome, or XFAIL for a documented divergence that still reproduces exactly as documented."""
    required = case.get("runtime_expect", {}).get("python", case.get("expect"))
    known = case.get("known_divergence")
    if not known or "python" not in known["runtimes"] or os.getenv("CONFORMANCE_STRICT") == "1":
        assert actual == required, case["id"]
        return
    assert actual == known["observed"], f"{known['id']} is documented but no longer reproduces: update the fixture"
    pytest.xfail(f"KNOWN DIVERGENCE {known['id']} ({known['severity']}): required {required!r}, got {actual!r}")


async def _parse_manifest(item: dict[str, Any]) -> ServiceManifest:
    """Through the real registry client, as the MCP server loads it."""

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data_mode": "live", "item": item})

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    return await client.get_service_manifest(item["service"]["id"])


async def _execute(
    tmp_path: Path,
    item: dict[str, Any],
    *,
    method: str,
    path: str,
    allow_operations: frozenset[str] = frozenset(),
    spend_authorised: bool = True,
    resolves_to: list[str] | None = None,
) -> str:
    """Run call_gamma_service end to end; a refusal must neither sign nor send anything."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={})

    cap = Decimal("5.00") if spend_authorised else None
    adapter = FakeGammaAdapter(
        deposit=GammaDeposit(
            netuid=53,
            hotkey="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
            coldkey="5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
            balance_gamma=Decimal("5.00"),
            daily_spend_cap_gamma=cap,
            spendable_gamma=Decimal("5.00"),
        )
    )
    settings = Settings(
        bt_network="finney",
        allow_operations=allow_operations,
        usage_log_path=tmp_path / "usage.jsonl",
    )
    manifest = await _parse_manifest(item)
    try:
        await call_gamma_service(
            manifest=manifest,
            path=path,
            method=method,
            body=None,
            settings=settings,
            adapter=adapter,
            audit_log=UsageAuditLog(settings.usage_log_path),
            resolver=lambda _h, _p: resolves_to if resolves_to is not None else [PUBLIC_IP],
            transport=httpx.MockTransport(handler),
        )
    except (ProviderCallError, SSRFBlockedError):
        assert sent == [], "a refused call must not reach the provider"
        assert adapter.sign_calls == [], "a refused call must not be signed"
        return "refused"
    assert len(sent) == 1
    return "executed"


def _join(base: str, path: str) -> str:
    """Python's URL resolution for a manifest endpoint plus operation path (there is no standalone join helper)."""
    host = urlparse(base).hostname
    assert host
    manifest = ServiceManifest(
        service_id="conf-url",
        name="conf-url",
        endpoints=[ManifestEndpoint(url=base, kind="api", verified=True)],
        allowed_https_hosts=[host],
    )
    try:
        return resolve_provider_target(manifest, path, resolver=lambda _h, _p: [PUBLIC_IP])[0]
    except SSRFBlockedError:
        return "refused"


# --- url-joining -------------------------------------------------------------


@_cases(URLS["cases"])
def test_url_joining(case: dict[str, Any]) -> None:
    _conform(case, _join(case["base"], case["path"]))


# --- access-scoping ----------------------------------------------------------


@_cases(SCOPING["access_for_operation"])
async def test_applies_to_is_preserved(case: dict[str, Any]) -> None:
    """Parsing must not lose the scope; whether a call honours it is tested by test_scoped_execution."""
    manifest = await _parse_manifest({**SCOPING["base_manifest"], "access": case["access"]})
    assert [(a.type, a.applies_to) for a in manifest.access_methods] == [
        (a["type"], a.get("applies_to")) for a in case["access"]
    ]


@_cases(SCOPING["endpoints_for_operation"])
async def test_endpoint_for_operation(case: dict[str, Any]) -> None:
    operation = {**SCOPING["base_manifest"]["operations"][0], "source": case["source"], "path": case["path"]}
    manifest = await _parse_manifest(
        {**SCOPING["base_manifest"], "endpoints": case["endpoints"], "operations": [operation]}
    )
    try:
        actual = resolve_provider_target(
            manifest, case["path"], source=case["source"], resolver=lambda _h, _p: [PUBLIC_IP]
        )[0]
    except SSRFBlockedError:
        actual = "refused"
    required = case["expect_target"]
    _conform({**case, "expect": required}, actual)


def _gamma_manifest(case: dict[str, Any]) -> dict[str, Any]:
    base = SCOPING["gamma_access"]
    access = {**base, **case.get("access", {}), "gamma": {**base["gamma"], **case.get("gamma", {})}}
    return {
        **SCOPING["base_manifest"],
        "access": [] if case.get("no_gamma_access") else [access],
        **case.get("manifest", {}),
    }


@_cases(SCOPING["gamma_targets"])
async def test_gamma_target(case: dict[str, Any], tmp_path: Path) -> None:
    _conform(case, await _execute(tmp_path, _gamma_manifest(case), method="GET", path="/v1/items"))


@_cases(SCOPING["scoped_execution"])
async def test_scoped_execution(case: dict[str, Any], tmp_path: Path) -> None:
    _conform(case, await _execute(tmp_path, _gamma_manifest(case), method="GET", path="/v1/items"))


# --- execution-policy --------------------------------------------------------


def _policy_manifest(
    access_name: str,
    operation: dict[str, Any],
    *,
    omit: list[str] | None = None,
    endpoint_url: str | None = None,
) -> dict[str, Any]:
    access = POLICY["access"][access_name]
    op = {**POLICY["base_operation"], **operation}
    for field in omit or []:
        op.pop(field)
    base = POLICY["base_manifest"]
    endpoints = base["endpoints"]
    if endpoint_url:
        endpoints = [{**endpoints[0], "url": endpoint_url}]
    return {
        **base,
        "endpoints": endpoints,
        "operations": [op],
        "access": [access],
        "execution": {**base["execution"], "preferred_access": [access["type"]]},
    }


@_cases(POLICY["operation_cases"])
async def test_operation_policy(case: dict[str, Any], tmp_path: Path) -> None:
    item = _policy_manifest(case["access"], case["operation"], omit=case.get("omit_operation_fields"))
    op = item["operations"][0]
    policy = case.get("policy", {})
    # allow_keyed_calls has no Python counterpart: entertao-mcp never uses provider API keys.
    actual = await _execute(
        tmp_path,
        item,
        method=op["method"],
        path=op["path"],
        allow_operations=frozenset({op["operation_id"]}) if policy.get("allow_operation") else frozenset(),
        spend_authorised=policy.get("spend_authorised", True),
    )
    _conform(case, actual)


@_cases(POLICY["path_cases"])
async def test_request_path(case: dict[str, Any], tmp_path: Path) -> None:
    parameter = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}, "description": None}
    item = _policy_manifest("gamma", {"path": "/v1/items/{id}", "operation_id": "get_item", "parameters": [parameter]})
    _conform(case, await _execute(tmp_path, item, method="GET", path=case["path"]))


@_cases(POLICY["target_cases"])
def test_provider_target(case: dict[str, Any]) -> None:
    hosts = [urlparse(u).hostname or "" for u in case["manifest_urls"]]
    try:
        validate_provider_url(case["url"], allowed_hosts=hosts, resolver=lambda _h, _p: case["resolves_to"])
        actual = "allowed"
    except SSRFBlockedError:
        actual = "blocked"
    _conform(case, actual)


@_cases(POLICY["blocked_execution_cases"])
async def test_blocked_end_to_end(case: dict[str, Any], tmp_path: Path) -> None:
    item = _policy_manifest("gamma", {}, endpoint_url=case.get("endpoint_url"))
    actual = await _execute(tmp_path, item, method="GET", path="/v1/items", resolves_to=case["resolves_to"])
    _conform(case, actual)
