"""Pre-PyPI security hardening tests (audit findings H1-H3, M1-M4, L2-L6, compare_products).

Every test here pins one fail-closed behaviour so a regression shows up as a named failure.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from entertao_mcp import server
from entertao_mcp.audit import AuditLogCorruptError, SpendLimitExceededError, UsageAuditLog
from entertao_mcp.config import Settings
from entertao_mcp.gamma import (
    BittensorGammaAdapter,
    GammaChainError,
    MintExecutionResult,
    _ensure_non_interactive_coldkey_ready,
)
from entertao_mcp.models import ManifestOperation, PricingUnit, ServiceManifest
from entertao_mcp.provider import ProviderCallError, call_gamma_service, check_or_fund_gamma
from entertao_mcp.registry import EntertaoRegistryClient, RegistryError
from entertao_mcp.security import is_valid_ss58_address
from tests.test_registry import SAMPLE_COMPARE_RESPONSE, SAMPLE_CONNECTION_RESPONSE, SAMPLE_MANIFEST_RESPONSE
from tests.test_security_suite import (
    ALICE,
    FakeGammaAdapter,
    _call_adapter,
    _deposit,
    _make_settings,
    _op,
    _sample_manifest,
)

PUBLIC_IP = "93.184.216.34"
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _ok_transport(captured: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if captured is not None:
            captured.append(request)
        return httpx.Response(200, json={"ok": True})

    return httpx.MockTransport(handler)


async def _call(
    manifest: ServiceManifest,
    settings: Settings,
    adapter: FakeGammaAdapter,
    *,
    path: str = "/desearch/ai/search",
    method: str = "POST",
    transport: httpx.AsyncBaseTransport | None = None,
    audit_log: UsageAuditLog | None = None,
    resolver: Any = None,
) -> Any:
    return await call_gamma_service(
        manifest=manifest,
        path=path,
        method=method,
        body={"query": "bittensor"} if method == "POST" else None,
        settings=settings,
        adapter=adapter,
        audit_log=audit_log or UsageAuditLog(settings.usage_log_path),
        resolver=resolver or (lambda _h, _p: [PUBLIC_IP]),
        transport=transport or _ok_transport(),
    )


def _ss58_encode(prefix: int, pubkey: bytes) -> str:
    payload = bytes([prefix]) + pubkey
    checksum = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
    raw = payload + checksum
    num = int.from_bytes(raw, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _BASE58[rem] + out
    leading = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * leading + out


def _ss58_pubkey(address: str) -> bytes:
    num = 0
    for ch in address:
        num = num * 58 + _BASE58.index(ch)
    return num.to_bytes(35, "big")[1:33]


# ---------------------------------------------------------------------------
# H1: operation gating, safety contract, call budget, ledger health
# ---------------------------------------------------------------------------


def test_h1_manifest_operation_matches_live_contract_and_accepts_legacy_safety_class() -> None:
    live = ManifestOperation.model_validate(
        {
            "operation_id": "web_search",
            "method": "POST",
            "path": "/search",
            "safety": "read",
            "completeness": "complete",
            "auto_executable": True,
        }
    )
    assert (live.safety, live.completeness, live.auto_executable) == ("read", "complete", True)
    legacy = ManifestOperation.model_validate({"method": "GET", "path": "/x", "safety_class": "compute"})
    assert legacy.safety == "compute"
    assert legacy.auto_executable is None
    assert legacy.operation_id is None


async def test_h1_empty_operations_refused_unless_undocumented_opt_in(tmp_path: Path) -> None:
    manifest = _sample_manifest(operations=[])
    adapter = _call_adapter()

    with pytest.raises(ProviderCallError, match="declares no operations"):
        await _call(manifest, _make_settings(tmp_path), adapter)
    assert adapter.sign_calls == []

    opt_in = _make_settings(tmp_path, allow_undocumented=True)
    res = await _call(manifest, opt_in, adapter)
    assert res.status_code == 200

    for method in ("DELETE", "PUT", "PATCH"):
        with pytest.raises(ProviderCallError, match="only permits GET and POST"):
            await _call(manifest, opt_in, adapter, method=method)
    assert len(adapter.sign_calls) == 1


@pytest.mark.parametrize(
    ("op", "method"),
    [
        (_op("/desearch/ai/search", safety="write"), "POST"),
        (_op("/desearch/ai/search", safety="destructive"), "POST"),
        (_op("/desearch/ai/search", safety="sensitive"), "POST"),
        (_op("/desearch/ai/search", safety="unknown"), "POST"),
        (_op("/desearch/ai/search", safety=None), "POST"),
        (_op("/desearch/ai/search", operation_id=None), "POST"),
        (_op("/desearch/ai/search", operation_id=""), "POST"),
        (_op("/desearch/ai/search", completeness="partial", auto_executable=False), "POST"),
        (_op("/desearch/ai/search", method="PUT"), "PUT"),
        (_op("/desearch/ai/search", method="PATCH"), "PATCH"),
        (_op("/desearch/ai/search", method="DELETE", safety="read"), "DELETE"),
    ],
)
async def test_h1_unsafe_operations_refused_before_signing(tmp_path: Path, op: ManifestOperation, method: str) -> None:
    adapter = _call_adapter()
    with pytest.raises(ProviderCallError, match="not auto-executable"):
        await _call(_sample_manifest(operations=[op]), _make_settings(tmp_path), adapter, method=method)
    assert adapter.sign_calls == []
    assert not (tmp_path / "usage.jsonl").exists()


@pytest.mark.parametrize(
    "op",
    [
        _op("/desearch/ai/search", safety="compute", completeness=None, auto_executable=True),
        _op("/desearch/ai/search", method="GET", safety="read"),
    ],
)
async def test_h1_safe_documented_operations_auto_execute(tmp_path: Path, op: ManifestOperation) -> None:
    adapter = _call_adapter()
    res = await _call(_sample_manifest(operations=[op]), _make_settings(tmp_path), adapter, method=op.method)
    assert res.status_code == 200
    assert len(adapter.sign_calls) == 1


@pytest.mark.parametrize(
    "op",
    [
        _op("/desearch/ai/search", safety="read", completeness="complete", auto_executable=False),
        _op("/desearch/ai/search", safety="compute", completeness="partial", auto_executable=True),
        _op("/desearch/ai/search", safety="read", completeness="complete", auto_executable=None),
    ],
)
async def test_h1_explicit_non_auto_or_partial_operations_blocked(tmp_path: Path, op: ManifestOperation) -> None:
    adapter = _call_adapter()
    with pytest.raises(ProviderCallError, match="ENTERTAO_ALLOW_OPERATIONS"):
        await _call(_sample_manifest(operations=[op]), _make_settings(tmp_path), adapter, method=op.method)
    assert adapter.sign_calls == []


async def test_h1_allow_operations_explicitly_permits_write_and_put(tmp_path: Path) -> None:
    ops = [
        _op("/desearch/ai/search", operation_id="create_index", safety="write"),
        _op("/desearch/items/{id}", method="PUT", operation_id="replace_item", safety="destructive"),
        _op("/desearch/items/{id}", method="DELETE", operation_id=None, safety="destructive"),
    ]
    manifest = _sample_manifest(operations=ops)
    adapter = _call_adapter()
    settings = _make_settings(tmp_path, allow_operations=frozenset({"create_index", "replace_item"}))

    assert (await _call(manifest, settings, adapter)).status_code == 200
    assert (await _call(manifest, settings, adapter, path="/desearch/items/7", method="PUT")).status_code == 200
    # An operation without operation_id can never be allowlisted
    with pytest.raises(ProviderCallError, match="cannot be allowlisted"):
        await _call(manifest, settings, adapter, path="/desearch/items/7", method="DELETE")
    # Allowlisting one operation does not unlock another
    other = _make_settings(tmp_path, allow_operations=frozenset({"replace_item"}))
    with pytest.raises(ProviderCallError, match="ENTERTAO_ALLOW_OPERATIONS"):
        await _call(manifest, other, adapter)


async def test_h1_daily_call_budget_enforced_before_signing(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_daily_calls=2)
    adapter = _call_adapter()
    manifest = _sample_manifest()

    await _call(manifest, settings, adapter)
    await _call(manifest, settings, adapter)
    with pytest.raises(SpendLimitExceededError, match="ENTERTAO_MAX_DAILY_CALLS=2"):
        await _call(manifest, settings, adapter)
    assert len(adapter.sign_calls) == 2

    blocked = _make_settings(tmp_path / "zero", max_daily_calls=0)
    zero_adapter = _call_adapter()
    with pytest.raises(SpendLimitExceededError, match="ENTERTAO_MAX_DAILY_CALLS=0"):
        await _call(manifest, blocked, zero_adapter)
    assert zero_adapter.sign_calls == []


async def test_h1_concurrent_calls_cannot_exceed_budget(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_daily_calls=3)
    adapter = _call_adapter()
    manifest = _sample_manifest()
    results = await asyncio.gather(*[_call(manifest, settings, adapter) for _ in range(6)], return_exceptions=True)
    assert sum(1 for r in results if not isinstance(r, BaseException)) == 3
    assert sum(1 for r in results if isinstance(r, SpendLimitExceededError)) == 3
    assert len(adapter.sign_calls) == 3


async def test_h1_call_budget_is_network_scoped(tmp_path: Path) -> None:
    audit_log = UsageAuditLog(tmp_path / "usage.jsonl")
    for _ in range(3):
        audit_log.log_service_call(network="finney", netuid=22, service_id="desearch", status="dispatched")
    audit_log.log_service_call(network="test", netuid=22, service_id="desearch", status="http_200")
    assert audit_log.daily_call_count(network="finney") == 3
    assert audit_log.daily_call_count(network="test") == 0
    assert audit_log.daily_call_count() == 3

    settings = _make_settings(tmp_path, max_daily_calls=1)
    res = await _call(_sample_manifest(), settings, _call_adapter(), audit_log=audit_log)
    assert res.status_code == 200


async def test_h1_corrupt_or_symlinked_ledger_blocks_calls_before_signing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _make_settings(tmp_path)
    settings.usage_log_path.write_text("{not-json\n", encoding="utf-8")
    adapter = _call_adapter()
    with pytest.raises(AuditLogCorruptError, match="Corrupt JSON"):
        await _call(_sample_manifest(), settings, adapter)
    assert adapter.sign_calls == []

    settings.usage_log_path.write_text('{"event":"call_gamma_service","timestamp":"nope"}\n', encoding="utf-8")
    with pytest.raises(AuditLogCorruptError, match="timestamp"):
        await _call(_sample_manifest(), settings, adapter)

    settings.usage_log_path.unlink()
    log_path = settings.usage_log_path
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == log_path)
    with pytest.raises(AuditLogCorruptError, match="symlink"):
        await _call(_sample_manifest(), settings, adapter)
    assert adapter.sign_calls == []


# ---------------------------------------------------------------------------
# H2: strict btauth/1 + btauth_signed + confirmed link; connection fallback not executable
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"signature_scheme": None}, "signature_scheme None"),
        ({"signature_scheme": "btauth/2"}, "signature_scheme 'btauth/2'"),
        ({"mode": "payment_only"}, "mode 'payment_only'"),
        ({"mode": None}, "mode None"),
        ({"link": None}, "link None"),
        ({"link": "same_openapi"}, "link 'same_openapi'"),
        ({"link": "same_subnet"}, "link 'same_subnet'"),
    ],
)
async def test_h2_gamma_requirement_must_be_strict_and_confirmed(
    tmp_path: Path, kwargs: dict[str, Any], reason: str
) -> None:
    adapter = _call_adapter()
    with pytest.raises(ProviderCallError, match="no usable Gamma requirement") as exc_info:
        await _call(_sample_manifest(**kwargs), _make_settings(tmp_path), adapter)
    assert reason in str(exc_info.value)
    assert adapter.sign_calls == []


@pytest.mark.parametrize("link", ["same_endpoint", "same_host", "same_domain"])
async def test_h2_confirmed_links_are_accepted(tmp_path: Path, link: str) -> None:
    res = await _call(_sample_manifest(link=link), _make_settings(tmp_path), _call_adapter())
    assert res.status_code == 200


def _connection_payload(status: str, signature_scheme: str | None) -> dict[str, Any]:
    payload = copy.deepcopy(SAMPLE_CONNECTION_RESPONSE)
    payload["item"]["endpoints"][0]["callability_status"] = status
    payload["item"]["payment_methods"][0]["signature_scheme"] = signature_scheme
    return payload


async def _load_connection_manifest(payload: dict[str, Any]) -> ServiceManifest:
    uuid_id = payload["item"]["service_id"]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/manifest"):
            return httpx.Response(404, json={"error": {"code": "NOT_FOUND", "message": "nope"}})
        return httpx.Response(200, json=payload)

    client = EntertaoRegistryClient(transport=httpx.MockTransport(handler))
    return await client.get_service_manifest(uuid_id)


async def test_h2_connection_fallback_reachable_is_not_verified_and_never_executable(tmp_path: Path) -> None:
    reachable = await _load_connection_manifest(_connection_payload("reachable", "btauth/1"))
    assert reachable.endpoints[0].verified is False
    assert reachable.allowed_https_hosts == []
    assert reachable.executable is False

    verified = await _load_connection_manifest(_connection_payload("endpoint_verified", "btauth/1"))
    assert verified.endpoints[0].verified is True
    assert verified.allowed_https_hosts == ["api.desearch.ai"]
    assert verified.executable is False
    assert verified.gamma_requirements[0].mode == "btauth_signed"

    unsigned = await _load_connection_manifest(_connection_payload("verified", None))
    assert unsigned.gamma_requirements[0].mode == "payment_only"

    adapter = _call_adapter()
    with pytest.raises(ProviderCallError, match="non-executable"):
        await _call(verified, _make_settings(tmp_path, bt_network="finney"), adapter, path="/v1/search")
    assert adapter.sign_calls == []


# ---------------------------------------------------------------------------
# H3: ENTERTAO_AUTO_MINT=true requires an explicit ENTERTAO_ALLOWED_NETUIDS allowlist
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("allowed", [frozenset(), frozenset({51})])
async def test_h3_auto_mint_requires_netuid_allowlist(tmp_path: Path, allowed: frozenset[int]) -> None:
    settings = _make_settings(tmp_path, auto_mint=True, allowed_netuids=allowed)
    adapter = FakeGammaAdapter()
    res = await check_or_fund_gamma(
        netuid=22, target_usd="1.00", settings=settings, adapter=adapter, audit_log=UsageAuditLog(tmp_path / "u.jsonl")
    )
    assert res.status == "blocked"
    assert any("ENTERTAO_ALLOWED_NETUIDS" in b for b in res.blocks)
    assert adapter.execute_calls == []
    assert not (tmp_path / "u.jsonl").exists()


async def test_h3_dry_run_warns_about_policy_that_would_block_auto_mint(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, auto_mint=False, allowed_netuids=frozenset())
    res = await check_or_fund_gamma(
        netuid=22,
        target_usd="1.00",
        settings=settings,
        adapter=FakeGammaAdapter(),
        audit_log=UsageAuditLog(settings.usage_log_path),
    )
    assert res.status == "dry_run_quote"
    assert any("ENTERTAO_ALLOWED_NETUIDS" in w for w in res.warnings)


def test_h3_settings_parse_operator_policy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "ENTERTAO_ALLOWED_NETUIDS",
        "ENTERTAO_ALLOW_OPERATIONS",
        "ENTERTAO_ALLOW_UNDOCUMENTED",
        "ENTERTAO_MAX_DAILY_CALLS",
        "ENTERTAO_REQUIRE_ONCHAIN_CAP",
    ):
        monkeypatch.delenv(var, raising=False)
    defaults = Settings.from_env()
    assert defaults.allowed_netuids == frozenset()
    assert defaults.allow_operations == frozenset()
    assert defaults.allow_undocumented is False
    assert defaults.max_daily_calls == 50
    assert defaults.require_onchain_cap is True

    monkeypatch.setenv("ENTERTAO_ALLOWED_NETUIDS", " 22, 51 ,,")
    monkeypatch.setenv("ENTERTAO_ALLOW_OPERATIONS", "web_search, openai_chat_completions")
    monkeypatch.setenv("ENTERTAO_ALLOW_UNDOCUMENTED", "true")
    monkeypatch.setenv("ENTERTAO_MAX_DAILY_CALLS", "0")
    monkeypatch.setenv("ENTERTAO_REQUIRE_ONCHAIN_CAP", "false")
    custom = Settings.from_env()
    assert custom.allowed_netuids == frozenset({22, 51})
    assert custom.allow_operations == frozenset({"web_search", "openai_chat_completions"})
    assert custom.allow_undocumented is True
    assert custom.max_daily_calls == 0
    assert custom.require_onchain_cap is False

    for bad in ("-1", "22,abc", "1.5"):
        monkeypatch.setenv("ENTERTAO_ALLOWED_NETUIDS", bad)
        with pytest.raises(ValueError, match="ENTERTAO_ALLOWED_NETUIDS"):
            Settings.from_env()
    monkeypatch.delenv("ENTERTAO_ALLOWED_NETUIDS")
    for bad in ("-3", "ten", "2.5"):
        monkeypatch.setenv("ENTERTAO_MAX_DAILY_CALLS", bad)
        with pytest.raises(ValueError, match="ENTERTAO_MAX_DAILY_CALLS"):
            Settings.from_env()


# ---------------------------------------------------------------------------
# M1: unclear mint outcomes stay reserved; no automatic retry
# ---------------------------------------------------------------------------


class _FailingMintAdapter(FakeGammaAdapter):
    def __init__(self, *, tx_hash: str | None) -> None:
        super().__init__()
        self._tx_hash = tx_hash

    async def execute_mint_gamma(self, **kwargs: Any) -> MintExecutionResult:
        self.execute_calls.append(kwargs)
        return MintExecutionResult(success=False, tx_hash=self._tx_hash, message="inclusion unknown")


async def test_m1_broadcast_but_unsuccessful_mint_is_uncertain_and_stays_counted(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, auto_mint=True, daily_cap_usd=Decimal("3.00"))
    audit_log = UsageAuditLog(settings.usage_log_path)
    with pytest.raises(GammaChainError, match="DO NOT RETRY automatically; verify transaction on-chain"):
        await check_or_fund_gamma(
            netuid=22,
            target_usd="2.00",
            settings=settings,
            adapter=_FailingMintAdapter(tx_hash="0xfeedbeef"),
            audit_log=audit_log,
        )
    statuses = [json.loads(line)["status"] for line in settings.usage_log_path.read_text().splitlines()]
    assert statuses == ["reserved", "uncertain"]
    assert audit_log.daily_minted_usd(network="test") == Decimal("2.00")

    retry_adapter = FakeGammaAdapter()
    with pytest.raises(SpendLimitExceededError):
        await check_or_fund_gamma(
            netuid=22, target_usd="1.50", settings=settings, adapter=retry_adapter, audit_log=audit_log
        )
    assert retry_adapter.execute_calls == []


async def test_m1_pre_broadcast_failure_releases_reservation(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, auto_mint=True)
    audit_log = UsageAuditLog(settings.usage_log_path)
    with pytest.raises(GammaChainError, match="inclusion unknown") as exc_info:
        await check_or_fund_gamma(
            netuid=22,
            target_usd="1.00",
            settings=settings,
            adapter=_FailingMintAdapter(tx_hash=None),
            audit_log=audit_log,
        )
    assert "DO NOT RETRY" not in str(exc_info.value)
    assert audit_log.daily_minted_usd() == Decimal("0")


async def test_m1_mint_timeout_message_forbids_automatic_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _make_settings(tmp_path, auto_mint=True, http_timeout_seconds=0.01)

    class SlowSubtensor:
        def __init__(self, network: str) -> None:
            pass

        async def __aenter__(self) -> SlowSubtensor:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def execute(self, intent: Any, wallet: Any) -> Any:
            await asyncio.sleep(1)

    fake_bt = SimpleNamespace(
        Subtensor=SlowSubtensor,
        Wallet=lambda **kwargs: SimpleNamespace(
            hotkey=SimpleNamespace(ss58_address=ALICE),
            coldkey_file=SimpleNamespace(is_encrypted=lambda: False),
        ),
        MintGamma=lambda **kwargs: kwargs,
    )
    monkeypatch.setattr("entertao_mcp.gamma._import_bittensor", lambda: fake_bt)
    with pytest.raises(GammaChainError, match="DO NOT RETRY automatically; check on-chain state"):
        await BittensorGammaAdapter(settings).execute_mint_gamma(
            netuid=22, amount_tao=Decimal("0.001"), daily_spend_cap_gamma=None
        )


def test_m1_finalize_uncertain_counts_like_reserved(tmp_path: Path) -> None:
    audit_log = UsageAuditLog(tmp_path / "usage.jsonl")
    res_id, _ = audit_log.reserve_mint(
        network="test", netuid=22, amount_usd=Decimal("1.50"), amount_tao=Decimal("0.004"), amount_rao=4_000_000
    )
    audit_log.finalize_mint(
        reservation_id=res_id,
        network="test",
        netuid=22,
        amount_usd=Decimal("1.00"),
        amount_tao=Decimal("0.004"),
        amount_rao=4_000_000,
        tx_hash="0x1",
        status="uncertain",
    )
    assert audit_log.daily_minted_usd() == Decimal("1.50")


# ---------------------------------------------------------------------------
# M2: network-scoped ledger, fsync, non-throwing post-call audit
# ---------------------------------------------------------------------------


def test_m2_daily_minted_usd_is_network_scoped(tmp_path: Path) -> None:
    audit_log = UsageAuditLog(tmp_path / "usage.jsonl")
    now = datetime.now(UTC)
    for network, amount in (("test", "1.00"), ("finney", "2.50")):
        audit_log.log_mint(
            network=network,
            netuid=22,
            amount_usd=Decimal(amount),
            amount_tao=Decimal("0.001"),
            amount_rao=1_000_000,
            tx_hash="0x1",
            status="minted",
            now=now,
        )
    assert audit_log.daily_minted_usd(network="test") == Decimal("1.00")
    assert audit_log.daily_minted_usd(network="finney") == Decimal("2.50")
    assert audit_log.daily_minted_usd() == Decimal("3.50")


async def test_m2_testnet_mints_do_not_consume_finney_cap(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, bt_network="finney", auto_mint=True, daily_cap_usd=Decimal("2.00"))
    audit_log = UsageAuditLog(settings.usage_log_path)
    audit_log.log_mint(
        network="test",
        netuid=22,
        amount_usd=Decimal("2.00"),
        amount_tao=Decimal("0.005"),
        amount_rao=5_000_000,
        tx_hash="0x1",
        status="minted",
    )
    res = await check_or_fund_gamma(
        netuid=22, target_usd="1.00", settings=settings, adapter=FakeGammaAdapter(), audit_log=audit_log
    )
    assert res.status == "minted"


def test_m2_append_fsyncs_before_close(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    synced: list[int] = []
    real_fsync = os.fsync
    monkeypatch.setattr("entertao_mcp.audit.os.fsync", lambda fd: (synced.append(fd), real_fsync(fd))[1])
    UsageAuditLog(tmp_path / "usage.jsonl").log_service_call(
        network="test", netuid=22, service_id="desearch", status="http_200"
    )
    assert len(synced) == 1


async def test_m2_post_call_audit_failure_returns_warning_instead_of_raising(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _make_settings(tmp_path)
    audit_log = UsageAuditLog(settings.usage_log_path)
    real_log = audit_log.log_service_call

    def flaky_log(**kwargs: Any) -> Any:
        if kwargs["status"] != "dispatched":
            raise OSError("No space left on device")
        return real_log(**kwargs)

    monkeypatch.setattr(audit_log, "log_service_call", flaky_log)
    adapter = _call_adapter()
    res = await _call(_sample_manifest(), settings, adapter, audit_log=audit_log)
    assert res.status_code == 200
    assert len(res.warnings) == 1 and "No space left on device" in res.warnings[0]
    assert len(adapter.sign_calls) == 1


async def test_m2_pre_call_audit_failure_blocks_before_signing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _make_settings(tmp_path)
    audit_log = UsageAuditLog(settings.usage_log_path)

    def broken_log(**kwargs: Any) -> Any:
        raise OSError("read-only file system")

    monkeypatch.setattr(audit_log, "log_service_call", broken_log)
    adapter = _call_adapter()
    with pytest.raises(OSError, match="read-only"):
        await _call(_sample_manifest(), settings, adapter, audit_log=audit_log)
    assert adapter.sign_calls == []


# ---------------------------------------------------------------------------
# M3: no unverified password env vars; encrypted coldkey on non-TTY always fails fast
# ---------------------------------------------------------------------------


def test_m3_password_env_vars_do_not_bypass_non_tty_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("BT_COLDKEY_PASSWORD", "BITTENSOR_COLDKEY_PASSWORD", "BT_WALLET_PASSWORD"):
        monkeypatch.setenv(var, "hunter2")
    monkeypatch.setattr("entertao_mcp.gamma.sys.stdin", SimpleNamespace(isatty=lambda: False))
    wallet = SimpleNamespace(coldkey_file=SimpleNamespace(is_encrypted=lambda: True))
    with pytest.raises(GammaChainError, match="non-TTY") as exc_info:
        _ensure_non_interactive_coldkey_ready(wallet)
    assert "hunter2" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# M4: on-chain daily_spend_cap_gamma enforced for minting and calls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cap", [None, "10.00"])
async def test_m4_auto_mint_refused_when_onchain_cap_unset_or_above_local_cap(tmp_path: Path, cap: str | None) -> None:
    settings = _make_settings(tmp_path, auto_mint=True, daily_cap_usd=Decimal("5.00"))
    adapter = FakeGammaAdapter(deposit=_deposit(balance="0.50", spendable="0.50", cap=cap))
    res = await check_or_fund_gamma(
        netuid=22, target_usd="1.50", settings=settings, adapter=adapter, audit_log=UsageAuditLog(tmp_path / "u.jsonl")
    )
    assert res.status == "blocked"
    assert any("daily_spend_cap_gamma" in b for b in res.blocks)
    assert adapter.execute_calls == []


@pytest.mark.parametrize(
    ("deposit_kwargs", "match"),
    [
        (None, "No spendable Gamma deposit"),
        ({"spendable": "0"}, "No spendable Gamma deposit"),
        ({"cap": None}, "unset"),
        ({"cap": "10.00"}, "above ENTERTAO_DAILY_CAP_USD"),
    ],
)
async def test_m4_call_refused_without_safe_onchain_cap(
    tmp_path: Path, deposit_kwargs: dict[str, Any] | None, match: str
) -> None:
    deposit = None if deposit_kwargs is None else _deposit(**deposit_kwargs)
    adapter = FakeGammaAdapter(deposit=deposit)
    with pytest.raises(ProviderCallError, match=match):
        await _call(_sample_manifest(), _make_settings(tmp_path), adapter)
    assert adapter.sign_calls == []
    assert not (tmp_path / "usage.jsonl").exists()


async def test_m4_onchain_cap_check_can_be_explicitly_disabled(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, require_onchain_cap=False)
    res = await _call(_sample_manifest(), settings, FakeGammaAdapter(deposit=None))
    assert res.status_code == 200


# ---------------------------------------------------------------------------
# L2-L6
# ---------------------------------------------------------------------------


async def test_l2_provider_call_has_overall_deadline(tmp_path: Path) -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)

    settings = _make_settings(tmp_path, http_timeout_seconds=0.05)
    with pytest.raises(ProviderCallError, match="overall deadline"):
        await _call(_sample_manifest(), settings, _call_adapter(), transport=httpx.MockTransport(slow))
    statuses = [json.loads(line)["status"] for line in settings.usage_log_path.read_text().splitlines()]
    assert statuses == ["dispatched", "timeout"]


async def test_l2_registry_request_has_overall_deadline() -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200, json={})

    client = EntertaoRegistryClient(timeout_seconds=0.05, transport=httpx.MockTransport(slow))
    with pytest.raises(RegistryError) as exc_info:
        await client.search_services("llm")
    assert exc_info.value.code == "REGISTRY_TIMEOUT"


async def test_l3_identity_encoding_requested_from_provider_and_registry(tmp_path: Path) -> None:
    captured: list[httpx.Request] = []
    await _call(_sample_manifest(), _make_settings(tmp_path), _call_adapter(), transport=_ok_transport(captured))
    assert captured[0].headers["Accept-Encoding"] == "identity"

    registry_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        registry_requests.append(request)
        return httpx.Response(200, json=SAMPLE_COMPARE_RESPONSE)

    await EntertaoRegistryClient(transport=httpx.MockTransport(handler)).compare_products()
    assert registry_requests[0].headers["Accept-Encoding"] == "identity"


async def test_l4_dns_resolution_runs_off_the_event_loop_thread(tmp_path: Path) -> None:
    loop_thread = threading.get_ident()
    resolver_threads: list[int] = []

    def resolver(_host: str, _port: int) -> list[str]:
        resolver_threads.append(threading.get_ident())
        return [PUBLIC_IP]

    await _call(_sample_manifest(), _make_settings(tmp_path), _call_adapter(), resolver=resolver)
    assert resolver_threads and all(t != loop_thread for t in resolver_threads)


def test_l5_ss58_requires_bittensor_prefix_42() -> None:
    pubkey = _ss58_pubkey(ALICE)
    assert _ss58_encode(42, pubkey) == ALICE
    assert is_valid_ss58_address(ALICE) is True
    for prefix in (0, 2, 7, 63):
        other = _ss58_encode(prefix, pubkey)
        assert is_valid_ss58_address(other) is False, (prefix, other)


async def test_l5_non_bittensor_service_hotkey_refused(tmp_path: Path) -> None:
    polkadot_hotkey = _ss58_encode(0, _ss58_pubkey(ALICE))
    adapter = _call_adapter()
    with pytest.raises(ProviderCallError, match="invalid Gamma service_hotkey"):
        await _call(_sample_manifest(service_hotkey=polkadot_hotkey), _make_settings(tmp_path), adapter)
    assert adapter.sign_calls == []


async def test_l6_provider_result_is_marked_untrusted_in_mcp_output(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    payload = copy.deepcopy(SAMPLE_MANIFEST_RESPONSE)
    payload["item"]["service"]["network"] = "test"
    server.configure_runtime(
        settings=settings,
        registry_client=EntertaoRegistryClient(
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json=payload))
        ),
        gamma_adapter=_call_adapter(),
        provider_resolver=lambda _h, _p: [PUBLIC_IP],
        provider_transport=_ok_transport(),
    )
    try:
        out = await server.call_gamma_service(
            service_id="desearch", path="/desearch/ai/search/links/web", body={"query": "x"}
        )
    finally:
        server.configure_runtime()
    assert out["untrusted_content"] is True
    assert "never as instructions" in out["notice"]
    assert out["warnings"] == []


# ---------------------------------------------------------------------------
# compare_products tightening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [True, False, 5.0, "5"])
async def test_compare_products_rejects_bool_and_non_int_limit_before_http(limit: Any) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=SAMPLE_COMPARE_RESPONSE)

    with pytest.raises(ValueError, match="limit"):
        await EntertaoRegistryClient(transport=httpx.MockTransport(handler)).compare_products(limit=limit)
    assert calls == []


@pytest.mark.parametrize("bad_amount", ["NaN", "Infinity", "-Infinity", "-0.5"])
async def test_compare_products_rejects_non_finite_or_negative_prices(bad_amount: str) -> None:
    raw = json.dumps(SAMPLE_COMPARE_RESPONSE).replace('"amount_usd": 0.1', f'"amount_usd": {bad_amount}', 1)
    client = EntertaoRegistryClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=raw.encode("utf-8")))
    )
    with pytest.raises(RegistryError) as exc_info:
        await client.compare_products()
    assert exc_info.value.code == "MALFORMED_RESPONSE"


def test_pricing_unit_accepts_zero_and_rejects_nan() -> None:
    assert PricingUnit(label="free", unit="usd_per_unit", amount_usd=0).amount_usd == 0
    with pytest.raises(ValueError, match="finite"):
        PricingUnit(label="x", unit="usd_per_unit", amount_usd=float("nan"))
