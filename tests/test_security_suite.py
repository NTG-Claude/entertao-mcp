"""Security & Regression Test Suite for entertao-mcp.

Covers:
  - Spend-cap enforcement (C-1, C-2, H-6, M-4)
  - Exact Decimal / Fraction / RAO / Gamma-unit math (M-3, L-1)
  - SSRF, DNS rebinding IP-pinning, network isolation, manifest & path hardening (H-1, H-2, H-7, M-1, M-2)
  - Secret redaction & centralized MCP/SDK error sanitization (H-3, H-4, M-6)
  - Bittensor SDK fail-closed execution, timeouts, oracle checks, & stdio safety (H-5, M-5, M-7)
"""

from __future__ import annotations

import asyncio
import copy
import decimal
import json
import os
import stat
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpcore
import httpx
import pytest

from entertao_mcp import server
from entertao_mcp.audit import AuditLogCorruptError, SpendLimitExceededError, UsageAuditLog
from entertao_mcp.config import Settings
from entertao_mcp.gamma import (
    BittensorGammaAdapter,
    BittensorUnavailableError,
    GammaChainError,
    GammaDeposit,
    MintExecutionResult,
    MintQuote,
    TaoUsdPrice,
    _ensure_non_interactive_coldkey_ready,
    _silence_bittensor_stdout_logging,
)
from entertao_mcp.models import GammaRequirement, ManifestEndpoint, ManifestOperation, ServiceManifest
from entertao_mcp.money import (
    RAO_PER_TAO,
    gamma_units_to_usd,
    parse_decimal_amount,
    parse_sdk_decimal,
    parse_usd,
    rao_to_tao,
    tao_to_rao,
    usd_to_gamma_units,
    usd_to_tao_ceil_rao,
)
from entertao_mcp.provider import ProviderCallError, call_gamma_service, check_or_fund_gamma
from entertao_mcp.registry import EntertaoRegistryClient, _extract_https_hosts
from entertao_mcp.security import (
    PinnedDNSNetworkBackend,
    SSRFBlockedError,
    create_pinned_transport,
    is_forbidden_ip,
    is_valid_ss58_address,
    redact_headers,
    redact_text,
    resolve_provider_target,
    validate_provider_url,
)
from tests.test_registry import SAMPLE_MANIFEST_RESPONSE


class FakeGammaAdapter:
    """In-memory GammaChainAdapter for deterministic security testing."""

    def __init__(
        self,
        *,
        hotkey_ss58: str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        deposit: GammaDeposit | None = None,
        tao_usd: Decimal = Decimal("400.00"),
        plan_blocks: list[str] | None = None,
        exec_success: bool = True,
        exec_message: str | None = None,
        quote_multiplier: Decimal = Decimal("1.0"),
        slippage_ratio: Decimal = Decimal("0.95"),
        exec_gamma_override: Decimal | None = None,
        exec_tao_override: Decimal | None = None,
        exec_delay_seconds: float = 0.0,
        exec_exception: Exception | None = None,
    ) -> None:
        self.hotkey_ss58 = hotkey_ss58
        self.deposit = deposit
        self.tao_usd = tao_usd
        self.plan_blocks = plan_blocks or []
        self.exec_success = exec_success
        self.exec_message = exec_message
        self.quote_multiplier = quote_multiplier
        self.slippage_ratio = slippage_ratio
        self.exec_gamma_override = exec_gamma_override
        self.exec_tao_override = exec_tao_override
        self.exec_delay_seconds = exec_delay_seconds
        self.exec_exception = exec_exception
        self.plan_calls: list[dict[str, Any]] = []
        self.execute_calls: list[dict[str, Any]] = []
        self.sign_calls: list[dict[str, Any]] = []

    def get_hotkey_ss58(self) -> str:
        return self.hotkey_ss58

    async def get_deposit(self, netuid: int) -> GammaDeposit | None:
        return self.deposit

    async def get_tao_usd_price(self) -> TaoUsdPrice:
        return TaoUsdPrice(
            accepted_usd=self.tao_usd,
            feed_usd=self.tao_usd,
            fed_at=1_000_000,
            blocks_since_last_feed=5,
        )

    async def plan_mint_gamma(
        self,
        *,
        netuid: int,
        amount_tao: Decimal,
        daily_spend_cap_gamma: Decimal | None,
    ) -> MintQuote:
        self.plan_calls.append(
            {
                "netuid": netuid,
                "amount_tao": amount_tao,
                "daily_spend_cap_gamma": daily_spend_cap_gamma,
            }
        )
        quoted = (amount_tao * self.tao_usd * self.quote_multiplier).quantize(Decimal("0.000000001"))
        return MintQuote(
            quoted_gamma=quoted,
            minimum_gamma=(quoted * self.slippage_ratio).quantize(Decimal("0.000000001")),
            alpha_burned=amount_tao,
            tao_value=amount_tao,
            deposit_balance_gamma=None if self.deposit is None else self.deposit.balance_gamma,
            daily_spend_cap_gamma=daily_spend_cap_gamma,
            blocks=list(self.plan_blocks),
            warnings=[],
        )

    async def execute_mint_gamma(
        self,
        *,
        netuid: int,
        amount_tao: Decimal,
        daily_spend_cap_gamma: Decimal | None,
    ) -> MintExecutionResult:
        self.execute_calls.append(
            {
                "netuid": netuid,
                "amount_tao": amount_tao,
                "daily_spend_cap_gamma": daily_spend_cap_gamma,
            }
        )
        if self.exec_delay_seconds > 0:
            await asyncio.sleep(self.exec_delay_seconds)
        if self.exec_exception is not None:
            raise self.exec_exception
        quoted = (amount_tao * self.tao_usd * self.quote_multiplier).quantize(Decimal("0.000000001"))
        gamma_out = self.exec_gamma_override if self.exec_gamma_override is not None else quoted
        tao_out = self.exec_tao_override if self.exec_tao_override is not None else amount_tao
        return MintExecutionResult(
            success=self.exec_success,
            tx_hash="0xabc1234567890def" if self.exec_success else None,
            gamma_minted=gamma_out if self.exec_success else None,
            tao_value=tao_out if self.exec_success else None,
            daily_spend_cap_gamma=daily_spend_cap_gamma,
            message=self.exec_message,
        )

    def sign_http_request(
        self,
        *,
        method: str,
        path: str,
        body: bytes,
        receiver_ss58: str,
    ) -> dict[str, str]:
        self.sign_calls.append({"method": method, "path": path, "body": body, "receiver_ss58": receiver_ss58})
        return {
            "X-Bittensor-Version": "1",
            "X-Bittensor-Hotkey": self.hotkey_ss58,
            "X-Bittensor-Receiver": receiver_ss58,
            "X-Bittensor-Nonce": "1730000000000000000",
            "X-Bittensor-Signature": "0x" + ("de" * 64),
        }


def _make_settings(
    tmp_path: Path,
    *,
    bt_network: str = "test",
    max_mint_usd: Decimal = Decimal("2.00"),
    daily_cap_usd: Decimal = Decimal("5.00"),
    auto_mint: bool = False,
    allowed_netuids: frozenset[int] = frozenset({22}),
    **overrides: Any,
) -> Settings:
    return Settings(
        bt_network=bt_network,  # type: ignore[arg-type]
        max_mint_usd=max_mint_usd,
        daily_cap_usd=daily_cap_usd,
        auto_mint=auto_mint,
        allowed_netuids=allowed_netuids,
        usage_log_path=tmp_path / "usage.jsonl",
        **overrides,
    )


ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"


def _deposit(
    *,
    balance: str = "5.00",
    spendable: str = "5.00",
    cap: str | None = "5.00",
) -> GammaDeposit:
    return GammaDeposit(
        netuid=22,
        hotkey=ALICE,
        coldkey=BOB,
        balance_gamma=Decimal(balance),
        daily_spend_cap_gamma=None if cap is None else Decimal(cap),
        spendable_gamma=Decimal(spendable),
    )


def _call_adapter(**kwargs: Any) -> FakeGammaAdapter:
    """Adapter whose on-chain deposit is funded and capped within local limits (passes M4)."""
    kwargs.setdefault("deposit", _deposit())
    return FakeGammaAdapter(**kwargs)


def _op(
    path: str,
    *,
    method: str = "POST",
    operation_id: str | None = "op",
    safety: str | None = "compute",
    completeness: str | None = "complete",
    auto_executable: bool = True,
) -> ManifestOperation:
    return ManifestOperation(
        method=method,
        path=path,
        operation_id=operation_id,
        safety=safety,
        completeness=completeness,
        auto_executable=auto_executable,
    )


DEFAULT_OPERATIONS = [
    _op("/desearch/ai/search", operation_id="ai_search"),
    _op("/v1/search", operation_id="v1_search"),
]


def _sample_manifest(
    *,
    endpoint_url: str = "https://api.desearch.ai",
    endpoint_kind: str = "api",
    endpoint_verified: bool = True,
    allowed_hosts: list[str] | None = None,
    service_hotkey: str | None = "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP",
    signature_scheme: str | None = "btauth/1",
    mode: str | None = "btauth_signed",
    link: str | None = "same_endpoint",
    network: str = "test",
    executable: bool = True,
    operations: list[ManifestOperation] | None = None,
) -> ServiceManifest:
    return ServiceManifest(
        service_id="desearch",
        name="Desearch",
        network=network,
        netuid=22,
        executable=executable,
        endpoints=[
            ManifestEndpoint(
                url=endpoint_url,
                kind=endpoint_kind,
                source="openapi",
                verified=endpoint_verified,
            )
        ],
        allowed_https_hosts=allowed_hosts if allowed_hosts is not None else ["api.desearch.ai"],
        operations=DEFAULT_OPERATIONS if operations is None else operations,
        gamma_requirements=(
            [
                GammaRequirement(
                    netuid=22,
                    network=network,
                    service_hotkey=service_hotkey,
                    signature_scheme=signature_scheme,
                    mode=mode,
                    link=link,
                )
            ]
            if service_hotkey is not None
            else []
        ),
    )


# ---------------------------------------------------------------------------
# (C-1) ENTERTAO_AUTO_MINT=false is strictly dry-run / quote-only
# ---------------------------------------------------------------------------


async def test_c1_auto_mint_false_is_strictly_dry_run_and_has_no_confirm_bypass(tmp_path: Path) -> None:
    tools = await server.mcp.list_tools()
    mint_tool = next(t for t in tools if t.name == "check_or_fund_gamma")
    schema_props = mint_tool.inputSchema.get("properties", {})
    assert "confirm" not in schema_props

    settings = _make_settings(tmp_path, auto_mint=False)
    adapter = FakeGammaAdapter(tao_usd=Decimal("400.00"))
    audit_log = UsageAuditLog(settings.usage_log_path)

    result = await check_or_fund_gamma(
        netuid=22,
        target_usd="1.00",
        settings=settings,
        adapter=adapter,
        audit_log=audit_log,
    )

    assert result.status == "dry_run_quote"
    assert result.network == "test"
    assert result.estimated_tao == "0.0025"
    assert result.estimated_rao == 2_500_000
    assert result.tx_hash is None
    assert result.instructions is not None and "ENTERTAO_AUTO_MINT=true" in result.instructions
    assert len(adapter.plan_calls) == 1
    assert adapter.execute_calls == []
    assert not settings.usage_log_path.exists()


async def test_c1_auto_mint_true_executes_within_caps(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, auto_mint=True)
    adapter = FakeGammaAdapter(tao_usd=Decimal("400.00"))
    audit_log = UsageAuditLog(settings.usage_log_path)

    result = await check_or_fund_gamma(
        netuid=22,
        target_usd="1.00",
        settings=settings,
        adapter=adapter,
        audit_log=audit_log,
    )

    assert result.status == "minted"
    assert result.tx_hash == "0xabc1234567890def"
    assert len(adapter.execute_calls) == 1
    assert settings.usage_log_path.exists()


# ---------------------------------------------------------------------------
# (C-2) Spend-cap locking, write-ahead reservation, & fail-closed audit log
# ---------------------------------------------------------------------------


async def test_spend_cap_blocks_single_mint_above_max_mint_usd(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_mint_usd=Decimal("2.00"), daily_cap_usd=Decimal("5.00"), auto_mint=True)
    adapter = FakeGammaAdapter()
    audit_log = UsageAuditLog(settings.usage_log_path)

    with pytest.raises(SpendLimitExceededError, match="ENTERTAO_MAX_MINT_USD"):
        await check_or_fund_gamma(
            netuid=22,
            target_usd="2.01",
            settings=settings,
            adapter=adapter,
            audit_log=audit_log,
        )

    assert adapter.plan_calls == []
    assert adapter.execute_calls == []


async def test_spend_cap_enforces_cumulative_daily_cap_across_mints(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_mint_usd=Decimal("2.00"), daily_cap_usd=Decimal("3.00"), auto_mint=True)
    adapter = FakeGammaAdapter()
    audit_log = UsageAuditLog(settings.usage_log_path)

    res1 = await check_or_fund_gamma(
        netuid=22, target_usd="2.00", settings=settings, adapter=adapter, audit_log=audit_log
    )
    assert res1.status == "minted"
    assert adapter.execute_calls[0]["daily_spend_cap_gamma"] == Decimal("3.00")

    with pytest.raises(SpendLimitExceededError, match="ENTERTAO_DAILY_CAP_USD"):
        await check_or_fund_gamma(netuid=22, target_usd="1.50", settings=settings, adapter=adapter, audit_log=audit_log)
    assert len(adapter.execute_calls) == 1

    res3 = await check_or_fund_gamma(
        netuid=22, target_usd="1.00", settings=settings, adapter=adapter, audit_log=audit_log
    )
    assert res3.status == "minted"
    assert audit_log.daily_minted_usd() == Decimal("3.00")


async def test_c2_concurrent_mints_cannot_bypass_daily_cap(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_mint_usd=Decimal("2.00"), daily_cap_usd=Decimal("3.00"), auto_mint=True)
    adapter = FakeGammaAdapter(exec_delay_seconds=0.03)
    audit_log = UsageAuditLog(settings.usage_log_path)

    results = await asyncio.gather(
        *[
            check_or_fund_gamma(
                netuid=22,
                target_usd="2.00",
                settings=settings,
                adapter=adapter,
                audit_log=audit_log,
            )
            for _ in range(4)
        ],
        return_exceptions=True,
    )

    succeeded = [r for r in results if not isinstance(r, BaseException)]
    rejected = [r for r in results if isinstance(r, SpendLimitExceededError)]
    assert len(succeeded) == 1
    assert len(rejected) == 3
    assert len(adapter.execute_calls) == 1
    assert audit_log.daily_minted_usd() == Decimal("2.00")


async def test_c2_write_ahead_reservation_counts_against_cap_on_midflight_crash(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, max_mint_usd=Decimal("2.00"), daily_cap_usd=Decimal("3.00"), auto_mint=True)
    crashing_adapter = FakeGammaAdapter(exec_exception=GammaChainError("RPC disconnected after broadcast"))
    audit_log = UsageAuditLog(settings.usage_log_path)

    with pytest.raises(GammaChainError, match="RPC disconnected"):
        await check_or_fund_gamma(
            netuid=22,
            target_usd="2.00",
            settings=settings,
            adapter=crashing_adapter,
            audit_log=audit_log,
        )

    # Reservation persists and counts against daily cap so retries cannot overspend
    assert audit_log.daily_minted_usd() == Decimal("2.00")

    healthy_adapter = FakeGammaAdapter()
    with pytest.raises(SpendLimitExceededError, match="ENTERTAO_DAILY_CAP_USD"):
        await check_or_fund_gamma(
            netuid=22,
            target_usd="1.50",
            settings=settings,
            adapter=healthy_adapter,
            audit_log=audit_log,
        )
    assert healthy_adapter.execute_calls == []


async def test_c2_corrupt_audit_log_fails_closed(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, auto_mint=True)
    settings.usage_log_path.write_text("{corrupt-json-line\n", encoding="utf-8")
    audit_log = UsageAuditLog(settings.usage_log_path)

    with pytest.raises(AuditLogCorruptError, match="Corrupt JSON"):
        audit_log.daily_minted_usd()

    adapter = FakeGammaAdapter()
    with pytest.raises(AuditLogCorruptError):
        await check_or_fund_gamma(
            netuid=22,
            target_usd="1.00",
            settings=settings,
            adapter=adapter,
            audit_log=audit_log,
        )
    assert adapter.execute_calls == []


async def test_daily_cap_ignores_yesterday_and_failed_mints(tmp_path: Path) -> None:
    audit_log = UsageAuditLog(tmp_path / "usage.jsonl")
    now = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
    yesterday = now - timedelta(days=1)

    audit_log.log_mint(
        network="test",
        netuid=22,
        amount_usd=Decimal("5.00"),
        amount_tao=Decimal("0.0125"),
        amount_rao=12_500_000,
        tx_hash="0xold",
        status="minted",
        now=yesterday,
    )
    audit_log.log_mint(
        network="test",
        netuid=22,
        amount_usd=Decimal("2.00"),
        amount_tao=Decimal("0.005"),
        amount_rao=5_000_000,
        tx_hash=None,
        status="failed",
        now=now,
    )
    audit_log.log_mint(
        network="test",
        netuid=22,
        amount_usd=Decimal("1.25"),
        amount_tao=Decimal("0.003125"),
        amount_rao=3_125_000,
        tx_hash="0xtoday",
        status="minted",
        now=now,
    )

    assert audit_log.daily_minted_usd(now=now) == Decimal("1.25")


async def test_existing_deposit_with_different_onchain_cap_omits_cap_arg(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, daily_cap_usd=Decimal("5.00"), auto_mint=True)
    existing = GammaDeposit(
        netuid=22,
        hotkey="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        coldkey="5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        balance_gamma=Decimal("0.50"),
        daily_spend_cap_gamma=Decimal("3.00"),
        spendable_gamma=Decimal("0.50"),
    )
    adapter = FakeGammaAdapter(deposit=existing)
    audit_log = UsageAuditLog(settings.usage_log_path)

    res = await check_or_fund_gamma(
        netuid=22, target_usd="1.50", settings=settings, adapter=adapter, audit_log=audit_log
    )
    assert res.status == "minted"
    assert adapter.execute_calls[0]["daily_spend_cap_gamma"] is None
    assert any("on-chain daily_spend_cap" in w for w in res.warnings)


# ---------------------------------------------------------------------------
# (H-6 & M-4) Post-quote guardrails, slippage, actual spend logging, & spendable cap
# ---------------------------------------------------------------------------


async def test_h6_post_quote_guardrail_blocks_overshoot_and_slippage_and_logs_actual_spend(tmp_path: Path) -> None:
    # 1) Quote returns more gamma than max_mint_usd -> blocked before execute
    settings = _make_settings(tmp_path, max_mint_usd=Decimal("2.00"), daily_cap_usd=Decimal("5.00"), auto_mint=True)
    overshoot_adapter = FakeGammaAdapter(quote_multiplier=Decimal("1.50"))
    audit_log = UsageAuditLog(settings.usage_log_path)
    with pytest.raises(SpendLimitExceededError, match="ENTERTAO_MAX_MINT_USD"):
        await check_or_fund_gamma(
            netuid=22, target_usd="1.80", settings=settings, adapter=overshoot_adapter, audit_log=audit_log
        )
    assert overshoot_adapter.execute_calls == []

    # 2) Severe slippage (< 90% minimum_gamma) -> blocked before execute
    slippage_adapter = FakeGammaAdapter(slippage_ratio=Decimal("0.75"))
    res_slip = await check_or_fund_gamma(
        netuid=22, target_usd="1.00", settings=settings, adapter=slippage_adapter, audit_log=audit_log
    )
    assert res_slip.status == "blocked"
    assert any("slippage" in b.lower() for b in res_slip.blocks)
    assert slippage_adapter.execute_calls == []

    # 3) Actual minted gamma / tao_value logged in usage.jsonl
    actual_adapter = FakeGammaAdapter(
        exec_gamma_override=Decimal("1.15"),
        exec_tao_override=Decimal("0.0028"),
    )
    res_ok = await check_or_fund_gamma(
        netuid=22, target_usd="1.00", settings=settings, adapter=actual_adapter, audit_log=audit_log
    )
    assert res_ok.status == "minted"
    assert res_ok.mint_usd == "1.15"
    assert res_ok.estimated_tao == "0.0028"
    assert res_ok.estimated_rao == 2_800_000
    assert audit_log.daily_minted_usd() == Decimal("1.15")


async def test_m4_spendable_cap_enforced_for_sufficient_check_and_post_mint(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, daily_cap_usd=Decimal("5.00"), auto_mint=True)
    # Balance is 5.00, but daily cap exhausted so spendable is 0.00 -> must NOT claim sufficient
    exhausted = GammaDeposit(
        netuid=22,
        hotkey="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        coldkey="5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        balance_gamma=Decimal("5.00"),
        daily_spend_cap_gamma=Decimal("5.00"),
        spendable_gamma=Decimal("0.00"),
    )
    adapter = FakeGammaAdapter(deposit=exhausted)
    audit_log = UsageAuditLog(settings.usage_log_path)

    res = await check_or_fund_gamma(
        netuid=22, target_usd="1.00", settings=settings, adapter=adapter, audit_log=audit_log
    )
    assert res.status == "blocked"
    assert any("spendable_gamma" in b for b in res.blocks)
    assert adapter.execute_calls == []

    # Post-mint spendable_gamma must not exceed daily_spend_cap_gamma
    capped = GammaDeposit(
        netuid=22,
        hotkey="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        coldkey="5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        balance_gamma=Decimal("0.50"),
        daily_spend_cap_gamma=Decimal("1.00"),
        spendable_gamma=Decimal("0.50"),
    )
    adapter2 = FakeGammaAdapter(deposit=capped)
    res2 = await check_or_fund_gamma(
        netuid=22, target_usd="2.00", settings=settings, adapter=adapter2, audit_log=audit_log
    )
    assert res2.status == "minted"
    assert Decimal(res2.spendable_gamma) <= Decimal("1.00")


# ---------------------------------------------------------------------------
# (M-3 & L-1) Exact Decimal / Fraction / RAO math & overflow protection
# ---------------------------------------------------------------------------


def test_financial_math_rejects_floats_and_booleans() -> None:
    with pytest.raises(TypeError, match="never float"):
        parse_decimal_amount(0.1)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="never float"):
        parse_usd(1.5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tao_to_rao(0.5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        rao_to_tao(True)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        usd_to_tao_ceil_rao(Decimal("1.00"), 400.0)  # type: ignore[arg-type]


def test_rao_and_gamma_unit_exact_roundtrips() -> None:
    assert tao_to_rao(Decimal("1")) == RAO_PER_TAO
    assert tao_to_rao(Decimal("0.000000001")) == 1
    assert tao_to_rao(Decimal("0.1") + Decimal("0.2")) == 300_000_000
    assert rao_to_tao(1) == Decimal("0.000000001")
    assert rao_to_tao(123_456_789_012) == Decimal("123.456789012")

    assert usd_to_gamma_units(Decimal("2.50")) == 2_500_000_000
    assert gamma_units_to_usd(100_000_000) == Decimal("0.1")

    with pytest.raises(ValueError, match="9 decimal places"):
        parse_decimal_amount("0.0000000001")
    with pytest.raises(ValueError, match="sub-RAO"):
        tao_to_rao(Decimal("0.0000000001"))
    with pytest.raises(ValueError, match="gamma-unit"):
        usd_to_gamma_units(Decimal("0.0000000001"))


def test_m3_math_resists_overflow_dos_and_decimal_context_precision_loss() -> None:
    # Huge scientific notation inputs must be rejected cleanly (no Overflow / memory DoS)
    for huge in ("1e10000", "1e999999", "1000000001"):
        with pytest.raises(ValueError, match="maximum supported magnitude"):
            parse_decimal_amount(huge)

    # Exact rational ceiling works for large values AND under reduced decimal context precision
    with decimal.localcontext() as ctx:
        ctx.prec = 6
        tao, rao = usd_to_tao_ceil_rao(Decimal("1.00"), Decimal("300.00"))
        assert tao == Decimal("0.003333334")
        assert rao == 3_333_334

    tao_large, rao_large = usd_to_tao_ceil_rao(Decimal("1e20"), Decimal("1"))
    assert rao_large == 10**29
    assert tao_large == Decimal("100000000000000000000.000000000")

    # parse_sdk_decimal cleanly handles IEEE 754 float artifacts
    assert parse_sdk_decimal(0.1 + 0.2, label="gamma") == Decimal("0.300000000")


# ---------------------------------------------------------------------------
# (H-1, H-2, H-7, M-1, M-2) SSRF, IP pinning, network isolation, manifest & path hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_is_forbidden_ip_blocks_all_private_and_special_ranges(ip: str) -> None:
    assert is_forbidden_ip(ip) is True


def test_is_forbidden_ip_allows_public_global_ips() -> None:
    assert is_forbidden_ip("93.184.216.34") is False
    assert is_forbidden_ip("1.1.1.1") is False
    assert is_forbidden_ip("2606:2800:220:1:248:1893:25c8:1946") is False


@pytest.mark.parametrize(
    "bad_url,allowed,resolved_ips,match",
    [
        ("http://api.desearch.ai/v1", ["api.desearch.ai"], ["93.184.216.34"], "HTTPS"),
        ("https://evil.com/v1", ["api.desearch.ai"], ["93.184.216.34"], "manifest allowlist"),
        ("https://localhost/v1", ["localhost"], ["127.0.0.1"], "local/internal"),
        ("https://metadata.internal/v1", ["metadata.internal"], ["93.184.216.34"], "local/internal"),
        ("https://127.0.0.1/v1", ["127.0.0.1"], ["127.0.0.1"], "private or non-global"),
        (
            "https://169.254.169.254/latest/meta-data/",
            ["169.254.169.254"],
            ["169.254.169.254"],
            "private or non-global",
        ),
        ("https://user:pass@api.desearch.ai/v1", ["api.desearch.ai"], ["93.184.216.34"], "Userinfo"),
        ("https://api.desearch.ai:8443/v1", ["api.desearch.ai"], ["93.184.216.34"], "Port 8443"),
        ("https://api.desearch.ai/v1", ["api.desearch.ai"], ["10.0.0.5"], "SSRF blocked"),
        ("https://api.desearch.ai/v1", ["api.desearch.ai"], ["93.184.216.34", "169.254.169.254"], "SSRF blocked"),
    ],
)
def test_validate_provider_url_blocks_ssrf_vectors(
    bad_url: str,
    allowed: list[str],
    resolved_ips: list[str],
    match: str,
) -> None:
    with pytest.raises(SSRFBlockedError, match=match):
        validate_provider_url(
            bad_url,
            allowed_hosts=allowed,
            resolver=lambda _host, _port: resolved_ips,
        )


@pytest.mark.parametrize(
    "bad_path",
    [
        "https://evil.com/steal",
        "//evil.com/steal",
        "/v1/../../etc/passwd",
        "/%2e%2e/admin",
        "/%252e%252e/admin",
        "/v1/./search",
        "/v1\\..\\admin",
        "/v1/foo%2fbar",
        "/v1/foo\x00bar",
        "/v1/search#fragment",
        "/v1/search with spaces",
    ],
)
def test_m1_resolve_provider_target_blocks_path_injection_and_encoding_bypasses(bad_path: str) -> None:
    manifest = _sample_manifest()
    with pytest.raises(SSRFBlockedError):
        resolve_provider_target(
            manifest,
            bad_path,
            resolver=lambda _h, _p: ["93.184.216.34"],
        )


def test_m1_base_path_query_join_does_not_double_prefix() -> None:
    manifest = _sample_manifest(endpoint_url="https://api.desearch.ai/v1")
    full_url, target, _ = resolve_provider_target(
        manifest,
        "/v1?q=hello",
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    assert full_url == "https://api.desearch.ai/v1?q=hello"
    assert target == "/v1?q=hello"


async def test_h1_pinned_dns_backend_connects_only_to_validated_ip() -> None:
    calls: list[tuple[str, int]] = []

    class FakeBackend(httpcore.AsyncNetworkBackend):
        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> httpcore.AsyncNetworkStream:
            calls.append((host, port))
            return SimpleNamespace()  # type: ignore[return-value]

        async def sleep(self, seconds: float) -> None:
            return None

    backend = PinnedDNSNetworkBackend(
        inner=FakeBackend(),
        pinned_host="api.desearch.ai",
        pinned_port=443,
        pinned_ips=["93.184.216.34"],
    )
    await backend.connect_tcp("api.desearch.ai", 443)
    assert calls == [("93.184.216.34", 443)]

    with pytest.raises(SSRFBlockedError, match="unpinned"):
        await backend.connect_tcp("evil.com", 443)
    with pytest.raises(SSRFBlockedError, match="unpinned"):
        await backend.connect_tcp("api.desearch.ai", 8443)
    with pytest.raises(SSRFBlockedError, match="Unix"):
        await backend.connect_unix_socket("/var/run/docker.sock")
    with pytest.raises(SSRFBlockedError, match="forbidden IP"):
        PinnedDNSNetworkBackend(
            inner=FakeBackend(),
            pinned_host="api.desearch.ai",
            pinned_port=443,
            pinned_ips=["127.0.0.1"],
        )

    transport = create_pinned_transport(
        hostname="api.desearch.ai",
        port=443,
        resolved_ips=["93.184.216.34"],
    )
    assert isinstance(transport._pool._network_backend, PinnedDNSNetworkBackend)  # type: ignore[union-attr]
    await transport.aclose()


async def test_h2_network_isolation_and_manifest_enforcement(tmp_path: Path) -> None:
    adapter = _call_adapter()
    audit_log = UsageAuditLog(tmp_path / "usage.jsonl")
    test_settings = _make_settings(tmp_path, bt_network="test")
    finney_settings = _make_settings(tmp_path, bt_network="finney")

    # Mainnet manifest refused when BT_NETWORK=test
    mainnet_manifest = _sample_manifest(network="finney")
    with pytest.raises(ProviderCallError, match="Network isolation blocked"):
        await call_gamma_service(
            manifest=mainnet_manifest,
            path="/desearch/ai/search",
            method="POST",
            body={"query": "bittensor"},
            settings=test_settings,
            adapter=adapter,
            audit_log=audit_log,
            resolver=lambda _h, _p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"ok": True})),
        )
    assert adapter.sign_calls == []

    # Same manifest allowed when BT_NETWORK=finney
    res = await call_gamma_service(
        manifest=mainnet_manifest,
        path="/desearch/ai/search",
        method="POST",
        body={"query": "bittensor"},
        settings=finney_settings,
        adapter=adapter,
        audit_log=audit_log,
        resolver=lambda _h, _p: ["93.184.216.34"],
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"ok": True})),
    )
    assert res.status_code == 200

    # Non-executable manifest refused
    non_exec = _sample_manifest(executable=False)
    with pytest.raises(ProviderCallError, match="non-executable"):
        await call_gamma_service(
            manifest=non_exec,
            path="/desearch/ai/search",
            method="POST",
            body=None,
            settings=test_settings,
            adapter=adapter,
            audit_log=audit_log,
            resolver=lambda _h, _p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"ok": True})),
        )

    # Operation allowlist enforced when operations are present
    ops_manifest = _sample_manifest(operations=[_op("/desearch/items/{id}", operation_id="get_item")])
    with pytest.raises(ProviderCallError, match=r"not declared in manifest\.operations"):
        await call_gamma_service(
            manifest=ops_manifest,
            path="/admin/delete",
            method="DELETE",
            body=None,
            settings=test_settings,
            adapter=adapter,
            audit_log=audit_log,
            resolver=lambda _h, _p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"ok": True})),
        )

    ok_op = await call_gamma_service(
        manifest=ops_manifest,
        path="/desearch/items/abc-123",
        method="POST",
        body={"x": 1},
        settings=test_settings,
        adapter=adapter,
        audit_log=audit_log,
        resolver=lambda _h, _p: ["93.184.216.34"],
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"ok": True})),
    )
    assert ok_op.status_code == 200


async def test_h7_unverified_non_api_endpoints_and_invalid_ss58_rejected(tmp_path: Path) -> None:
    unverified_manifest = _sample_manifest(endpoint_verified=False)
    with pytest.raises(SSRFBlockedError, match="no verified HTTPS API"):
        resolve_provider_target(
            unverified_manifest,
            "/v1/search",
            resolver=lambda _h, _p: ["93.184.216.34"],
        )

    docs_manifest = _sample_manifest(endpoint_kind="docs", endpoint_verified=True)
    with pytest.raises(SSRFBlockedError, match="no verified HTTPS API"):
        resolve_provider_target(
            docs_manifest,
            "/v1/search",
            resolver=lambda _h, _p: ["93.184.216.34"],
        )

    assert _extract_https_hosts(unverified_manifest.endpoints) == []
    assert _extract_https_hosts(docs_manifest.endpoints) == []

    assert is_valid_ss58_address("5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP") is True
    assert is_valid_ss58_address("5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyQ") is False
    assert is_valid_ss58_address("not-an-ss58") is False

    bad_hotkey_manifest = _sample_manifest(service_hotkey="not-a-valid-ss58-address")
    with pytest.raises(ProviderCallError, match="invalid Gamma service_hotkey"):
        await call_gamma_service(
            manifest=bad_hotkey_manifest,
            path="/v1/search",
            method="POST",
            body=None,
            settings=_make_settings(tmp_path),
            adapter=FakeGammaAdapter(),
            audit_log=UsageAuditLog(tmp_path / "usage.jsonl"),
            resolver=lambda _h, _p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json={})),
        )


def test_m2_registry_client_disables_trust_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    client = EntertaoRegistryClient()
    http_client = client._build_client()
    assert http_client._trust_env is False


async def test_call_gamma_service_does_not_follow_redirects_and_caps_response_size(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    adapter = _call_adapter()
    audit_log = UsageAuditLog(settings.usage_log_path)
    manifest = _sample_manifest()

    redirect_calls = 0

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        nonlocal redirect_calls
        redirect_calls += 1
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    res = await call_gamma_service(
        manifest=manifest,
        path="/desearch/ai/search",
        method="POST",
        body={"query": "bittensor"},
        settings=settings,
        adapter=adapter,
        audit_log=audit_log,
        resolver=lambda _h, _p: ["93.184.216.34"],
        transport=httpx.MockTransport(redirect_handler),
    )
    assert redirect_calls == 1
    assert res.status_code == 302

    small_cap_settings = settings.model_copy(update={"max_response_bytes": 128})
    with pytest.raises(ProviderCallError, match="max size"):
        await call_gamma_service(
            manifest=manifest,
            path="/desearch/ai/search",
            method="POST",
            body={"query": "bittensor"},
            settings=small_cap_settings,
            adapter=adapter,
            audit_log=audit_log,
            resolver=lambda _h, _p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda _: httpx.Response(200, content=b"A" * 512)),
        )


async def test_sufficient_balance_skips_quote_and_mint(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, auto_mint=True)
    deposit = GammaDeposit(
        netuid=22,
        hotkey="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        coldkey="5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        balance_gamma=Decimal("2.50"),
        daily_spend_cap_gamma=Decimal("5.00"),
        spendable_gamma=Decimal("2.50"),
    )
    adapter = FakeGammaAdapter(deposit=deposit)
    audit_log = UsageAuditLog(settings.usage_log_path)

    result = await check_or_fund_gamma(
        netuid=22,
        target_usd="1.00",
        settings=settings,
        adapter=adapter,
        audit_log=audit_log,
    )

    assert result.status == "sufficient"
    assert result.current_balance_gamma == "2.5"
    assert adapter.plan_calls == []
    assert adapter.execute_calls == []


# ---------------------------------------------------------------------------
# (H-3, H-4, M-6) Secret redaction, MCP error boundary, & secure audit file
# ---------------------------------------------------------------------------


def test_h3_secret_redaction_strips_quoted_json_mnemonics_jwt_and_all_auth_schemes() -> None:
    sig = "0x" + ("ab" * 64)
    redacted_hdrs = redact_headers(
        {
            "Authorization": "Bearer super-secret-token",
            "X-Bittensor-Signature": sig,
            "X-API-Key": "sk-live-12345",
            "X-Auth-Token": "tok-secret-999",
            "X-Gamma-Signature": "sig-secret-888",
            "WWW-Authenticate": "Basic realm=secret",
            "Content-Type": "application/json",
            "X-Request-Id": "req-42",
        }
    )
    assert redacted_hdrs["Authorization"] == "[REDACTED]"
    assert redacted_hdrs["X-Bittensor-Signature"] == "[REDACTED]"
    assert redacted_hdrs["X-API-Key"] == "[REDACTED]"
    assert redacted_hdrs["X-Auth-Token"] == "[REDACTED]"
    assert redacted_hdrs["X-Gamma-Signature"] == "[REDACTED]"
    assert redacted_hdrs["WWW-Authenticate"] == "[REDACTED]"
    assert redacted_hdrs["Content-Type"] == "application/json"
    assert redacted_hdrs["X-Request-Id"] == "req-42"

    mnemonic = "abandon ability able about above absent absorb abstract absurd abuse access accident"
    jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    samples = [
        (f'mnemonic="{mnemonic}"', "abandon", "accident"),
        (f"mnemonic={mnemonic}", "abandon", "accident"),
        ('{"password": "supersecret123", "api_key": "sk-live-999"}', "supersecret123", "sk-live-999"),
        ('password="my secret pass"', "my secret pass", "secret"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Authorization: btauth sig_payload_here", "sig_payload_here", "sig_payload_here"),
        (f"Failed token={jwt_tok} sig={sig}", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", sig),
    ]
    for raw, secret_a, secret_b in samples:
        cleaned = redact_text(raw)
        assert secret_a not in cleaned, f"Leaked {secret_a!r} in {cleaned!r}"
        assert secret_b not in cleaned, f"Leaked {secret_b!r} in {cleaned!r}"


async def test_h4_mcp_tool_handlers_redact_secrets_from_unhandled_exceptions(tmp_path: Path) -> None:
    leaked_mnemonic = "abandon ability able about above absent absorb abstract absurd abuse access accident"
    leaking_adapter = FakeGammaAdapter(
        exec_exception=RuntimeError(f'SDK crash: mnemonic="{leaked_mnemonic}" Authorization: Basic dXNlcjpwYXNz')
    )
    settings = _make_settings(tmp_path, auto_mint=True)
    server.configure_runtime(settings=settings, gamma_adapter=leaking_adapter)
    try:
        with pytest.raises(RuntimeError) as exc_info:
            await server.check_or_fund_gamma(netuid=22, target_usd="1.00")
        msg = str(exc_info.value)
        assert "abandon" not in msg
        assert "accident" not in msg
        assert "dXNlcjpwYXNz" not in msg
    finally:
        server.configure_runtime()


async def test_audit_log_contains_zero_secrets_or_payloads(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    adapter = _call_adapter()
    audit_log = UsageAuditLog(settings.usage_log_path)
    manifest = _sample_manifest()

    secret_prompt = "SECRET_PROMPT_DO_NOT_LOG_98765"
    secret_resp = "SECRET_RESPONSE_DO_NOT_LOG_43210"

    def provider_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Bittensor-Version"] == "1"
        assert request.headers["X-Bittensor-Receiver"] == "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP"
        return httpx.Response(
            200,
            headers={"Authorization": "Bearer provider-echo-secret", "X-Request-Id": "req-1"},
            json={"answer": secret_resp},
        )

    result = await call_gamma_service(
        manifest=manifest,
        path="/desearch/ai/search",
        method="POST",
        body={"prompt": secret_prompt},
        settings=settings,
        adapter=adapter,
        audit_log=audit_log,
        resolver=lambda _h, _p: ["93.184.216.34"],
        transport=httpx.MockTransport(provider_handler),
    )

    assert result.status_code == 200
    assert result.body_json == {"answer": secret_resp}
    assert result.response_headers["authorization"] == "[REDACTED]"

    log_contents = settings.usage_log_path.read_text(encoding="utf-8")
    assert secret_prompt not in log_contents
    assert secret_resp not in log_contents
    assert "provider-echo-secret" not in log_contents
    assert ("de" * 64) not in log_contents

    records = [json.loads(line) for line in log_contents.splitlines()]
    assert [r["status"] for r in records] == ["dispatched", "http_200"]
    assert all(r["event"] == "call_gamma_service" and r["service_id"] == "desearch" for r in records)
    assert result.untrusted_content is True
    assert "untrusted" in result.notice
    assert result.warnings == []

    if os.name != "nt":
        mode = stat.S_IMODE(settings.usage_log_path.stat().st_mode)
        assert mode == 0o600


def test_m6_audit_log_rejects_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "usage.jsonl"
    audit_log = UsageAuditLog(log_path)
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == log_path)

    with pytest.raises(AuditLogCorruptError, match="symlink"):
        audit_log.log_service_call(network="test", netuid=22, service_id="desearch", status="http_200")


# ---------------------------------------------------------------------------
# (H-5, M-5, M-7) Bittensor SDK fail-closed execution, timeouts, oracle & stdio
# ---------------------------------------------------------------------------


async def test_h5_m5_m7_bittensor_adapter_sdk_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _make_settings(tmp_path, auto_mint=True)
    adapter = BittensorGammaAdapter(settings)

    # M-5: stdout logging silenced on import
    off_called = False

    def _mark_off() -> None:
        nonlocal off_called
        off_called = True

    _silence_bittensor_stdout_logging(SimpleNamespace(logging=SimpleNamespace(off=_mark_off)))
    assert off_called is True

    # M-5: encrypted coldkey fails fast when stdin is non-TTY
    monkeypatch.setattr("entertao_mcp.gamma.sys.stdin", SimpleNamespace(isatty=lambda: False))
    fake_encrypted_wallet = SimpleNamespace(coldkey_file=SimpleNamespace(is_encrypted=lambda: True))
    with pytest.raises(GammaChainError, match="non-TTY"):
        _ensure_non_interactive_coldkey_ready(fake_encrypted_wallet)

    # Build a fake bittensor module to test H-5 & M-7 directly against BittensorGammaAdapter
    class FakeSubtensor:
        def __init__(self, network: str) -> None:
            self.network = network
            self.gamma = self

        async def __aenter__(self) -> FakeSubtensor:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def tao_usd_price(self) -> dict[str, Any]:
            return oracle_response

        async def plan(self, intent: Any, wallet: Any) -> Any:
            return plan_response

        async def execute(self, intent: Any, wallet: Any) -> Any:
            return exec_response

    oracle_response: dict[str, Any] = {}
    plan_response: Any = None
    exec_response: Any = None

    fake_bt = SimpleNamespace(
        Subtensor=FakeSubtensor,
        Wallet=lambda **kwargs: SimpleNamespace(
            hotkey=SimpleNamespace(ss58_address="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"),
            coldkey_file=SimpleNamespace(is_encrypted=lambda: False),
        ),
        MintGamma=lambda **kwargs: kwargs,
    )
    monkeypatch.setattr("entertao_mcp.gamma._import_bittensor", lambda: fake_bt)

    # M-7: negative staleness, stale > 100 blocks, zero price, and >20% divergence rejected
    oracle_response = {"accepted_usd": "400", "feed_usd": "400", "fed_at": 1, "blocks_since_last_feed": -1}
    with pytest.raises(GammaChainError, match="negative"):
        await adapter.get_tao_usd_price()

    oracle_response = {"accepted_usd": "400", "feed_usd": "400", "fed_at": 1, "blocks_since_last_feed": 150}
    with pytest.raises(GammaChainError, match="stale"):
        await adapter.get_tao_usd_price()

    oracle_response = {"accepted_usd": "0", "feed_usd": "400", "fed_at": 1, "blocks_since_last_feed": 2}
    with pytest.raises(GammaChainError, match="non-positive"):
        await adapter.get_tao_usd_price()

    oracle_response = {"accepted_usd": "400", "feed_usd": "600", "fed_at": 1, "blocks_since_last_feed": 2}
    with pytest.raises(GammaChainError, match="diverges"):
        await adapter.get_tao_usd_price()

    # M-7: blocked plan with missing preview fields returns MintQuote(blocks=...) without KeyError
    plan_response = SimpleNamespace(
        preview={"gamma": None},
        blocks=['Insufficient balance password="leaked_pass"'],
        warnings=[],
    )
    blocked_quote = await adapter.plan_mint_gamma(
        netuid=22, amount_tao=Decimal("0.01"), daily_spend_cap_gamma=Decimal("5.00")
    )
    assert blocked_quote.blocks and "leaked_pass" not in blocked_quote.blocks[0]

    # H-5: execute_mint_gamma fails CLOSED when `success` attribute is absent
    exec_response = SimpleNamespace(data={}, message="unexpected object")
    res_missing_success = await adapter.execute_mint_gamma(
        netuid=22, amount_tao=Decimal("0.01"), daily_spend_cap_gamma=Decimal("5.00")
    )
    assert res_missing_success.success is False

    # H-5: post-broadcast parsing tolerates float artifacts & bytes extrinsic_hash cleanly
    exec_response = SimpleNamespace(
        success=True,
        extrinsic_hash=b"\xde\xad\xbe\xef",
        data={"minted": {"gamma": 0.1 + 0.2, "tao_value": "0.0007500000001"}},
    )
    res_parsed = await adapter.execute_mint_gamma(
        netuid=22, amount_tao=Decimal("0.00075"), daily_spend_cap_gamma=Decimal("5.00")
    )
    assert res_parsed.success is True
    assert res_parsed.tx_hash == "0xdeadbeef"
    assert res_parsed.gamma_minted == Decimal("0.300000000")
    assert res_parsed.tao_value == Decimal("0.000750000")
    # M-5: adapter never caches unlocked coldkey wallet on self
    assert not hasattr(adapter, "_wallet")


async def test_mcp_server_registers_all_five_tools_and_wires_gamma_calls(tmp_path: Path) -> None:
    tools = await server.mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "search_services",
        "get_service_manifest",
        "compare_products",
        "check_or_fund_gamma",
        "call_gamma_service",
    }

    settings = _make_settings(tmp_path, bt_network="test", auto_mint=False)
    adapter = _call_adapter()
    testnet_manifest_payload = copy.deepcopy(SAMPLE_MANIFEST_RESPONSE)
    testnet_manifest_payload["item"]["service"]["network"] = "test"
    registry = EntertaoRegistryClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=testnet_manifest_payload))
    )
    server.configure_runtime(
        settings=settings,
        registry_client=registry,
        gamma_adapter=adapter,
        provider_resolver=lambda _h, _p: ["93.184.216.34"],
        provider_transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"ok": True})),
    )
    try:
        quote = await server.check_or_fund_gamma(netuid=22, target_usd="6.00")
        assert quote["status"] == "dry_run_quote"

        call_res = await server.call_gamma_service(
            service_id="desearch",
            path="/desearch/ai/search/links/web",
            method="POST",
            body={"query": "bittensor"},
        )
        assert call_res["status_code"] == 200
        assert call_res["body_json"] == {"ok": True}
    finally:
        server.configure_runtime()


def test_windows_unavailable_bittensor_gives_clear_wsl_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _make_settings(tmp_path)
    adapter = BittensorGammaAdapter(settings)
    monkeypatch.setattr("entertao_mcp.gamma.platform.system", lambda: "Windows")

    with pytest.raises(BittensorUnavailableError, match="Linux, macOS, or Windows Subsystem for Linux"):
        adapter.get_hotkey_ss58()
