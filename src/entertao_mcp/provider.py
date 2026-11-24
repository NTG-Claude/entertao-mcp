"""Orchestration for check_or_fund_gamma and direct call_gamma_service."""

from __future__ import annotations

import asyncio
import json
import re
from decimal import ROUND_UP, Decimal
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field

from . import __version__
from .audit import UsageAuditLog, enforce_spend_guardrails
from .config import Settings
from .gamma import GammaChainAdapter, GammaChainError
from .models import GammaRequirement, ManifestOperation, ServiceManifest
from .money import (
    MIN_GAMMA_USD,
    format_decimal,
    parse_usd,
    tao_to_rao,
    usd_to_tao_ceil_rao,
)
from .security import (
    ResolverFn,
    create_pinned_transport,
    is_valid_ss58_address,
    redact_headers,
    redact_text,
    resolve_provider_target,
)

_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_MIN_SLIPPAGE_RATIO = Decimal("0.90")
_NINE_PLACES = Decimal("0.000000001")
_OPENAPI_PARAM_RE = re.compile(r"\{[^{}/]+\}")


class ProviderCallError(RuntimeError):
    """Raised when a direct provider call fails validation, signing, or transport."""


class CheckOrFundGammaResult(BaseModel):
    """Structured result returned by check_or_fund_gamma."""

    model_config = ConfigDict(frozen=True)

    status: str  # "sufficient" | "dry_run_quote" | "minted" | "blocked"
    network: str
    netuid: int
    hotkey_ss58: str
    target_usd: str
    current_balance_gamma: str
    spendable_gamma: str
    daily_spend_cap_gamma: str | None = None
    deficit_usd: str = "0"
    mint_usd: str = "0"
    estimated_tao: str | None = None
    estimated_rao: int | None = None
    quoted_gamma: str | None = None
    minimum_gamma: str | None = None
    tx_hash: str | None = None
    auto_mint_enabled: bool = False
    daily_minted_today_usd: str = "0"
    daily_cap_usd: str = "0"
    max_mint_usd: str = "0"
    blocks: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    instructions: str | None = None


class ProviderCallResult(BaseModel):
    """Structured result returned by call_gamma_service (no secrets/signatures)."""

    model_config = ConfigDict(frozen=True)

    service_id: str
    netuid: int | None = None
    method: str
    url: str
    status_code: int
    signed_with: str
    receiver_hotkey: str
    response_headers: dict[str, str] = Field(default_factory=dict)
    body_json: Any | None = None
    body_text: str | None = None
    truncated: bool = False


async def check_or_fund_gamma(
    *,
    netuid: int,
    target_usd: str,
    settings: Settings,
    adapter: GammaChainAdapter,
    audit_log: UsageAuditLog,
) -> CheckOrFundGammaResult:
    """Check hotkey Gamma balance on netuid and dry-run quote or execute MintGamma.

    When ``settings.auto_mint`` is ``False``, this function is strictly dry-run / quote-only
    and can never be overridden by LLM tool arguments.
    """
    if isinstance(netuid, bool) or not isinstance(netuid, int) or netuid < 0:
        raise ValueError(f"netuid must be a non-negative integer, got {netuid!r}.")

    target_dec = parse_usd(target_usd, label="target_usd")

    async with audit_log.locked():
        hotkey_ss58 = await asyncio.to_thread(adapter.get_hotkey_ss58)
        deposit = await adapter.get_deposit(netuid)

        current_balance = deposit.balance_gamma if deposit is not None else Decimal("0")
        spendable = deposit.spendable_gamma if deposit is not None else Decimal("0")
        existing_cap = deposit.daily_spend_cap_gamma if deposit is not None else None
        already_minted_today = audit_log.daily_minted_usd()

        if current_balance >= target_dec:
            if spendable < target_dec:
                return CheckOrFundGammaResult(
                    status="blocked",
                    network=settings.bt_network,
                    netuid=netuid,
                    hotkey_ss58=hotkey_ss58,
                    target_usd=format_decimal(target_dec),
                    current_balance_gamma=format_decimal(current_balance),
                    spendable_gamma=format_decimal(spendable),
                    daily_spend_cap_gamma=None if existing_cap is None else format_decimal(existing_cap),
                    auto_mint_enabled=settings.auto_mint,
                    daily_minted_today_usd=format_decimal(already_minted_today),
                    daily_cap_usd=format_decimal(settings.daily_cap_usd),
                    max_mint_usd=format_decimal(settings.max_mint_usd),
                    blocks=[
                        "Existing Gamma balance meets target_usd, but on-chain spendable_gamma "
                        f"(${format_decimal(spendable)}) is below target_usd "
                        f"(${format_decimal(target_dec)}) due to daily_spend_cap_gamma."
                    ],
                    instructions=(
                        "Minting more Gamma will not increase today's spendable_gamma while the "
                        "on-chain daily spend cap is exhausted."
                    ),
                )
            return CheckOrFundGammaResult(
                status="sufficient",
                network=settings.bt_network,
                netuid=netuid,
                hotkey_ss58=hotkey_ss58,
                target_usd=format_decimal(target_dec),
                current_balance_gamma=format_decimal(current_balance),
                spendable_gamma=format_decimal(spendable),
                daily_spend_cap_gamma=None if existing_cap is None else format_decimal(existing_cap),
                auto_mint_enabled=settings.auto_mint,
                daily_minted_today_usd=format_decimal(already_minted_today),
                daily_cap_usd=format_decimal(settings.daily_cap_usd),
                max_mint_usd=format_decimal(settings.max_mint_usd),
                instructions="Existing Gamma balance is sufficient; no on-chain mint required.",
            )

        deficit_usd = target_dec - current_balance
        warnings: list[str] = []
        mint_usd = deficit_usd
        if mint_usd < MIN_GAMMA_USD:
            warnings.append(
                f"Deficit ${format_decimal(deficit_usd)} is below Gamma's on-chain minimum "
                f"($0.10); rounded mint request up to $0.10."
            )
            mint_usd = MIN_GAMMA_USD

        # Hard local spend guardrails BEFORE any quote or transaction
        enforce_spend_guardrails(
            mint_usd=mint_usd,
            settings=settings,
            already_minted_today_usd=already_minted_today,
        )

        # Determine on-chain daily_spend_cap_gamma compatible with bittensor 11.3.5 rules
        desired_cap: Decimal | None = settings.daily_cap_usd
        if desired_cap is not None and Decimal("0") < desired_cap < MIN_GAMMA_USD:
            desired_cap = MIN_GAMMA_USD
        if deposit is not None and existing_cap != desired_cap:
            warnings.append(
                f"Existing deposit has on-chain daily_spend_cap={existing_cap}; keeping existing "
                "on-chain cap for this mint (local ENTERTAO_DAILY_CAP_USD is still enforced)."
            )
            onchain_cap_arg: Decimal | None = None
        else:
            onchain_cap_arg = desired_cap

        price = await adapter.get_tao_usd_price()
        est_tao, est_rao = usd_to_tao_ceil_rao(mint_usd, price.accepted_usd)

        quote = await adapter.plan_mint_gamma(
            netuid=netuid,
            amount_tao=est_tao,
            daily_spend_cap_gamma=onchain_cap_arg,
        )
        all_warnings = [*warnings, *quote.warnings]

        if quote.blocks:
            return CheckOrFundGammaResult(
                status="blocked",
                network=settings.bt_network,
                netuid=netuid,
                hotkey_ss58=hotkey_ss58,
                target_usd=format_decimal(target_dec),
                current_balance_gamma=format_decimal(current_balance),
                spendable_gamma=format_decimal(spendable),
                daily_spend_cap_gamma=(
                    None if quote.daily_spend_cap_gamma is None else format_decimal(quote.daily_spend_cap_gamma)
                ),
                deficit_usd=format_decimal(deficit_usd),
                mint_usd=format_decimal(mint_usd),
                estimated_tao=format_decimal(est_tao),
                estimated_rao=est_rao,
                quoted_gamma=format_decimal(quote.quoted_gamma),
                minimum_gamma=format_decimal(quote.minimum_gamma),
                auto_mint_enabled=settings.auto_mint,
                daily_minted_today_usd=format_decimal(already_minted_today),
                daily_cap_usd=format_decimal(settings.daily_cap_usd),
                max_mint_usd=format_decimal(settings.max_mint_usd),
                blocks=quote.blocks,
                warnings=all_warnings,
                instructions="Chain preflight blocked this mint. Resolve the reported blocks before retrying.",
            )

        # Re-enforce spend guardrails against actual chain quote (guards against oracle drift/overshoot)
        quoted_tao_usd = (quote.tao_value * price.accepted_usd).quantize(_NINE_PLACES, rounding=ROUND_UP)
        effective_mint_usd = max(mint_usd, quote.quoted_gamma, quoted_tao_usd)
        enforce_spend_guardrails(
            mint_usd=effective_mint_usd,
            settings=settings,
            already_minted_today_usd=already_minted_today,
        )

        # Guard against severe slippage burning TAO for very little Gamma
        if quote.minimum_gamma < (mint_usd * _MIN_SLIPPAGE_RATIO):
            return CheckOrFundGammaResult(
                status="blocked",
                network=settings.bt_network,
                netuid=netuid,
                hotkey_ss58=hotkey_ss58,
                target_usd=format_decimal(target_dec),
                current_balance_gamma=format_decimal(current_balance),
                spendable_gamma=format_decimal(spendable),
                daily_spend_cap_gamma=(
                    None if quote.daily_spend_cap_gamma is None else format_decimal(quote.daily_spend_cap_gamma)
                ),
                deficit_usd=format_decimal(deficit_usd),
                mint_usd=format_decimal(mint_usd),
                estimated_tao=format_decimal(est_tao),
                estimated_rao=est_rao,
                quoted_gamma=format_decimal(quote.quoted_gamma),
                minimum_gamma=format_decimal(quote.minimum_gamma),
                auto_mint_enabled=settings.auto_mint,
                daily_minted_today_usd=format_decimal(already_minted_today),
                daily_cap_usd=format_decimal(settings.daily_cap_usd),
                max_mint_usd=format_decimal(settings.max_mint_usd),
                blocks=[
                    f"Excessive slippage: minimum_gamma (${format_decimal(quote.minimum_gamma)}) "
                    f"is less than 90% of requested mint (${format_decimal(mint_usd)})."
                ],
                warnings=all_warnings,
                instructions="Mint blocked due to excessive slippage on chain preflight quote.",
            )

        # Strict dry-run gate: when ENTERTAO_AUTO_MINT=false, NEVER submit on-chain transactions
        if not settings.auto_mint:
            return CheckOrFundGammaResult(
                status="dry_run_quote",
                network=settings.bt_network,
                netuid=netuid,
                hotkey_ss58=hotkey_ss58,
                target_usd=format_decimal(target_dec),
                current_balance_gamma=format_decimal(current_balance),
                spendable_gamma=format_decimal(spendable),
                daily_spend_cap_gamma=(
                    None if quote.daily_spend_cap_gamma is None else format_decimal(quote.daily_spend_cap_gamma)
                ),
                deficit_usd=format_decimal(deficit_usd),
                mint_usd=format_decimal(mint_usd),
                estimated_tao=format_decimal(est_tao),
                estimated_rao=est_rao,
                quoted_gamma=format_decimal(quote.quoted_gamma),
                minimum_gamma=format_decimal(quote.minimum_gamma),
                auto_mint_enabled=False,
                daily_minted_today_usd=format_decimal(already_minted_today),
                daily_cap_usd=format_decimal(settings.daily_cap_usd),
                max_mint_usd=format_decimal(settings.max_mint_usd),
                warnings=all_warnings,
                instructions=(
                    "DRY RUN ONLY — no on-chain transaction was submitted because ENTERTAO_AUTO_MINT=false. "
                    f"Present this quote (~{format_decimal(est_tao)} TAO / {est_rao} RAO on network "
                    f"{settings.bt_network!r} for netuid {netuid}) to the human operator. "
                    "To allow automatic minting within configured spend caps, the human must explicitly "
                    "enable ENTERTAO_AUTO_MINT=true in the MCP server environment or mint manually via CLI."
                ),
            )

        # Write-ahead reservation BEFORE broadcasting so crashes/timeouts fail closed against daily cap
        reservation_id, _ = audit_log.reserve_mint(
            network=settings.bt_network,
            netuid=netuid,
            amount_usd=effective_mint_usd,
            amount_tao=est_tao,
            amount_rao=est_rao,
        )

        exec_result = await adapter.execute_mint_gamma(
            netuid=netuid,
            amount_tao=est_tao,
            daily_spend_cap_gamma=onchain_cap_arg,
        )
        if not exec_result.success:
            audit_log.finalize_mint(
                reservation_id=reservation_id,
                network=settings.bt_network,
                netuid=netuid,
                amount_usd=effective_mint_usd,
                amount_tao=est_tao,
                amount_rao=est_rao,
                tx_hash=exec_result.tx_hash,
                status="failed",
            )
            raise GammaChainError(
                redact_text(exec_result.message or "On-chain mint_gamma transaction failed.")
            )

        actual_gamma = exec_result.gamma_minted if exec_result.gamma_minted is not None else quote.quoted_gamma
        actual_tao = exec_result.tao_value if exec_result.tao_value is not None else est_tao
        actual_rao = tao_to_rao(actual_tao)
        recorded_usd = max(effective_mint_usd, actual_gamma)

        audit_log.finalize_mint(
            reservation_id=reservation_id,
            network=settings.bt_network,
            netuid=netuid,
            amount_usd=recorded_usd,
            amount_tao=actual_tao,
            amount_rao=actual_rao,
            tx_hash=exec_result.tx_hash,
            status="minted",
        )

        # Re-read authoritative on-chain balance/spendable when available, else cap fallback conservatively
        effective_cap = (
            exec_result.daily_spend_cap_gamma
            if exec_result.daily_spend_cap_gamma is not None
            else existing_cap
        )
        updated_balance = current_balance + actual_gamma
        updated_spendable = spendable + actual_gamma
        if effective_cap is not None:
            updated_spendable = min(updated_spendable, effective_cap)

        try:
            refreshed = await adapter.get_deposit(netuid)
        except Exception:  # noqa: BLE001 - best-effort post-mint refresh
            refreshed = None
        if refreshed is not None and refreshed.balance_gamma >= updated_balance:
            updated_balance = refreshed.balance_gamma
            updated_spendable = refreshed.spendable_gamma
            effective_cap = refreshed.daily_spend_cap_gamma

        return CheckOrFundGammaResult(
            status="minted",
            network=settings.bt_network,
            netuid=netuid,
            hotkey_ss58=hotkey_ss58,
            target_usd=format_decimal(target_dec),
            current_balance_gamma=format_decimal(updated_balance),
            spendable_gamma=format_decimal(updated_spendable),
            daily_spend_cap_gamma=None if effective_cap is None else format_decimal(effective_cap),
            deficit_usd=format_decimal(deficit_usd),
            mint_usd=format_decimal(recorded_usd),
            estimated_tao=format_decimal(actual_tao),
            estimated_rao=actual_rao,
            quoted_gamma=format_decimal(actual_gamma),
            minimum_gamma=format_decimal(quote.minimum_gamma),
            tx_hash=exec_result.tx_hash,
            auto_mint_enabled=settings.auto_mint,
            daily_minted_today_usd=format_decimal(already_minted_today + recorded_usd),
            daily_cap_usd=format_decimal(settings.daily_cap_usd),
            max_mint_usd=format_decimal(settings.max_mint_usd),
            warnings=all_warnings,
        )


def _select_gamma_requirement(manifest: ServiceManifest) -> GammaRequirement:
    if not manifest.gamma_requirements:
        raise ProviderCallError(
            f"Service {manifest.service_id!r} does not declare Gamma requirements in its manifest."
        )
    # Prefer a requirement that explicitly declares btauth/1 and a service_hotkey
    for req in manifest.gamma_requirements:
        if req.service_hotkey and req.signature_scheme == "btauth/1":
            return req
    for req in manifest.gamma_requirements:
        if req.service_hotkey:
            if req.signature_scheme and req.signature_scheme != "btauth/1":
                raise ProviderCallError(
                    f"Unsupported Gamma signature scheme {req.signature_scheme!r} for "
                    f"service {manifest.service_id!r}; only 'btauth/1' is supported."
                )
            return req
    raise ProviderCallError(
        f"Service {manifest.service_id!r} has no Gamma service_hotkey in its manifest; "
        "cannot bind btauth/1 receiver."
    )


def _operation_matches(op: ManifestOperation, method_upper: str, request_path: str, base_path: str) -> bool:
    if op.method.strip().upper() != method_upper:
        return False
    op_path = op.path.strip()
    if not op_path.startswith("/"):
        return False

    candidates = {op_path}
    if base_path and not op_path.startswith(base_path + "/") and op_path != base_path:
        candidates.add(f"{base_path}{op_path}")

    for candidate in candidates:
        escaped = re.escape(candidate).replace(r"\{", "{").replace(r"\}", "}")
        pattern = "^" + _OPENAPI_PARAM_RE.sub(r"[^/]+", escaped) + "$"
        if re.match(pattern, request_path):
            return True
    return False


async def call_gamma_service(
    *,
    manifest: ServiceManifest,
    path: str,
    method: str,
    body: dict[str, Any] | None,
    settings: Settings,
    adapter: GammaChainAdapter,
    audit_log: UsageAuditLog,
    resolver: ResolverFn | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ProviderCallResult:
    """Validate network, manifest, URL (HTTPS + allowlist + SSRF + IP pinning), sign locally, and call provider."""
    method_upper = method.strip().upper()
    if method_upper not in _ALLOWED_HTTP_METHODS:
        raise ValueError(
            f"Unsupported HTTP method {method!r}. Expected one of: {sorted(_ALLOWED_HTTP_METHODS)}."
        )

    if not manifest.executable:
        raise ProviderCallError(
            f"Service {manifest.service_id!r} is marked non-executable in its manifest."
        )

    gamma_req = _select_gamma_requirement(manifest)
    if not gamma_req.service_hotkey or not is_valid_ss58_address(gamma_req.service_hotkey):
        raise ProviderCallError(
            f"Service {manifest.service_id!r} has an invalid Gamma service_hotkey in its manifest."
        )

    # Enforce strict network isolation so BT_NETWORK=test can never sign/spend on finney providers
    manifest_network = (gamma_req.network or manifest.network or "finney").strip().lower()
    if manifest_network != settings.bt_network:
        raise ProviderCallError(
            f"Network isolation blocked call: BT_NETWORK={settings.bt_network!r} refuses to sign/call "
            f"service {manifest.service_id!r} on network {manifest_network!r}. "
            f"Set BT_NETWORK={manifest_network!r} explicitly to opt in."
        )

    full_url, request_target, resolved_ips = resolve_provider_target(
        manifest,
        path,
        resolver=resolver,
        allowed_ports=settings.allowed_provider_ports,
    )

    # Validate method/path against declared OpenAPI operations when present
    if manifest.operations:
        parsed_full = urlparse(full_url)
        request_path_only = parsed_full.path
        verified_eps = [
            ep
            for ep in manifest.endpoints
            if ep.verified and urlparse(ep.url).scheme.lower() == "https" and ep.kind in {"api", "openapi"}
        ]
        base_path = urlparse(verified_eps[0].url.rstrip("/")).path.rstrip("/") if verified_eps else ""
        if not any(_operation_matches(op, method_upper, request_path_only, base_path) for op in manifest.operations):
            raise ProviderCallError(
                f"Operation {method_upper} {request_path_only!r} is not declared in manifest.operations "
                f"for service {manifest.service_id!r}."
            )

    body_bytes = (
        b""
        if body is None
        else json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    if len(body_bytes) > settings.max_request_bytes:
        raise ProviderCallError(
            f"Request body size ({len(body_bytes)} bytes) exceeds max_request_bytes ({settings.max_request_bytes})."
        )

    signed_headers = await asyncio.to_thread(
        adapter.sign_http_request,
        method=method_upper,
        path=request_target,
        body=body_bytes,
        receiver_ss58=gamma_req.service_hotkey,
    )

    request_headers: dict[str, str] = {
        "User-Agent": f"entertao-mcp/{__version__}",
        "Accept": "application/json",
        **signed_headers,
    }
    if body is not None:
        request_headers["Content-Type"] = "application/json"

    resolved_netuid = gamma_req.netuid if gamma_req.netuid is not None else manifest.netuid
    parsed_target = urlparse(full_url)
    effective_transport = transport
    if effective_transport is None:
        assert parsed_target.hostname is not None
        effective_transport = create_pinned_transport(
            hostname=parsed_target.hostname,
            port=parsed_target.port or 443,
            resolved_ips=resolved_ips,
        )

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(settings.http_timeout_seconds),
            follow_redirects=False,
            trust_env=False,
            transport=effective_transport,
        ) as client:
            async with client.stream(
                method_upper,
                full_url,
                headers=request_headers,
                content=body_bytes if body is not None else None,
            ) as response:
                chunks: list[bytes] = []
                total_bytes = 0
                for_limit = settings.max_response_bytes
                async for chunk in response.aiter_bytes():
                    total_bytes += len(chunk)
                    if total_bytes > for_limit:
                        audit_log.log_service_call(
                            network=settings.bt_network,
                            netuid=resolved_netuid,
                            service_id=manifest.service_id,
                            status="response_too_large",
                        )
                        raise ProviderCallError(
                            f"Provider response exceeded max size of {for_limit} bytes."
                        )
                    chunks.append(chunk)
                raw_response = b"".join(chunks)
                status_code = response.status_code
                safe_headers = redact_headers(response.headers)
    except ProviderCallError:
        raise
    except httpx.HTTPError as exc:
        audit_log.log_service_call(
            network=settings.bt_network,
            netuid=resolved_netuid,
            service_id=manifest.service_id,
            status="http_error",
        )
        raise ProviderCallError(f"Direct provider request failed: {redact_text(str(exc))}") from None

    audit_log.log_service_call(
        network=settings.bt_network,
        netuid=resolved_netuid,
        service_id=manifest.service_id,
        status=f"http_{status_code}",
    )

    body_json: Any | None = None
    body_text: str | None = None
    try:
        body_json = json.loads(raw_response.decode("utf-8")) if raw_response else None
    except (UnicodeDecodeError, ValueError):
        body_text = raw_response.decode("utf-8", errors="replace")

    return ProviderCallResult(
        service_id=manifest.service_id,
        netuid=resolved_netuid,
        method=method_upper,
        url=full_url,
        status_code=status_code,
        signed_with="btauth/1",
        receiver_hotkey=gamma_req.service_hotkey,
        response_headers=safe_headers,
        body_json=body_json,
        body_text=body_text,
    )
