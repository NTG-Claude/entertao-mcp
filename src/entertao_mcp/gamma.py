"""Local Bittensor Gamma & btauth/1 adapter.

Verified against bittensor==11.3.5:
- client.gamma.gamma_deposit(netuid, hotkey_ss58)
- client.gamma.tao_usd_price()
- bt.MintGamma(netuid, hotkey_ss58, amount_tao, daily_spend_cap_gamma=...)
- client.plan(intent, wallet) / client.execute(intent, wallet)
- bt.http_auth.sign(wallet, method=..., path=..., body=..., receiver_ss58=...)

Zero key leakage: never reads, logs, or transmits mnemonics or private keys.
Zero protocol fees: mints directly to the user's own hotkey deposit.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import platform
import sys
from decimal import Decimal
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from .config import Settings
from .money import format_decimal, parse_sdk_decimal
from .security import redact_text

MAX_PRICE_ORACLE_STALE_BLOCKS = 100
MAX_ORACLE_FEED_DEVIATION = Decimal("0.20")


class BittensorUnavailableError(RuntimeError):
    """Raised when the official bittensor SDK cannot be imported (e.g. native Windows)."""


class GammaChainError(RuntimeError):
    """Raised on chain/oracle errors during Gamma operations."""


class GammaDeposit(BaseModel):
    """On-chain Gamma deposit state for a hotkey on a subnet."""

    model_config = ConfigDict(frozen=True)

    netuid: int
    hotkey: str
    coldkey: str
    balance_gamma: Decimal
    daily_spend_cap_gamma: Decimal | None = None
    spendable_gamma: Decimal


class TaoUsdPrice(BaseModel):
    """On-chain TAO/USD oracle state."""

    model_config = ConfigDict(frozen=True)

    accepted_usd: Decimal
    feed_usd: Decimal
    fed_at: int
    blocks_since_last_feed: int


class MintQuote(BaseModel):
    """Dry-run preflight quote returned by client.plan(MintGamma(...), wallet)."""

    model_config = ConfigDict(frozen=True)

    quoted_gamma: Decimal
    minimum_gamma: Decimal
    alpha_burned: Decimal
    tao_value: Decimal
    deposit_balance_gamma: Decimal | None = None
    daily_spend_cap_gamma: Decimal | None = None
    blocks: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class MintExecutionResult(BaseModel):
    """Result of executing MintGamma on-chain."""

    model_config = ConfigDict(frozen=True)

    success: bool
    tx_hash: str | None = None
    block_hash: str | None = None
    gamma_minted: Decimal | None = None
    tao_value: Decimal | None = None
    daily_spend_cap_gamma: Decimal | None = None
    message: str | None = None


class GammaChainAdapter(Protocol):
    """Protocol for local Bittensor Gamma chain and hotkey signing operations."""

    def get_hotkey_ss58(self) -> str: ...

    async def get_deposit(self, netuid: int) -> GammaDeposit | None: ...

    async def get_tao_usd_price(self) -> TaoUsdPrice: ...

    async def plan_mint_gamma(
        self,
        *,
        netuid: int,
        amount_tao: Decimal,
        daily_spend_cap_gamma: Decimal | None,
    ) -> MintQuote: ...

    async def execute_mint_gamma(
        self,
        *,
        netuid: int,
        amount_tao: Decimal,
        daily_spend_cap_gamma: Decimal | None,
    ) -> MintExecutionResult: ...

    def sign_http_request(
        self,
        *,
        method: str,
        path: str,
        body: bytes,
        receiver_ss58: str,
    ) -> dict[str, str]: ...


def _silence_bittensor_stdout_logging(bt: Any) -> None:
    """Disable or redirect bittensor SDK stdout logging so MCP stdio JSON-RPC is never corrupted."""
    bt_logging = getattr(bt, "logging", None)
    if bt_logging is None:
        return
    for method_name in ("off", "set_console"):
        fn = getattr(bt_logging, method_name, None)
        if not callable(fn):
            continue
        with contextlib.suppress(Exception):
            if method_name == "off":
                fn()
                return
            fn(False)


def _import_bittensor() -> Any:
    """Import the official bittensor SDK or raise a clear platform-specific error."""
    try:
        import bittensor as bt  # type: ignore[import-not-found]
    except ImportError as exc:
        if platform.system() == "Windows":
            raise BittensorUnavailableError(
                "Wallet and Gamma operations require the official `bittensor` SDK, which does not "
                "publish native Windows wheels (`bittensor-core` ships Linux and macOS wheels only). "
                "Please run `entertao-mcp` on Linux, macOS, or Windows Subsystem for Linux (WSL)."
            ) from exc
        raise BittensorUnavailableError(
            "The official `bittensor>=11.3.5` SDK is not installed in this environment. "
            "Install it with `uv pip install 'bittensor>=11.3.5'`."
        ) from exc
    _silence_bittensor_stdout_logging(bt)
    return bt


def _field_get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _normalize_hash(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return "0x" + value.hex()
    text = str(value).strip()
    return text or None


def _ensure_non_interactive_coldkey_ready(wallet: Any) -> None:
    """Fail fast instead of hanging MCP stdio on interactive coldkey password prompts."""
    coldkey_file = getattr(wallet, "coldkey_file", None)
    is_encrypted_fn = getattr(coldkey_file, "is_encrypted", None)
    if not callable(is_encrypted_fn):
        return
    try:
        encrypted = bool(is_encrypted_fn())
    except Exception:  # noqa: BLE001 - inspect defensively across SDK versions
        return
    if not encrypted:
        return
    has_env_password = any(
        bool(os.getenv(name))
        for name in (
            "BT_COLDKEY_PASSWORD",
            "BITTENSOR_COLDKEY_PASSWORD",
            "BT_WALLET_PASSWORD",
        )
    )
    if not has_env_password and not sys.stdin.isatty():
        raise GammaChainError(
            "Encrypted coldkey cannot be unlocked interactively over non-TTY MCP stdio. "
            "Configure a non-interactive unlock password environment variable or execute the mint manually via CLI."
        )


class BittensorGammaAdapter:
    """Live local adapter backed by bittensor>=11.3.5."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._hotkey_ss58: str | None = None

    def _build_wallet(self, bt: Any) -> Any:
        kwargs: dict[str, Any] = {
            "name": self.settings.bt_wallet_name,
            "hotkey": self.settings.bt_hotkey_name,
        }
        if self.settings.bt_wallet_path:
            kwargs["path"] = self.settings.bt_wallet_path
        return bt.Wallet(**kwargs)

    def get_hotkey_ss58(self) -> str:
        if self._hotkey_ss58 is not None:
            return self._hotkey_ss58
        bt = _import_bittensor()
        try:
            wallet = self._build_wallet(bt)
            ss58 = str(wallet.hotkey.ss58_address)
        except BittensorUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize arbitrary SDK errors
            raise GammaChainError(f"Failed to load local hotkey: {redact_text(str(exc))}") from None
        self._hotkey_ss58 = ss58
        return ss58

    async def get_deposit(self, netuid: int) -> GammaDeposit | None:
        bt = _import_bittensor()
        hotkey_ss58 = self.get_hotkey_ss58()
        try:
            async with bt.Subtensor(self.settings.bt_network) as client:
                record = await asyncio.wait_for(
                    client.gamma.gamma_deposit(netuid, hotkey_ss58),
                    timeout=self.settings.http_timeout_seconds,
                )
        except TimeoutError as exc:
            raise GammaChainError(
                f"Timed out querying Gamma deposit on network {self.settings.bt_network!r}."
            ) from exc
        except (BittensorUnavailableError, GammaChainError):
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize arbitrary SDK errors
            raise GammaChainError(f"Failed to query Gamma deposit: {redact_text(str(exc))}") from None

        if not record:
            return None

        try:
            cap_raw = _field_get(record, "daily_spend_cap_gamma")
            return GammaDeposit(
                netuid=int(_field_get(record, "netuid")),
                hotkey=str(_field_get(record, "hotkey")),
                coldkey=str(_field_get(record, "coldkey")),
                balance_gamma=parse_sdk_decimal(_field_get(record, "balance_gamma"), label="balance_gamma"),
                daily_spend_cap_gamma=(
                    None if cap_raw is None else parse_sdk_decimal(cap_raw, label="daily_spend_cap_gamma")
                ),
                spendable_gamma=parse_sdk_decimal(_field_get(record, "spendable_gamma"), label="spendable_gamma"),
            )
        except (TypeError, ValueError) as exc:
            raise GammaChainError(f"Malformed Gamma deposit record from chain: {redact_text(str(exc))}") from None

    async def get_tao_usd_price(self) -> TaoUsdPrice:
        bt = _import_bittensor()
        try:
            async with bt.Subtensor(self.settings.bt_network) as client:
                raw = await asyncio.wait_for(
                    client.gamma.tao_usd_price(),
                    timeout=self.settings.http_timeout_seconds,
                )
        except TimeoutError as exc:
            raise GammaChainError(
                f"Timed out querying TAO/USD oracle on network {self.settings.bt_network!r}."
            ) from exc
        except (BittensorUnavailableError, GammaChainError):
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize arbitrary SDK errors
            raise GammaChainError(f"Failed to query TAO/USD oracle: {redact_text(str(exc))}") from None

        if not raw or _field_get(raw, "accepted_usd") is None:
            raise GammaChainError(
                f"TAO/USD oracle price is unavailable on network {self.settings.bt_network!r}."
            )

        try:
            blocks_stale = int(_field_get(raw, "blocks_since_last_feed"))
            fed_at = int(_field_get(raw, "fed_at"))
            accepted_usd = parse_sdk_decimal(_field_get(raw, "accepted_usd"), label="accepted_usd")
            feed_usd = parse_sdk_decimal(_field_get(raw, "feed_usd"), label="feed_usd")
        except (TypeError, ValueError) as exc:
            raise GammaChainError(f"Malformed TAO/USD oracle payload: {redact_text(str(exc))}") from None

        if blocks_stale < 0:
            raise GammaChainError(f"Invalid negative oracle staleness ({blocks_stale} blocks).")
        if blocks_stale > MAX_PRICE_ORACLE_STALE_BLOCKS:
            raise GammaChainError(
                f"TAO/USD oracle price is stale ({blocks_stale} blocks since last feed; "
                f"max allowed is {MAX_PRICE_ORACLE_STALE_BLOCKS})."
            )
        if accepted_usd <= Decimal("0") or feed_usd <= Decimal("0"):
            raise GammaChainError("TAO/USD oracle returned non-positive price.")

        deviation = abs(feed_usd - accepted_usd) / accepted_usd
        if deviation > MAX_ORACLE_FEED_DEVIATION:
            raise GammaChainError(
                f"TAO/USD oracle feed_usd ({format_decimal(feed_usd)}) diverges from accepted_usd "
                f"({format_decimal(accepted_usd)}) by more than {format_decimal(MAX_ORACLE_FEED_DEVIATION * 100)}%."
            )

        return TaoUsdPrice(
            accepted_usd=accepted_usd,
            feed_usd=feed_usd,
            fed_at=fed_at,
            blocks_since_last_feed=blocks_stale,
        )

    def _build_mint_intent(
        self,
        *,
        bt: Any,
        netuid: int,
        amount_tao: Decimal,
        daily_spend_cap_gamma: Decimal | None,
    ) -> Any:
        cap_str = None if daily_spend_cap_gamma is None else format_decimal(daily_spend_cap_gamma)
        return bt.MintGamma(
            netuid=netuid,
            hotkey_ss58=self.get_hotkey_ss58(),
            amount_tao=format_decimal(amount_tao),
            daily_spend_cap_gamma=cap_str,
        )

    async def plan_mint_gamma(
        self,
        *,
        netuid: int,
        amount_tao: Decimal,
        daily_spend_cap_gamma: Decimal | None,
    ) -> MintQuote:
        bt = _import_bittensor()
        wallet = self._build_wallet(bt)
        intent = self._build_mint_intent(
            bt=bt,
            netuid=netuid,
            amount_tao=amount_tao,
            daily_spend_cap_gamma=daily_spend_cap_gamma,
        )
        try:
            async with bt.Subtensor(self.settings.bt_network) as client:
                plan = await asyncio.wait_for(
                    client.plan(intent, wallet),
                    timeout=self.settings.http_timeout_seconds,
                )
        except TimeoutError as exc:
            raise GammaChainError(
                f"Timed out planning MintGamma on network {self.settings.bt_network!r}."
            ) from exc
        except (BittensorUnavailableError, GammaChainError):
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize arbitrary SDK errors
            raise GammaChainError(f"Failed to plan MintGamma: {redact_text(str(exc))}") from None
        finally:
            wallet = None

        blocks = [redact_text(str(b)) for b in (getattr(plan, "blocks", None) or [])]
        warnings = [redact_text(str(w)) for w in (getattr(plan, "warnings", None) or [])]
        preview = getattr(plan, "preview", None) or {}
        if not isinstance(preview, dict):
            if blocks:
                return MintQuote(
                    quoted_gamma=Decimal("0"),
                    minimum_gamma=Decimal("0"),
                    alpha_burned=Decimal("0"),
                    tao_value=amount_tao,
                    blocks=blocks,
                    warnings=warnings,
                )
            raise GammaChainError("Preflight plan did not return a Gamma mint quote.")

        if blocks and "gamma" not in preview:
            return MintQuote(
                quoted_gamma=Decimal("0"),
                minimum_gamma=Decimal("0"),
                alpha_burned=Decimal("0"),
                tao_value=amount_tao,
                blocks=blocks,
                warnings=warnings,
            )

        if "gamma" not in preview:
            raise GammaChainError("Preflight plan did not return a Gamma mint quote.")

        def _parse_preview_field(key: str, *, default_when_blocked: Decimal | None = None) -> Decimal:
            raw_val = preview.get(key)
            if raw_val is None:
                if blocks and default_when_blocked is not None:
                    return default_when_blocked
                raise GammaChainError(f"Preflight plan missing required preview field {key!r}.")
            try:
                return parse_sdk_decimal(raw_val, label=key)
            except ValueError as exc:
                raise GammaChainError(f"Invalid preflight preview field {key!r}: {redact_text(str(exc))}") from None

        dep_bal = preview.get("deposit_balance_gamma")
        cap_val = preview.get("daily_spend_cap_gamma")
        try:
            dep_bal_dec = None if dep_bal is None else parse_sdk_decimal(dep_bal, label="deposit_balance_gamma")
            cap_val_dec = None if cap_val is None else parse_sdk_decimal(cap_val, label="daily_spend_cap_gamma")
        except ValueError as exc:
            raise GammaChainError(f"Invalid preflight preview balance/cap: {redact_text(str(exc))}") from None

        return MintQuote(
            quoted_gamma=_parse_preview_field("gamma", default_when_blocked=Decimal("0")),
            minimum_gamma=_parse_preview_field("minimum_gamma", default_when_blocked=Decimal("0")),
            alpha_burned=_parse_preview_field("alpha_burned", default_when_blocked=Decimal("0")),
            tao_value=_parse_preview_field("tao_value", default_when_blocked=amount_tao),
            deposit_balance_gamma=dep_bal_dec,
            daily_spend_cap_gamma=cap_val_dec,
            blocks=blocks,
            warnings=warnings,
        )

    async def execute_mint_gamma(
        self,
        *,
        netuid: int,
        amount_tao: Decimal,
        daily_spend_cap_gamma: Decimal | None,
    ) -> MintExecutionResult:
        bt = _import_bittensor()
        # Instantiate wallet transiently so decrypted coldkey is not cached on self
        wallet = self._build_wallet(bt)
        try:
            _ensure_non_interactive_coldkey_ready(wallet)
            intent = self._build_mint_intent(
                bt=bt,
                netuid=netuid,
                amount_tao=amount_tao,
                daily_spend_cap_gamma=daily_spend_cap_gamma,
            )
            async with bt.Subtensor(self.settings.bt_network) as client:
                result = await asyncio.wait_for(
                    client.execute(intent, wallet),
                    timeout=self.settings.http_timeout_seconds,
                )
        except TimeoutError as exc:
            raise GammaChainError(
                f"Timed out waiting for MintGamma execution on network {self.settings.bt_network!r}."
            ) from exc
        except (BittensorUnavailableError, GammaChainError):
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize arbitrary SDK errors
            raise GammaChainError(f"MintGamma execution failed: {redact_text(str(exc))}") from None
        finally:
            wallet = None

        # Fail closed: require explicit success is True
        success = getattr(result, "success", None) is True
        data = getattr(result, "data", None) or {}
        minted = data.get("minted") if isinstance(data, dict) else None

        gamma_minted: Decimal | None = None
        tao_value: Decimal | None = None
        cap_gamma = daily_spend_cap_gamma

        # Parse post-broadcast payload defensively so formatting noise never crashes audit reconciliation
        if isinstance(minted, dict):
            for key, target in (
                ("gamma", "gamma"),
                ("tao_value", "tao_value"),
                ("daily_spend_cap_gamma", "cap"),
            ):
                if minted.get(key) is not None:
                    try:
                        parsed_val = parse_sdk_decimal(minted[key], label=key)
                    except ValueError:
                        continue
                    if target == "gamma":
                        gamma_minted = parsed_val
                    elif target == "tao_value":
                        tao_value = parsed_val
                    else:
                        cap_gamma = parsed_val

        raw_msg = getattr(result, "message", None)
        safe_msg = None if raw_msg is None else redact_text(str(raw_msg))

        return MintExecutionResult(
            success=success,
            tx_hash=_normalize_hash(
                getattr(result, "extrinsic_hash", None) or getattr(result, "tx_hash", None)
            ),
            block_hash=_normalize_hash(getattr(result, "block_hash", None)),
            gamma_minted=gamma_minted,
            tao_value=tao_value,
            daily_spend_cap_gamma=cap_gamma,
            message=safe_msg,
        )

    def sign_http_request(
        self,
        *,
        method: str,
        path: str,
        body: bytes,
        receiver_ss58: str,
    ) -> dict[str, str]:
        bt = _import_bittensor()
        wallet = self._build_wallet(bt)
        try:
            signed = bt.http_auth.sign(
                wallet,
                method=method.upper(),
                path=path,
                body=body,
                receiver_ss58=receiver_ss58,
            )
            return dict(signed)
        except BittensorUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize arbitrary SDK errors
            raise GammaChainError(f"Failed to sign btauth/1 request: {redact_text(str(exc))}") from None
        finally:
            wallet = None
