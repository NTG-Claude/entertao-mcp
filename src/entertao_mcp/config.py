"""Configuration for entertao-mcp (security-first defaults)."""

from __future__ import annotations

import os
from decimal import Decimal
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .money import parse_decimal_amount

DEFAULT_REGISTRY_BASE_URL = "https://entertao.com"
DEFAULT_HTTP_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
MAX_REQUEST_BYTES = 1 * 1024 * 1024  # 1 MiB hard cap


def _parse_bool(raw: str | None, *, default: bool) -> bool:
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError(f"Invalid boolean environment value: {raw!r}")


def _parse_csv_set(raw: str | None) -> list[str]:
    if raw is None:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_operation_ids(raw: str | None) -> frozenset[str]:
    """Parse ENTERTAO_ALLOW_OPERATIONS (comma-separated operation_ids)."""
    return frozenset(_parse_csv_set(raw))


def _parse_netuids(raw: str | None) -> frozenset[int]:
    """Parse ENTERTAO_ALLOWED_NETUIDS (comma-separated non-negative integers)."""
    netuids: set[int] = set()
    for part in _parse_csv_set(raw):
        if not part.isdigit():
            raise ValueError(f"ENTERTAO_ALLOWED_NETUIDS must contain non-negative integers, got {part!r}")
        netuids.add(int(part))
    return frozenset(netuids)


def _parse_non_negative_int(raw: str | None, *, default: int, env_name: str) -> int:
    if raw is None or not raw.strip():
        return default
    value = raw.strip()
    if not value.isdigit():
        raise ValueError(f"{env_name} must be a non-negative integer, got {raw!r}")
    return int(value)


def _parse_decimal(raw: str | None, *, default: str, env_name: str) -> Decimal:
    value = default if raw is None or not raw.strip() else raw.strip()
    return parse_decimal_amount(value, label=env_name)


class Settings(BaseModel):
    """Runtime settings loaded from environment variables."""

    model_config = ConfigDict(frozen=True)

    registry_base_url: str = Field(default=DEFAULT_REGISTRY_BASE_URL)
    bt_network: Literal["test", "finney", "local"] = Field(default="test")
    bt_wallet_name: str = Field(default="default")
    bt_hotkey_name: str = Field(default="default")
    bt_wallet_path: str | None = Field(default=None)

    max_mint_usd: Decimal = Field(default=Decimal("2.00"))
    daily_cap_usd: Decimal = Field(default=Decimal("5.00"))
    auto_mint: bool = Field(default=False)
    allowed_netuids: frozenset[int] = Field(default_factory=frozenset)

    # Operator policy for direct provider calls (call_gamma_service)
    allow_operations: frozenset[str] = Field(default_factory=frozenset)
    allow_undocumented: bool = Field(default=False)
    max_daily_calls: int = Field(default=50, ge=0)
    require_onchain_cap: bool = Field(default=True)

    usage_log_path: Path = Field(default_factory=lambda: Path.home() / ".entertao" / "usage.jsonl")
    http_timeout_seconds: float = Field(default=DEFAULT_HTTP_TIMEOUT_SECONDS)
    max_response_bytes: int = Field(default=MAX_RESPONSE_BYTES)
    max_request_bytes: int = Field(default=MAX_REQUEST_BYTES)
    allowed_provider_ports: tuple[int, ...] = Field(default=(443,))

    @field_validator("registry_base_url")
    @classmethod
    def _validate_registry_url(cls, value: str) -> str:
        stripped = value.strip().rstrip("/")
        parsed = urlparse(stripped)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError("ENTERTAO_REGISTRY_URL must use https:// with a valid hostname")
        if parsed.username or parsed.password:
            raise ValueError("ENTERTAO_REGISTRY_URL must not contain userinfo credentials")
        if parsed.query or parsed.fragment:
            raise ValueError("ENTERTAO_REGISTRY_URL must not contain query or fragment")
        return stripped

    @classmethod
    def from_env(cls) -> Settings:
        """Load settings from environment variables with safe testnet-first defaults."""
        network = os.getenv("BT_NETWORK", "test").strip().lower() or "test"
        if network not in {"test", "finney", "local"}:
            raise ValueError(f"BT_NETWORK must be 'test', 'finney', or 'local', got {network!r}")
        usage_path_env = os.getenv("ENTERTAO_USAGE_LOG_PATH")
        usage_log_path = (
            Path(usage_path_env).expanduser() if usage_path_env else Path.home() / ".entertao" / "usage.jsonl"
        )
        return cls(
            registry_base_url=os.getenv("ENTERTAO_REGISTRY_URL", DEFAULT_REGISTRY_BASE_URL),
            bt_network=network,  # type: ignore[arg-type]
            bt_wallet_name=os.getenv("BT_WALLET_NAME", "default").strip() or "default",
            bt_hotkey_name=os.getenv("BT_HOTKEY_NAME", "default").strip() or "default",
            bt_wallet_path=os.getenv("BT_WALLET_PATH") or None,
            max_mint_usd=_parse_decimal(
                os.getenv("ENTERTAO_MAX_MINT_USD"),
                default="2.00",
                env_name="ENTERTAO_MAX_MINT_USD",
            ),
            daily_cap_usd=_parse_decimal(
                os.getenv("ENTERTAO_DAILY_CAP_USD"),
                default="5.00",
                env_name="ENTERTAO_DAILY_CAP_USD",
            ),
            auto_mint=_parse_bool(os.getenv("ENTERTAO_AUTO_MINT"), default=False),
            allowed_netuids=_parse_netuids(os.getenv("ENTERTAO_ALLOWED_NETUIDS")),
            allow_operations=_parse_operation_ids(os.getenv("ENTERTAO_ALLOW_OPERATIONS")),
            allow_undocumented=_parse_bool(os.getenv("ENTERTAO_ALLOW_UNDOCUMENTED"), default=False),
            max_daily_calls=_parse_non_negative_int(
                os.getenv("ENTERTAO_MAX_DAILY_CALLS"),
                default=50,
                env_name="ENTERTAO_MAX_DAILY_CALLS",
            ),
            require_onchain_cap=_parse_bool(os.getenv("ENTERTAO_REQUIRE_ONCHAIN_CAP"), default=True),
            usage_log_path=usage_log_path,
        )
