"""Exact financial math for TAO, RAO, Gamma, and USD.

Floats are strictly forbidden for user/financial inputs. All calculations use
``decimal.Decimal``, exact ``fractions.Fraction``, or integer base units
(RAO / gamma units, both 10^9).
"""

from __future__ import annotations

from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from fractions import Fraction
from typing import Any

RAO_PER_TAO = 1_000_000_000
GAMMA_UNITS_PER_GAMMA = 1_000_000_000
MIN_GAMMA_USD = Decimal("0.1")
MAX_DECIMAL_AMOUNT = Decimal("1000000000")

_NINE_PLACES = Decimal("0.000000001")


def parse_decimal_amount(raw: str | Decimal | int, *, label: str = "amount") -> Decimal:
    """Parse an exact non-negative finite Decimal with at most 9 decimal places.

    Explicitly rejects Python ``float`` and ``bool`` inputs and bounds magnitude
    to prevent Decimal overflow or string-formatting DoS.
    """
    if isinstance(raw, (float, bool)):
        raise TypeError(f"{label} must be a decimal string, Decimal, or int — never float.")
    try:
        value = raw if isinstance(raw, Decimal) else Decimal(str(raw).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"{label} must be a valid decimal number, got {raw!r}.") from exc

    if not value.is_finite() or value < Decimal("0"):
        raise ValueError(f"{label} must be a non-negative finite number, got {raw!r}.")

    if value > MAX_DECIMAL_AMOUNT:
        raise ValueError(f"{label} exceeds maximum supported magnitude ({MAX_DECIMAL_AMOUNT}), got {raw!r}.")

    normalized = value.normalize()
    exponent = normalized.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -9:
        raise ValueError(f"{label} cannot have more than 9 decimal places, got {raw!r}.")
    return value


def parse_sdk_decimal(raw: Any, *, label: str = "amount") -> Decimal:
    """Parse a non-negative numeric value returned by the bittensor SDK.

    Normalizes IEEE-754 float artifacts or >9-decimal chain strings cleanly to
    9 decimal places so post-broadcast SDK parsing never throws on precision noise.
    """
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"{label} must be a valid decimal number, got {raw!r}.")
    try:
        value = raw if isinstance(raw, Decimal) else Decimal(str(raw).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"{label} must be a valid decimal number, got {raw!r}.") from exc

    if not value.is_finite() or value < Decimal("0"):
        raise ValueError(f"{label} must be a non-negative finite number, got {raw!r}.")
    if value > MAX_DECIMAL_AMOUNT:
        raise ValueError(f"{label} exceeds maximum supported magnitude ({MAX_DECIMAL_AMOUNT}), got {raw!r}.")

    return value.quantize(_NINE_PLACES, rounding=ROUND_HALF_EVEN)


def parse_usd(raw: str | Decimal | int, *, label: str = "target_usd") -> Decimal:
    """Parse a positive USD / Gamma amount as exact Decimal."""
    value = parse_decimal_amount(raw, label=label)
    if value <= Decimal("0"):
        raise ValueError(f"{label} must be greater than 0, got {raw!r}.")
    return value


def _decimal_to_base_units(
    value: Decimal,
    *,
    units_per_whole: int,
    unit_name: str,
    base_unit_name: str,
    func_name: str,
) -> int:
    if isinstance(value, (float, bool)) or not isinstance(value, Decimal):
        raise TypeError(f"{func_name} requires a Decimal.")
    if not value.is_finite() or value < Decimal("0"):
        raise ValueError(f"{unit_name} amount must be non-negative and finite, got {value!r}.")
    if value > MAX_DECIMAL_AMOUNT:
        raise ValueError(f"{unit_name} amount exceeds maximum supported magnitude, got {value!r}.")

    normalized = value.normalize()
    exponent = normalized.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -9:
        raise ValueError(f"{unit_name} amount has sub-{base_unit_name} precision: {value!r}.")

    frac = Fraction(value) * units_per_whole
    if frac.denominator != 1:
        raise ValueError(f"{unit_name} amount has sub-{base_unit_name} precision: {value!r}.")
    return frac.numerator


def _base_units_to_decimal(
    units: int,
    *,
    units_per_whole: int,
    base_unit_name: str,
    func_name: str,
) -> Decimal:
    if isinstance(units, bool) or not isinstance(units, int):
        raise TypeError(f"{func_name} requires an int.")
    if units < 0:
        raise ValueError(f"{base_unit_name} must be non-negative, got {units!r}.")
    whole, frac = divmod(units, units_per_whole)
    return Decimal(f"{whole}.{frac:09d}")


def tao_to_rao(tao: Decimal) -> int:
    """Convert an exact TAO Decimal to integer RAO."""
    return _decimal_to_base_units(
        tao,
        units_per_whole=RAO_PER_TAO,
        unit_name="TAO",
        base_unit_name="RAO",
        func_name="tao_to_rao",
    )


def rao_to_tao(rao: int) -> Decimal:
    """Convert integer RAO to an exact TAO Decimal."""
    return _base_units_to_decimal(
        rao,
        units_per_whole=RAO_PER_TAO,
        base_unit_name="RAO",
        func_name="rao_to_tao",
    )


def usd_to_gamma_units(usd: Decimal) -> int:
    """Convert USD / Gamma Decimal to integer on-chain gamma units (10^9 per gamma)."""
    return _decimal_to_base_units(
        usd,
        units_per_whole=GAMMA_UNITS_PER_GAMMA,
        unit_name="Gamma",
        base_unit_name="gamma-unit",
        func_name="usd_to_gamma_units",
    )


def gamma_units_to_usd(units: int) -> Decimal:
    """Convert integer on-chain gamma units to exact Decimal USD / Gamma."""
    return _base_units_to_decimal(
        units,
        units_per_whole=GAMMA_UNITS_PER_GAMMA,
        base_unit_name="Gamma units",
        func_name="gamma_units_to_usd",
    )


def usd_to_tao_ceil_rao(usd: Decimal, tao_usd_price: Decimal) -> tuple[Decimal, int]:
    """Convert a USD amount to TAO and RAO using exact rational math, rounded UP to 1 RAO.

    Uses ``fractions.Fraction`` so the ceiling calculation is completely immune to
    global ``decimal.getcontext()`` precision limits and double-rounding.
    """
    if isinstance(usd, (float, bool)) or not isinstance(usd, Decimal):
        raise TypeError("usd must be a Decimal.")
    if isinstance(tao_usd_price, (float, bool)) or not isinstance(tao_usd_price, Decimal):
        raise TypeError("tao_usd_price must be a Decimal.")
    if not tao_usd_price.is_finite() or tao_usd_price <= Decimal("0"):
        raise ValueError(f"tao_usd_price must be positive and finite, got {tao_usd_price!r}.")
    if not usd.is_finite() or usd < Decimal("0"):
        raise ValueError(f"usd must be non-negative and finite, got {usd!r}.")

    rao_exact = (Fraction(usd) * RAO_PER_TAO) / Fraction(tao_usd_price)
    rao_ceil = -(-rao_exact.numerator // rao_exact.denominator)
    return rao_to_tao(rao_ceil), rao_ceil


def format_decimal(value: Decimal) -> str:
    """Format a finite Decimal without scientific notation or trailing noise."""
    if not value.is_finite():
        raise ValueError(f"Cannot format non-finite Decimal: {value!r}")
    normalized = value.normalize()
    if normalized == 0:
        return "0"
    text = format(normalized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"
