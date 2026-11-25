"""Local append-only audit logger, locking, and daily spend cap enforcement (~/.entertao/usage.jsonl)."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import sys
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from .config import Settings
from .money import format_decimal, parse_decimal_amount

_IN_PROCESS_LOCKS: dict[str, asyncio.Lock] = {}

# Write-ahead status for a provider call, appended under the ledger lock BEFORE signing.
# The daily call budget counts these records, so concurrent or crashed calls still count.
CALL_DISPATCHED_STATUS = "dispatched"

# Mint statuses that keep counting against the daily cap.
_COUNTED_MINT_STATUSES = frozenset({"minted", "submitted", "success", "reserved", "uncertain"})


class SpendLimitExceededError(RuntimeError):
    """Raised when a requested Gamma mint exceeds local per-mint or daily spend guardrails."""


class AuditLogCorruptError(SpendLimitExceededError):
    """Raised when usage.jsonl cannot be safely parsed (fail-closed daily spend enforcement)."""


class AuditRecord(BaseModel):
    """One sanitized audit record written to ~/.entertao/usage.jsonl.

    Never contains private keys, signatures, auth headers, or request/response bodies.
    """

    model_config = ConfigDict(frozen=True)

    timestamp: str
    event: Literal["mint_gamma", "call_gamma_service"]
    network: str
    netuid: int | None = None
    service_id: str | None = None
    reservation_id: str | None = None
    amount_usd: str | None = None
    amount_tao: str | None = None
    amount_rao: int | None = None
    tx_hash: str | None = None
    status: str


def _acquire_os_file_lock(lock_path: Path) -> int:
    parent = lock_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(parent, stat.S_IRWXU)
    if lock_path.is_symlink():
        raise AuditLogCorruptError(f"Refusing to follow symlink at audit lock path: {lock_path}")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        if sys.platform != "win32":
            import fcntl

            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\x00")
                os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    except Exception:
        os.close(fd)
        raise
    return fd


def _release_os_file_lock(fd: int) -> None:
    try:
        if sys.platform != "win32":
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
        else:
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


class UsageAuditLog:
    """Append-only JSONL ledger with 0o600 file permissions, locking, and UTC daily spend tracking."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def _get_process_lock(self) -> asyncio.Lock:
        key = str(self.path.resolve())
        lock = _IN_PROCESS_LOCKS.get(key)
        if lock is None:
            lock = asyncio.Lock()
            _IN_PROCESS_LOCKS[key] = lock
        return lock

    @asynccontextmanager
    async def locked(self) -> AsyncIterator[None]:
        """Serialize spend checks and mints across concurrent tasks and OS processes."""
        lock_path = self.path.with_name(f"{self.path.name}.lock")
        async with self._get_process_lock():
            fd = await asyncio.to_thread(_acquire_os_file_lock, lock_path)
            try:
                yield
            finally:
                await asyncio.to_thread(_release_os_file_lock, fd)

    def _ensure_parent_dir(self) -> None:
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            os.chmod(parent, stat.S_IRWXU)  # 0o700

    def append(self, record: AuditRecord) -> None:
        """Append a single sanitized AuditRecord line atomically with 0o600 permissions and O_NOFOLLOW."""
        self._ensure_parent_dir()
        if self.path.is_symlink():
            raise AuditLogCorruptError(f"Refusing to write to symlink audit log: {self.path}")

        line = json.dumps(record.model_dump(mode="json"), separators=(",", ":"))
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o600)
        try:
            if sys.platform != "win32":
                os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)  # 0o600 on fd
            os.write(fd, (line + "\n").encode("utf-8"))
            os.fsync(fd)  # durable before we broadcast/sign: a crash must not lose a reservation
        finally:
            os.close(fd)

    def reserve_mint(
        self,
        *,
        network: str,
        netuid: int,
        amount_usd: Decimal,
        amount_tao: Decimal,
        amount_rao: int,
        now: datetime | None = None,
    ) -> tuple[str, AuditRecord]:
        """Write-ahead reserve spend against the daily cap BEFORE broadcasting an on-chain mint."""
        reservation_id = uuid.uuid4().hex
        record = self.log_mint(
            network=network,
            netuid=netuid,
            amount_usd=amount_usd,
            amount_tao=amount_tao,
            amount_rao=amount_rao,
            tx_hash=None,
            status="reserved",
            reservation_id=reservation_id,
            now=now,
        )
        return reservation_id, record

    def finalize_mint(
        self,
        *,
        reservation_id: str,
        network: str,
        netuid: int,
        amount_usd: Decimal,
        amount_tao: Decimal,
        amount_rao: int,
        tx_hash: str | None,
        status: Literal["minted", "failed", "uncertain"],
        now: datetime | None = None,
    ) -> AuditRecord:
        """Append the final outcome for a prior write-ahead reservation.

        ``"uncertain"`` (broadcast happened but the outcome is unclear) keeps counting against the
        daily cap exactly like ``"reserved"``; only ``"failed"`` (definitely not broadcast) releases it.
        """
        return self.log_mint(
            network=network,
            netuid=netuid,
            amount_usd=amount_usd,
            amount_tao=amount_tao,
            amount_rao=amount_rao,
            tx_hash=tx_hash,
            status=status,
            reservation_id=reservation_id,
            now=now,
        )

    def log_mint(
        self,
        *,
        network: str,
        netuid: int,
        amount_usd: Decimal,
        amount_tao: Decimal,
        amount_rao: int,
        tx_hash: str | None,
        status: str,
        reservation_id: str | None = None,
        now: datetime | None = None,
    ) -> AuditRecord:
        ts = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
        record = AuditRecord(
            timestamp=ts,
            event="mint_gamma",
            network=network,
            netuid=netuid,
            reservation_id=reservation_id,
            amount_usd=format_decimal(amount_usd),
            amount_tao=format_decimal(amount_tao),
            amount_rao=amount_rao,
            tx_hash=tx_hash,
            status=status,
        )
        self.append(record)
        return record

    def log_service_call(
        self,
        *,
        network: str,
        netuid: int | None,
        service_id: str,
        status: str,
        now: datetime | None = None,
    ) -> AuditRecord:
        ts = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
        record = AuditRecord(
            timestamp=ts,
            event="call_gamma_service",
            network=network,
            netuid=netuid,
            service_id=service_id,
            status=status,
        )
        self.append(record)
        return record

    def _load_records(self) -> list[tuple[int, dict[str, Any], date]]:
        """Parse and validate every ledger line, failing closed on any corruption.

        Returns ``(line_no, record, utc_date)`` tuples. Raises ``AuditLogCorruptError`` if the
        ledger is a symlink, unreadable, or contains corrupt JSON / non-object lines / invalid
        timestamps, so corruption can never silently reset spend or call tracking.
        """
        if self.path.is_symlink():
            raise AuditLogCorruptError(f"Refusing to read symlink audit log: {self.path}")
        if not self.path.exists():
            return []
        try:
            raw_text = self.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise AuditLogCorruptError(f"Unable to read audit log {self.path}: {exc}") from exc

        records: list[tuple[int, dict[str, Any], date]] = []
        for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditLogCorruptError(
                    f"Corrupt JSON in audit log {self.path} at line {line_no}; failing closed."
                ) from exc
            if not isinstance(data, dict):
                raise AuditLogCorruptError(
                    f"Malformed audit record (expected object) in {self.path} at line {line_no}; failing closed."
                )
            ts_raw = data.get("timestamp")
            if not isinstance(ts_raw, str):
                raise AuditLogCorruptError(
                    f"Missing or invalid timestamp in {self.path} at line {line_no}; failing closed."
                )
            try:
                record_date = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).astimezone(UTC).date()
            except ValueError as exc:
                raise AuditLogCorruptError(
                    f"Invalid ISO timestamp in {self.path} at line {line_no}; failing closed."
                ) from exc
            records.append((line_no, data, record_date))
        return records

    def verify_healthy(self) -> None:
        """Fail closed (``AuditLogCorruptError``) unless the ledger is a readable, uncorrupted regular file."""
        self._load_records()

    def daily_minted_usd(self, *, network: str | None = None, now: datetime | None = None) -> Decimal:
        """Sum exact USD minted, reserved, or uncertain today (UTC).

        When ``network`` is given, only records for that network count (``test`` and ``finney``
        never mix). Fails closed (raises ``AuditLogCorruptError``) if ``usage.jsonl`` contains
        corrupt JSON, invalid timestamps, or malformed ``amount_usd`` values.
        """
        today = (now or datetime.now(UTC)).astimezone(UTC).date()
        legacy_total = Decimal("0")
        reservations: dict[str, tuple[str, Decimal]] = {}

        for line_no, data, record_date in self._load_records():
            if data.get("event") != "mint_gamma" or record_date != today:
                continue
            if network is not None and data.get("network") != network:
                continue

            status = str(data.get("status") or "")
            amt_raw = data.get("amount_usd")
            if amt_raw is None:
                raise AuditLogCorruptError(
                    f"Missing amount_usd for mint_gamma in {self.path} at line {line_no}; failing closed."
                )
            try:
                amount = parse_decimal_amount(str(amt_raw), label="audit.amount_usd")
            except (TypeError, ValueError) as exc:
                raise AuditLogCorruptError(
                    f"Invalid amount_usd in {self.path} at line {line_no}; failing closed."
                ) from exc

            res_id = data.get("reservation_id")
            if isinstance(res_id, str) and res_id:
                prev = reservations.get(res_id)
                prev_amt = prev[1] if prev is not None else Decimal("0")
                if status == "failed":
                    reservations[res_id] = ("failed", Decimal("0"))
                elif status == "reserved":
                    if prev is None:
                        reservations[res_id] = ("reserved", amount)
                elif status in _COUNTED_MINT_STATUSES:
                    # minted/uncertain: never count less than what was reserved
                    reservations[res_id] = (status, max(amount, prev_amt))
                else:
                    raise AuditLogCorruptError(
                        f"Unknown mint_gamma status {status!r} in {self.path} at line {line_no}; failing closed."
                    )
            else:
                if status in _COUNTED_MINT_STATUSES:
                    legacy_total += amount
                elif status != "failed":
                    raise AuditLogCorruptError(
                        f"Unknown mint_gamma status {status!r} in {self.path} at line {line_no}; failing closed."
                    )

        reserved_total = sum((amt for st, amt in reservations.values() if st != "failed"), Decimal("0"))
        return legacy_total + reserved_total

    def daily_call_count(self, *, network: str | None = None, now: datetime | None = None) -> int:
        """Count provider calls dispatched today (UTC), optionally scoped to ``network``.

        Counts write-ahead ``dispatched`` records, so calls that crashed mid-flight still count.
        Fails closed on ledger corruption like ``daily_minted_usd``.
        """
        today = (now or datetime.now(UTC)).astimezone(UTC).date()
        count = 0
        for _line_no, data, record_date in self._load_records():
            if data.get("event") != "call_gamma_service" or record_date != today:
                continue
            if network is not None and data.get("network") != network:
                continue
            if data.get("status") == CALL_DISPATCHED_STATUS:
                count += 1
        return count


def enforce_spend_guardrails(
    *,
    mint_usd: Decimal,
    settings: Settings,
    already_minted_today_usd: Decimal,
) -> None:
    """Enforce ENTERTAO_MAX_MINT_USD and ENTERTAO_DAILY_CAP_USD before any on-chain mint."""
    if mint_usd > settings.max_mint_usd:
        raise SpendLimitExceededError(
            f"Requested mint of ${format_decimal(mint_usd)} exceeds ENTERTAO_MAX_MINT_USD "
            f"(${format_decimal(settings.max_mint_usd)})."
        )
    projected_daily = already_minted_today_usd + mint_usd
    if projected_daily > settings.daily_cap_usd:
        remaining = max(Decimal("0"), settings.daily_cap_usd - already_minted_today_usd)
        raise SpendLimitExceededError(
            f"Requested mint of ${format_decimal(mint_usd)} would bring today's total to "
            f"${format_decimal(projected_daily)}, exceeding ENTERTAO_DAILY_CAP_USD "
            f"(${format_decimal(settings.daily_cap_usd)}; remaining today: ${format_decimal(remaining)})."
        )
