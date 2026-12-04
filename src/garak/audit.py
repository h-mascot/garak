"""Append-only 0600 JSONL audit writer with fsync, rotation, torn-tail recovery, and fail-closed outage handling."""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from garak.clock import Clock, SystemClock
from garak.errors import AuditUnavailableError, SecurityPathError
from garak.security import (
    atomic_write_private_file,
    ensure_private_dir,
    open_private_append,
    validate_private_dir,
    validate_private_file,
)

SEGMENT_RE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})-(\d{4})\.jsonl$")


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class AuditWriter:
    """Single-writer durable JSONL audit logger under ~/.garak/audit/ (mode 0600)."""

    def __init__(
        self,
        audit_dir: Path,
        state_dir: Path,
        *,
        root: Path | None = None,
        max_bytes: int = 10 * 1024 * 1024,
        clock: Clock | None = None,
        fault_hook: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._audit_dir = audit_dir
        self._state_dir = state_dir
        self._root = root
        self._max_bytes = max_bytes
        self._clock = clock or SystemClock()
        self.fault_hook = fault_hook

        self._lock = threading.Lock()
        self._fd: int | None = None
        self._current_path: Path | None = None
        self._current_date: str | None = None
        self._current_seq: int = 0
        self._current_size: int = 0

        self._healthy: bool = False
        self._outage_started_utc: str | None = None
        self._write_failure_count: int = 0
        self._status_path = self._state_dir / "audit_status.json"

        self._startup_open()

    @property
    def is_healthy(self) -> bool:
        return self._healthy

    @property
    def write_failure_count(self) -> int:
        return self._write_failure_count

    @property
    def current_segment_path(self) -> Path | None:
        return self._current_path

    def _write_status_signal(self, state: str, *, reason: str | None = None) -> None:
        """Write a value-free local status signal file for audit health."""
        try:
            payload = {
                "state": state,
                "reason": reason,
                "updated_at": _utc_iso(self._clock.utc_now()),
                "write_failure_count": self._write_failure_count,
                "outage_started_at": self._outage_started_utc,
            }
            atomic_write_private_file(
                self._status_path,
                (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"),
                root=self._root,
            )
        except Exception:
            # Disk may be completely full; status signal is best-effort while fail-closed stays active.
            pass

    def _list_segments(self) -> list[tuple[str, int, Path]]:
        segments: list[tuple[str, int, Path]] = []
        if not self._audit_dir.exists():
            return segments
        for entry in self._audit_dir.iterdir():
            m = SEGMENT_RE.match(entry.name)
            if m:
                segments.append((m.group(1), int(m.group(2)), entry))
        segments.sort(key=lambda item: (item[0], item[1]))
        return segments

    def _has_torn_tail(self, path: Path) -> bool:
        try:
            validate_private_file(path, root=self._root)
            size = path.stat().st_size
            if size == 0:
                return False
            with open(path, "rb") as fh:
                if size > 65536:
                    fh.seek(size - 65536)
                tail = fh.read()
            if not tail.endswith(b"\n"):
                return True
            lines = tail.splitlines()
            if not lines:
                return False
            last_line = lines[-1]
            json.loads(last_line.decode("utf-8"))
            return False
        except Exception:
            return True

    def _close_fd_locked(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def _open_segment_locked(self, date_str: str, seq: int) -> None:
        self._close_fd_locked()
        validate_private_dir(self._audit_dir, root=self._root)
        path = self._audit_dir / f"audit-{date_str}-{seq:04d}.jsonl"
        fd = open_private_append(path, root=self._root)
        size = os.fstat(fd).st_size
        self._fd = fd
        self._current_path = path
        self._current_date = date_str
        self._current_seq = seq
        self._current_size = size

    def _startup_open(self) -> None:
        with self._lock:
            try:
                ensure_private_dir(self._audit_dir, root=self._root)
                ensure_private_dir(self._state_dir, root=self._root)
                today = self._clock.utc_now().strftime("%Y-%m-%d")
                segments = self._list_segments()

                torn_segment: str | None = None
                if segments:
                    last_date, last_seq, last_path = segments[-1]
                    if self._has_torn_tail(last_path):
                        torn_segment = last_path.name
                        if last_date == today:
                            self._open_segment_locked(today, last_seq + 1)
                        else:
                            self._open_segment_locked(today, 1)
                    elif last_date == today and last_path.stat().st_size < self._max_bytes:
                        self._open_segment_locked(today, last_seq)
                    elif last_date == today:
                        self._open_segment_locked(today, last_seq + 1)
                    else:
                        self._open_segment_locked(today, 1)
                else:
                    self._open_segment_locked(today, 1)

                self._healthy = True
                self._write_status_signal("ready")

                if torn_segment is not None:
                    self._write_record_locked(
                        {
                            "ts": _utc_iso(self._clock.utc_now()),
                            "request_id": None,
                            "operation": "audit_recovery",
                            "agent_id": None,
                            "agent_name": None,
                            "key_id": None,
                            "item_name": None,
                            "item_name_digest": None,
                            "peer_ip": None,
                            "peer_uid": os.geteuid(),
                            "result": "ok",
                            "reason": "torn_tail_detected",
                            "http_status": None,
                            "previous_segment": torn_segment,
                        }
                    )
            except (SecurityPathError, OSError, AuditUnavailableError):
                self._healthy = False
                self._outage_started_utc = _utc_iso(self._clock.utc_now())
                self._write_failure_count += 1
                self._write_status_signal("audit_unavailable", reason="startup_open_failed")

    def _maybe_rotate_locked(self, next_line_len: int) -> None:
        today = self._clock.utc_now().strftime("%Y-%m-%d")
        if self._fd is None or self._current_date != today:
            # Find next unused sequence for today.
            existing = [seq for d, seq, _p in self._list_segments() if d == today]
            next_seq = (max(existing) + 1) if existing else 1
            self._open_segment_locked(today, next_seq)
            return
        if self._current_size > 0 and (self._current_size + next_line_len) > self._max_bytes:
            self._open_segment_locked(today, self._current_seq + 1)

    def _write_record_locked(self, record: dict[str, Any]) -> None:
        if self.fault_hook is not None:
            self.fault_hook(record)
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        self._maybe_rotate_locked(len(line))
        assert self._fd is not None
        view = memoryview(line)
        written = 0
        while written < len(view):
            written += os.write(self._fd, view[written:])
        os.fsync(self._fd)
        self._current_size += len(line)

    def write(self, record: dict[str, Any]) -> None:
        """Append one structured audit record and fsync durably before returning."""
        with self._lock:
            if not self._healthy:
                raise AuditUnavailableError("audit_unavailable")
            if "ts" not in record:
                record = {"ts": _utc_iso(self._clock.utc_now()), **record}
            try:
                self._write_record_locked(record)
            except Exception as exc:
                self._healthy = False
                if self._outage_started_utc is None:
                    self._outage_started_utc = _utc_iso(self._clock.utc_now())
                self._write_failure_count += 1
                self._close_fd_locked()
                self._write_status_signal("audit_unavailable", reason="write_failed")
                raise AuditUnavailableError("audit_write_failed") from exc

    def probe_and_recover(self) -> bool:
        """Verify durable audit writeability; if recovering from an outage, mark the gap."""
        with self._lock:
            if self._healthy:
                try:
                    validate_private_dir(self._audit_dir, root=self._root)
                    if self._current_path is not None:
                        validate_private_file(self._current_path, root=self._root)
                    return True
                except (SecurityPathError, OSError):
                    self._healthy = False
                    if self._outage_started_utc is None:
                        self._outage_started_utc = _utc_iso(self._clock.utc_now())
                    self._write_failure_count += 1
                    self._close_fd_locked()
                    self._write_status_signal("audit_unavailable", reason="probe_failed")
                    return False

            # Attempt recovery by opening a fresh segment and writing a durable gap record.
            try:
                today = self._clock.utc_now().strftime("%Y-%m-%d")
                existing = [seq for d, seq, _p in self._list_segments() if d == today]
                next_seq = (max(existing) + 1) if existing else 1
                self._open_segment_locked(today, next_seq)
                recovered_at = _utc_iso(self._clock.utc_now())
                gap_record = {
                    "ts": recovered_at,
                    "request_id": None,
                    "operation": "audit_recovery",
                    "agent_id": None,
                    "agent_name": None,
                    "key_id": None,
                    "item_name": None,
                    "item_name_digest": None,
                    "peer_ip": None,
                    "peer_uid": os.geteuid(),
                    "result": "ok",
                    "reason": "audit_outage_gap",
                    "http_status": None,
                    "outage_started_at": self._outage_started_utc,
                    "recovered_at": recovered_at,
                }
                self._write_record_locked(gap_record)
                self._healthy = True
                self._outage_started_utc = None
                self._write_status_signal("ready")
                return True
            except Exception:
                self._close_fd_locked()
                self._healthy = False
                self._write_status_signal("audit_unavailable", reason="recovery_probe_failed")
                return False

    def read_recent_records(self, since_utc: datetime) -> list[dict[str, Any]]:
        """Read valid audit records with timestamp >= since_utc for restart window rebuild."""
        records: list[dict[str, Any]] = []
        with self._lock:
            segments = self._list_segments()
        # Only inspect the last few segments (today and yesterday at most).
        for _date_str, _seq, seg_path in segments[-4:]:
            try:
                validate_private_file(seg_path, root=self._root)
                with open(seg_path, "r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        ts_str = rec.get("ts")
                        if not isinstance(ts_str, str):
                            continue
                        try:
                            ts_dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        except ValueError:
                            continue
                        if ts_dt >= since_utc:
                            records.append(rec)
            except Exception:
                continue
        return records

    def close(self) -> None:
        with self._lock:
            self._close_fd_locked()
