"""Rolling-window anomaly detectors and private 0600 alert queue with pending/ack/retry."""

from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from garak.clock import Clock, SystemClock
from garak.security import (
    atomic_write_private_file,
    ensure_private_dir,
    open_private_append,
    validate_private_file,
)


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class AlertManager:
    """Implements the three anomaly detectors and a private 0600 alert queue.

    Rules:
    1. rapid_distinct_reads (warning): >= 10 distinct canonical item names successfully
       fetched/checked by one agent_id in rolling 60s (across all keys of that agent).
    2. unknown_source (critical): 1st request from an unlisted peer IP.
    3. repeated_denials (critical): >= 5 auth or scope denials in rolling 60s for one
       peer_ip OR for one cryptographically verified key_id.
    """

    def __init__(
        self,
        alerts_dir: Path,
        *,
        root: Path | None = None,
        clock: Clock | None = None,
        window_seconds: float = 60.0,
        coalesce_seconds: float = 60.0,
        rapid_reads_threshold: int = 10,
        repeated_denials_threshold: int = 5,
        notifier: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._alerts_dir = alerts_dir
        self._root = root
        self._clock = clock or SystemClock()
        self._window_seconds = window_seconds
        self._coalesce_seconds = coalesce_seconds
        self._rapid_reads_threshold = rapid_reads_threshold
        self._repeated_denials_threshold = repeated_denials_threshold
        self.notifier = notifier

        self._lock = threading.Lock()
        self._alerts_log_path = self._alerts_dir / "alerts.jsonl"
        self._state_path = self._alerts_dir / "state.json"

        # Rolling windows using monotonic timestamps.
        self._agent_reads: dict[str, list[tuple[float, str]]] = {}
        self._peer_denials: dict[str, list[float]] = {}
        self._key_denials: dict[str, list[float]] = {}
        self._unknown_source_counts: dict[str, list[float]] = {}

        # Coalescing state: (rule, subject) -> (last_emitted_mono, last_event_id)
        self._coalesce: dict[tuple[str, str], tuple[float, str]] = {}

        # Persistent alert queue keyed by event_id (ordered insertion).
        self._events: dict[str, dict[str, Any]] = {}

        ensure_private_dir(self._alerts_dir, root=self._root)
        self._load_state()

    def _load_state(self) -> None:
        if not self._state_path.exists():
            return
        validate_private_file(self._state_path, root=self._root)
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
        except Exception:
            return
        if isinstance(data, dict) and isinstance(data.get("events"), list):
            for ev in data["events"]:
                if isinstance(ev, dict) and isinstance(ev.get("event_id"), str):
                    self._events[ev["event_id"]] = ev

    def _save_state_locked(self) -> None:
        payload = {"events": list(self._events.values())}
        atomic_write_private_file(
            self._state_path,
            (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
                "utf-8"
            ),
            root=self._root,
        )

    def _append_log_locked(self, entry: dict[str, Any]) -> None:
        fd = open_private_append(self._alerts_log_path, root=self._root)
        try:
            line = (
                json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n"
            ).encode("utf-8")
            view = memoryview(line)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)

    def _prune_reads_locked(self, agent_id: str, now: float) -> list[tuple[float, str]]:
        items = [
            (ts, name)
            for ts, name in self._agent_reads.get(agent_id, [])
            if (now - ts) < self._window_seconds
        ]
        if items:
            self._agent_reads[agent_id] = items
        else:
            self._agent_reads.pop(agent_id, None)
        return items

    def _prune_ts_locked(self, bucket: dict[str, list[float]], key: str, now: float) -> list[float]:
        items = [ts for ts in bucket.get(key, []) if (now - ts) < self._window_seconds]
        if items:
            bucket[key] = items
        else:
            bucket.pop(key, None)
        return items

    def _emit_or_coalesce_locked(
        self,
        *,
        rule: str,
        severity: str,
        subject: str,
        count: int,
        peer_ip: str | None,
        agent_id: str | None,
        key_id: str | None,
        correlation_id: str | None,
        now: float,
    ) -> dict[str, Any] | None:
        coalesce_key = (rule, subject)
        prev = self._coalesce.get(coalesce_key)
        if prev is not None and (now - prev[0]) < self._coalesce_seconds:
            # Coalesce notification while updating observed count on the active alert.
            existing = self._events.get(prev[1])
            if existing is not None:
                existing["count"] = max(existing["count"], count)
                existing["coalesced_hits"] = existing.get("coalesced_hits", 0) + 1
                existing["last_seen_at"] = _utc_iso(self._clock.utc_now())
                self._save_state_locked()
            return None

        event_id = f"alrt_{secrets.token_hex(8)}"
        now_iso = _utc_iso(self._clock.utc_now())
        event: dict[str, Any] = {
            "event_id": event_id,
            "kind": "alert",
            "rule": rule,
            "severity": severity,
            "subject": subject,
            "ts": now_iso,
            "last_seen_at": now_iso,
            "count": count,
            "coalesced_hits": 0,
            "peer_ip": peer_ip,
            "agent_id": agent_id,
            "key_id": key_id,
            "correlation_id": correlation_id,
            "delivery_status": "pending",
            "attempts": 0,
            "last_error": None,
            "delivered_at": None,
            "acknowledged_at": None,
            "acknowledged_by": None,
        }
        self._events[event_id] = event
        self._coalesce[coalesce_key] = (now, event_id)
        self._deliver_attempt_locked(event)
        self._append_log_locked(event)
        self._save_state_locked()
        return dict(event)

    def _deliver_attempt_locked(self, event: dict[str, Any]) -> bool:
        if event["delivery_status"] != "pending":
            return True
        if self.notifier is None:
            return False
        event["attempts"] += 1
        try:
            self.notifier(dict(event))
            event["delivery_status"] = "delivered"
            event["delivered_at"] = _utc_iso(self._clock.utc_now())
            event["last_error"] = None
            return True
        except Exception as exc:
            event["delivery_status"] = "pending"
            event["last_error"] = type(exc).__name__
            return False

    def record_successful_read(
        self,
        *,
        agent_id: str,
        key_id: str,
        item_name: str,
        peer_ip: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            now = self._clock.monotonic()
            entries = self._prune_reads_locked(agent_id, now)
            entries.append((now, item_name))
            self._agent_reads[agent_id] = entries
            distinct_count = len({name for _ts, name in entries})
            if distinct_count >= self._rapid_reads_threshold:
                return self._emit_or_coalesce_locked(
                    rule="rapid_distinct_reads",
                    severity="warning",
                    subject=f"agent:{agent_id}",
                    count=distinct_count,
                    peer_ip=peer_ip,
                    agent_id=agent_id,
                    key_id=key_id,
                    correlation_id=request_id,
                    now=now,
                )
            return None

    def record_unknown_source(
        self,
        *,
        peer_ip: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            now = self._clock.monotonic()
            hits = self._prune_ts_locked(self._unknown_source_counts, peer_ip, now)
            hits.append(now)
            self._unknown_source_counts[peer_ip] = hits
            return self._emit_or_coalesce_locked(
                rule="unknown_source",
                severity="critical",
                subject=f"peer:{peer_ip}",
                count=len(hits),
                peer_ip=peer_ip,
                agent_id=None,
                key_id=None,
                correlation_id=request_id,
                now=now,
            )

    def record_auth_or_scope_denial(
        self,
        *,
        peer_ip: str,
        request_id: str,
        verified_agent_id: str | None = None,
        verified_key_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Record an authentication or scope denial.

        Only cryptographically verified keys can accumulate under verified_key_id;
        unverified key IDs NEVER implicate an agent or key.
        """
        emitted: list[dict[str, Any]] = []
        with self._lock:
            now = self._clock.monotonic()
            peer_hits = self._prune_ts_locked(self._peer_denials, peer_ip, now)
            peer_hits.append(now)
            self._peer_denials[peer_ip] = peer_hits
            if len(peer_hits) >= self._repeated_denials_threshold:
                ev = self._emit_or_coalesce_locked(
                    rule="repeated_denials",
                    severity="critical",
                    subject=f"peer:{peer_ip}",
                    count=len(peer_hits),
                    peer_ip=peer_ip,
                    agent_id=verified_agent_id,
                    key_id=verified_key_id,
                    correlation_id=request_id,
                    now=now,
                )
                if ev is not None:
                    emitted.append(ev)

            if verified_key_id is not None:
                key_hits = self._prune_ts_locked(self._key_denials, verified_key_id, now)
                key_hits.append(now)
                self._key_denials[verified_key_id] = key_hits
                if len(key_hits) >= self._repeated_denials_threshold:
                    ev = self._emit_or_coalesce_locked(
                        rule="repeated_denials",
                        severity="critical",
                        subject=f"key:{verified_key_id}",
                        count=len(key_hits),
                        peer_ip=peer_ip,
                        agent_id=verified_agent_id,
                        key_id=verified_key_id,
                        correlation_id=request_id,
                        now=now,
                    )
                    if ev is not None:
                        emitted.append(ev)
        return emitted

    def rebuild_from_audit(self, recent_records: list[dict[str, Any]]) -> int:
        """Record detector restart and rebuild the rolling 60s windows from audit records."""
        with self._lock:
            now_mono = self._clock.monotonic()
            now_utc = self._clock.utc_now()
            rebuilt = 0

            for rec in recent_records:
                ts_str = rec.get("ts")
                if not isinstance(ts_str, str):
                    continue
                try:
                    rec_utc = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                except ValueError:
                    continue
                age = (now_utc - rec_utc).total_seconds()
                if age < 0 or age >= self._window_seconds:
                    continue
                mono_ts = now_mono - age
                op = rec.get("operation")
                result = rec.get("result")
                reason = rec.get("reason")

                if op in ("fetch", "check") and result == "ok":
                    agent_id = rec.get("agent_id")
                    item_name = rec.get("item_name")
                    if isinstance(agent_id, str) and isinstance(item_name, str):
                        self._agent_reads.setdefault(agent_id, []).append(
                            (mono_ts, item_name)
                        )
                        rebuilt += 1
                elif op in ("fetch", "check") and (
                    result == "revoked"
                    or (
                        result == "denied"
                        and reason
                        in (
                            "missing_credentials",
                            "malformed_credentials",
                            "invalid_credentials",
                            "scope_denied",
                        )
                    )
                ):
                    peer_ip = rec.get("peer_ip")
                    if isinstance(peer_ip, str):
                        self._peer_denials.setdefault(peer_ip, []).append(mono_ts)
                        rebuilt += 1
                    key_id = rec.get("key_id")
                    if isinstance(key_id, str):
                        self._key_denials.setdefault(key_id, []).append(mono_ts)

            self._append_log_locked(
                {
                    "kind": "detector_restart",
                    "ts": _utc_iso(now_utc),
                    "rebuilt_events": rebuilt,
                    "window_seconds": self._window_seconds,
                }
            )
            return rebuilt

    def retry_pending(self) -> dict[str, int]:
        """Retry delivery for all pending alerts using the configured notifier."""
        attempted = 0
        delivered = 0
        failed = 0
        with self._lock:
            for event in self._events.values():
                if event["delivery_status"] == "pending":
                    attempted += 1
                    if self._deliver_attempt_locked(event):
                        delivered += 1
                    else:
                        failed += 1
            if attempted > 0:
                self._save_state_locked()
        return {"attempted": attempted, "delivered": delivered, "failed": failed}

    def acknowledge(self, event_id: str, *, operator: str = "local-operator") -> dict[str, Any]:
        with self._lock:
            event = self._events.get(event_id)
            if event is None:
                raise KeyError(f"Unknown alert event_id: {event_id}")
            now_iso = _utc_iso(self._clock.utc_now())
            event["delivery_status"] = "acknowledged"
            event["acknowledged_at"] = now_iso
            event["acknowledged_by"] = operator
            self._append_log_locked(
                {
                    "kind": "alert_ack",
                    "event_id": event_id,
                    "ts": now_iso,
                    "acknowledged_by": operator,
                }
            )
            self._save_state_locked()
            return dict(event)

    def list_alerts(self, *, pending_only: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            events = list(self._events.values())
            if pending_only:
                events = [e for e in events if e["delivery_status"] == "pending"]
            return [dict(e) for e in events]

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            pending = [
                e for e in self._events.values() if e["delivery_status"] == "pending"
            ]
            oldest = pending[0]["ts"] if pending else None
            return {
                "alert_total": len(self._events),
                "alert_backlog": len(pending),
                "oldest_pending_alert_utc": oldest,
            }
