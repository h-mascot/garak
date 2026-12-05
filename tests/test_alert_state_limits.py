"""Bounded alert-state loading, maintenance, and retention regressions."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

import garak.alerts as alerts_module
from garak.alerts import MAX_PENDING_EVENTS, MAX_STATE_BYTES, AlertManager
from garak.clock import FakeClock


def _write_private_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")
    os.chmod(path, 0o600)


def _pending_event(event_id: str, *, ts: str, **extra: object) -> dict[str, object]:
    event: dict[str, object] = {
        "event_id": event_id,
        "delivery_status": "pending",
        "attempts": 0,
        "autonomous_attempts": 0,
        "ts": ts,
    }
    event.update(extra)
    return event


def test_oversized_legacy_snapshot_is_bounded_before_json_decode(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    state_path = alerts_dir / "state.json"
    state_bytes = json.dumps(
        {
            "events": [
                {
                    "event_id": "alrt_0123456789abcdef",
                    "rule": "unknown_source",
                    "severity": "critical",
                    "delivery_status": "pending",
                    "subject": "synthetic-legacy-" + ("x" * MAX_STATE_BYTES),
                }
            ]
        },
        separators=(",", ":"),
    ).encode("utf-8")
    assert len(state_bytes) > MAX_STATE_BYTES
    state_path.write_bytes(state_bytes)
    os.chmod(state_path, 0o600)

    decode_calls = 0
    real_loads = alerts_module.json.loads

    def count_decode(*args: object, **kwargs: object) -> object:
        nonlocal decode_calls
        decode_calls += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(alerts_module.json, "loads", count_decode)
    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
    try:
        assert decode_calls == 0
        metrics = manager.metrics()
        assert metrics["invalid_state_rows"] == 1
        assert metrics["maintenance_error"] == "snapshot_too_large"
        assert metrics["state_writes_blocked"] is True
        assert manager.list_alerts() == []
        assert state_path.read_bytes() == state_bytes
        with pytest.raises(OSError, match="state_unavailable"):
            manager.record_unknown_source(
                peer_ip="198.51.100.40", request_id="synthetic-held-write"
            )
        assert manager.metrics()["maintenance_error"] == "snapshot_too_large"
        assert state_path.read_bytes() == state_bytes
    finally:
        manager.shutdown()


def test_invalid_due_row_is_durable_and_does_not_stop_delivery_worker(
    short_home: Path,
) -> None:
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    now = datetime(2026, 11, 23, tzinfo=timezone.utc)
    valid_id = "alrt_0123456789abcdef"
    invalid_id = "alrt_1123456789abcdef"
    _write_private_json(
        alerts_dir / "state.json",
        {
            "events": [
                _pending_event(
                    valid_id,
                    ts=now.isoformat().replace("+00:00", "Z"),
                    next_attempt_at=(now.replace(microsecond=0)).isoformat().replace(
                        "+00:00", "Z"
                    ),
                ),
                _pending_event(
                    invalid_id,
                    ts=now.isoformat().replace("+00:00", "Z"),
                    next_attempt_at="synthetic-invalid-due-time",
                ),
            ],
        },
    )

    delivered: list[str] = []
    delivered_event = threading.Event()

    def notifier(payload: dict[str, object]) -> None:
        delivered.append(str(payload["event_id"]))
        delivered_event.set()

    manager = AlertManager(
        alerts_dir,
        root=short_home,
        clock=FakeClock(utc_start=now),
        notifier=notifier,
    )
    try:
        assert delivered_event.wait(timeout=2.0)
        manager.wait_for_delivery(timeout=1.0)
        assert set(delivered) == {valid_id, invalid_id}
        assert manager._delivery_thread is not None
        assert manager._delivery_thread.is_alive()
        assert {event["event_id"] for event in manager.list_alerts()} == {
            valid_id,
            invalid_id,
        }
        metrics = manager.metrics()
        assert metrics["invalid_due_rows"] == 1
        persisted = json.loads((alerts_dir / "state.json").read_text(encoding="utf-8"))
        assert persisted["invalid_due_rows"] == 1
    finally:
        manager.shutdown(timeout=1.0)

    restarted = AlertManager(alerts_dir, root=short_home, clock=FakeClock(utc_start=now))
    try:
        assert restarted.metrics()["invalid_due_rows"] == 1
        assert {event["event_id"] for event in restarted.list_alerts()} == {
            valid_id,
            invalid_id,
        }
    finally:
        restarted.shutdown()


def test_clean_reopen_does_not_rejournal_persisted_counters(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    (alerts_dir / "legacy.salt").write_bytes(bytes(range(32)))
    os.chmod(alerts_dir / "legacy.salt", 0o600)
    state_path = alerts_dir / "state.json"
    state = {
        "invalid_state_rows": 7,
        "invalid_due_rows": 3,
        "maintenance_failures": 2,
        "alerts_dropped": 0,
        "events": [
            _pending_event(
                "alrt_0123456789abcdef",
                ts="2026-11-23T00:00:00Z",
                rule="unknown_source",
                severity="critical",
                delivery_status="acknowledged",
            )
        ],
    }
    _write_private_json(state_path, state)
    original_write = alerts_module.atomic_write_private_file
    writes: list[Path] = []

    def spy_write(path: Path, data: bytes, **kwargs: object) -> None:
        writes.append(path)
        original_write(path, data, **kwargs)

    monkeypatch.setattr(alerts_module, "atomic_write_private_file", spy_write)
    original_bytes = state_path.read_bytes()

    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
    try:
        assert manager.metrics()["invalid_state_rows"] == 7
        assert manager.metrics()["invalid_due_rows"] == 3
        assert writes == []
    finally:
        manager.shutdown()

    reopened = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
    try:
        assert reopened.metrics()["invalid_state_rows"] == 7
        assert reopened.metrics()["invalid_due_rows"] == 3
        assert writes == []
        assert state_path.read_bytes() == original_bytes
    finally:
        reopened.shutdown()


def test_maintenance_failure_metrics_are_exposed_in_admin_status(
    harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_save() -> None:
        raise OSError("synthetic storage failure")

    monkeypatch.setattr(harness.alerts, "_save_state_locked", fail_save)
    with pytest.raises(OSError, match="synthetic storage failure"):
        harness.alerts.record_unknown_source(
            peer_ip="192.0.2.29", request_id="synthetic-maintenance-boundary"
        )

    status = harness.service.admin_status(peer_uid=os.geteuid())
    metrics = status["metrics"]
    assert metrics["alert_maintenance_failures"] >= 1
    assert metrics["alert_maintenance_error"] == "state_unavailable"


def test_exhausted_pending_events_are_evicted_first_and_drop_count_is_durable(
    short_home: Path,
) -> None:
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    base = datetime(2026, 11, 23, tzinfo=timezone.utc)
    exhausted_id = "alrt_0123456789abcdef"
    events = [
        _pending_event(
            exhausted_id,
            ts=base.isoformat().replace("+00:00", "Z"),
            autonomous_retry_exhausted=True,
        )
    ]
    events.extend(
        _pending_event(
            f"alrt_{index:016x}",
            ts=(base.replace(microsecond=0)).isoformat().replace("+00:00", "Z"),
        )
        for index in range(1, MAX_PENDING_EVENTS + 1)
    )
    _write_private_json(alerts_dir / "state.json", {"events": events})

    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock(utc_start=base))
    try:
        listed_ids = {event["event_id"] for event in manager.list_alerts(pending_only=True)}
        assert len(listed_ids) == MAX_PENDING_EVENTS
        assert exhausted_id not in listed_ids
        assert "alrt_0000000000000001" in listed_ids
        assert manager.metrics()["alerts_dropped"] == 1
    finally:
        manager.shutdown()

    restarted = AlertManager(
        alerts_dir, root=short_home, clock=FakeClock(utc_start=base)
    )
    try:
        assert restarted.metrics()["alerts_dropped"] == 1
        assert exhausted_id not in {
            event["event_id"] for event in restarted.list_alerts(pending_only=True)
        }
    finally:
        restarted.shutdown()


def test_live_full_cap_evicts_exhausted_event_and_persists_replacement(
    short_home: Path,
) -> None:
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    base = datetime(2026, 11, 23, tzinfo=timezone.utc)
    exhausted_id = "alrt_0123456789abcdef"
    events = [
        _pending_event(
            exhausted_id,
            ts=base.isoformat().replace("+00:00", "Z"),
            autonomous_retry_exhausted=True,
        )
    ]
    events.extend(
        _pending_event(
            f"alrt_{index:016x}",
            ts=base.isoformat().replace("+00:00", "Z"),
        )
        for index in range(1, MAX_PENDING_EVENTS)
    )
    _write_private_json(alerts_dir / "state.json", {"events": events})

    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock(utc_start=base))
    try:
        assert len(manager.list_alerts(pending_only=True)) == MAX_PENDING_EVENTS
        replacement = manager.record_unknown_source(
            peer_ip="192.0.2.25", request_id="synthetic-live-replacement"
        )
        assert replacement is not None
        replacement_id = replacement["event_id"]
        listed_ids = {
            event["event_id"] for event in manager.list_alerts(pending_only=True)
        }
        assert len(listed_ids) == MAX_PENDING_EVENTS
        assert exhausted_id not in listed_ids
        assert replacement_id in listed_ids
        assert manager.metrics()["alerts_dropped"] == 1
        persisted = json.loads((alerts_dir / "state.json").read_text(encoding="utf-8"))
        assert persisted["alerts_dropped"] == 1
        assert replacement_id in {
            event["event_id"] for event in persisted["events"]
        }
    finally:
        manager.shutdown()

    restarted = AlertManager(
        alerts_dir, root=short_home, clock=FakeClock(utc_start=base)
    )
    try:
        restarted_ids = {
            event["event_id"] for event in restarted.list_alerts(pending_only=True)
        }
        assert len(restarted_ids) == MAX_PENDING_EVENTS
        assert exhausted_id not in restarted_ids
        assert replacement_id in restarted_ids
        assert restarted.metrics()["alerts_dropped"] == 1
    finally:
        restarted.shutdown()
