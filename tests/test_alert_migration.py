"""Synthetic legacy-alert migration and redaction contract tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import garak.alerts as alerts_module
from garak.alerts import MAX_PENDING_EVENTS, AlertManager
from garak.clock import FakeClock
from garak.service import AdminRequestTimeout


def _private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True)
    os.chmod(path, 0o700)


def _legacy_group(salt: bytes, value: str) -> str:
    digest = hmac.new(salt, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"legacy:{digest}"


def _write_private_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def _legacy_alert(index: int, *, status: str, base: datetime) -> dict[str, Any]:
    timestamp = (base + timedelta(seconds=index)).isoformat().replace("+00:00", "Z")
    return {
        "event_id": f"alrt_{index:016x}",
        "kind": "alert",
        "rule": "unknown_source",
        "severity": "critical",
        "subject": f"peer:198.51.100.{(index % 200) + 1}",
        "ts": timestamp,
        "last_seen_at": timestamp,
        "count": 1,
        "coalesced_hits": 0,
        "peer_ip": f"198.51.100.{(index % 200) + 1}",
        "agent_id": None,
        "key_id": None,
        "correlation_id": None,
        "delivery_status": status,
        "attempts": 1 if status != "pending" else 0,
        "last_error": None,
        "delivered_at": timestamp if status == "delivered" else None,
        "acknowledged_at": timestamp if status == "acknowledged" else None,
        "acknowledged_by": None,
    }


def test_legacy_alert_migration_uses_persisted_opaque_groups_everywhere(
    short_home: Path,
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    salt_path = alerts_dir / "legacy.salt"

    markers = {
        "subject": "synthetic-marker-subject",
        "label": "synthetic-marker-label",
        "operator": "synthetic-marker-operator",
        "correlation_id": "synthetic-marker-correlation",
    }
    legacy_event = {
        "event_id": "alrt_0123456789abcdef",
        "rule": "unknown_source",
        "severity": "warning",
        "delivery_status": "pending",
        "ts": "not-a-timestamp",
        **markers,
    }
    _write_private_json(alerts_dir / "state.json", {"events": [legacy_event]})
    journal_path = alerts_dir / "alerts.jsonl"
    journal_path.write_text(json.dumps(legacy_event) + "\n", encoding="utf-8")
    os.chmod(journal_path, 0o600)

    delivered: list[dict[str, Any]] = []
    manager = AlertManager(alerts_dir, root=short_home, notifier=delivered.append)
    try:
        # Exercise the production O_EXCL salt creation path, then use the
        # persisted winner as the expected grouping key.
        salt = salt_path.read_bytes()
        assert len(salt) == 32
        deadline = time.monotonic() + 2.0
        while not delivered and time.monotonic() < deadline:
            manager.wait_for_delivery(timeout=0.05)

        expected_groups = {_legacy_group(salt, value) for value in markers.values()}
        listing = manager.list_alerts()
        assert len(listing) == 1
        assert set(listing[0]["legacy_groups"]) == expected_groups
        assert delivered
        assert set(delivered[0]["legacy_groups"]) == expected_groups

        event_id = listing[0]["event_id"]
        acknowledged = manager.acknowledge(event_id)
        assert set(acknowledged["legacy_groups"]) == expected_groups

        snapshot = (alerts_dir / "state.json").read_text(encoding="utf-8")
        journal = journal_path.read_text(encoding="utf-8")
        observed = json.dumps(listing + delivered + [acknowledged]) + snapshot + journal
        assert all(marker not in observed for marker in markers.values())
        assert all(marker not in json.dumps(delivered[0]) for marker in markers.values())
        assert json.loads(snapshot)["events"][0]["legacy_groups"]
        assert "ts" not in json.loads(snapshot)["events"][0]
        assert manager.metrics()["invalid_state_rows"] >= 1
    finally:
        manager.shutdown(timeout=1.0)

    manager2 = AlertManager(alerts_dir, root=short_home)
    try:
        restarted = manager2.list_alerts()
        assert restarted[0]["legacy_groups"] == listing[0]["legacy_groups"]
        assert manager2.metrics()["invalid_state_rows"] >= 1
        assert salt_path.stat().st_mode & 0o777 == 0o600
        assert all(
            marker not in json.dumps(restarted) for marker in markers.values()
        )
    finally:
        manager2.shutdown(timeout=1.0)


def test_journal_compaction_sanitizes_post_startup_legacy_rows(
    short_home: Path, monkeypatch
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    salt = bytes(range(32))
    salt_path = alerts_dir / "legacy.salt"
    salt_path.write_bytes(salt)
    os.chmod(salt_path, 0o600)

    marker = "synthetic-compaction-marker"
    manager = AlertManager(alerts_dir, root=short_home)
    journal_path = alerts_dir / "alerts.jsonl"
    try:
        raw_row = {
            "kind": "legacy",
            "event_id": "alrt_0123456789abcdef",
            "subject": marker,
            "label": marker,
            "operator": marker,
            "correlation_id": marker,
            "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        }
        journal_path.write_text(
            "".join(json.dumps(raw_row) + "\n" for _ in range(5)),
            encoding="utf-8",
        )
        os.chmod(journal_path, 0o600)
        monkeypatch.setattr(alerts_module, "MAX_JOURNAL_BYTES", 512)

        with manager._lock:
            manager._append_log_locked(
                {
                    "kind": "detector_restart",
                    "event_id": "alrt_fedcba9876543210",
                    "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                }
            )

        compacted = journal_path.read_text(encoding="utf-8")
        assert journal_path.stat().st_size <= 512
        assert marker not in compacted
        expected = _legacy_group(salt, marker)
        rows = [json.loads(line) for line in compacted.splitlines()]
        assert any(expected in row.get("legacy_groups", []) for row in rows)
    finally:
        manager.shutdown(timeout=1.0)


def test_legacy_acknowledged_by_rewrites_clean_snapshot_once(short_home: Path):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    salt = bytes(range(32))
    salt_path = alerts_dir / "legacy.salt"
    salt_path.write_bytes(salt)
    os.chmod(salt_path, 0o600)

    legacy_operator = "legacy:0123456789abcdef"
    timestamp = "2026-12-05T12:00:00.000000Z"
    state_path = alerts_dir / "state.json"
    _write_private_json(
        state_path,
        {
            "events": [
                {
                    "kind": "alert",
                    "event_id": "alrt_0123456789abcdef",
                    "rule": "unknown_source",
                    "severity": "warning",
                    "delivery_status": "acknowledged",
                    "ts": timestamp,
                    "acknowledged_at": timestamp,
                    "acknowledged_by": legacy_operator,
                    "attempts": 1,
                }
            ]
        },
    )
    before = state_path.read_bytes()
    manager = AlertManager(alerts_dir, root=short_home)
    try:
        after = state_path.read_bytes()
        assert after != before
        snapshot = json.loads(after)
        event = snapshot["events"][0]
        expected_group = _legacy_group(salt, legacy_operator)
        assert event["acknowledged_by"] == "local-operator"
        assert event["legacy_groups"] == [expected_group]
        assert legacy_operator.encode() not in after

        listing = manager.list_alerts()
        assert listing[0]["acknowledged_by"] == "local-operator"
        assert listing[0]["legacy_groups"] == [expected_group]
        metrics = manager.metrics()
        # The nonfixed acknowledgement principal is the sole migration trigger.
        assert metrics["invalid_state_rows"] == 1
        assert metrics["invalid_due_rows"] == 0
    finally:
        manager.shutdown(timeout=1.0)


def test_first_start_managers_share_the_real_persisted_salt(short_home: Path):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    managers: list[AlertManager] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(3)

    def start() -> None:
        try:
            barrier.wait(timeout=2.0)
            managers.append(AlertManager(alerts_dir, root=short_home))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=start) for _ in range(2)]
    for thread in threads:
        thread.start()
    barrier.wait(timeout=2.0)
    for thread in threads:
        thread.join(timeout=2.0)
    try:
        assert errors == []
        assert len(managers) == 2
        salts = {manager._legacy_salt for manager in managers}
        assert len(salts) == 1
        assert salts.pop() == (alerts_dir / "legacy.salt").read_bytes()
    finally:
        for manager in managers:
            manager.shutdown(timeout=1.0)


def test_salt_write_failure_defers_migration_and_holds_writes(
    short_home: Path, monkeypatch
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    marker = "synthetic-salt-write-marker"
    state_path = alerts_dir / "state.json"
    _write_private_json(
        state_path,
        {
            "events": [
                {
                    "event_id": "alrt_0123456789abcdef",
                    "rule": "unknown_source",
                    "severity": "critical",
                    "delivery_status": "pending",
                    "subject": marker,
                }
            ]
        },
    )
    before = state_path.read_bytes()
    journal_path = alerts_dir / "alerts.jsonl"
    journal_path.write_text(
        json.dumps({"kind": "legacy", "subject": marker}) + "\n",
        encoding="utf-8",
    )
    os.chmod(journal_path, 0o600)
    journal_before = journal_path.read_bytes()

    def fail_salt_write(fd: int, payload: bytes) -> int:
        raise OSError("synthetic salt write failure")

    monkeypatch.setattr(alerts_module.os, "write", fail_salt_write)
    manager = AlertManager(alerts_dir, root=short_home)
    try:
        metrics = manager.metrics()
        assert metrics["maintenance_error"] == "state_unavailable"
        assert metrics["state_writes_blocked"] is True
        assert state_path.read_bytes() == before
        assert journal_path.read_bytes() == journal_before
        assert not (alerts_dir / "legacy.salt").exists()
        assert marker not in json.dumps(manager.list_alerts())
    finally:
        manager.shutdown(timeout=1.0)


def test_invalid_existing_salt_starts_degraded_without_regeneration(short_home: Path):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    salt_path = alerts_dir / "legacy.salt"
    salt_path.write_bytes(b"")
    os.chmod(salt_path, 0o600)

    manager = AlertManager(alerts_dir, root=short_home)
    try:
        assert salt_path.read_bytes() == b""
        metrics = manager.metrics()
        assert metrics["state_writes_blocked"] is True
        assert metrics["maintenance_error"] == "state_unavailable"
    finally:
        manager.shutdown(timeout=1.0)


def test_interrupted_salt_publication_leaves_no_partial_final_file(
    short_home: Path, monkeypatch
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)

    real_write = alerts_module.os.write
    real_replace = alerts_module.os.replace
    write_failed = False
    replace_calls: list[tuple[str, str]] = []

    def interrupt_once(fd: int, payload: bytes) -> int:
        nonlocal write_failed
        if not write_failed:
            write_failed = True
            raise OSError("synthetic interruption before salt publication")
        return real_write(fd, payload)

    def record_replace(source: str, destination: str) -> None:
        replace_calls.append((source, destination))
        real_replace(source, destination)

    monkeypatch.setattr(alerts_module.os, "write", interrupt_once)
    monkeypatch.setattr(alerts_module.os, "replace", record_replace)
    manager = AlertManager(alerts_dir, root=short_home)
    try:
        assert not (alerts_dir / "legacy.salt").exists()
        assert manager.metrics()["state_writes_blocked"] is True
    finally:
        manager.shutdown(timeout=1.0)

    assert replace_calls == []
    restarted = AlertManager(alerts_dir, root=short_home)
    try:
        salt_path = alerts_dir / "legacy.salt"
        assert len(salt_path.read_bytes()) == 32
        assert salt_path.stat().st_mode & 0o777 == 0o600
        assert replace_calls
        assert restarted.metrics()["maintenance_error"] is None
        assert restarted.metrics()["state_writes_blocked"] is False
    finally:
        restarted.shutdown(timeout=1.0)


def test_v100_pending_snapshot_preserves_all_valid_rows_on_upgrade(short_home: Path):
    """Rows mirror the v1.0.0 writer; migration must not apply the new cap."""
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    clock = FakeClock()
    base = clock.utc_now()
    events = []
    for index in range(MAX_PENDING_EVENTS + 1):
        timestamp = (base + timedelta(seconds=index)).isoformat().replace("+00:00", "Z")
        events.append(
            {
                "event_id": f"alrt_{index:016x}",
                "kind": "alert",
                "rule": "unknown_source",
                "severity": "critical",
                "subject": f"peer:198.51.100.{(index % 200) + 1}",
                "ts": timestamp,
                "last_seen_at": timestamp,
                "count": 1,
                "coalesced_hits": 0,
                "peer_ip": f"198.51.100.{(index % 200) + 1}",
                "agent_id": None,
                "key_id": None,
                "correlation_id": None,
                "delivery_status": "pending",
                "attempts": 0,
                "last_error": None,
                "delivered_at": None,
                "acknowledged_at": None,
                "acknowledged_by": None,
            }
        )
    _write_private_json(alerts_dir / "state.json", {"events": events})

    manager = AlertManager(alerts_dir, root=short_home, clock=clock)
    try:
        listed = manager.list_alerts(pending_only=True)
        assert len(listed) == MAX_PENDING_EVENTS + 1
        assert listed[0]["event_id"] == "alrt_0000000000000000"
        dropped_before = manager.metrics()["alerts_dropped"]
        assert (
            manager.record_unknown_source(
                peer_ip="198.51.100.250",
                request_id="req_000000000000000000000999",
            )
            is None
        )
        assert manager.metrics()["alerts_dropped"] == dropped_before + 1
        assert manager.list_alerts(pending_only=True)[0]["event_id"] == (
            "alrt_0000000000000000"
        )
    finally:
        manager.shutdown(timeout=1.0)

    restarted = AlertManager(alerts_dir, root=short_home, clock=clock)
    try:
        ids = {event["event_id"] for event in restarted.list_alerts(pending_only=True)}
        assert len(ids) == MAX_PENDING_EVENTS + 1
        assert "alrt_0000000000000000" in ids
    finally:
        restarted.shutdown(timeout=1.0)


def test_v100_completed_snapshot_preserves_history_and_bounds_new_rows(
    short_home: Path,
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    clock = FakeClock(utc_start=datetime(2026, 12, 5, tzinfo=UTC))
    base = clock.utc_now() - timedelta(seconds=2000)
    loaded = [_legacy_alert(index, status="delivered", base=base) for index in range(1001)]
    state_path = alerts_dir / "state.json"
    _write_private_json(state_path, {"events": loaded})

    received: list[dict[str, Any]] = []
    manager = AlertManager(
        alerts_dir,
        root=short_home,
        clock=clock,
        notifier=received.append,
        delivery_queue_size=2048,
    )
    try:
        listed = manager.list_alerts()
        assert len(listed) == 1001
        assert listed[0]["event_id"] == "alrt_0000000000000000"
        assert len(json.loads(state_path.read_text(encoding="utf-8"))["events"]) == 1001

        new_ids: list[str] = []
        for index in range(1001):
            event = None
            while event is None:
                manager.wait_for_delivery(timeout=0.25)
                event = manager.record_unknown_source(
                    peer_ip=f"2001:db8::{index + 1:x}",
                    request_id=f"req_{index:024x}",
                )
            assert event is not None
            new_ids.append(str(event["event_id"]))
        manager.wait_for_delivery(timeout=30.0)

        listed = manager.list_alerts()
        assert len(listed) == 2001
        listed_ids = {str(event["event_id"]) for event in listed}
        assert "alrt_0000000000000000" in listed_ids
        assert new_ids[0] not in listed_ids
        persisted_ids = {
            str(event["event_id"])
            for event in json.loads(state_path.read_text(encoding="utf-8"))["events"]
        }
        assert len(persisted_ids) == 2001
        assert "alrt_0000000000000000" in persisted_ids
    finally:
        manager.shutdown(timeout=1.0)

    restarted = AlertManager(
        alerts_dir,
        root=short_home,
        clock=clock,
        notifier=received.append,
        delivery_queue_size=2048,
    )
    try:
        fresh = restarted.record_unknown_source(
            peer_ip="2001:db8:ffff::1",
            request_id="req_ffffffffffffffffffffffff",
        )
        assert fresh is not None
        restarted.wait_for_delivery(timeout=10.0)
        restarted_ids = {str(event["event_id"]) for event in restarted.list_alerts()}
        assert len(restarted_ids) == 2001
        assert "alrt_0000000000000000" in restarted_ids
        assert new_ids[0] not in restarted_ids
        assert fresh["event_id"] in restarted_ids
    finally:
        restarted.shutdown(timeout=1.0)


def test_ack_rollback_restores_migrated_pending_retention(short_home: Path):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    base = datetime(2026, 12, 5, tzinfo=UTC)
    oldest_id = "alrt_0000000000000000"
    state_path = alerts_dir / "state.json"
    _write_private_json(
        state_path,
        {"events": [_legacy_alert(index, status="pending", base=base) for index in range(501)]},
    )
    entered = threading.Event()
    release = threading.Event()

    def notifier(payload: dict[str, Any]) -> None:
        if payload["event_id"] == oldest_id:
            entered.set()
            assert release.wait(timeout=3.0)
        raise RuntimeError("synthetic-receiver-down")

    manager = AlertManager(
        alerts_dir,
        root=short_home,
        notifier=notifier,
        delivery_queue_size=1,
    )
    try:
        assert entered.wait(timeout=3.0)

        def cancel_ack(_event_id: str, _timestamp: str) -> None:
            raise AdminRequestTimeout()

        with pytest.raises(AdminRequestTimeout):
            manager.acknowledge(oldest_id, before_commit=cancel_ack)
        release.set()
        manager.wait_for_delivery(timeout=10.0)
        pending = manager.list_alerts(pending_only=True)
        assert len(pending) == 501
        assert pending[0]["event_id"] == oldest_id
        persisted = json.loads(state_path.read_text(encoding="utf-8"))
        assert len(persisted["events"]) == 501
        assert persisted["events"][0]["event_id"] == oldest_id
    finally:
        release.set()
        manager.shutdown(timeout=2.0)


def test_delivery_rollback_restores_migrated_pending_retention(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    base = datetime(2026, 12, 5, tzinfo=UTC)
    oldest_id = "alrt_0000000000000000"
    state_path = alerts_dir / "state.json"
    _write_private_json(
        state_path,
        {"events": [_legacy_alert(index, status="pending", base=base) for index in range(501)]},
    )
    entered = threading.Event()
    release = threading.Event()
    callback_finished = threading.Event()

    def notifier(payload: dict[str, Any]) -> None:
        if payload["event_id"] == oldest_id:
            entered.set()
            assert release.wait(timeout=3.0)
            callback_finished.set()
            # A successful delivery crosses the pending cap before the
            # post-delivery save is forced to fail.
            return
        raise RuntimeError("synthetic-receiver-down")

    manager = AlertManager(
        alerts_dir,
        root=short_home,
        notifier=notifier,
        delivery_queue_size=1,
    )
    real_save = manager._save_state_locked
    fail_after_callback = False

    def fail_post_replace_save(*args: Any, **kwargs: Any) -> None:
        nonlocal fail_after_callback
        if callback_finished.is_set() and not fail_after_callback:
            fail_after_callback = True
            raise OSError("synthetic pre-replace delivery failure")
        real_save(*args, **kwargs)

    monkeypatch.setattr(manager, "_save_state_locked", fail_post_replace_save)
    legacy_ids = {f"alrt_{index:016x}" for index in range(501)}
    try:
        assert entered.wait(timeout=3.0)
        release.set()
        manager.wait_for_delivery(timeout=10.0)
        # The rolled-back attempt returns to its durable reservation; no
        # migrated row disappears from memory or from the snapshot.
        listed = manager.list_alerts()
        assert {event["event_id"] for event in listed} == legacy_ids
        persisted = json.loads(state_path.read_text(encoding="utf-8"))
        assert {event["event_id"] for event in persisted["events"]} == legacy_ids
        # The delivery path keeps its in-memory result on a failed save, so
        # cleared protection is not observable as loss here. Pin it directly:
        # the acknowledgement path turns the same gap into a lost row.
        assert legacy_ids <= getattr(manager, "_preserved_event_ids", set())
        manager.retry_pending()
        manager.wait_for_delivery(timeout=10.0)

        # Growth past the cap after the rollback must still spare every
        # migrated row; only the new alert is bounded.
        manager.record_unknown_source(
            peer_ip="198.51.100.9", request_id="req_" + "2" * 24
        )
        manager.retry_pending()
        manager.wait_for_delivery(timeout=10.0)
        listed = manager.list_alerts()
        assert legacy_ids <= {event["event_id"] for event in listed}
        assert len(listed) <= 501
        persisted = json.loads(state_path.read_text(encoding="utf-8"))
        assert legacy_ids <= {event["event_id"] for event in persisted["events"]}
    finally:
        release.set()
        manager.shutdown(timeout=2.0)


def test_migration_holds_original_snapshot_when_materialized_state_exceeds_cap(
    short_home: Path, monkeypatch
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    clock = FakeClock()
    timestamp = clock.utc_now().isoformat().replace("+00:00", "Z")
    legacy_event = {
        "event_id": "alrt_0123456789abcdef",
        "kind": "alert",
        "rule": "unknown_source",
        "severity": "critical",
        "subject": "peer:198.51.100.8",
        "ts": timestamp,
        "last_seen_at": timestamp,
        "count": 1,
        "coalesced_hits": 0,
        "peer_ip": "198.51.100.8",
        "agent_id": None,
        "key_id": None,
        "correlation_id": None,
        "delivery_status": "pending",
        "attempts": 0,
        "last_error": None,
        "delivered_at": None,
        "acknowledged_at": None,
        "acknowledged_by": None,
    }
    state_path = alerts_dir / "state.json"
    _write_private_json(state_path, {"events": [legacy_event]})
    original = state_path.read_bytes()
    assert len(original) < 500
    monkeypatch.setattr(alerts_module, "MAX_STATE_BYTES", 500)

    manager = AlertManager(alerts_dir, root=short_home, clock=clock)
    try:
        assert state_path.read_bytes() == original
        assert manager.list_alerts(pending_only=True)[0]["event_id"] == legacy_event[
            "event_id"
        ]
        metrics = manager.metrics()
        assert metrics["maintenance_error"] == "snapshot_too_large"
        assert metrics["state_writes_blocked"] is True
    finally:
        manager.shutdown(timeout=1.0)

    restarted = AlertManager(alerts_dir, root=short_home, clock=clock)
    try:
        assert state_path.read_bytes() == original
        assert restarted.list_alerts(pending_only=True)[0]["event_id"] == legacy_event[
            "event_id"
        ]
        assert restarted.metrics()["maintenance_error"] == "snapshot_too_large"
    finally:
        restarted.shutdown(timeout=1.0)


def test_oversized_journal_migration_keeps_latest_complete_rows(
    short_home: Path, monkeypatch
):
    alerts_dir = short_home / "alerts"
    _private_dir(alerts_dir)
    salt = bytes(range(32))
    salt_path = alerts_dir / "legacy.salt"
    salt_path.write_bytes(salt)
    os.chmod(salt_path, 0o600)
    journal_path = alerts_dir / "alerts.jsonl"
    rows = []
    for index in range(16):
        marker = f"synthetic-journal-row-{index:02d}"
        rows.append(
            json.dumps(
                {
                    "kind": "legacy",
                    "event_id": "alrt_0123456789abcdef",
                    "subject": marker,
                    "ts": "2026-12-05T12:00:00.000000Z",
                },
                separators=(",", ":"),
            )
            + "\n"
        )
    journal_path.write_text("".join(rows), encoding="utf-8")
    os.chmod(journal_path, 0o600)
    monkeypatch.setattr(alerts_module, "MAX_JOURNAL_BYTES", 512)
    manager = AlertManager(alerts_dir, root=short_home)
    try:
        compacted = journal_path.read_text(encoding="utf-8")
        assert journal_path.stat().st_size <= 512
        parsed = [json.loads(line) for line in compacted.splitlines()]
        latest_group = _legacy_group(salt, "synthetic-journal-row-15")
        oldest_group = _legacy_group(salt, "synthetic-journal-row-00")
        all_groups = {
            group for row in parsed for group in row.get("legacy_groups", [])
        }
        assert latest_group in all_groups
        assert oldest_group not in all_groups
    finally:
        manager.shutdown(timeout=1.0)
