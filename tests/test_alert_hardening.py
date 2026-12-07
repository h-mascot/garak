"""Hermetic alert metadata, recovery persistence, and bounded-state checks."""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from garak.alert_delivery import build_notifier
import garak.alerts as alerts_module
import garak.server as garak_server
import garak.security as security_module
from garak.alerts import MAX_PENDING_EVENTS, MAX_RETAINED_EVENTS, AlertManager
from garak.cli import main as cli_main
from garak.clock import FakeClock
from garak.keystore import KeyStore
from garak.report import _sanitize_agent
from garak.server import GarakDaemon
from tests.test_monitoring import (
    _SyntheticAdminSocket,
    _SyntheticHTTPServer,
    _SyntheticVault,
    _config,
    _service,
)


def _wait_for_delivery_attempts(
    manager: AlertManager,
    state_path: Path,
    attempts: int,
    *,
    status: str | None = None,
) -> dict:
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        manager.wait_for_delivery(timeout=0.05)
        with manager._lock:
            if manager._delivery_scheduled:
                continue
        state = json.loads(state_path.read_text(encoding="utf-8"))
        event = state["events"][0]
        if event.get("attempts") == attempts and (
            status is None or event.get("delivery_status") == status
        ):
            return event
        time.sleep(0.02)
    raise AssertionError(f"delivery did not reach attempt {attempts}")


def _advance_to_next_attempt(clock: FakeClock, event: dict) -> float:
    due = datetime.fromisoformat(event["next_attempt_at"].replace("Z", "+00:00"))
    delay = (due - clock.utc_now()).total_seconds()
    clock.advance(max(0.0, delay))
    return delay


def test_key_creation_validates_new_agent_metadata_but_legacy_state_is_readable(
    short_home: Path,
):
    store = KeyStore(
        short_home / "state" / "keys.db",
        short_home / "state" / "verifier.key",
        root=short_home,
    )
    with pytest.raises(ValueError, match="agent_id_invalid"):
        store.create_key(
            agent_id="bad id", agent_name="display", scopes=["*"], created_at_iso="now"
        )
    with pytest.raises(ValueError, match="agent_name_invalid"):
        store.create_key(
            agent_id="agent-ok", agent_name="line\nname", scopes=["*"], created_at_iso="now"
        )
    record, _token = store.create_key(
        agent_id="agent-ok", agent_name="Display Name", scopes=["*"], created_at_iso="now"
    )
    assert record.agent_id == "agent-ok"
    store.close()


def test_alert_replay_and_delivery_redact_composed_credentials(short_home: Path):
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    marker = "gk_0123456789abcdef." + ("x" * 24)
    legacy = {
        "event_id": marker,
        "subject": f"prefix Bearer {marker} and {marker}",
        "agent_id": "bad\nlabel",
        "delivery_status": "pending",
        "nested": {"secret": marker},
    }
    state = alerts_dir / "state.json"
    state.write_text(json.dumps({"events": [legacy]}), encoding="utf-8")
    os.chmod(state, 0o600)
    received: list[dict] = []
    manager = AlertManager(alerts_dir, root=short_home, notifier=received.append)
    deadline = time.monotonic() + 2.0
    while not received and time.monotonic() < deadline:
        manager.wait_for_delivery(timeout=0.05)
        time.sleep(0.02)
    assert received
    listed = manager.list_alerts()
    assert len(listed) == 1
    assert marker not in json.dumps(listed)
    assert "nested" not in listed[0]
    event = manager.record_unknown_source(peer_ip="192.0.2.1", request_id="fixture")
    assert event is not None
    manager.wait_for_delivery(timeout=2)
    assert received
    assert marker not in json.dumps(received)
    manager.shutdown()


def test_autonomous_retry_backoff_and_transient_recovery(short_home: Path):
    clock = FakeClock()
    calls: list[str] = []
    remaining_failures = {"count": 2}

    def notifier(payload: dict):
        calls.append(payload["rule"])
        if remaining_failures["count"]:
            remaining_failures["count"] -= 1
            raise RuntimeError("synthetic_receiver_down")

    manager = AlertManager(short_home / "alerts", root=short_home, clock=clock, notifier=notifier)
    state_path = short_home / "alerts" / "state.json"
    try:
        assert manager.record_unknown_source(peer_ip="198.51.100.21", request_id="retry")
        first = _wait_for_delivery_attempts(manager, state_path, 1)
        assert first["last_error"] == "receiver_failed"
        delay = (datetime.fromisoformat(first["next_attempt_at"].replace("Z", "+00:00")) - clock.utc_now()).total_seconds()
        assert 4.0 <= delay <= 6.0
        _advance_to_next_attempt(clock, first)
        second = _wait_for_delivery_attempts(manager, state_path, 2)
        delay = (datetime.fromisoformat(second["next_attempt_at"].replace("Z", "+00:00")) - clock.utc_now()).total_seconds()
        assert 12.0 <= delay <= 18.0
        _advance_to_next_attempt(clock, second)
        delivered = _wait_for_delivery_attempts(
            manager, state_path, 3, status="delivered"
        )
        assert delivered["delivery_status"] == "delivered"
        assert calls == ["unknown_source"] * 3
    finally:
        manager.shutdown(timeout=1.0)


def test_untyped_receiver_exception_uses_delivery_failed(short_home: Path):
    def notifier(_payload: dict[str, object]) -> None:
        raise ValueError("synthetic-untyped-receiver-failure")

    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=notifier
    )
    try:
        event = manager.record_unknown_source(
            peer_ip="198.51.100.22", request_id="synthetic-untyped-failure"
        )
        assert event is not None
        manager.wait_for_delivery(timeout=2.0)
        assert manager.list_alerts()[0]["last_error"] == "delivery_failed"
    finally:
        manager.shutdown(timeout=1.0)


def test_autonomous_retry_cap_requires_explicit_retry(short_home: Path):
    clock = FakeClock()
    failed = {"value": True}
    calls = 0

    def notifier(_payload: dict):
        nonlocal calls
        calls += 1
        if failed["value"]:
            raise RuntimeError("synthetic_receiver_down")

    manager = AlertManager(short_home / "alerts", root=short_home, clock=clock, notifier=notifier)
    state_path = short_home / "alerts" / "state.json"
    try:
        assert manager.record_unknown_source(peer_ip="198.51.100.22", request_id="cap")
        row = _wait_for_delivery_attempts(manager, state_path, 1)
        for expected_attempt, base_delay in zip(range(2, 7), (5, 15, 45, 120, 300)):
            delay = _advance_to_next_attempt(clock, row)
            assert base_delay * 0.8 <= delay <= base_delay * 1.2
            row = _wait_for_delivery_attempts(manager, state_path, expected_attempt)
        assert row["autonomous_attempts"] == 6
        assert row["autonomous_retry_exhausted"] is True
        assert row["next_attempt_at"] is None
        failed["value"] = False
        summary = manager.retry_pending()
        assert summary["attempted"] == 1
        assert summary["delivered"] == 1
        assert manager.list_alerts()[0]["attempts"] == 7
        assert calls == 7
    finally:
        manager.shutdown(timeout=1.0)


def test_recovery_delivery_waits_for_first_outage_attempt(short_home: Path):
    clock = FakeClock()
    calls: list[str] = []

    def notifier(payload: dict):
        calls.append(payload["rule"])
        if payload["rule"] == "health_not_ready":
            raise RuntimeError("synthetic_receiver_down")

    manager = AlertManager(short_home / "alerts", root=short_home, clock=clock, notifier=notifier)
    try:
        assert manager.record_health_not_ready(
            health_state="vault_unavailable", downtime_seconds=300, incident_id="inc-order"
        )
        assert manager.record_health_recovered(
            health_state="ready", downtime_seconds=305, incident_id="inc-order"
        )
        state_path = short_home / "alerts" / "state.json"
        _wait_for_delivery_attempts(manager, state_path, 1)
        deadline = time.monotonic() + 2.0
        while calls != ["health_not_ready", "health_recovered"] and time.monotonic() < deadline:
            manager.wait_for_delivery(timeout=0.05)
            time.sleep(0.02)
        assert calls == ["health_not_ready", "health_recovered"]
    finally:
        manager.shutdown(timeout=1.0)


def test_delivery_attempt_budget_is_persisted_before_notifier(short_home: Path):
    clock = FakeClock()
    on_disk_attempts: list[int] = []

    def notifier(_payload: dict):
        state = json.loads((short_home / "alerts" / "state.json").read_text(encoding="utf-8"))
        on_disk_attempts.append(state["events"][0]["attempts"])
        raise RuntimeError("synthetic_receiver_down")

    manager = AlertManager(short_home / "alerts", root=short_home, clock=clock, notifier=notifier)
    try:
        assert manager.record_unknown_source(peer_ip="198.51.100.24", request_id="durable")
        _wait_for_delivery_attempts(manager, short_home / "alerts" / "state.json", 1)
        assert on_disk_attempts == [1]
    finally:
        manager.shutdown(timeout=1.0)


def test_peer_ip_is_typed_in_listing_and_delivery(short_home: Path):
    received: list[dict[str, object]] = []
    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=received.append
    )
    try:
        event = manager.record_unknown_source(peer_ip="198.51.100.31", request_id="peer")
        assert event is not None
        manager.wait_for_delivery(timeout=2.0)
        assert event["peer_ip"] == "198.51.100.31"
        assert manager.list_alerts()[0]["peer_ip"] == "198.51.100.31"
        assert received[0]["peer_ip"] == "198.51.100.31"
    finally:
        manager.shutdown(timeout=1.0)


def test_invalid_peer_ip_is_omitted_and_counted(short_home: Path):
    manager = AlertManager(short_home / "alerts", root=short_home, clock=FakeClock())
    try:
        event = manager.record_unknown_source(peer_ip="fe80::1%synthetic", request_id="peer")
        assert event is not None
        assert "peer_ip" not in event
        assert "peer_ip" not in manager.list_alerts()[0]
        assert manager.metrics()["invalid_state_rows"] >= 1
    finally:
        manager.shutdown(timeout=1.0)


def test_invalid_peer_ip_is_counted_before_coalescing(short_home: Path):
    manager = AlertManager(short_home / "alerts", root=short_home, clock=FakeClock())
    try:
        manager.record_unknown_source(
            peer_ip="198.51.100.1%synthetic",
            request_id="req_000000000000000000000001",
        )
        first_invalid = manager.metrics()["invalid_state_rows"]
        manager.record_unknown_source(
            peer_ip="198.51.100.1%synthetic",
            request_id="req_000000000000000000000002",
        )
        assert manager.metrics()["invalid_state_rows"] == first_invalid + 1
    finally:
        manager.shutdown(timeout=1.0)


def test_valid_peer_request_id_is_typed_in_record_listing_and_delivery(
    short_home: Path,
):
    received: list[dict[str, object]] = []
    request_id = f"req_{secrets.token_hex(12)}"
    verified_key_id, _secret, _token = security_module.generate_agent_key()
    clock = FakeClock()
    manager = AlertManager(
        short_home / "alerts",
        root=short_home,
        clock=clock,
        notifier=received.append,
        repeated_denials_threshold=1,
    )
    try:
        unknown = manager.record_unknown_source(
            peer_ip="198.51.100.33", request_id=request_id
        )
        assert unknown is not None
        assert unknown["request_id"] == request_id
        assert (
            manager.record_unknown_source(
                peer_ip="198.51.100.33",
                request_id=f"req_A{secrets.token_hex(12)[1:]}",
            )
            is None
        )
        assert manager.metrics()["invalid_state_rows"] >= 1

        repeated = manager.record_auth_or_scope_denial(
            peer_ip="198.51.100.34",
            request_id=request_id,
            verified_agent_id="agent-alert",
            verified_key_id=verified_key_id,
        )
        assert len(repeated) == 2
        assert all(event["request_id"] == request_id for event in repeated)

        manager.wait_for_delivery(timeout=2.0)
        listing = manager.list_alerts()
        assert len(listing) == 3
        assert all(event["request_id"] == request_id for event in listing)
        assert len(received) == 3
        assert all(payload["request_id"] == request_id for payload in received)

        snapshot = json.loads(
            (short_home / "alerts" / "state.json").read_text(encoding="utf-8")
        )
        assert all(event["request_id"] == request_id for event in snapshot["events"])
        journal = (short_home / "alerts" / "alerts.jsonl").read_text(encoding="utf-8")
        assert request_id in journal
    finally:
        manager.shutdown(timeout=1.0)

    reopened = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    try:
        reopened_listing = reopened.list_alerts()
        assert len(reopened_listing) == 3
        assert all(event["request_id"] == request_id for event in reopened_listing)
    finally:
        reopened.shutdown(timeout=1.0)


def test_invalid_peer_request_ids_are_omitted_and_counted_everywhere(
    short_home: Path,
):
    received: list[dict[str, object]] = []
    _credential_key_id, _credential_secret, credential_marker = (
        security_module.generate_agent_key()
    )
    invalid_request_id = f"req_A{secrets.token_hex(12)[1:]}"
    invalid_values = (
        invalid_request_id,
        credential_marker,
    )
    manager = AlertManager(
        short_home / "alerts",
        root=short_home,
        clock=FakeClock(),
        notifier=received.append,
    )
    invalid_before = manager.metrics()["invalid_state_rows"]
    try:
        events = [
            manager.record_unknown_source(
                peer_ip=f"198.51.100.{index}", request_id=request_id
            )
            for index, request_id in enumerate(invalid_values, start=35)
        ]
        assert all(event is not None for event in events)
        assert all("request_id" not in event for event in events if event is not None)

        manager.wait_for_delivery(timeout=2.0)
        listing = manager.list_alerts()
        assert len(listing) == len(invalid_values)
        assert all("request_id" not in event for event in listing)
        assert len(received) == len(invalid_values)
        assert all("request_id" not in payload for payload in received)

        snapshot = (short_home / "alerts" / "state.json").read_text(encoding="utf-8")
        journal = (short_home / "alerts" / "alerts.jsonl").read_text(encoding="utf-8")
        assert all(value not in snapshot for value in invalid_values)
        assert all(value not in journal for value in invalid_values)
        assert manager.metrics()["invalid_state_rows"] == (
            invalid_before + len(invalid_values)
        )
    finally:
        manager.shutdown(timeout=1.0)


def test_legacy_snapshot_unsafe_peer_request_id_is_dropped(short_home: Path):
    _credential_key_id, _credential_secret, marker = security_module.generate_agent_key()
    clock = FakeClock()
    timestamp = clock.utc_now().isoformat().replace("+00:00", "Z")
    state_path = short_home / "alerts" / "state.json"
    state_path.parent.mkdir(mode=0o700, parents=True)
    os.chmod(state_path.parent, 0o700)
    state_path.write_text(
        json.dumps(
            {
                "events": [
                    {
                        "event_id": "alrt_0123456789abcdef",
                        "rule": "unknown_source",
                        "severity": "critical",
                        "delivery_status": "pending",
                        "ts": timestamp,
                        "request_id": marker,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    os.chmod(state_path, 0o600)

    manager = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    try:
        listing = manager.list_alerts()
        assert len(listing) == 1
        assert "request_id" not in listing[0]
        assert "legacy_groups" not in listing[0]
        assert marker not in state_path.read_text(encoding="utf-8")
        assert manager.metrics()["invalid_state_rows"] >= 1
    finally:
        manager.shutdown(timeout=1.0)


def test_post_replace_ack_failure_keeps_visible_ack_and_timestamp(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    manager = AlertManager(short_home / "alerts", root=short_home, clock=FakeClock())
    try:
        event = manager.record_unknown_source(peer_ip="198.51.100.32", request_id="ack")
        assert event is not None
        real_fsync = security_module.os.fsync
        calls = 0

        def fail_directory_sync(fd: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("synthetic post-replace sync failure")
            real_fsync(fd)

        monkeypatch.setattr(security_module.os, "fsync", fail_directory_sync)
        first = manager.acknowledge(event["event_id"])
        assert first["delivery_status"] == "acknowledged"
        first_timestamp = first["acknowledged_at"]
        second = manager.acknowledge(event["event_id"])
        assert second["acknowledged_at"] == first_timestamp
        assert manager.list_alerts()[0]["delivery_status"] == "acknowledged"
    finally:
        manager.shutdown(timeout=1.0)


def test_post_replace_event_creation_keeps_visible_event(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    manager = AlertManager(short_home / "alerts", root=short_home, clock=FakeClock())
    try:
        real_fsync = security_module.os.fsync
        calls = 0

        def fail_directory_sync(fd: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("synthetic post-replace sync failure")
            real_fsync(fd)

        monkeypatch.setattr(security_module.os, "fsync", fail_directory_sync)
        event = manager.record_unknown_source(
            peer_ip="198.51.100.60", request_id="post-replace-create"
        )
        assert event is not None
        assert event["event_id"] in {
            row["event_id"] for row in manager.list_alerts()
        }
        snapshot = json.loads(
            (short_home / "alerts" / "state.json").read_text(encoding="utf-8")
        )
        assert snapshot["events"][0]["event_id"] == event["event_id"]
    finally:
        manager.shutdown(timeout=1.0)


def test_post_replace_delivery_keeps_visible_result(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    entered = threading.Event()
    release = threading.Event()

    def notifier(_payload: dict[str, object]) -> None:
        entered.set()
        assert release.wait(timeout=2.0)

    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=notifier
    )
    try:
        event = manager.record_unknown_source(
            peer_ip="198.51.100.61", request_id="post-replace-delivery"
        )
        assert event is not None
        assert entered.wait(timeout=2.0)
        real_fsync = security_module.os.fsync
        calls = 0

        def fail_directory_sync(fd: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("synthetic post-replace sync failure")
            real_fsync(fd)

        monkeypatch.setattr(security_module.os, "fsync", fail_directory_sync)
        release.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            manager.wait_for_delivery(timeout=0.05)
            current = next(
                row
                for row in manager.list_alerts()
                if row["event_id"] == event["event_id"]
            )
            if current["delivery_status"] == "delivered":
                break
        else:
            raise AssertionError("delivery result was not durably visible")
        snapshot = json.loads(
            (short_home / "alerts" / "state.json").read_text(encoding="utf-8")
        )
        assert snapshot["events"][0]["delivery_status"] == "delivered"
    finally:
        release.set()
        manager.shutdown(timeout=1.0)


def test_post_replace_recovery_does_not_restore_incident_in_memory(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    clock = FakeClock()
    entered = threading.Event()
    release = threading.Event()

    def notifier(payload: dict[str, object]) -> None:
        if payload["rule"] == "health_recovered":
            entered.set()
            assert release.wait(timeout=2.0)

    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=clock, notifier=notifier
    )
    state_path = short_home / "alerts" / "state.json"
    incident_id = "inc_abcdef0123456789"
    try:
        first_seen = clock.utc_now().isoformat().replace("+00:00", "Z")
        assert manager.persist_open_incident(
            incident_id=incident_id, first_seen_at=first_seen
        )
        outage = manager.record_health_not_ready(
            health_state="vault_unavailable", downtime_seconds=10, incident_id=incident_id
        )
        assert outage is not None
        _wait_for_delivery_attempts(manager, state_path, 1, status="delivered")
        recovery = manager.record_health_recovered(
            health_state="ready", downtime_seconds=11, incident_id=incident_id
        )
        assert recovery is not None
        assert entered.wait(timeout=2.0)

        real_fsync = security_module.os.fsync
        calls = 0

        def fail_directory_sync(fd: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("synthetic post-replace sync failure")
            real_fsync(fd)

        monkeypatch.setattr(security_module.os, "fsync", fail_directory_sync)
        release.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            manager.wait_for_delivery(timeout=0.05)
            current = next(
                row
                for row in manager.list_alerts()
                if row["event_id"] == recovery["event_id"]
            )
            if current["delivery_status"] == "delivered":
                break
        else:
            raise AssertionError("recovery result was not durably visible")
        snapshot = json.loads(state_path.read_text(encoding="utf-8"))
        assert "open_incident" not in snapshot
        assert manager.get_open_incident() is None
    finally:
        release.set()
        manager.shutdown(timeout=1.0)


def test_report_redactor_applies_bearer_and_token_recognizers_sequentially():
    marker = "gk_0123456789abcdef." + ("x" * 24)
    value = _sanitize_agent(f"raw {marker} then Bearer {marker}")
    assert marker not in value
    assert "Bearer_" in value


def test_delivery_timeout_is_bounded():
    for value in (0, 60.1, float("inf")):
        notifier, diagnostic = build_notifier(
            {"type": "command", "command": ["fixture"], "timeout": value}
        )
        assert notifier is None
        assert diagnostic == "invalid_delivery_configuration"
    notifier, diagnostic = build_notifier(
        {"type": "command", "command": ["fixture"], "timeout": 1}
    )
    assert notifier is not None and diagnostic is None


def test_pending_alert_state_is_capped_and_drop_count_is_durable(short_home: Path):
    manager = AlertManager(short_home / "alerts", root=short_home, clock=FakeClock())
    for index in range(MAX_PENDING_EVENTS + 1):
        manager.record_health_not_ready(
            health_state="down", downtime_seconds=index, incident_id=f"incident-{index}"
        )
    assert len(manager.list_alerts(pending_only=True)) == MAX_PENDING_EVENTS
    assert manager.metrics()["alerts_dropped"] == 1
    manager2 = AlertManager(short_home / "alerts", root=short_home, clock=FakeClock())
    assert manager2.metrics()["alerts_dropped"] == 1


def test_coalescence_counts_as_dropped_and_journal_compacts(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    manager = AlertManager(short_home / "alerts", root=short_home, clock=FakeClock())
    manager.record_unknown_source(peer_ip="192.0.2.1", request_id="first")
    assert manager.record_unknown_source(peer_ip="192.0.2.1", request_id="second") is None
    assert manager.metrics()["alerts_dropped"] == 1

    monkeypatch.setattr(alerts_module, "MAX_JOURNAL_BYTES", 256)
    for index in range(40):
        manager.record_unknown_source(
            peer_ip=f"192.0.2.{(index % 200) + 2}", request_id=f"request-{index}"
        )
    assert (short_home / "alerts" / "alerts.jsonl").stat().st_size <= 256


def test_open_incident_recovers_after_restart_before_state_clear(short_home: Path):
    clock = FakeClock()
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 0.0, "delivery": {"type": "none"}},
    )
    service, alerts = _service(
        short_home, clock, vault=_SyntheticVault((False, "locked")), config=config
    )
    service.poll_health_once()
    assert alerts.get_open_incident() is not None
    service.shutdown()

    restarted, recovered = _service(
        short_home, clock, vault=_SyntheticVault((True, "ready")), config=config
    )
    try:
        assert restarted.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in recovered.list_alerts()] == [
            "health_not_ready",
            "health_recovered",
        ]
        assert recovered.get_open_incident() is None
    finally:
        restarted.shutdown()


def test_pending_recovery_is_reused_after_restart(short_home: Path):
    calls: list[str] = []

    def notifier(payload: dict[str, object]) -> None:
        calls.append(str(payload["rule"]))
        raise RuntimeError("synthetic-receiver-down")

    incident_id = "inc_0123456789abcdef"
    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=notifier
    )
    state_path = short_home / "alerts" / "state.json"
    try:
        outage = manager.record_health_not_ready(
            health_state="vault_unavailable", downtime_seconds=10, incident_id=incident_id
        )
        assert outage is not None
        _wait_for_delivery_attempts(manager, state_path, 1)
        recovery = manager.record_health_recovered(
            health_state="ready", downtime_seconds=11, incident_id=incident_id
        )
        assert recovery is not None
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            manager.wait_for_delivery(timeout=0.05)
            row = next(
                event
                for event in manager.list_alerts()
                if event["rule"] == "health_recovered"
            )
            if row["attempts"] >= 1 and row["delivery_status"] == "pending":
                break
        else:
            raise AssertionError("recovery attempt was not durably recorded")
        recovery_id = recovery["event_id"]
    finally:
        manager.shutdown(timeout=1.0)

    restarted = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=notifier
    )
    try:
        reused = restarted.record_health_recovered(
            health_state="ready", downtime_seconds=11, incident_id=incident_id
        )
        assert reused is not None
        assert reused["event_id"] == recovery_id
        assert [
            event["event_id"]
            for event in restarted.list_alerts()
            if event["rule"] == "health_recovered"
        ] == [recovery_id]
    finally:
        restarted.shutdown(timeout=1.0)


def test_invalid_salt_daemon_starts_with_alert_writes_held(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = _config(short_home)
    config.home_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(config.home_dir, 0o700)
    config.alerts_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(config.alerts_dir, 0o700)
    salt_path = config.alerts_dir / "legacy.salt"
    salt_path.write_bytes(b"")
    os.chmod(salt_path, 0o600)
    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _SyntheticHTTPServer)
    monkeypatch.setattr(garak_server, "AdminSocketServer", _SyntheticAdminSocket)

    daemon = GarakDaemon(config, vault=_SyntheticVault(), clock=FakeClock())
    state_path = config.alerts_dir / "state.json"
    try:
        daemon.start()
        metrics = daemon.service.admin_status(peer_uid=os.geteuid())["metrics"]
        assert metrics["alert_state_writes_blocked"] is True
        assert metrics["alert_maintenance_error"] == "state_unavailable"
        with pytest.raises(OSError):
            daemon.alerts.record_unknown_source(
                peer_ip="198.51.100.70", request_id="salt-write-held"
            )
        assert not state_path.exists()
        assert salt_path.read_bytes() == b""
    finally:
        daemon.stop()


def test_restored_unalerted_incident_closes_without_phantom_recovery(short_home: Path):
    clock = FakeClock()
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 300.0, "delivery": {"type": "none"}},
    )
    service, alerts = _service(
        short_home, clock, vault=_SyntheticVault((False, "locked")), config=config
    )
    service.poll_health_once()
    assert alerts.get_open_incident() is not None
    assert alerts.list_alerts() == []
    service.shutdown()

    restarted, recovered = _service(
        short_home, clock, vault=_SyntheticVault((True, "ready")), config=config
    )
    try:
        assert restarted.poll_health_once() == (200, "ready")
        # Superseded 1.1.5: one healthy poll used to close the incident at once.
        # It now only starts the recovery grace, so a short return to ready
        # inside an outage cannot reset the alert clock.
        assert recovered.get_open_incident() is not None
        clock.advance(300.0)
        assert restarted.poll_health_once() == (200, "ready")
        assert recovered.get_open_incident() is None
        assert recovered.list_alerts() == []
    finally:
        restarted.shutdown()


def test_failed_recovery_write_keeps_incident_for_next_poll(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    clock = FakeClock()
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 0.0, "delivery": {"type": "none"}},
    )
    service, alerts = _service(
        short_home, clock, vault=_SyntheticVault((False, "locked")), config=config
    )
    try:
        service.poll_health_once()
        original = alerts.record_health_recovered

        def fail_recovery(**_kwargs):
            raise OSError("fixture snapshot failure")

        monkeypatch.setattr(alerts, "record_health_recovered", fail_recovery)
        service.vault.state = (True, "ready")
        assert service.poll_health_once() == (200, "ready")
        assert alerts.get_open_incident() is not None
        monkeypatch.setattr(alerts, "record_health_recovered", original)
        assert service.poll_health_once() == (200, "ready")
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_full_pending_cap_keeps_health_incident_unalerted_for_retry(short_home: Path):
    clock = FakeClock()
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 0.0, "delivery": {"type": "none"}},
    )
    service, alerts = _service(
        short_home, clock, vault=_SyntheticVault((False, "locked")), config=config
    )
    try:
        for index in range(MAX_PENDING_EVENTS):
            prefix = ("192.0.2" if index < 254 else "198.51.100")
            suffix = index if index < 254 else index - 254
            alerts.record_unknown_source(
                peer_ip=f"{prefix}.{suffix + 1}",
                request_id=f"fixture-{index}",
            )
        service.poll_health_once()
        assert service._health_incident_alerted is False
        assert alerts.get_open_incident() is not None
        assert not any(event["rule"] == "health_not_ready" for event in alerts.list_alerts())
    finally:
        service.shutdown()


def test_version_option_is_top_level(capsys: pytest.CaptureFixture[str]):
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["--version"])
    assert exc_info.value.code == 0
    assert capsys.readouterr().out.strip() == "garak 1.1.5"


def test_malformed_legacy_alert_shapes_are_safe_for_metrics_and_listing(short_home: Path):
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    state = alerts_dir / "state.json"
    state.write_text(
        json.dumps(
            {
                "events": [
                    {
                        "event_id": "alrt_0000000000000001",
                        "delivery_status": "pending",
                        "attempts": 0,
                    },
                    {
                        "event_id": "alrt_0000000000000002",
                        "delivery_status": {"nested": "bad"},
                        "ts": {"nested": "bad"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    os.chmod(state, 0o600)
    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
    try:
        metrics = manager.metrics()
        assert metrics["alert_backlog"] == 1
        assert metrics["oldest_pending_alert_utc"] is None
        assert len(manager.list_alerts()) == 2
        assert len(manager.list_alerts(pending_only=True)) == 1
    finally:
        manager.shutdown()


def test_legacy_replay_applies_pending_and_retained_caps(short_home: Path):
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    base = datetime(2026, 11, 23, tzinfo=timezone.utc)
    events = [
        {
            "event_id": f"alrt_{index:016x}",
            "delivery_status": "pending",
            "ts": (base + timedelta(seconds=index)).isoformat().replace("+00:00", "Z"),
        }
        for index in range(MAX_PENDING_EVENTS + 1)
    ]
    events.extend(
        {
            "event_id": f"alrt_{1000 + index:016x}",
            "delivery_status": "delivered",
            "ts": (base + timedelta(seconds=MAX_PENDING_EVENTS + index)).isoformat().replace(
                "+00:00", "Z"
            ),
        }
        for index in range(MAX_RETAINED_EVENTS + 1)
    )
    state = alerts_dir / "state.json"
    state.write_text(json.dumps({"events": events}), encoding="utf-8")
    os.chmod(state, 0o600)
    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
    try:
        assert len(manager.list_alerts(pending_only=True)) == MAX_PENDING_EVENTS
        assert len(manager.list_alerts()) == MAX_PENDING_EVENTS + MAX_RETAINED_EVENTS
        assert manager.metrics()["alerts_dropped"] == 2
        manager2 = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
        try:
            assert manager2.metrics()["alerts_dropped"] == 2
            assert len(manager2.list_alerts(pending_only=True)) == MAX_PENDING_EVENTS
            assert len(manager2.list_alerts()) == MAX_PENDING_EVENTS + MAX_RETAINED_EVENTS
        finally:
            manager2.shutdown()
    finally:
        manager.shutdown()


def test_invalid_timestamps_and_due_rows_are_durable_and_bounded(
    short_home: Path,
):
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    state = alerts_dir / "state.json"
    state.write_text(
        json.dumps(
            {
                "events": [
                    {
                        "event_id": "alrt_0000000000000001",
                        "rule": "unknown_source",
                        "severity": "critical",
                        "delivery_status": "pending",
                        "ts": "not-a-timestamp",
                        "next_attempt_at": "also-invalid",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    os.chmod(state, 0o600)
    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
    try:
        metrics = manager.metrics()
        assert metrics["invalid_state_rows"] >= 1
        assert metrics["invalid_due_rows"] >= 1
        persisted = json.loads(state.read_text(encoding="utf-8"))
        assert persisted["invalid_state_rows"] >= 1
        assert persisted["invalid_due_rows"] >= 1
    finally:
        manager.shutdown()


@pytest.mark.parametrize("literal", ["1e999", "NaN", "Infinity"])
def test_nonfinite_counter_is_rejected_per_row(
    short_home: Path, literal: str
):
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    state = alerts_dir / "state.json"
    state.write_text(
        '{"events":[{"event_id":"alrt_0000000000000001",'
        f'"delivery_status":"pending","count":{literal}' + "}]}",
        encoding="utf-8",
    )
    os.chmod(state, 0o600)
    manager = AlertManager(alerts_dir, root=short_home, clock=FakeClock())
    try:
        listed = manager.list_alerts()
        assert listed[0]["count"] == 0
        assert manager.metrics()["invalid_state_rows"] >= 1
    finally:
        manager.shutdown()


def test_ack_before_commit_failure_keeps_alert_pending(short_home: Path):
    calls: list[tuple[str, str]] = []

    def before_commit(event_id: str, timestamp: str) -> None:
        calls.append((event_id, timestamp))
        raise OSError("synthetic precommit failure")

    manager = AlertManager(
        short_home / "alerts",
        root=short_home,
        clock=FakeClock(),
        ack_before_commit=before_commit,
    )
    try:
        event = manager.record_unknown_source(peer_ip="198.51.100.50", request_id="ignored")
        assert event is not None
        with pytest.raises(OSError):
            manager.acknowledge(event["event_id"], operator="raw-operator-marker")
        current = manager.list_alerts()[0]
        assert current["delivery_status"] == "pending"
        assert "raw-operator-marker" not in json.dumps(current)
        assert calls and calls[0][0] == event["event_id"]
    finally:
        manager.shutdown()
