"""Deterministic recovery-delivery scheduling contracts."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import pytest

import garak.alerts as alerts_module
from garak.alerts import AUTONOMOUS_RETRY_DELAYS, AlertManager
from garak.clock import FakeClock
from tests.test_monitoring import _SyntheticVault, _config, _service


def _event(manager: AlertManager, event_id: str) -> dict[str, Any]:
    return next(item for item in manager.list_alerts() if item["event_id"] == event_id)


def _wait_until(
    manager: AlertManager,
    predicate: Callable[[], bool],
    *,
    timeout: float = 2.0,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        manager.wait_for_delivery(timeout=0.05)
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("delivery worker did not reach the expected state")


def _due_delay(event: dict[str, Any], clock: FakeClock) -> float:
    due = datetime.fromisoformat(event["next_attempt_at"].replace("Z", "+00:00"))
    return (due - clock.utc_now()).total_seconds()


def _advance_strictly_before_due(clock: FakeClock, delay: float) -> None:
    assert delay > 0
    clock.advance(delay - 0.001)


def _scheduler_tick_probe(manager: AlertManager) -> dict[str, Any]:
    state: dict[str, Any] = {"ticks": 0, "allow": threading.Event()}
    original = manager._schedule_due_retries_locked

    def wrapped() -> None:
        if state["allow"].is_set():
            state["allow"].clear()
            original()
        state["ticks"] += 1

    manager._schedule_due_retries_locked = wrapped
    return state


def _wait_for_scheduler_tick(state: dict[str, Any], before: int) -> None:
    state["allow"].set()
    deadline = time.monotonic() + 1.0
    while state["ticks"] <= before and time.monotonic() < deadline:
        time.sleep(0.01)
    assert state["ticks"] > before


def test_recovery_failures_use_all_jittered_autonomous_delays(
    short_home: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    clock = FakeClock()
    calls: list[str] = []

    monkeypatch.setattr(alerts_module.random, "uniform", lambda _low, _high: 1.1)

    def notifier(payload: dict[str, Any]) -> None:
        calls.append(payload["rule"])
        if payload["rule"] == "health_recovered":
            raise RuntimeError("synthetic-recovery-receiver-down")

    manager = AlertManager(
        short_home / "alerts",
        root=short_home,
        clock=clock,
        notifier=notifier,
    )
    scheduler = _scheduler_tick_probe(manager)
    try:
        outage = manager.record_health_not_ready(
            health_state="vault_unavailable",
            downtime_seconds=300,
            incident_id="inc_b4-schedule",
        )
        assert outage is not None
        _wait_until(manager, lambda: calls == ["health_not_ready"])
        assert _event(manager, outage["event_id"])["delivery_status"] == "delivered"

        recovery = manager.record_health_recovered(
            health_state="ready",
            downtime_seconds=305,
            incident_id="inc_b4-schedule",
        )
        assert recovery is not None
        _wait_until(
            manager,
            lambda: calls.count("health_recovered") == 1
            and _event(manager, recovery["event_id"])["autonomous_attempts"] == 1
            and _event(manager, recovery["event_id"])["next_attempt_at"] is not None,
        )

        expected_delays = [delay * 1.1 for delay in AUTONOMOUS_RETRY_DELAYS]
        for expected_delay in expected_delays:
            current = _event(manager, recovery["event_id"])
            assert current["delivery_status"] == "pending"
            assert current["autonomous_attempts"] < len(expected_delays) + 1
            delay = _due_delay(current, clock)
            assert delay == pytest.approx(expected_delay, abs=0.001)

            recovery_calls = calls.count("health_recovered")
            _advance_strictly_before_due(clock, delay)
            tick_before = scheduler["ticks"]
            _wait_for_scheduler_tick(scheduler, tick_before)
            manager.wait_for_delivery(timeout=0.05)
            assert calls.count("health_recovered") == recovery_calls

            clock.advance(0.002)
            tick_before = scheduler["ticks"]
            _wait_for_scheduler_tick(scheduler, tick_before)
            expected_attempts = recovery_calls + 1

            def attempt_is_durable() -> bool:
                event = _event(manager, recovery["event_id"])
                if calls.count("health_recovered") != expected_attempts:
                    return False
                if event["autonomous_attempts"] != expected_attempts:
                    return False
                if expected_attempts == len(expected_delays) + 1:
                    return (
                        event["autonomous_retry_exhausted"] is True
                        and event.get("next_attempt_at") is None
                    )
                return (
                    isinstance(event["next_attempt_at"], str)
                    and _due_delay(event, clock) > 0
                )

            _wait_until(
                manager,
                attempt_is_durable,
            )

        _wait_until(
            manager,
            lambda: _event(manager, recovery["event_id"])[
                "autonomous_retry_exhausted"
            ]
            is True,
        )
        final = _event(manager, recovery["event_id"])
        assert final["autonomous_attempts"] == len(expected_delays) + 1
        assert final["attempts"] == len(expected_delays) + 1
        assert final["autonomous_retry_exhausted"] is True
        assert final.get("next_attempt_at") is None
        assert calls == ["health_not_ready"] + ["health_recovered"] * 6
    finally:
        manager.shutdown(timeout=1.0)


def test_failed_manual_retry_preserves_due_time_and_autonomous_budget(
    short_home: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    clock = FakeClock()
    calls: list[str] = []

    monkeypatch.setattr(alerts_module.random, "uniform", lambda _low, _high: 1.1)

    def notifier(payload: dict[str, Any]) -> None:
        calls.append(payload["rule"])
        if payload["rule"] == "health_recovered":
            raise RuntimeError("synthetic-recovery-receiver-down")

    manager = AlertManager(
        short_home / "alerts",
        root=short_home,
        clock=clock,
        notifier=notifier,
    )
    scheduler = _scheduler_tick_probe(manager)
    try:
        outage = manager.record_health_not_ready(
            health_state="vault_unavailable",
            downtime_seconds=300,
            incident_id="inc_b4-manual",
        )
        assert outage is not None
        _wait_until(manager, lambda: calls == ["health_not_ready"])
        recovery = manager.record_health_recovered(
            health_state="ready",
            downtime_seconds=305,
            incident_id="inc_b4-manual",
        )
        assert recovery is not None
        _wait_until(
            manager,
            lambda: calls.count("health_recovered") == 1
            and _event(manager, recovery["event_id"])["autonomous_attempts"] == 1
            and _event(manager, recovery["event_id"])["next_attempt_at"] is not None,
        )

        first_failed = _event(manager, recovery["event_id"])
        saved_due = first_failed["next_attempt_at"]
        assert saved_due is not None
        assert first_failed["autonomous_attempts"] == 1
        delay = _due_delay(first_failed, clock)
        _advance_strictly_before_due(clock, delay)
        tick_before = scheduler["ticks"]
        _wait_for_scheduler_tick(scheduler, tick_before)
        manager.wait_for_delivery(timeout=0.05)
        assert calls.count("health_recovered") == 1

        summary = manager.retry_pending()
        assert summary == {
            "attempted": 1,
            "delivered": 0,
            "failed": 1,
            "unfinished": 0,
        }
        after_manual = _event(manager, recovery["event_id"])
        assert after_manual["next_attempt_at"] == saved_due
        assert after_manual["attempts"] == 2
        assert after_manual["autonomous_attempts"] == 1

        manager.wait_for_delivery(timeout=0.15)
        assert calls.count("health_recovered") == 2
        clock.advance(0.002)
        tick_before = scheduler["ticks"]
        _wait_for_scheduler_tick(scheduler, tick_before)
        _wait_until(
            manager,
            lambda: calls.count("health_recovered") == 3
            and _event(manager, recovery["event_id"])["autonomous_attempts"] == 2
            and _event(manager, recovery["event_id"])["next_attempt_at"] is not None,
        )
        after_due = _event(manager, recovery["event_id"])
        assert after_due["autonomous_attempts"] == 2
        assert after_due["attempts"] == 3
    finally:
        manager.shutdown(timeout=1.0)


def test_legacy_orphan_recovery_never_reaches_auto_or_explicit_receiver(
    short_home: Path,
):
    clock = FakeClock()
    alerts_dir = short_home / "alerts"
    alerts_dir.mkdir(parents=True)
    os.chmod(alerts_dir, 0o700)
    now = clock.utc_now().isoformat().replace("+00:00", "Z")
    state = {
        "events": [
            {
                "event_id": "legacy:0123456789abcdef",
                "kind": "alert",
                "rule": "health_recovered",
                "severity": "warning",
                "health_state": "ready",
                "ts": now,
                "last_seen_at": now,
                "count": 1,
                "coalesced_hits": 0,
                "delivery_status": "pending",
                "attempts": 0,
                "autonomous_attempts": 0,
                "autonomous_retry_exhausted": False,
                "next_attempt_at": None,
                "incident_id": "legacy:fedcba9876543210",
            }
        ]
    }
    state_path = alerts_dir / "state.json"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    os.chmod(state_path, 0o600)
    calls: list[dict[str, Any]] = []

    manager = AlertManager(
        alerts_dir,
        root=short_home,
        clock=clock,
        notifier=calls.append,
    )
    try:
        manager.wait_for_delivery(timeout=0.15)
        clock.advance(600)
        manager.wait_for_delivery(timeout=0.15)
        assert calls == []

        assert manager.retry_pending() == {
            "attempted": 0,
            "delivered": 0,
            "failed": 0,
            "unfinished": 0,
        }
        manager.wait_for_delivery(timeout=0.15)
        assert calls == []
        assert manager.list_alerts(pending_only=True)[0]["delivery_status"] == "pending"
    finally:
        manager.shutdown(timeout=1.0)


def test_recovery_uses_durable_prerequisite_after_parent_eviction(short_home: Path):
    clock = FakeClock()
    calls: list[str] = []
    allow_recovery = {"value": False}

    def notifier(payload: dict[str, Any]) -> None:
        calls.append(payload["rule"])
        if payload["rule"] == "health_not_ready" and not allow_recovery["value"]:
            raise RuntimeError("synthetic-outage-receiver-down")

    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=clock, notifier=notifier
    )
    try:
        incident_id = manager.new_incident_id()
        assert manager.persist_open_incident(
            incident_id=incident_id,
            first_seen_at=clock.utc_now().isoformat().replace("+00:00", "Z"),
            alerted=True,
        )
        outage = manager.record_health_not_ready(
            health_state="vault_unavailable", downtime_seconds=10, incident_id=incident_id
        )
        assert outage is not None
        _wait_until(manager, lambda: calls == ["health_not_ready"])
        with manager._lock:
            manager._events.pop(outage["event_id"])
            manager._save_state_locked()
        manager.shutdown(timeout=1.0)
        manager = AlertManager(
            short_home / "alerts", root=short_home, clock=clock, notifier=notifier
        )
        allow_recovery["value"] = True
        recovery = manager.record_health_recovered(
            health_state="ready", downtime_seconds=11, incident_id=incident_id
        )
        assert recovery is not None
        _wait_until(manager, lambda: calls == ["health_not_ready", "health_recovered"])
        assert manager.get_open_incident() is None
    finally:
        manager.shutdown(timeout=1.0)


def test_explicit_retry_waits_for_outage_attempt_before_recovery(short_home: Path):
    clock = FakeClock()
    calls: list[str] = []

    def notifier(payload: dict[str, Any]) -> None:
        calls.append(str(payload["rule"]))
        raise RuntimeError("synthetic-receiver-down")

    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=clock, notifier=notifier
    )
    original_schedule = manager._schedule_event_locked
    manager._schedule_event_locked = lambda *_args, **_kwargs: False
    try:
        incident_id = manager.new_incident_id()
        outage = manager.record_health_not_ready(
            health_state="vault_unavailable", downtime_seconds=10, incident_id=incident_id
        )
        recovery = manager.record_health_recovered(
            health_state="ready", downtime_seconds=11, incident_id=incident_id
        )
        assert outage is not None
        assert recovery is not None
    finally:
        manager._schedule_event_locked = original_schedule

    try:
        summary = manager.retry_pending()
        assert summary["attempted"] == 1
        assert calls and calls[0] == "health_not_ready"
        _wait_until(
            manager,
            lambda: _event(manager, recovery["event_id"])["attempts"] >= 1,
        )
    finally:
        manager.shutdown(timeout=1.0)


def test_service_recovery_closes_incident_before_failed_delivery(
    short_home: Path,
):
    clock = FakeClock()
    calls: list[str] = []

    def notifier(payload: dict[str, Any]) -> None:
        calls.append(str(payload["rule"]))
        raise RuntimeError("synthetic-receiver-down")

    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 5.0, "delivery": {"type": "none"}},
    )
    service, alerts = _service(
        short_home,
        clock,
        vault=_SyntheticVault((False, "locked")),
        notifier=notifier,
        config=config,
    )
    state_path = short_home / "alerts" / "state.json"
    try:
        assert service.poll_health_once() == (503, "locked")
        clock.advance(5.001)
        assert service.poll_health_once() == (503, "locked")
        outage = next(
            event for event in alerts.list_alerts() if event["rule"] == "health_not_ready"
        )
        _wait_until(
            alerts,
            lambda: (
                _event(alerts, outage["event_id"])["attempts"] >= 1
                and _event(alerts, outage["event_id"])["last_error"]
                == "receiver_failed"
            ),
        )

        service.vault.state = (True, "ready")
        assert service.poll_health_once() == (200, "ready")
        # Superseded 1.1.5: the recovery follows one threshold of ready, not the
        # first healthy poll.
        clock.advance(5.001)
        assert service.poll_health_once() == (200, "ready")
        recovery = next(
            event for event in alerts.list_alerts() if event["rule"] == "health_recovered"
        )
        _wait_until(
            alerts,
            lambda: (
                _event(alerts, recovery["event_id"])["attempts"] >= 1
                and _event(alerts, recovery["event_id"])["last_error"]
                == "receiver_failed"
            ),
        )
        assert alerts.get_open_incident() is None

        snapshot = json.loads(state_path.read_text(encoding="utf-8"))
        assert "open_incident" not in snapshot
        persisted_recoveries = [
            event
            for event in snapshot["events"]
            if event["rule"] == "health_recovered"
        ]
        assert [event["event_id"] for event in persisted_recoveries] == [
            recovery["event_id"]
        ]
        assert persisted_recoveries[0]["delivery_status"] == "pending"
        assert len(persisted_recoveries) == 1
        assert calls.count("health_recovered") == 1
    finally:
        service.shutdown()


def test_service_restart_records_distinct_outage_while_old_recovery_waits(
    short_home: Path,
):
    clock = FakeClock()
    calls: list[str] = []

    def notifier(payload: dict[str, Any]) -> None:
        calls.append(str(payload["rule"]))
        raise RuntimeError("synthetic-receiver-down")

    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 5.0, "delivery": {"type": "none"}},
    )
    first, alerts = _service(
        short_home,
        clock,
        vault=_SyntheticVault((False, "locked")),
        notifier=notifier,
        config=config,
    )
    try:
        first.poll_health_once()
        clock.advance(5.001)
        first.poll_health_once()
        first_outage = next(
            event for event in alerts.list_alerts() if event["rule"] == "health_not_ready"
        )
        _wait_until(
            alerts,
            lambda: (
                _event(alerts, first_outage["event_id"])["attempts"] >= 1
                and _event(alerts, first_outage["event_id"])["last_error"]
                == "receiver_failed"
            ),
        )
        first.vault.state = (True, "ready")
        first.poll_health_once()
        # Superseded 1.1.5: the recovery follows one threshold of ready.
        clock.advance(5.001)
        first.poll_health_once()
        first_recovery = next(
            event for event in alerts.list_alerts() if event["rule"] == "health_recovered"
        )
        _wait_until(
            alerts,
            lambda: (
                _event(alerts, first_recovery["event_id"])["attempts"] >= 1
                and _event(alerts, first_recovery["event_id"])["last_error"]
                == "receiver_failed"
            ),
        )
    finally:
        first.shutdown()

    clock.advance(2.0)
    second, restarted_alerts = _service(
        short_home,
        clock,
        vault=_SyntheticVault((False, "locked")),
        notifier=notifier,
        config=config,
    )
    try:
        assert second.poll_health_once() == (503, "locked")
        clock.advance(5.001)
        assert second.poll_health_once() == (503, "locked")
        new_outage = next(
            event
            for event in restarted_alerts.list_alerts()
            if event["rule"] == "health_not_ready"
            and event["event_id"] != first_outage["event_id"]
        )
        _wait_until(
            restarted_alerts,
            lambda: (
                _event(restarted_alerts, new_outage["event_id"])["attempts"] >= 1
                and _event(restarted_alerts, new_outage["event_id"])["last_error"]
                == "receiver_failed"
            ),
        )
        second.vault.state = (True, "ready")
        assert second.poll_health_once() == (200, "ready")
        # Superseded 1.1.5: the recovery follows one threshold of ready.
        clock.advance(5.001)
        assert second.poll_health_once() == (200, "ready")
        _wait_until(
            restarted_alerts,
            lambda: sum(
                event["rule"] == "health_recovered"
                for event in restarted_alerts.list_alerts()
            )
            == 2,
        )

        recoveries = [
            event
            for event in restarted_alerts.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert len(recoveries) == 2
        recovery_by_incident = {
            event["incident_id"]: event["event_id"] for event in recoveries
        }
        assert recovery_by_incident[first_recovery["incident_id"]] == first_recovery[
            "event_id"
        ]
        assert new_outage["incident_id"] in recovery_by_incident
        assert recovery_by_incident[new_outage["incident_id"]] != first_recovery[
            "event_id"
        ]
    finally:
        second.shutdown()


def test_restart_during_alerted_outage_reports_downtime_to_the_restart(
    short_home: Path,
):
    clock = FakeClock()
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 5.0, "delivery": {"type": "none"}},
    )
    first, alerts = _service(
        short_home,
        clock,
        vault=_SyntheticVault((False, "locked")),
        config=config,
    )
    try:
        first.poll_health_once()
        clock.advance(5.001)
        first.poll_health_once()
        assert [event["rule"] for event in alerts.list_alerts()] == [
            "health_not_ready"
        ]
    finally:
        first.shutdown()

    # The outage is still on 600 s later when the daemon restarts, and the
    # first poll of the new process already finds health ready.
    clock.advance(600.0)
    restarted, recovered = _service(
        short_home,
        clock,
        vault=_SyntheticVault((True, "ready")),
        config=config,
    )
    try:
        assert restarted.poll_health_once() == (200, "ready")
        clock.advance(5.001)
        assert restarted.poll_health_once() == (200, "ready")
        recoveries = [
            event
            for event in recovered.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert len(recoveries) == 1
        # The incident span from its first observation to the restart; the
        # recovery grace (5 s) is not counted and the alert keeps whole
        # seconds. Never zero for a real outage.
        assert recoveries[0]["downtime_seconds"] == 605
        assert recovered.get_open_incident() is None
    finally:
        restarted.shutdown()


def test_restart_inside_recovery_grace_reports_downtime_to_the_last_not_ready_poll(
    short_home: Path,
):
    clock = FakeClock()
    ready = (True, "ready")
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 10.0, "delivery": {"type": "none"}},
    )
    vault = _SyntheticVault((False, "locked"))
    first, alerts = _service(short_home, clock, vault=vault, config=config)
    try:
        first.poll_health_once()
        clock.advance(10.001)
        first.poll_health_once()
        assert [event["rule"] for event in alerts.list_alerts()] == [
            "health_not_ready"
        ]
        # Health returns at 11 s. The grace (10 s) is still running at 19 s,
        # when the daemon stops.
        vault.state = ready
        clock.advance(1.0)
        assert first.poll_health_once() == (200, "ready")
        clock.advance(8.0)
        assert first.poll_health_once() == (200, "ready")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" in record
    finally:
        first.shutdown()

    restarted, recovered = _service(
        short_home, clock, vault=_SyntheticVault(ready), config=config
    )
    try:
        assert restarted.poll_health_once() == (200, "ready")
        # Health must still stay ready for one threshold after the restart.
        clock.advance(9.0)
        assert restarted.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in recovered.list_alerts()] == [
            "health_not_ready"
        ]
        clock.advance(1.001)
        assert restarted.poll_health_once() == (200, "ready")
        recoveries = [
            event
            for event in recovered.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert len(recoveries) == 1
        # The outage ended at the last not-ready poll (10 s), not at the
        # restart (19 s): the ready seconds before the restart are not downtime.
        assert recoveries[0]["downtime_seconds"] == 10
        assert recovered.get_open_incident() is None
    finally:
        restarted.shutdown()


def test_not_ready_poll_ends_the_stored_observation_for_a_later_restart(
    short_home: Path,
):
    clock = FakeClock()
    ready = (True, "ready")
    locked = (False, "locked")
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 10.0, "delivery": {"type": "none"}},
    )
    vault = _SyntheticVault(locked)
    first, alerts = _service(short_home, clock, vault=vault, config=config)
    try:
        first.poll_health_once()
        clock.advance(10.001)
        first.poll_health_once()
        vault.state = ready
        clock.advance(1.0)
        assert first.poll_health_once() == (200, "ready")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" in record
        # The outage is on again before the grace ends: the stored observation
        # is no longer the end of the outage.
        vault.state = locked
        clock.advance(9.0)
        assert first.poll_health_once() == (503, "locked")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" not in record
        clock.advance(30.0)
        assert first.poll_health_once() == (503, "locked")
    finally:
        first.shutdown()

    # The outage is still on when the daemon restarts, and the first poll of
    # the new process finds health ready.
    restarted, recovered = _service(
        short_home, clock, vault=_SyntheticVault(ready), config=config
    )
    try:
        assert restarted.poll_health_once() == (200, "ready")
        clock.advance(10.001)
        assert restarted.poll_health_once() == (200, "ready")
        recoveries = [
            event
            for event in recovered.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert len(recoveries) == 1
        # To the restart (50 s), not to the superseded observation at 10 s.
        assert recoveries[0]["downtime_seconds"] == 50
    finally:
        restarted.shutdown()


def test_not_ready_poll_after_a_restart_inside_the_grace_extends_the_outage(
    short_home: Path,
):
    clock = FakeClock()
    ready = (True, "ready")
    locked = (False, "locked")
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 10.0, "delivery": {"type": "none"}},
    )
    vault = _SyntheticVault(locked)
    first, _ = _service(short_home, clock, vault=vault, config=config)
    try:
        first.poll_health_once()
        clock.advance(10.001)
        first.poll_health_once()
        vault.state = ready
        clock.advance(1.0)
        assert first.poll_health_once() == (200, "ready")
        clock.advance(8.0)
        assert first.poll_health_once() == (200, "ready")
    finally:
        first.shutdown()

    # The daemon restarts inside the grace and finds the outage back on.
    restarted_vault = _SyntheticVault(locked)
    restarted, recovered = _service(
        short_home, clock, vault=restarted_vault, config=config
    )
    try:
        assert restarted.poll_health_once() == (503, "locked")
        record = recovered.get_open_incident()
        assert record is not None and "last_not_ready_at" not in record
        restarted_vault.state = ready
        clock.advance(6.0)
        assert restarted.poll_health_once() == (200, "ready")
        clock.advance(10.001)
        assert restarted.poll_health_once() == (200, "ready")
        recoveries = [
            event
            for event in recovered.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert len(recoveries) == 1
        # The later not-ready observation (19 s) supersedes the stored one.
        assert recoveries[0]["downtime_seconds"] == 19
    finally:
        restarted.shutdown()


def test_open_incident_keeps_an_optional_last_not_ready_observation(short_home: Path):
    clock = FakeClock()
    manager = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    state_path = short_home / "alerts" / "state.json"
    incident_id = "inc_abcdef0123456789"
    # Without an open incident there is nothing to store into, and nothing to remove.
    assert manager.set_open_incident_last_not_ready(last_not_ready_at="2026-11-23T12:00:00Z") is (
        False
    )
    assert manager.set_open_incident_last_not_ready(last_not_ready_at=None) is True
    first_seen = clock.utc_now().isoformat().replace("+00:00", "Z")
    assert manager.persist_open_incident(
        incident_id=incident_id, first_seen_at=first_seen, alerted=True
    )
    # Nothing is stored yet: removing one succeeds without a change.
    assert manager.set_open_incident_last_not_ready(last_not_ready_at=None) is True
    clock.advance(12.0)
    last_seen = clock.utc_now().isoformat().replace("+00:00", "Z")
    assert manager.set_open_incident_last_not_ready(last_not_ready_at=last_seen) is True
    stored = manager.get_open_incident()
    assert stored is not None and stored["alerted"] is True
    assert stored["last_not_ready_at"] == alerts_module._utc_iso(
        datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
    )
    # A value that is not a timestamp is refused and changes nothing.
    assert manager.set_open_incident_last_not_ready(last_not_ready_at="not a time") is (
        False
    )
    assert manager.get_open_incident() == stored

    # A new process restores the observation together with the incident.
    reloaded = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    assert reloaded.get_open_incident() == stored
    # A malformed stored value is dropped on load; the incident still restores.
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["open_incident"]["last_not_ready_at"] = "not a time"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    tolerant = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    incident = tolerant.get_open_incident()
    assert incident is not None
    assert incident["incident_id"] == incident_id
    assert "last_not_ready_at" not in incident
    # Storing a value overwrites the malformed one; removing it then persists.
    assert tolerant.set_open_incident_last_not_ready(last_not_ready_at=last_seen) is True
    assert tolerant.set_open_incident_last_not_ready(last_not_ready_at=None) is True
    snapshot = json.loads(state_path.read_text(encoding="utf-8"))
    assert "last_not_ready_at" not in snapshot["open_incident"]


def _fail_first_write(alerts: AlertManager) -> list[str | None]:
    """Make the first write of the stored observation fail; return every attempted value."""
    real = alerts.set_open_incident_last_not_ready
    attempts: list[str | None] = []

    def flaky(*, last_not_ready_at: str | None) -> bool:
        attempts.append(last_not_ready_at)
        if len(attempts) == 1:
            return False
        return real(last_not_ready_at=last_not_ready_at)

    alerts.set_open_incident_last_not_ready = flaky  # type: ignore[method-assign]
    return attempts


def test_failed_store_is_retried_at_the_next_return_to_ready(short_home: Path):
    clock = FakeClock()
    ready = (True, "ready")
    locked = (False, "locked")
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 10.0, "delivery": {"type": "none"}},
    )
    vault = _SyntheticVault(locked)
    service, alerts = _service(short_home, clock, vault=vault, config=config)
    attempts = _fail_first_write(alerts)
    try:
        service.poll_health_once()
        clock.advance(10.001)
        service.poll_health_once()
        # Ready returns at 11 s: the first write fails.
        vault.state = ready
        clock.advance(1.0)
        assert service.poll_health_once() == (200, "ready")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" not in record
        # Ready returns again at 21 s, before the grace ends: the write is retried.
        vault.state = locked
        clock.advance(9.0)
        assert service.poll_health_once() == (503, "locked")
        vault.state = ready
        clock.advance(1.0)
        assert service.poll_health_once() == (200, "ready")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" in record
        # One failed write, one retry; the not-ready poll had nothing to remove.
        assert attempts == ["2026-11-23T12:00:10.001000Z", "2026-11-23T12:00:20.001000Z"]
    finally:
        service.shutdown()


def test_failed_removal_is_retried_on_the_next_not_ready_poll(short_home: Path):
    clock = FakeClock()
    ready = (True, "ready")
    locked = (False, "locked")
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 10.0, "delivery": {"type": "none"}},
    )
    vault = _SyntheticVault(locked)
    service, alerts = _service(short_home, clock, vault=vault, config=config)
    real_store = alerts.set_open_incident_last_not_ready
    attempts: list[str | None] = []

    def flaky(*, last_not_ready_at: str | None) -> bool:
        attempts.append(last_not_ready_at)
        if last_not_ready_at is None and attempts.count(None) == 1:
            return False
        return real_store(last_not_ready_at=last_not_ready_at)

    alerts.set_open_incident_last_not_ready = flaky  # type: ignore[method-assign]
    try:
        service.poll_health_once()
        clock.advance(10.001)
        service.poll_health_once()
        vault.state = ready
        clock.advance(1.0)
        assert service.poll_health_once() == (200, "ready")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" in record
        # The outage is back at 15 s and the removal fails: the stale value stays.
        vault.state = locked
        clock.advance(4.0)
        assert service.poll_health_once() == (503, "locked")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" in record
        # The next not-ready poll retries the removal.
        clock.advance(30.0)
        assert service.poll_health_once() == (503, "locked")
        record = alerts.get_open_incident()
        assert record is not None and "last_not_ready_at" not in record
        assert attempts == ["2026-11-23T12:00:10.001000Z", None, None]
    finally:
        service.shutdown()

    # The outage is still on at the restart (45 s): reported up to the restart,
    # not to the stale observation at 10 s.
    restarted, recovered = _service(
        short_home, clock, vault=_SyntheticVault(ready), config=config
    )
    try:
        assert restarted.poll_health_once() == (200, "ready")
        clock.advance(10.001)
        assert restarted.poll_health_once() == (200, "ready")
        recoveries = [
            event
            for event in recovered.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert len(recoveries) == 1
        assert recoveries[0]["downtime_seconds"] == 45
    finally:
        restarted.shutdown()


def test_service_ready_restart_keeps_original_recovery_event(short_home: Path):
    clock = FakeClock()
    calls: list[str] = []

    def notifier(payload: dict[str, Any]) -> None:
        calls.append(str(payload["rule"]))
        raise RuntimeError("synthetic-receiver-down")

    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 5.0, "delivery": {"type": "none"}},
    )
    first, alerts = _service(
        short_home,
        clock,
        vault=_SyntheticVault((False, "locked")),
        notifier=notifier,
        config=config,
    )
    try:
        first.poll_health_once()
        clock.advance(5.001)
        first.poll_health_once()
        first.vault.state = (True, "ready")
        first.poll_health_once()
        # Superseded 1.1.5: the recovery follows one threshold of ready.
        clock.advance(5.001)
        first.poll_health_once()
        original = [
            event
            for event in alerts.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert len(original) == 1
        original_id = original[0]["event_id"]
    finally:
        first.shutdown()

    state_path = short_home / "alerts" / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["open_incident"] = {
        "incident_id": original[0]["incident_id"],
        "first_seen_at": state["events"][0]["ts"],
        "alerted": True,
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")

    restarted, recovered = _service(
        short_home,
        clock,
        vault=_SyntheticVault((True, "ready")),
        notifier=notifier,
        config=config,
    )
    try:
        assert recovered.get_open_incident() is None
        startup_snapshot = json.loads(state_path.read_text(encoding="utf-8"))
        assert "open_incident" not in startup_snapshot
        assert restarted.poll_health_once() == (200, "ready")
        current = [
            event
            for event in recovered.list_alerts()
            if event["rule"] == "health_recovered"
        ]
        assert [event["event_id"] for event in current] == [original_id]
    finally:
        restarted.shutdown()
