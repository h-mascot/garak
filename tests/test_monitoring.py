"""Monitoring integration coverage using synthetic stores and clocks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from garak import alert_delivery
from garak.alert_delivery import build_notifier
import garak.alerts as alerts_module
import garak.server as garak_server
from garak.alerts import MAX_PENDING_EVENTS, MAX_RETAINED_EVENTS, AlertManager
from garak.doctor import _pending_alerts_check
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import VaultError
from garak.keystore import KeyStore
from garak.server import GarakDaemon
from garak.service import GarakService

_UNSET = object()


class _SyntheticVault:
    """Small controllable vault for service/daemon monitoring tests."""

    def __init__(self, state: tuple[bool, str] = (True, "ready")) -> None:
        self.state = state
        self.probe_started = threading.Event()
        self.probe_count = 0
        self.sync_age_seconds: float | None = None

    def check_health(self) -> tuple[bool, str]:
        self.probe_count += 1
        self.probe_started.set()
        return self.state

    def fetch_field(self, *_args: Any, **_kwargs: Any) -> str:
        raise VaultError("synthetic_fetch_not_supported")

    def lock_on_shutdown(self) -> None:
        return None

    def last_sync_age_seconds(self) -> float | None:
        return self.sync_age_seconds

    def metrics(self) -> dict[str, Any]:
        return {"last_sync_age_seconds": self.sync_age_seconds}


class _SyntheticHTTPServer:
    """Daemon listener seam that records configured binds without opening TCP."""

    def __init__(self, listeners: tuple[ListenerAddress, ...], service: GarakService):
        self._service = service
        self.bound_addresses = [(item.host, item.port) for item in listeners]

    def start(self) -> None:
        self._service.set_bound_listeners(self.bound_addresses)

    def stop(self) -> None:
        return None


class _SyntheticAdminSocket:
    """No-op admin listener for daemon lifecycle tests."""

    def __init__(self, *_args: Any, **_kwargs: Any):
        pass

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


def _config(home: Path, *, alerts: Any = _UNSET) -> GarakConfig:
    # A fixed, unbound listener keeps this a server+store test without a socket bind.
    kwargs: dict[str, Any] = {
        "home_dir": home,
        "listeners": (ListenerAddress("127.0.0.1", 37337),),
        "allowed_peers": frozenset({"127.0.0.1"}),
    }
    if alerts is not _UNSET:
        kwargs["alerts"] = alerts
    return GarakConfig(**kwargs)


def _service(
    home: Path,
    clock: FakeClock,
    *,
    vault: _SyntheticVault,
    notifier: Any = None,
    delivery_config_error: str | None = None,
    config: GarakConfig | None = None,
) -> tuple[GarakService, AlertManager]:
    cfg = config or _config(home)
    cfg.validate()
    keystore = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    audit = AuditWriter(cfg.audit_dir, cfg.state_dir, root=cfg.home_dir, clock=clock)
    alerts = AlertManager(
        cfg.alerts_dir,
        root=cfg.home_dir,
        clock=clock,
        notifier=notifier,
        delivery_config_error=delivery_config_error,
    )
    service = GarakService(
        cfg,
        vault=vault,
        keystore=keystore,
        audit=audit,
        alerts=alerts,
        clock=clock,
    )
    return service, alerts


def test_health_grace_default_wrong_server_coalesces_and_recovers(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((False, "wrong_server"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        assert service.config.health_not_ready_seconds == 300.0
        assert service.poll_health_once() == (503, "wrong_server")

        clock.advance(299.0)
        assert service.poll_health_once() == (503, "wrong_server")
        assert alerts.list_alerts() == []

        clock.advance(1.0)
        assert service.poll_health_once() == (503, "wrong_server")
        first = alerts.list_alerts()
        assert len(first) == 1
        assert first[0]["rule"] == "health_not_ready"
        assert first[0]["severity"] == "critical"
        assert first[0]["health_state"] == "wrong_server"

        # Continuous failure is one incident, not one alert per probe.
        for _ in range(3):
            clock.advance(17.0)
            assert service.poll_health_once() == (503, "wrong_server")
        assert len(alerts.list_alerts()) == 1

        vault.state = (True, "ready")
        clock.advance(5.0)
        assert service.poll_health_once() == (200, "ready")
        # Superseded 1.1.5: one healthy poll used to emit the recovery at once.
        # It now starts the recovery grace (one threshold); the incident stays
        # open meanwhile and its clock keeps its first observation.
        assert len(alerts.list_alerts()) == 1
        assert alerts.get_open_incident() is not None

        clock.advance(300.0)
        assert service.poll_health_once() == (200, "ready")
        assert alerts.get_open_incident() is None
        recovered = alerts.list_alerts()
        assert len(recovered) == 2
        assert {event["rule"] for event in recovered} == {
            "health_not_ready",
            "health_recovered",
        }
        recovery = recovered[1]
        assert recovery["severity"] == "warning"
        assert recovery["health_state"] == "ready"
        # First to last not-ready observation; the grace window is not downtime.
        assert recovery["downtime_seconds"] == 351.0
        assert "subject" not in recovery
        assert "correlation_id" not in recovery
    finally:
        service.shutdown()


def _poll_timeline(
    service: GarakService,
    clock: FakeClock,
    vault: _SyntheticVault,
    transitions: list[tuple[float, tuple[bool, str]]],
    *,
    until: float,
    step: float = 30.0,
) -> dict[float, tuple[int, str]]:
    """Poll every ``step`` seconds along a state timeline and return each result."""
    observed: dict[float, tuple[int, str]] = {}
    for offset in range(0, int(until) + 1, int(step)):
        if offset:
            clock.advance(step)
        state = transitions[0][1]
        for at, candidate in transitions:
            if at <= offset:
                state = candidate
        vault.state = state
        observed[float(offset)] = service.poll_health_once()
    return observed


# Seconds from the start of the run; the state after each instant. Ready
# returns for about a minute between busy stretches, so no single not-ready
# stretch lasts 300 s.
_FLAPPING_OUTAGE = [
    (0.0, (True, "ready")),
    (37.3, (True, "ready_stale_sync")),
    (67.6, (False, "busy")),
    (97.9, (True, "ready")),
    (159.5, (False, "busy")),
    (233.1, (True, "ready_stale_sync")),
    (263.6, (False, "busy")),
    (294.1, (True, "ready")),
    (356.4, (False, "busy")),
    (419.0, (True, "ready")),
    (480.3, (False, "busy")),
    (665.2, (True, "ready")),
    (726.7, (False, "busy")),
    (1023.3, (True, "ready")),
]


def test_flapping_busy_is_serving_and_does_not_open_a_health_incident(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        observed = _poll_timeline(service, clock, vault, _FLAPPING_OUTAGE, until=1350.0)
        # ``busy`` is a serving state: short busy spells while a fetch is in
        # progress are not a readiness gap, so a flapping broker that keeps
        # recovering between spells opens no health incident and pages nobody.
        assert alerts.list_alerts() == []
        # A busy poll still reports 503/busy to the consumer (the snapshot is the
        # real observed state, not the serving classification used by the
        # incident machine).
        assert observed[360.0] == (503, "busy")
        assert observed[1350.0] == (200, "ready")
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


# Seconds from the start of the run; the state after each instant. Three busy
# spells of 30, 30 and 33 s in a run that is otherwise ready: each is a fetch
# in progress and none comes near the 300 s threshold.
_BUSY_SERVING_RUN = [
    (0.0, (True, "ready")),
    (335.0, (False, "busy")),
    (365.0, (True, "ready")),
    (551.0, (False, "busy")),
    (581.0, (True, "ready")),
    (643.0, (False, "busy")),
    (676.0, (True, "ready")),
]


def test_short_busy_spells_are_serving_and_open_no_incident(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        observed = _poll_timeline(service, clock, vault, _BUSY_SERVING_RUN, until=990.0)
        assert observed[360.0] == (503, "busy")
        assert observed[570.0] == (503, "busy")
        assert observed[660.0] == (503, "busy")
        assert observed[990.0] == (200, "ready")
        assert service._health_incident_started is None
        assert alerts.get_open_incident() is None
        assert alerts.list_alerts() == []
    finally:
        service.shutdown()


def test_short_ready_gap_inside_outage_is_not_a_recovery(short_home: Path):
    clock = FakeClock()
    busy = (False, "busy")
    ready = (True, "ready")
    vault = _SyntheticVault(busy)
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        for offset in range(0, 1531, 30):
            if offset:
                clock.advance(30.0)
            # 61 s of ready after the alert, then not ready for 14 minutes.
            vault.state = ready if offset in (330, 360) or offset >= 1230 else busy
            service.poll_health_once()
            rules = [event["rule"] for event in alerts.list_alerts()]
            if offset < 300:
                assert rules == []
            elif offset < 1530:
                # One outage alert; the short gap produced no recovery.
                assert rules == ["health_not_ready"]
            else:
                assert rules == ["health_not_ready", "health_recovered"]
        not_ready, recovered = alerts.list_alerts()
        assert not_ready["ts"].startswith("2026-11-23T12:05:00")
        assert recovered["ts"].startswith("2026-11-23T12:25:30")
        assert recovered["downtime_seconds"] == 1200.0
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_busy_polls_during_the_recovery_grace_do_not_count_as_ready(short_home: Path):
    """A ready gap followed by busy polls inside an open incident is no recovery."""
    clock = FakeClock()
    down = (False, "vault_unavailable")
    busy = (False, "busy")
    ready = (True, "ready")
    vault = _SyntheticVault(down)
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        for _ in range(13):  # t=0..360: hard outage, the alert lands at 300
            service.poll_health_once()
            clock.advance(30.0)
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]

        # Two ready polls, then 210 s of busy (one spell, under the threshold),
        # then ready again.  Were busy polls allowed to spend recovery time, the
        # 300 s mark would fall inside the busy stretch and report a recovery
        # the daemon never held; the second hang would then page a second time.
        for offset in range(390, 690, 30):
            vault.state = ready if offset < 450 else busy
            service.poll_health_once()
            clock.advance(30.0)
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        assert alerts.get_open_incident() is not None

        # Ready from t=690: the two early ready polls count, so the incident
        # closes after eight more (300 s of observed-ready polls in total).
        vault.state = ready
        recovered_at = None
        for offset in range(690, 961, 30):
            service.poll_health_once()
            rules = [event["rule"] for event in alerts.list_alerts()]
            if recovered_at is None and "health_recovered" in rules:
                recovered_at = offset
            clock.advance(30.0)
        assert recovered_at == 930
        not_ready, recovered = alerts.list_alerts()
        # First to last not-ready poll (t=360); busy and ready grace add nothing.
        assert recovered["downtime_seconds"] == 360
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def _flap_state(at: float) -> tuple[bool, str]:
    state = (True, "ready")
    for candidate_at, candidate in _FLAPPING_OUTAGE:
        if candidate_at <= at:
            state = candidate
    return state


# Recorded 1.1.4 outage: failed fetches per minute over 1065 s (99 failures).
# The last success before it came at t=0 and the first success after it at
# t=1065.
_INCIDENT_A_FAILURES_PER_MINUTE = (0, 2, 6, 8, 9, 11, 7, 5, 5, 6, 4, 4, 4, 4, 3, 5, 7, 9)


def _incident_a_timeline() -> list[tuple[float, str, int]]:
    """Merge the 30 s health polls with the recorded fetch outcomes by time."""
    events: list[tuple[float, str, int]] = []
    last_bucket = len(_INCIDENT_A_FAILURES_PER_MINUTE) - 1
    for bucket, failures in enumerate(_INCIDENT_A_FAILURES_PER_MINUTE):
        start = bucket * 60.0
        # Every recorded failure belongs to the outage, so the last (partial)
        # minute's failures fall in the 45 s before its first success.
        span = 45.0 if bucket == last_bucket else 60.0
        for index in range(failures):
            events.append((start + index * (span / failures), "fetch", 503))
    for offset in range(0, 1081, 30):
        events.append((float(offset), "poll", 0))
    events.append((0.0, "fetch", 200))
    events.append((1065.0, "fetch", 200))
    events.sort()
    return events


def test_recorded_flapping_outage_pages_once_on_the_fetch_outcome(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        failing_seen_at = None
        for at, kind, status in _incident_a_timeline():
            clock.advance(at - clock.monotonic())
            if kind == "poll":
                vault.state = _flap_state(at)
                service.poll_health_once()
            else:
                service._record_fetch_result(
                    status, "ok" if status == 200 else "read_timeout"
                )
            if failing_seen_at is None and any(
                event["rule"] == "fetch_failing" for event in alerts.list_alerts()
            ):
                failing_seen_at = at

        events = alerts.list_alerts()
        rules = [event["rule"] for event in events]
        # Health polls flapped busy/ready without one spell reaching the
        # threshold, so the health monitor opened nothing.  The real failure
        # signal is the outcome rule, raised once the window qualifies (360 s).
        assert "health_not_ready" not in rules
        assert failing_seen_at is not None and failing_seen_at <= 360.0
        # Two alerts for the whole 17.5 minute outage: one page, one recovery.
        assert rules == ["fetch_failing", "fetch_recovered"]
        failing, recovered = events
        assert failing["severity"] == "critical"
        assert recovered["severity"] == "warning"
        # The page carries the count at the moment it fired; the recovery the
        # total from the first failure (t=60) to the first success (t=1065):
        # all 99 recorded failures of the outage, none after its first success.
        assert failing["failed_requests"] == 37
        assert failing["outage_seconds"] == 300
        assert recovered["failed_requests"] == 99
        assert recovered["outage_seconds"] == 1005
        assert recovered["incident_id"] == failing["incident_id"]
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_hard_outage_with_failing_fetches_pages_once(short_home: Path):
    clock = FakeClock()
    down = (False, "vault_unavailable")
    ready = (True, "ready")
    vault = _SyntheticVault(down)
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        # 12 minutes of hard outage with a failing fetch every 30 s: one cause,
        # one page.  The outcome rule defers to the open health incident.
        for _ in range(24):
            service.poll_health_once()
            service._record_fetch_result(503, "vault_unavailable")
            clock.advance(30.0)
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]

        # The first successful fetch closes the failure window without a notice
        # of its own, because no fetch page was ever sent.
        vault.state = ready
        service.poll_health_once()
        service._record_fetch_result(200, "ok")
        for _ in range(10):
            clock.advance(30.0)
            service.poll_health_once()
            service._record_fetch_result(200, "ok")
        rules = [event["rule"] for event in alerts.list_alerts()]
        assert rules == ["health_not_ready", "health_recovered"]
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_fetch_outcome_window_needs_five_failures_and_a_full_span(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:

        def fail() -> None:
            service._record_fetch_result(503, "read_timeout")

        fail()  # the first failure opens the window and alerts nobody
        for _ in range(3):
            clock.advance(30.0)
            fail()
        # A consumer-side denial is neutral: it neither counts nor resets.
        service._record_fetch_result(401, "key_revoked")
        clock.advance(30.0)
        fail()
        assert alerts.list_alerts() == []  # five failures, but a span of 150 s

        for status in (404, 429, 400, 409, 401):
            clock.advance(30.0)
            service._record_fetch_result(status, "denied")
        clock.advance(30.0)
        fail()  # sixth failure; the window now spans 300 s
        failing = alerts.list_alerts()
        assert [event["rule"] for event in failing] == ["fetch_failing"]
        assert failing[0]["severity"] == "critical"
        assert failing[0]["failed_requests"] == 6
        assert failing[0]["outage_seconds"] == 300

        # Continuous failure is one incident, not one alert per request.
        for _ in range(4):
            clock.advance(30.0)
            fail()
        assert [event["rule"] for event in alerts.list_alerts()] == ["fetch_failing"]

        # One success closes it with a paired recovery carrying the totals.
        service._record_fetch_result(200, "ok")
        rules = [event["rule"] for event in alerts.list_alerts()]
        assert rules == ["fetch_failing", "fetch_recovered"]
        recovered = alerts.list_alerts()[1]
        assert recovered["severity"] == "warning"
        assert recovered["failed_requests"] == 10
        assert recovered["outage_seconds"] == 420

        # After the recovery the rule re-arms: a new failure opens a new window.
        fail()
        rules = [event["rule"] for event in alerts.list_alerts()]
        assert rules == ["fetch_failing", "fetch_recovered"]
        # The fetch incident never borrows the health monitor's durable slot.
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_fetch_alert_fields_reach_delivery_and_survive_a_reload(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        emitted = alerts.record_fetch_failing(
            failed_requests=12, outage_seconds=300.0, incident_id="inc-fetch-fields"
        )
        assert emitted is not None
        payload = alerts._delivery_payload(emitted)
        assert payload["rule"] == "fetch_failing"
        assert payload["failed_requests"] == 12
        assert payload["outage_seconds"] == 300
        # The delivery journal row carries the same typed fields.
        journal = (short_home / "alerts" / "alerts.jsonl").read_text(encoding="utf-8")
        row = json.loads(journal.strip().splitlines()[-1])
        assert row["event_id"] == emitted["event_id"]
        assert row["rule"] == "fetch_failing"
        assert row["failed_requests"] == 12
        assert row["outage_seconds"] == 300
        # A recovery without its outage is refused (paired receipt rule).
        assert (
            alerts.record_fetch_recovered(
                failed_requests=1, outage_seconds=1.0, incident_id="inc-fetch-orphan"
            )
            is None
        )
    finally:
        service.shutdown()

    reloaded = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    try:
        events = reloaded.list_alerts()
        assert [event["rule"] for event in events] == ["fetch_failing"]
        assert events[0]["failed_requests"] == 12
        assert events[0]["outage_seconds"] == 300
        assert events[0]["incident_id"] == emitted["incident_id"]
        assert reloaded.metrics()["invalid_state_rows"] == 0
    finally:
        reloaded.shutdown(timeout=1.0)


def _page_fetch_rule(service: GarakService, clock: FakeClock) -> dict[str, Any]:
    """Fail six fetches 60 s apart; the sixth (t=300) pages the fetch rule."""
    for offset in (0.0, 60.0, 120.0, 180.0, 240.0, 300.0):
        if offset:
            clock.advance(60.0)
        service._record_fetch_result(503, "read_timeout")
    events = [event for event in service.alerts.list_alerts() if event["rule"] == "fetch_failing"]
    assert len(events) == 1
    return events[0]


def test_unpaged_health_incident_does_not_hide_a_qualifying_fetch_page(short_home: Path):
    clock = FakeClock()
    ready = (True, "ready")
    vault = _SyntheticVault(ready)
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        for offset in (0.0, 60.0, 120.0, 180.0):
            if offset:
                clock.advance(60.0)
            service._record_fetch_result(503, "read_timeout")
        # 270: a hard health poll opens an incident that has not paged.
        clock.advance(90.0)
        vault.state = (False, "vault_unavailable")
        assert service.poll_health_once() == (503, "vault_unavailable")
        assert alerts.get_open_incident() is not None
        assert alerts.list_alerts() == []
        # 300: the fifth failure completes the window. Only a page that was
        # actually sent can stand in for this outage.
        clock.advance(30.0)
        service._record_fetch_result(503, "read_timeout")
        failing = alerts.list_alerts()
        assert [event["rule"] for event in failing] == ["fetch_failing"]
        assert failing[0]["failed_requests"] == 5
        assert failing[0]["outage_seconds"] == 300
        vault.state = ready
        assert service.poll_health_once() == (200, "ready")
        clock.advance(1.0)
        service._record_fetch_result(200, "ok")
        rules = [event["rule"] for event in alerts.list_alerts()]
        assert rules == ["fetch_failing", "fetch_recovered"]
        for _ in range(10):
            clock.advance(30.0)
            assert service.poll_health_once() == (200, "ready")
        # The health incident was that outage: it closes without a second page
        # and without a recovery of its own.
        assert [event["rule"] for event in alerts.list_alerts()] == rules
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_fetch_page_covers_the_health_incident_of_the_same_outage(short_home: Path):
    clock = FakeClock()
    ready = (True, "ready")
    vault = _SyntheticVault(ready)
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        page = _page_fetch_rule(service, clock)
        assert page["failed_requests"] == 6
        # The broker now stops answering health checks as well: hard polls at
        # 300 and 600. The fetch rule already paged for this outage, so the
        # health incident is covered and pages nobody.
        for offset in (0.0, 300.0):
            clock.advance(offset)
            vault.state = (False, "vault_unavailable")
            assert service.poll_health_once() == (503, "vault_unavailable")
        assert service._health_incident_started is not None
        assert [event["rule"] for event in alerts.list_alerts()] == ["fetch_failing"]
        # Fetches recover first, then health; one recovery each, no extra page.
        service._record_fetch_result(200, "ok")
        rules = [event["rule"] for event in alerts.list_alerts()]
        assert rules == ["fetch_failing", "fetch_recovered"]
        vault.state = ready
        # The grace starts at the first ready poll (630); one threshold of
        # ready polls after it closes the incident at 930.
        for _ in range(11):
            clock.advance(30.0)
            assert service.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in alerts.list_alerts()] == rules
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_fetches_that_keep_failing_past_a_health_page_report_the_whole_run(
    short_home: Path,
):
    clock = FakeClock()
    ready = (True, "ready")
    vault = _SyntheticVault((False, "vault_unavailable"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        for _ in range(11):
            assert service.poll_health_once() == (503, "vault_unavailable")
            clock.advance(30.0)
        # 300: the health rule pages. Fetches fail from here on, every 60 s.
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]

        def fail() -> None:
            service._record_fetch_result(503, "read_timeout")

        fail()  # 300
        for _ in range(4):
            clock.advance(60.0)
            fail()  # 360..540: the health page stands, so no second page
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]

        # Ready from 600; the grace starts at that first ready poll and one
        # threshold of observed ready closes the incident at 900.
        vault.state = ready
        for _ in range(5):
            assert service.poll_health_once() == (200, "ready")
            clock.advance(60.0)
            fail()  # 600..840: still one outage, still one page
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        clock.advance(60.0)
        assert service.poll_health_once() == (200, "ready")  # 900: health closes
        assert [event["rule"] for event in alerts.list_alerts()] == [
            "health_not_ready",
            "health_recovered",
        ]
        # The health incident is closed, fetches never recovered: the next
        # failure is a new page for the run, reported over its whole span.
        fail()  # 900
        events = alerts.list_alerts()
        assert [event["rule"] for event in events] == [
            "health_not_ready",
            "health_recovered",
            "fetch_failing",
        ]
        assert events[-1]["failed_requests"] == 11
        assert events[-1]["outage_seconds"] == 600
        clock.advance(30.0)
        service._record_fetch_result(200, "ok")
        events = alerts.list_alerts()
        assert [event["rule"] for event in events[-2:]] == ["fetch_failing", "fetch_recovered"]
        # The recovery carries the whole run through its first success (930).
        assert events[-1]["failed_requests"] == 11
        assert events[-1]["outage_seconds"] == 630
        assert events[-1]["incident_id"] == events[-2]["incident_id"]
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_recovery_clock_resumes_at_the_first_ready_poll_after_a_busy_poll(
    short_home: Path,
):
    clock = FakeClock()
    ready = (True, "ready")
    vault = _SyntheticVault((False, "vault_unavailable"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        for _ in range(11):
            assert service.poll_health_once() == (503, "vault_unavailable")
            clock.advance(30.0)
        # 300: the eleventh not-ready poll pages. 330: ready starts the grace.
        vault.state = ready
        assert service.poll_health_once() == (200, "ready")  # 330
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        vault.state = (False, "busy")
        clock.advance(1.0)
        assert service.poll_health_once() == (503, "busy")  # 331 pauses the clock
        # 300 s with no observation at all, then ready again at 631: the gap
        # since the busy poll is unproven and is not recovery time.
        clock.advance(300.0)
        vault.state = ready
        assert service.poll_health_once() == (200, "ready")
        assert alerts.get_open_incident() is not None
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        # Nothing was observed ready before the busy poll, so one full
        # threshold after 631 closes the incident at 930, not at 631.
        clock.advance(298.0)
        assert service.poll_health_once() == (200, "ready")  # 929
        assert alerts.get_open_incident() is not None
        clock.advance(1.0)
        assert service.poll_health_once() == (200, "ready")  # 930
        events = alerts.list_alerts()
        assert [event["rule"] for event in events] == ["health_not_ready", "health_recovered"]
        assert events[1]["downtime_seconds"] == 300
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_restarted_busy_hang_reports_the_whole_spell(short_home: Path):
    clock = FakeClock()
    ready = (True, "ready")
    vault = _SyntheticVault((False, "busy"))
    service, alerts = _service(short_home, clock, vault=vault)
    # Busy polls at 0..720: the page fires at 300, the spell itself starts at 0.
    for index in range(25):
        assert service.poll_health_once() == (503, "busy")
        if index < 24:
            clock.advance(30.0)
    events = alerts.list_alerts()
    assert [event["rule"] for event in events] == ["health_not_ready"]
    assert events[0]["downtime_seconds"] == 300
    first_seen = alerts.get_open_incident()["first_seen_at"]
    assert datetime.fromisoformat(first_seen.replace("Z", "+00:00")) == datetime(
        2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc
    )
    service.shutdown()

    # Restart at 720 (the last busy poll), ready polls at 750 and 1050.
    vault.state = ready
    restarted, recovered = _service(short_home, clock, vault=vault)
    try:
        clock.advance(30.0)
        assert restarted.poll_health_once() == (200, "ready")
        clock.advance(300.0)
        assert restarted.poll_health_once() == (200, "ready")
        events = recovered.list_alerts()
        assert [event["rule"] for event in events] == ["health_not_ready", "health_recovered"]
        # The whole busy spell (0..720), the same as an uninterrupted run.
        assert events[1]["downtime_seconds"] == 720
        assert events[1]["incident_id"] == events[0]["incident_id"]
        assert recovered.get_open_incident() is None
    finally:
        restarted.shutdown()


def test_success_before_qualification_and_fifth_failure_at_the_threshold(
    short_home: Path,
):
    clock = FakeClock()
    service, alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:

        def fail() -> None:
            service._record_fetch_result(503, "read_timeout")

        # Four failures (0..225), then a success at 300: the window closes
        # for good and nothing is ever paged for it.
        for _ in range(4):
            fail()
            clock.advance(75.0)
        service._record_fetch_result(200, "ok")
        assert alerts.list_alerts() == []
        # A new window opens at 330. Its fifth failure at 630 is exactly one
        # threshold after the first, so it qualifies on the boundary.
        clock.advance(30.0)
        fail()
        for _ in range(3):
            clock.advance(75.0)
            fail()
        assert alerts.list_alerts() == []  # 555: four failures, a 225 s span
        clock.advance(75.0)
        fail()  # 630
        events = alerts.list_alerts()
        assert [event["rule"] for event in events] == ["fetch_failing"]
        assert events[0]["failed_requests"] == 5
        assert events[0]["outage_seconds"] == 300
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_failed_fetch_recovery_record_is_retried_with_the_first_success_totals(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    clock = FakeClock()
    service, alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        page = _page_fetch_rule(service, clock)
        original = alerts.record_fetch_recovered

        def fail_recovery(**_kwargs):
            raise OSError("fixture snapshot failure")

        monkeypatch.setattr(alerts, "record_fetch_recovered", fail_recovery)
        clock.advance(10.0)
        service._record_fetch_result(200, "ok")  # 310: the record fails
        assert [event["rule"] for event in alerts.list_alerts()] == ["fetch_failing"]
        assert service._fetch_recovery_pending == {
            "failed_requests": 6,
            "outage_seconds": 310.0,
            "incident_id": page["incident_id"],
        }
        monkeypatch.setattr(alerts, "record_fetch_recovered", original)
        for _ in range(3):
            clock.advance(30.0)
            service._record_fetch_result(200, "ok")
        events = alerts.list_alerts()
        assert [event["rule"] for event in events] == ["fetch_failing", "fetch_recovered"]
        recovered = events[1]
        # The first success's totals and id, not the retry's.
        assert recovered["failed_requests"] == 6
        assert recovered["outage_seconds"] == 310
        assert recovered["incident_id"] == page["incident_id"]
        assert service._fetch_recovery_pending is None
    finally:
        service.shutdown()


def test_pending_fetch_recovery_is_dropped_once_its_page_record_is_gone(
    short_home: Path,
):
    clock = FakeClock()
    service, alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        page = _page_fetch_rule(service, clock)
        service._fetch_recovery_pending = {
            "failed_requests": 6,
            "outage_seconds": 300.0,
            "incident_id": page["incident_id"],
        }
        assert alerts.has_fetch_page(page["incident_id"]) is True
        # The alert state is reset: the page record no longer exists anywhere.
        with alerts._lock:
            alerts._events.pop(page["event_id"])
            alerts._fetch_page_receipts.pop(page["incident_id"], None)
        assert alerts.has_fetch_page(page["incident_id"]) is False
        clock.advance(30.0)
        service._record_fetch_result(200, "ok")
        assert service._fetch_recovery_pending is None
        assert service._fetch_window_started is None
        assert alerts.list_alerts() == []
    finally:
        service.shutdown()


def test_fetch_recovery_is_recorded_after_the_page_event_is_evicted(short_home: Path):
    clock = FakeClock()
    alerts = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    try:
        page = alerts.record_fetch_failing(
            failed_requests=5, outage_seconds=300.0, incident_id="inc-fetch-evicted"
        )
        assert page is not None
        template = alerts.record_unknown_source(
            peer_ip="198.51.100.7", request_id="req-evict-template"
        )
        assert template is not None
        # A delivered page is history, so retention pressure may evict it.
        newer = (clock.utc_now() + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with alerts._lock:
            alerts._events[page["event_id"]]["delivery_status"] = "delivered"
            for index in range(MAX_RETAINED_EVENTS):
                clone = dict(template)
                clone["event_id"] = f"alrt_{index:016x}"
                clone["ts"] = newer
                clone["delivery_status"] = "delivered"
                alerts._events[clone["event_id"]] = clone
        later = alerts.record_unknown_source(
            peer_ip="198.51.100.8", request_id="req-evict-trigger"
        )
        assert later is not None
        assert all(event["rule"] != "fetch_failing" for event in alerts.list_alerts())
        assert alerts.has_fetch_page(page["incident_id"]) is True
        recovery = alerts.record_fetch_recovered(
            failed_requests=5, outage_seconds=300.0, incident_id="inc-fetch-evicted"
        )
        assert recovery is not None
        assert recovery["incident_id"] == page["incident_id"]
        assert alerts.has_fetch_page(page["incident_id"]) is False
        invalid_rows = alerts.metrics()["invalid_state_rows"]
    finally:
        alerts.shutdown(timeout=1.0)

    reloaded = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    try:
        fetch_rules = [
            event["rule"]
            for event in reloaded.list_alerts()
            if event["rule"] in {"fetch_failing", "fetch_recovered"}
        ]
        assert fetch_rules == ["fetch_recovered"]
        # The spent receipt is gone from the snapshot and the reload adds no
        # invalid row of its own.
        assert reloaded.metrics()["invalid_state_rows"] == invalid_rows
        assert reloaded.has_fetch_page(page["incident_id"]) is False
    finally:
        reloaded.shutdown(timeout=1.0)


def test_full_pending_cap_leaves_fetch_incident_unalerted_for_retry(short_home: Path):
    clock = FakeClock()
    service, alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        for index in range(MAX_PENDING_EVENTS):
            prefix = "192.0.2" if index < 254 else "198.51.100"
            suffix = index if index < 254 else index - 254
            alerts.record_unknown_source(
                peer_ip=f"{prefix}.{suffix + 1}", request_id=f"fixture-cap-{index}"
            )
        for offset in (0.0, 60.0, 120.0, 180.0, 240.0, 300.0):
            if offset:
                clock.advance(60.0)
            service._record_fetch_result(503, "read_timeout")
        # The page was dropped by the full queue: the incident stays unalerted.
        assert service._fetch_incident_alerted is False
        assert not any(
            event["rule"] == "fetch_failing" for event in alerts.list_alerts()
        )
        # Free the queue; the next qualifying failure pages with the whole span.
        with alerts._lock:
            for event in alerts._events.values():
                event["delivery_status"] = "delivered"
        clock.advance(30.0)
        service._record_fetch_result(503, "read_timeout")
        events = [
            event for event in alerts.list_alerts() if event["rule"] == "fetch_failing"
        ]
        assert len(events) == 1
        assert events[0]["failed_requests"] == 7
        assert events[0]["outage_seconds"] == 330
        assert service._fetch_incident_alerted is True
    finally:
        service.shutdown()


def test_fetch_alert_schema_keeps_outcome_fields_and_drops_unknown_ones(short_home: Path):
    clock = FakeClock()
    alerts = AlertManager(short_home / "alerts", root=short_home, clock=clock)
    try:
        before = alerts.metrics()["invalid_state_rows"]
        projected = alerts._sanitize_event(
            {
                "event_id": "alrt_" + "0" * 16,
                "rule": "fetch_failing",
                "severity": "critical",
                "ts": "2026-11-23T12:00:00.000000Z",
                "delivery_status": "pending",
                "failed_requests": 5,
                "outage_seconds": 300,
                "incident_id": "inc_" + "1" * 16,
                "unregistered": "value",
            },
            count_invalid=True,
        )
        assert projected["rule"] == "fetch_failing"
        assert projected["failed_requests"] == 5
        assert projected["outage_seconds"] == 300
        assert projected["incident_id"] == "inc_" + "1" * 16
        assert "unregistered" not in projected
        assert alerts.metrics()["invalid_state_rows"] == before + 1
    finally:
        alerts.shutdown(timeout=1.0)


def test_doctor_reports_a_pending_fetch_page(short_home: Path):
    clock = FakeClock()
    service, alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        _page_fetch_rule(service, clock)
        # The doctor only reads a private install home.
        os.chmod(short_home, 0o700)
        check = _pending_alerts_check(short_home)
        assert check.name == "pending_alerts"
        assert check.status == "warn"
        assert "1 pending alert" in check.detail
    finally:
        service.shutdown()


class _BlockingVault(_SyntheticVault):
    """A vault whose fetch blocks until released, then fails."""

    def __init__(self) -> None:
        super().__init__()
        self.release = threading.Event()

    def fetch_field(self, *_args: Any, **_kwargs: Any) -> str:
        self.release.wait(timeout=5.0)
        raise VaultError("vault_unavailable", "read_timeout")


def test_cancelled_queue_wait_through_the_handler_qualifies_the_fetch_rule(
    short_home: Path,
):
    clock = FakeClock()
    vault = _BlockingVault()
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        key = service.admin_create_key(
            agent_id="fixture-cancel-agent",
            agent_name="FixtureCancelAgent",
            scopes=["*"],
            peer_uid=os.geteuid(),
        )["token"]
        body = json.dumps({"name": "fixture/item"}).encode()
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        }

        def hold_first() -> None:
            service.handle_fetch(
                peer_ip="127.0.0.1",
                auth_header=headers["Authorization"],
                content_type=headers["Content-Type"],
                raw_body=body,
            )

        first = threading.Thread(target=hold_first)
        first.start()
        cancel = threading.Event()
        cancel.set()

        def cancelled() -> None:
            response = service.handle_fetch(
                peer_ip="127.0.0.1",
                auth_header=headers["Authorization"],
                content_type=headers["Content-Type"],
                raw_body=body,
                cancel_event=cancel,
            )
            assert response.status == 503

        # Wait for the single worker to be held by the first request.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with service._queue_cond:
                if service._worker_busy:
                    break
            time.sleep(0.01)
        with service._queue_cond:
            assert service._worker_busy
        cancelled()  # t=0 opens the failure window with a real 499
        for _ in range(4):
            clock.advance(75.0)
            cancelled()
        events = alerts.list_alerts()
        assert [event["rule"] for event in events] == ["fetch_failing"]
        assert events[0]["failed_requests"] == 5
        assert events[0]["outage_seconds"] == 300
        vault.release.set()
        first.join(timeout=5.0)
    finally:
        vault.release.set()
        service.shutdown()


def test_hung_worker_is_a_real_not_ready_outage(short_home: Path):
    """A busy spell that stretches past the threshold is a real hang, not noise."""
    clock = FakeClock()
    vault = _SyntheticVault((False, "busy"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        # Continuous busy for 12 minutes; the incident opens at the first poll
        # that crosses the threshold and must not wait for the spell to end.
        fired_at: int | None = None
        for idx in range(0, 25):  # offsets 0..720 by 30 s
            if idx:
                clock.advance(30.0)
            service.poll_health_once()
            rules = [event["rule"] for event in alerts.list_alerts()]
            if fired_at is None and "health_not_ready" in rules:
                fired_at = idx * 30
            if idx * 30 < 300:
                assert rules == [], f"unexpected alert before threshold at {idx * 30}"
            else:
                # One not-ready alert, and no recovery while the hang continues.
                assert rules == ["health_not_ready"]
        assert fired_at is not None and fired_at <= 330  # default 300 s threshold

        # Exactly one not-ready alert, reported as a busy hang.
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        not_ready = alerts.list_alerts()[0]
        assert not_ready["health_state"] == "busy"
        # The open incident is durable and covers the whole hang.
        assert alerts.get_open_incident() is not None

        # Ready holds for a full threshold before the incident closes.
        vault.state = (True, "ready")
        clock.advance(30.0)  # t=750, first ready poll
        assert service.poll_health_once() == (200, "ready")
        clock.advance(270.0)  # t=1020, ready held 270 s < 300 s
        assert service.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        clock.advance(30.0)  # t=1050, ready held 300 s
        assert service.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in alerts.list_alerts()] == [
            "health_not_ready",
            "health_recovered",
        ]
        recovered = alerts.list_alerts()[1]
        assert recovered["health_state"] == "ready"
        # First to last not-ready observation; the busy hang ran from t=0 to the
        # last busy poll before the ready hold.
        assert recovered["downtime_seconds"] == 720.0
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_recovery_grace_is_one_threshold_and_needs_no_new_setting(short_home: Path):
    clock = FakeClock()
    busy = (False, "busy")
    ready = (True, "ready")
    vault = _SyntheticVault(busy)
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        # Default threshold: ready for 299 s keeps the incident, 300 s closes it.
        for _ in range(11):
            clock.advance(30.0)
            service.poll_health_once()
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        vault.state = ready
        assert service.poll_health_once() == (200, "ready")
        clock.advance(299.0)
        assert service.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        clock.advance(1.0)
        assert service.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in alerts.list_alerts()] == [
            "health_not_ready",
            "health_recovered",
        ]
    finally:
        service.shutdown()


def test_recovery_grace_follows_the_configured_threshold(short_home: Path):
    busy = (False, "busy")
    ready = (True, "ready")
    clock = FakeClock()
    vault = _SyntheticVault(busy)
    config = _config(
        short_home,
        alerts={"health_not_ready_seconds": 60.0, "delivery": {"type": "none"}},
    )
    service, alerts = _service(short_home, clock, vault=vault, config=config)
    try:
        # The grace follows the configured threshold (60 s), not a fixed value.
        assert service.poll_health_once() == (503, "busy")
        clock.advance(60.0)
        assert service.poll_health_once() == (503, "busy")
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        vault.state = ready
        assert service.poll_health_once() == (200, "ready")
        clock.advance(59.0)
        assert service.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in alerts.list_alerts()] == ["health_not_ready"]
        clock.advance(1.0)
        assert service.poll_health_once() == (200, "ready")
        assert [event["rule"] for event in alerts.list_alerts()] == [
            "health_not_ready",
            "health_recovered",
        ]
    finally:
        service.shutdown()


def test_ready_stale_sync_is_http_ready_and_counted(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready_stale_sync"))
    vault.sync_age_seconds = 121.0
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        response = service.handle_health("127.0.0.1")
        assert response.status == 200
        assert response.body["state"] == "ready_stale_sync"
        assert response.body["last_sync_age_seconds"] == 121

        status = service.admin_status(peer_uid=os.geteuid())
        assert status["ready"] is True
        assert status["state"] == "ready_stale_sync"
        assert status["metrics"]["counts_by_status_reason"]["200:ready_stale_sync"] == 1
        assert alerts.list_alerts() == []
    finally:
        service.shutdown()


def test_status_latency_metrics_are_empty_without_samples(short_home: Path):
    clock = FakeClock()
    service, _alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        metrics = service.admin_status(peer_uid=os.geteuid())["metrics"]
        assert metrics["fetch_latency_avg_ms"] is None
        assert metrics["fetch_latency_max_ms"] is None
        assert metrics["fetch_latency_p50_ms"] is None
        assert metrics["fetch_latency_p95_ms"] is None
        assert metrics["fetch_latency_samples"] == 0
    finally:
        service.shutdown()


def test_status_latency_metrics_use_single_sample(short_home: Path):
    clock = FakeClock()
    service, _alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        service._record_metric(200, "ok", latency_ms=7.25)
        metrics = service.admin_status(peer_uid=os.geteuid())["metrics"]
        assert metrics["fetch_latency_avg_ms"] == 7.25
        assert metrics["fetch_latency_max_ms"] == 7.25
        assert metrics["fetch_latency_p50_ms"] == 7.25
        assert metrics["fetch_latency_p95_ms"] == 7.25
        assert metrics["fetch_latency_samples"] == 1
    finally:
        service.shutdown()


def test_status_latency_percentiles_use_nearest_rank_on_unsorted_samples(
    short_home: Path,
):
    clock = FakeClock()
    service, _alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        for latency_ms in (1000.0, *range(1, 20)):
            service._record_metric(200, "ok", latency_ms=latency_ms)

        metrics = service.admin_status(peer_uid=os.geteuid())["metrics"]
        assert metrics["fetch_latency_avg_ms"] == 59.5
        assert metrics["fetch_latency_max_ms"] == 1000.0
        # Sorted samples are [1..19, 1000]; ceil(.5 * 20) => 10,
        # ceil(.95 * 20) => 19 (the second-highest value).
        assert metrics["fetch_latency_p50_ms"] == 10.0
        assert metrics["fetch_latency_p95_ms"] == 19.0
        assert metrics["fetch_latency_samples"] == 20
    finally:
        service.shutdown()


def test_idle_health_monitor_polls_without_request(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((False, "wrong_server"))
    service, _alerts = _service(short_home, clock, vault=vault)
    try:
        service.start_health_monitor()
        assert vault.probe_started.wait(timeout=1.0)
        assert vault.probe_count >= 1
    finally:
        service.stop_health_monitor()
        service.shutdown()


def test_command_delivery_runs_real_synthetic_argv_and_redacted_stdin(short_home: Path):
    clock = FakeClock()
    receipt = short_home / "synthetic-receipt.json"
    command = [
        sys.executable,
        "-c",
        "import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())",
        str(receipt),
    ]
    config = _config(
        short_home,
        alerts={"delivery": {"type": "command", "command": command}},
    )
    notifier, diagnostic = build_notifier(config.alerts["delivery"])
    assert notifier is not None
    assert diagnostic is None
    daemon = GarakDaemon(config, vault=_SyntheticVault(), clock=clock)
    # The daemon's notifier is built from config; this assertion ensures this
    # test exercises the same server wiring as production startup.
    try:
        event = daemon.alerts.record_unknown_source(
            peer_ip="198.51.100.9", request_id="req-synthetic"
        )
        assert event is not None
        daemon.alerts.wait_for_delivery(timeout=5.0)
        recorded = json.loads(receipt.read_text(encoding="utf-8"))
        assert recorded["event_id"] == event["event_id"]
        assert recorded["rule"] == "unknown_source"
        # Superseded: peer_ip is now an explicitly typed alert field for peer rules.
        assert recorded["peer_ip"] == "198.51.100.9"
        assert "correlation_id" not in recorded
        assert "subject" not in recorded
        assert "delivery_status" not in recorded
        assert "secret" not in recorded
        assert daemon.alerts.list_alerts()[0]["delivery_status"] == "delivered"
    finally:
        daemon.service.shutdown()


@pytest.mark.parametrize(
    ("command", "error_name"),
    [
        ([sys.executable, "-c", "import sys; sys.exit(7)"], "receiver_failed"),
        (["synthetic-missing-garak-alert-receiver"], "receiver_unreachable"),
    ],
)
def test_failed_command_stays_pending(
    short_home: Path,
    command: list[str],
    error_name: str,
):
    clock = FakeClock()
    notifier, diagnostic = build_notifier({"type": "command", "command": command})
    assert notifier is not None
    assert diagnostic is None
    service, alerts = _service(short_home, clock, vault=_SyntheticVault(), notifier=notifier)
    try:
        event = alerts.record_unknown_source(
            peer_ip="198.51.100.10", request_id="req-failed-command"
        )
        assert event is not None
        alerts.wait_for_delivery(timeout=5.0)
        pending = alerts.list_alerts(pending_only=True)
        assert len(pending) == 1
        assert pending[0]["delivery_status"] == "pending"
        assert pending[0]["attempts"] == 1
        assert pending[0]["last_error"] == error_name

    finally:
        service.shutdown()


def test_command_retry_redelivers_after_same_receiver_recovers(short_home: Path):
    clock = FakeClock()
    receiver_ready = short_home / "receiver-ready"
    command = [
        sys.executable,
        "-c",
        "import pathlib,sys; sys.exit(0 if pathlib.Path(sys.argv[1]).exists() else 7)",
        str(receiver_ready),
    ]
    notifier, diagnostic = build_notifier({"type": "command", "command": command})
    assert notifier is not None
    assert diagnostic is None
    service, alerts = _service(short_home, clock, vault=_SyntheticVault(), notifier=notifier)
    try:
        event = alerts.record_unknown_source(
            peer_ip="198.51.100.15", request_id="req-recover-command"
        )
        assert event is not None
        alerts.wait_for_delivery(timeout=5.0)
        assert alerts.list_alerts(pending_only=True)[0]["last_error"] == "receiver_failed"

        # The same notifier/argv is retried after the synthetic receiver recovers.
        receiver_ready.write_text("ready\n", encoding="utf-8")
        retry = service.admin_retry_alerts(peer_uid=os.geteuid())
        assert retry["attempted"] == 1
        assert retry["delivered"] == 1
        assert retry["failed"] == 0
        delivered = alerts.list_alerts()[0]
        assert delivered["delivery_status"] == "delivered"
        assert delivered["attempts"] == 2
    finally:
        service.shutdown()


def test_explicit_retry_returns_unfinished_before_slow_delivery(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    clock = FakeClock()
    calls = 0

    def notifier(_payload: dict[str, Any]) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("synthetic first failure")
        retry_started.set()
        retry_release.wait(timeout=2.0)

    retry_started = threading.Event()
    retry_release = threading.Event()
    service, alerts = _service(short_home, clock, vault=_SyntheticVault(), notifier=notifier)
    try:
        event = alerts.record_unknown_source(
            peer_ip="198.51.100.16", request_id="req-slow-retry"
        )
        assert event is not None
        alerts.wait_for_delivery(timeout=1.0)
        assert alerts.list_alerts(pending_only=True)[0]["last_error"] == "receiver_failed"

        monkeypatch.setattr(alerts_module, "EXPLICIT_RETRY_WAIT_SECONDS", 0.02)
        started = time.monotonic()
        retry = service.admin_retry_alerts(peer_uid=os.geteuid())

        assert time.monotonic() - started < 0.5
        assert retry["attempted"] == 1
        assert retry["delivered"] == 0
        assert retry["failed"] == 0
        assert retry["unfinished"] == 1
        assert retry_started.wait(timeout=0.5)
        retry_release.set()
        alerts.wait_for_delivery(timeout=1.0)
        assert alerts.list_alerts()[0]["delivery_status"] == "delivered"
    finally:
        service.shutdown()


class _FakeWebhookResponse:
    def __init__(self, status: int):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        return False

    def getcode(self) -> int:
        return self.status


@pytest.mark.parametrize(
    ("outcome", "expected_status", "expected_error"),
    [
        ("success", "delivered", None),
        ("http500", "pending", "receiver_failed"),
        ("timeout", "pending", "receiver_unreachable"),
    ],
)
def test_webhook_delivery_statuses_use_fake_urllib(
    short_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
    expected_status: str,
    expected_error: str | None,
):
    calls: list[str] = []

    class FakeOpener:
        def open(self, _request, timeout: float):
            calls.append(str(timeout))
            if outcome == "timeout":
                raise urllib.error.URLError("synthetic timeout")
            return _FakeWebhookResponse(204 if outcome == "success" else 500)

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_args: FakeOpener())
    clock = FakeClock()
    notifier = lambda payload: alert_delivery._post_webhook(
        "https://example.test/synthetic", payload, 1.0
    )
    service, alerts = _service(short_home, clock, vault=_SyntheticVault(), notifier=notifier)
    try:
        event = alerts.record_unknown_source(
            peer_ip="198.51.100.11", request_id="req-fake-webhook"
        )
        assert event is not None
        alerts.wait_for_delivery(timeout=5.0)
        current = alerts.list_alerts()[0]
        assert current["delivery_status"] == expected_status
        assert current["attempts"] == 1
        assert current["last_error"] == expected_error
        assert calls == ["1.0"]
    finally:
        service.shutdown()


@pytest.mark.parametrize(
    "alerts_config",
    [pytest.param(_UNSET, id="absent"), pytest.param({"delivery": {"type": "none"}}, id="none")],
)
def test_none_or_absent_delivery_keeps_local_pending_without_external_io(
    short_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    alerts_config: Any,
):
    def fail_external(*_args: Any, **_kwargs: Any):
        raise AssertionError("external delivery must not be attempted")

    monkeypatch.setattr(subprocess, "run", fail_external)
    monkeypatch.setattr(urllib.request, "build_opener", fail_external)
    clock = FakeClock()
    daemon = GarakDaemon(
        _config(short_home, alerts=alerts_config),
        vault=_SyntheticVault(),
        clock=clock,
    )
    try:
        event = daemon.alerts.record_unknown_source(
            peer_ip="198.51.100.12", request_id="req-no-delivery"
        )
        assert event is not None
        current = daemon.alerts.list_alerts()[0]
        assert current["delivery_status"] == "pending"
        status = daemon.service.admin_status(peer_uid=os.geteuid())
        assert status["metrics"]["alert_delivery_config_error"] is None
    finally:
        daemon.service.shutdown()


@pytest.mark.parametrize(
    "alerts_config",
    [
        {"delivery": {"type": "unexpected"}},
        {"delivery": {"type": "command", "command": "not-a-list"}},
    ],
)
def test_malformed_delivery_is_visible_in_status_and_does_not_block_daemon(
    short_home: Path,
    alerts_config: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
):
    marker = "synthetic-notifier-marker"
    raw_delivery = dict(alerts_config["delivery"])
    raw_delivery["marker"] = marker
    config = _config(short_home, alerts={"delivery": raw_delivery})
    external_calls: list[str] = []

    def fail_external(*_args: Any, **_kwargs: Any):
        external_calls.append("called")
        raise AssertionError("external delivery must not be attempted")

    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _SyntheticHTTPServer)
    monkeypatch.setattr(garak_server, "AdminSocketServer", _SyntheticAdminSocket)
    monkeypatch.setattr(subprocess, "run", fail_external)
    monkeypatch.setattr(urllib.request, "build_opener", fail_external)
    daemon = GarakDaemon(config, vault=_SyntheticVault(), clock=FakeClock())
    try:
        daemon.start()
        assert daemon.config.alerts == {"delivery": raw_delivery}
        event = daemon.alerts.record_unknown_source(
            peer_ip="198.51.100.20", request_id="req-malformed-delivery"
        )
        assert event is not None
        daemon.alerts.wait_for_delivery(timeout=0.2)
        current = daemon.alerts.list_alerts(pending_only=True)
        assert len(current) == 1
        assert current[0]["event_id"] == event["event_id"]
        assert current[0]["delivery_status"] == "pending"
        assert current[0]["attempts"] == 0
        assert daemon.alerts.notifier is None

        status = daemon.service.admin_status(peer_uid=os.geteuid())
        assert status["metrics"]["alert_delivery_config_error"] == (
            "invalid_delivery_configuration"
        )
        retry = daemon.service.admin_retry_alerts(peer_uid=os.geteuid())
        assert {
            key: retry[key]
            for key in ("attempted", "delivered", "failed", "unfinished")
        } == {"attempted": 0, "delivered": 0, "failed": 0, "unfinished": 0}
        assert external_calls == []
    finally:
        daemon.stop()

    state = json.loads(
        (short_home / "alerts" / "state.json").read_text(encoding="utf-8")
    )
    persisted = [
        row for row in state["events"] if row.get("event_id") == event["event_id"]
    ]
    assert len(persisted) == 1
    assert persisted[0]["delivery_status"] == "pending"
    assert persisted[0]["attempts"] == 0
    for path in short_home.rglob("*"):
        if path.is_file():
            assert marker.encode("utf-8") not in path.read_bytes()


def test_pending_alert_age_is_reported_from_fake_clock(short_home: Path):
    clock = FakeClock()
    service, alerts = _service(short_home, clock, vault=_SyntheticVault())
    try:
        event = alerts.record_unknown_source(
            peer_ip="198.51.100.14", request_id="req-pending-age"
        )
        assert event is not None
        clock.advance(42.5)
        status = service.admin_status(peer_uid=os.geteuid())
        metrics = status["metrics"]
        assert metrics["alert_backlog"] == 1
        assert metrics["oldest_pending_alert_utc"] == event["ts"]
        assert metrics["oldest_pending_alert_age_seconds"] == pytest.approx(42.5)
    finally:
        service.shutdown()


@pytest.mark.parametrize("state", ["unauthenticated", "master_unavailable", "busy"])
def test_health_alert_keeps_the_vault_state_name(short_home: Path, state: str):
    """The vault adapter can report these states; the alert log read them back as ``unknown``."""
    clock = FakeClock()
    vault = _SyntheticVault((False, state))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        assert service.poll_health_once() == (503, state)
        assert alerts.list_alerts() == []
        clock.advance(300.0)
        assert service.poll_health_once() == (503, state)
        events = alerts.list_alerts()
        assert len(events) == 1
        assert events[0]["rule"] == "health_not_ready"
        assert events[0]["severity"] == "critical"
        assert events[0]["health_state"] == state
    finally:
        service.shutdown()
