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
from pathlib import Path
from typing import Any

import pytest

from garak import alert_delivery
from garak.alert_delivery import build_notifier
import garak.alerts as alerts_module
import garak.server as garak_server
from garak.alerts import AlertManager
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


def test_flapping_outage_is_one_incident_and_alerts(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        observed = _poll_timeline(service, clock, vault, _FLAPPING_OUTAGE, until=1350.0)
        rules = [event["rule"] for event in alerts.list_alerts()]
        assert rules == ["health_not_ready", "health_recovered"]

        not_ready, recovered = alerts.list_alerts()
        # The first not-ready poll is 90 s in; five minutes of one incident is
        # reached at 390 s although no not-ready stretch lasts 300 s.
        assert not_ready["ts"].startswith("2026-11-23T12:06:30")
        assert not_ready["health_state"] == "busy"
        assert not_ready["downtime_seconds"] == 300.0
        assert not_ready["incident_id"] == recovered["incident_id"]

        # Recovery is reported only after ready has held for one threshold.
        assert recovered["ts"].startswith("2026-11-23T12:22:30")
        assert recovered["health_state"] == "ready"
        # First to last not-ready observation (90 s to 1020 s).
        assert recovered["downtime_seconds"] == 930.0
        assert observed[1350.0] == (200, "ready")
        assert alerts.get_open_incident() is None
    finally:
        service.shutdown()


def test_alert_arrives_while_the_flapping_outage_is_still_on(short_home: Path):
    clock = FakeClock()
    vault = _SyntheticVault((True, "ready"))
    service, alerts = _service(short_home, clock, vault=vault)
    try:
        _poll_timeline(service, clock, vault, _FLAPPING_OUTAGE, until=360.0)
        assert alerts.list_alerts() == []
        # Five minutes of one incident: the first not-ready poll is 90 s in and
        # the last ready poll was at 330 s, so the alert lands at 390 s.
        clock.advance(30.0)
        vault.state = (False, "busy")
        assert service.poll_health_once() == (503, "busy")
        not_ready = alerts.list_alerts()
        assert [event["rule"] for event in not_ready] == ["health_not_ready"]
        assert not_ready[0]["ts"].startswith("2026-11-23T12:06:30")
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
