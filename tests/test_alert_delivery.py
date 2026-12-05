"""Isolated tests for the optional alert-delivery adapters."""

from __future__ import annotations

import json
import io
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import garak.alert_delivery as alert_delivery
from garak.alert_delivery import (
    INVALID_DELIVERY_CONFIGURATION,
    _post_webhook,
    build_notifier,
)
from garak.alerts import AlertManager
from garak.clock import FakeClock


def test_none_delivery_is_omitted_or_explicit_none():
    assert build_notifier(None) == (None, None)
    assert build_notifier({}) == (None, None)
    assert build_notifier({"type": "none", "timeout_seconds": 1}) == (None, None)


@pytest.mark.parametrize(
    "raw",
    [
        "command",
        {"type": "unsupported"},
        {"type": None},
        {"type": "command", "command": []},
        {"type": "command", "command": ["ok", 3]},
        {"type": "command", "command": ["ok", ""]},
        {"type": "command", "command": ["ok\x00bad"]},
        {"type": "webhook", "webhook_url": "ftp://example.test/hook"},
        {"type": "webhook", "webhook_url": "http://example.test/hook"},
        {"type": "webhook", "webhook_url": "http://192.0.2.10/hook"},
        {"type": "webhook", "webhook_url": "https://user:pass@example.test/hook"},
        {"type": "webhook", "webhook_url": "https://example.test:bad/hook"},
        {"type": "command", "command": ["ok"], "timeout_seconds": 0},
        {"type": "command", "command": ["ok"], "timeout_seconds": None},
        {"type": "command", "command": ["ok"], "timeout_seconds": 10**1000},
        {"type": "webhook", "webhook_url": "https://example.test", "timeout_seconds": float("nan")},
    ],
)
def test_invalid_delivery_returns_fixed_safe_diagnostic(raw):
    notifier, diagnostic = build_notifier(raw)
    assert notifier is None
    assert diagnostic == INVALID_DELIVERY_CONFIGURATION


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/hook",
        "http://127.255.255.254/hook",
        "http://[::1]/hook",
        "https://example.test/hook",
    ],
)
def test_webhook_transport_requires_https_except_loopback(url: str):
    notifier, diagnostic = build_notifier({"type": "webhook", "webhook_url": url})
    assert notifier is not None
    assert diagnostic is None


def test_command_notifier_uses_argv_stdin_and_minimal_environment(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))

    monkeypatch.setattr(alert_delivery.subprocess, "run", fake_run)
    notifier, diagnostic = build_notifier(
        {"type": "command", "command": ["synthetic-receiver", "--json"], "timeout_seconds": 2}
    )
    assert notifier is not None
    assert diagnostic is None

    payload = {"event_id": "e-1", "secret": "already-redacted"}
    notifier(payload)

    argv, kwargs = calls[0]
    assert argv == ["synthetic-receiver", "--json"]
    assert kwargs["input"] == (json.dumps(payload, separators=(",", ":")) + "\n").encode()
    assert kwargs["stdout"] is alert_delivery.subprocess.DEVNULL
    assert kwargs["stderr"] is alert_delivery.subprocess.DEVNULL
    assert kwargs["env"] == {"PATH": os.defpath}
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 2.0
    assert kwargs["check"] is True


def test_command_notifier_propagates_subprocess_failure(monkeypatch):
    failure = subprocess.CalledProcessError(7, ["synthetic-receiver"])

    def fake_run(*_args, **_kwargs):
        raise failure

    monkeypatch.setattr(alert_delivery.subprocess, "run", fake_run)
    notifier, _diagnostic = build_notifier(
        {"type": "command", "command": ["synthetic-receiver"]}
    )
    assert notifier is not None
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        notifier({"event_id": "e-1"})
    assert exc_info.value is failure


class _FakeResponse:
    def __init__(self, status):
        self.status = status
        self.read_called = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def getcode(self):
        return self.status

    def read(self, *_args, **_kwargs):
        self.read_called = True
        raise AssertionError("webhook response body must not be read")


def test_post_webhook_success_disables_proxy_redirect_and_body_read(monkeypatch):
    response = _FakeResponse(204)
    opened = []

    class FakeOpener:
        def open(self, request, timeout):
            opened.append((request, timeout))
            return response

    handlers = []
    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *args: (handlers.extend(args) or FakeOpener()),
    )

    payload = {"event_id": "e-1"}
    _post_webhook("https://example.test/hook", payload, 3.5)

    request, timeout = opened[0]
    assert request.full_url == "https://example.test/hook"
    assert request.data == (json.dumps(payload, separators=(",", ":")) + "\n").encode()
    assert request.get_method() == "POST"
    assert timeout == 3.5
    assert isinstance(handlers[0], urllib.request.ProxyHandler)
    assert isinstance(handlers[1], alert_delivery._NoRedirect)
    assert response.read_called is False


def test_post_webhook_rejects_non_2xx_without_reading_body(monkeypatch):
    response = _FakeResponse(500)

    class FakeOpener:
        def open(self, _request, timeout):
            assert timeout == 1.0
            return response

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_args: FakeOpener())
    with pytest.raises(RuntimeError, match="webhook_http_status"):
        _post_webhook("http://example.test/hook", {"event_id": "e-1"}, 1.0)
    assert response.read_called is False


def test_post_webhook_closes_http_error_without_reading_body(monkeypatch):
    class FakeBody:
        closed = False

        def close(self):
            self.closed = True

    body = FakeBody()
    error = urllib.error.HTTPError(
        "https://example.test/hook", 500, "server error", {}, body
    )

    class FakeOpener:
        def open(self, _request, timeout):
            assert timeout == 1.0
            raise error

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_args: FakeOpener())
    with pytest.raises(RuntimeError, match="webhook_http_status"):
        _post_webhook("https://example.test/hook", {"event_id": "e-1"}, 1.0)
    assert body.closed is True


def test_post_webhook_propagates_timeout(monkeypatch):
    class FakeOpener:
        def open(self, _request, timeout):
            raise urllib.error.URLError("timed out")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_args: FakeOpener())
    with pytest.raises(urllib.error.URLError, match="timed out"):
        _post_webhook("https://example.test/hook", {"event_id": "e-1"}, 1.0)


def test_webhook_notifier_uses_isolated_bounded_child(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))

    monkeypatch.setattr(alert_delivery.subprocess, "run", fake_run)
    notifier, diagnostic = build_notifier(
        {"type": "webhook", "webhook_url": "https://example.test/hook", "timeout_seconds": 4}
    )
    assert notifier is not None
    assert diagnostic is None
    notifier({"event_id": "e-1"})

    argv, kwargs = calls[0]
    assert argv == [
        sys.executable,
        "-I",
        str(Path(alert_delivery.__file__).resolve()),
        "--webhook-child",
    ]
    assert json.loads(kwargs["input"]) == {
        "url": "https://example.test/hook",
        "payload": {"event_id": "e-1"},
        "timeout_seconds": 4.0,
    }
    assert kwargs["env"] == {"PATH": os.defpath}
    assert kwargs["timeout"] == 4.0
    assert kwargs["check"] is True


@pytest.mark.parametrize(
    ("outcome", "expected_error"),
    [
        ("http500", "receiver_failed"),
        ("http400", "receiver_failed"),
        ("redirect", "receiver_failed"),
        ("unreachable", "receiver_unreachable"),
        ("wrapped_timeout", "receiver_timeout"),
    ],
)
def test_webhook_child_failure_taxonomy_reaches_alert_manager(
    short_home: Path, monkeypatch: pytest.MonkeyPatch, outcome: str, expected_error: str
):
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def getcode(self):
            return 400 if outcome == "http400" else 500

    class FakeOpener:
        def open(self, _request, timeout):
            assert timeout == 10.0
            if outcome == "unreachable":
                raise urllib.error.URLError("synthetic-unreachable")
            if outcome == "wrapped_timeout":
                raise urllib.error.URLError(TimeoutError("synthetic-timeout"))
            if outcome == "redirect":
                raise urllib.error.HTTPError(
                    "https://example.test/hook", 302, "synthetic-redirect", {}, None
                )
            return FakeResponse()

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_args: FakeOpener())

    def run_child(argv, **kwargs):
        monkeypatch.setattr(
            alert_delivery.sys,
            "stdin",
            io.StringIO(kwargs["input"].decode("utf-8")),
        )
        try:
            alert_delivery._webhook_child_main()
        except SystemExit as exc:
            raise subprocess.CalledProcessError(int(exc.code), argv) from None
        raise AssertionError("synthetic webhook child unexpectedly succeeded")

    monkeypatch.setattr(alert_delivery.subprocess, "run", run_child)
    notifier, diagnostic = build_notifier(
        {"type": "webhook", "webhook_url": "https://example.test/hook"}
    )
    assert notifier is not None and diagnostic is None
    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=notifier
    )
    try:
        assert manager.record_unknown_source(
            peer_ip="198.51.100.44", request_id="synthetic-webhook-child"
        )
        manager.wait_for_delivery(timeout=2.0)
        assert manager.list_alerts()[0]["last_error"] == expected_error
    finally:
        manager.shutdown(timeout=1.0)


def test_unclassified_webhook_child_exit_is_delivery_failed(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    def fail_run(*_args, **_kwargs):
        raise subprocess.CalledProcessError(1, ["synthetic-child"])

    monkeypatch.setattr(alert_delivery.subprocess, "run", fail_run)
    notifier, diagnostic = build_notifier(
        {"type": "webhook", "webhook_url": "https://example.test/hook"}
    )
    assert notifier is not None and diagnostic is None
    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=notifier
    )
    try:
        assert manager.record_unknown_source(
            peer_ip="198.51.100.46", request_id="synthetic-unclassified-child"
        )
        manager.wait_for_delivery(timeout=2.0)
        assert manager.list_alerts()[0]["last_error"] == "delivery_failed"
    finally:
        manager.shutdown(timeout=1.0)


def test_command_timeout_uses_receiver_timeout(short_home: Path, monkeypatch):
    def fail_run(*_args, **_kwargs):
        raise subprocess.TimeoutExpired("synthetic-receiver", 1.0)

    monkeypatch.setattr(alert_delivery.subprocess, "run", fail_run)
    notifier, diagnostic = build_notifier(
        {"type": "command", "command": ["synthetic-receiver"]}
    )
    assert notifier is not None and diagnostic is None
    manager = AlertManager(
        short_home / "alerts", root=short_home, clock=FakeClock(), notifier=notifier
    )
    try:
        assert manager.record_unknown_source(
            peer_ip="198.51.100.45", request_id="synthetic-timeout"
        )
        manager.wait_for_delivery(timeout=2.0)
        assert manager.list_alerts()[0]["last_error"] == "receiver_timeout"
    finally:
        manager.shutdown(timeout=1.0)
