"""T02: Strict bind validation and peer policy without opening a network socket."""

from __future__ import annotations

import errno
import json

import pytest

from garak import http_server
from garak.config import GarakConfig, ListenerAddress
from garak.errors import ConfigError
from garak.http_server import MultiListenerHTTPServer
from tests.conftest import TestHarness


@pytest.mark.parametrize(
    "bad_host",
    ["0.0.0.0", "::", "*", "localhost", "", "192.168.1.10", "192.0.2.1", "not-an-ip"],
)
def test_t02_rejects_wildcard_public_and_lan_binds(short_home, bad_host: str):
    cfg = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress(bad_host, 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
    )
    with pytest.raises(ConfigError):
        cfg.validate()


def test_t02_rejects_port_zero_and_cidr_peers(short_home):
    cfg_port0 = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 0),),
        allowed_peers=frozenset({"127.0.0.1"}),
        allow_ephemeral_ports=False,
    )
    with pytest.raises(ConfigError):
        cfg_port0.validate()

    cfg_cidr = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"192.0.2.0/24"}),
    )
    with pytest.raises(ConfigError):
        cfg_cidr.validate()


def test_t02_startup_failure_closes_prior_synthetic_listener(
    monkeypatch: pytest.MonkeyPatch,
):
    """Exercise atomic multi-bind cleanup without creating an INET socket."""

    class FakeService:
        def __init__(self):
            self.bound = None

        def set_bound_listeners(self, listeners):
            self.bound = listeners

    class FakeBoundServer:
        def __init__(self, address):
            self.server_address = address
            self.closed = False

        def server_close(self):
            self.closed = True

        def serve_forever(self, **_kwargs):
            raise AssertionError("startup must fail before serving")

    for fail_host, fail_errno, expected_closed in (
        ("127.0.0.1", errno.EADDRINUSE, 0),
        ("127.0.0.2", errno.EADDRNOTAVAIL, 1),
    ):
        created: list[FakeBoundServer] = []

        def fake_constructor(
            address,
            _service,
            *,
            _fail_host=fail_host,
            _fail_errno=fail_errno,
            _created=created,
            **_kwargs,
        ):
            host, _port = address
            if host == _fail_host:
                raise OSError(_fail_errno, "synthetic bind failure")
            bound = FakeBoundServer(address)
            _created.append(bound)
            return bound

        monkeypatch.setattr(http_server, "_GarakHTTPServer", fake_constructor)
        service = FakeService()
        server = MultiListenerHTTPServer(
            (
                ListenerAddress("127.0.0.1", 18443),
                ListenerAddress("127.0.0.2", 18443),
            ),
            service,
        )
        with pytest.raises(OSError, match="Failed to bind required listeners"):
            server.start()
        assert len(created) == expected_closed
        assert all(bound.closed for bound in created)
        assert server.bound_addresses == []
        assert service.bound is None


def test_t02_allowed_vs_unlisted_peer_and_spoofed_forwarded_headers_ignored(
    harness: TestHarness,
):
    # The in-process harness ignores forwarding headers just as the transport does.
    status, headers, body = harness.http_request(
        "GET",
        "/health",
        headers={
            "X-Forwarded-For": "198.51.100.25",
            "Forwarded": "for=198.51.100.25",
            "X-Real-IP": "198.51.100.25",
        },
    )
    assert status == 200
    assert body["state"] == "ready"
    assert headers.get("cache-control") == "no-store"

    # Audit must record the configured peer, not the spoofed forwarding value.
    recs = harness.read_all_audit_records()
    health_rec = next(r for r in recs if r["request_id"] == body["request_id"])
    assert health_rec["peer_ip"] == "127.0.0.1"

    # Unlisted peer reaching Garak gets 403 + critical unknown_source alert regardless of credentials
    # or spoofed forwarding headers.
    created = harness.service.admin_create_key(
        agent_id="agent-a", agent_name="Agent A", scopes=["*"], peer_uid=0
    )
    unlisted_ip = "198.51.100.99"
    resp = harness.service.handle_fetch(
        peer_ip=unlisted_ip,
        auth_header=f"Bearer {created['token']}",
        content_type="application/json",
        raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
    )
    assert resp.status == 403
    assert resp.body["error"]["code"] == "source_denied"

    alerts = harness.alerts.list_alerts()
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "unknown_source"
    assert alerts[0]["severity"] == "critical"
    # Superseded: peer_ip is now an explicitly typed alert field for peer rules.
    assert alerts[0]["peer_ip"] == unlisted_ip
    assert "correlation_id" not in alerts[0]
    assert "subject" not in alerts[0]
