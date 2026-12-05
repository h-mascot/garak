"""Lifecycle audit records: startup, health transitions, keys, rotation, and stop."""

from __future__ import annotations

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import garak.cli as garak_cli
import garak.server as garak_server
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.keystore import KeyStore
from garak.report import build_report
from garak.server import GarakDaemon
from garak.service import GarakService


LIFECYCLE_KINDS = {
    "broker_start",
    "broker_stop",
    "health_transition",
    "key_issued",
    "key_revoked",
    "key_rotated",
}
FORBIDDEN = (
    "fixture-lifecycle-token-never-record",
    "fixture-lifecycle-value-never-record",
    "fixture-lifecycle-scope-never-record",
)


class _LifecycleVault:
    def __init__(self, state: tuple[bool, str] = (True, "ready")) -> None:
        self.state = state
        self.lock_count = 0

    def check_health(self) -> tuple[bool, str]:
        return self.state

    def fetch_field(self, *_args: Any, **_kwargs: Any) -> str:
        return FORBIDDEN[1]

    def lock_on_shutdown(self) -> None:
        self.lock_count += 1

    def metrics(self) -> dict[str, Any]:
        return {"last_sync_age_seconds": None}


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
    """No-op admin listener; the CLI uses the in-process bridge below."""

    def __init__(self, *_args: Any, **_kwargs: Any):
        pass

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


class _ServiceAdminBridge:
    """AdminClient-compatible bridge for exercising the public CLI in-process."""

    def __init__(self, service: GarakService):
        self._service = service

    def key_create(
        self, *, agent_id: str, agent_name: str, scopes: list[str]
    ) -> dict[str, Any]:
        return self._service.admin_create_key(
            agent_id=agent_id,
            agent_name=agent_name,
            scopes=scopes,
            peer_uid=os.geteuid(),
        )

    def key_revoke(
        self, *, key_id: str, replacement_key_id: str | None = None
    ) -> dict[str, Any]:
        return self._service.admin_revoke_key(
            key_id=key_id,
            replacement_key_id=replacement_key_id,
            peer_uid=os.geteuid(),
        )


def _service(home: Path, clock: FakeClock, vault: _LifecycleVault) -> GarakService:
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    cfg = GarakConfig(
        home_dir=home,
        listeners=(ListenerAddress("127.0.0.1", 37337),),
        allowed_peers=frozenset({"127.0.0.1"}),
    )
    cfg.validate()
    keystore = KeyStore(cfg.db_path, cfg.verifier_key_path, root=home)
    audit = AuditWriter(cfg.audit_dir, cfg.state_dir, root=home, clock=clock)
    alerts = AlertManager(cfg.alerts_dir, root=home, clock=clock)
    return GarakService(
        cfg,
        vault=vault,
        keystore=keystore,
        audit=audit,
        alerts=alerts,
        clock=clock,
    )


def _records(home: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for segment in sorted((home / "audit").glob("audit-*.jsonl")):
        for line in segment.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    return records


def test_lifecycle_start_health_recovery_issue_rotate_revoke_stop_is_durable(
    short_home: Path,
):
    clock = FakeClock()
    vault = _LifecycleVault()
    service = _service(short_home, clock, vault)
    uid = os.geteuid()
    try:
        assert service.record_broker_start() is True

        # Initial ready, outage, and recovery are each one transition; repeated
        # observations of the same state do not create duplicate lifecycle rows.
        assert service.poll_health_once() == (200, "ready")
        assert service.poll_health_once() == (200, "ready")
        vault.state = (False, "wrong_server")
        assert service.poll_health_once() == (503, "wrong_server")
        assert service.poll_health_once() == (503, "wrong_server")
        vault.state = (True, "ready")
        assert service.poll_health_once() == (200, "ready")

        old = service.admin_create_key(
            agent_id="agent-lifecycle",
            agent_name="Lifecycle Agent",
            scopes=["fixture-lifecycle-scope-never-record"],
            peer_uid=uid,
        )
        new = service.admin_create_key(
            agent_id="agent-lifecycle",
            agent_name="Lifecycle Agent",
            scopes=["fixture-lifecycle-scope-never-record"],
            peer_uid=uid,
        )
        old_id = old["key"]["key_id"]
        new_id = new["key"]["key_id"]
        # The raw token exists only in the return value and is never persisted
        # into this test's synthetic audit input.
        assert old["token"] not in _dump_audit(short_home)
        assert new["token"] not in _dump_audit(short_home)

        rotation = service.admin_revoke_key(
            key_id=old_id, replacement_key_id=new_id, peer_uid=uid
        )
        assert rotation["replacement_key_id"] == new_id
        revoked = service.admin_revoke_key(key_id=new_id, peer_uid=uid)
        assert revoked["key_id"] == new_id
    finally:
        service.shutdown()

    records = _records(short_home)
    lifecycle = [row for row in records if row.get("kind") in LIFECYCLE_KINDS]
    kinds = [row["kind"] for row in lifecycle]
    assert kinds.count("broker_start") == 1
    assert kinds.count("broker_stop") == 1
    assert kinds.count("health_transition") == 3
    assert kinds.count("key_issued") == 2
    assert kinds.count("key_rotated") == 1
    assert kinds.count("key_revoked") == 1

    transitions = [row for row in lifecycle if row["kind"] == "health_transition"]
    assert [(row["previous_state"], row["state"]) for row in transitions] == [
        (None, "ready"),
        ("ready", "wrong_server"),
        ("wrong_server", "ready"),
    ]
    rotated = next(row for row in lifecycle if row["kind"] == "key_rotated")
    assert rotated["key_id"] == old_id
    assert rotated["replacement_key_id"] == new_id
    assert rotated["agent_id"] == "agent-lifecycle"
    assert {row["key_id"] for row in lifecycle if row["kind"] == "key_issued"} == {
        old_id,
        new_id,
    }
    assert all("scopes" not in row for row in lifecycle)
    audit_text = _dump_audit(short_home)
    assert all(secret not in audit_text for secret in FORBIDDEN)
    assert vault.lock_count == 1

    # The report consumes the actual emitted lifecycle records, retaining the
    # public IDs and transition details while remaining value/scope-free.
    report = build_report(
        short_home / "audit",
        root=short_home,
        from_utc=clock.utc_now() - timedelta(minutes=1),
        to_utc=clock.utc_now() + timedelta(seconds=1),
        limit=50,
    )
    assert report["lifecycle"]["by_kind"]["broker_start"] == 1
    assert report["lifecycle"]["by_kind"]["broker_stop"] == 1
    assert report["lifecycle"]["by_kind"]["health_transition"] == 3
    assert report["lifecycle"]["by_kind"]["key_rotated"] == 1
    health_events = [
        event for event in report["lifecycle"]["events"] if event["kind"] == "health_transition"
    ]
    assert {(event.get("previous_state"), event.get("state")) for event in health_events} == {
        (None, "ready"),
        ("ready", "wrong_server"),
        ("wrong_server", "ready"),
    }
    report_rotation = next(
        event for event in report["lifecycle"]["events"] if event["kind"] == "key_rotated"
    )
    assert report_rotation["key_id"] == old_id
    assert report_rotation["replacement_key_id"] == new_id
    assert all(secret not in json.dumps(report) for secret in FORBIDDEN)


def test_rotation_requires_explicit_replacement_and_never_infers_history(short_home: Path):
    clock = FakeClock()
    service = _service(short_home, clock, _LifecycleVault())
    uid = os.geteuid()
    try:
        old = service.admin_create_key(
            agent_id="agent-history",
            agent_name="History Agent",
            scopes=["*"],
            peer_uid=uid,
        )
        new = service.admin_create_key(
            agent_id="agent-history",
            agent_name="History Agent",
            scopes=["*"],
            peer_uid=uid,
        )
        old_id = old["key"]["key_id"]
        new_id = new["key"]["key_id"]
        service.admin_revoke_key(key_id=old_id, peer_uid=uid)
        repeated = service.admin_revoke_key(
            key_id=old_id, replacement_key_id=new_id, peer_uid=uid
        )
        # A historical plain revoke is idempotent; it must not be reinterpreted
        # as a rotation merely because a later caller supplied a replacement.
        assert repeated["already_revoked"] is True
    finally:
        service.shutdown()

    lifecycle = [row for row in _records(short_home) if row.get("kind") in LIFECYCLE_KINDS]
    assert not any(row["kind"] == "key_rotated" for row in lifecycle)


def test_lifecycle_daemon_cli_issue_and_explicit_rotation(
    short_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    """Exercise daemon lifecycle wiring and the public rotation CLI receipt.

    The listener and admin socket classes are replaced with local seams so this
    test proves startup/stop audit records without opening a TCP or filesystem
    socket. The CLI remains the public parser and delivery path; only its admin
    transport is bridged to the already-running service.
    """
    clock = FakeClock()
    cfg = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 37337),),
        allowed_peers=frozenset({"127.0.0.1"}),
    )
    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _SyntheticHTTPServer)
    monkeypatch.setattr(garak_server, "AdminSocketServer", _SyntheticAdminSocket)

    daemon = GarakDaemon(cfg, vault=_LifecycleVault(), clock=clock)
    monkeypatch.setattr(
        garak_cli,
        "AdminClient",
        lambda _socket_path: _ServiceAdminBridge(daemon.service),
    )
    daemon.start()

    def issue() -> tuple[dict[str, Any], str]:
        read_fd, write_fd = os.pipe()
        try:
            rc = garak_cli.main(
                [
                    "key",
                    "--socket",
                    str(cfg.admin_socket_path),
                    "create",
                    "--agent",
                    "agent-cli-lifecycle",
                    "--scope",
                    "*",
                    "--key-fd",
                    str(write_fd),
                ]
            )
        finally:
            os.close(write_fd)
        token = os.read(read_fd, 4096).decode("utf-8").strip()
        os.close(read_fd)
        assert rc == 0
        meta = json.loads(capsys.readouterr().out)
        return meta, token

    try:
        old, old_token = issue()
        new, new_token = issue()
        old_id = old["key"]["key_id"]
        new_id = new["key"]["key_id"]
        rc = garak_cli.main(
            [
                "key",
                "--socket",
                str(cfg.admin_socket_path),
                "revoke",
                old_id,
                "--replaced-by",
                new_id,
            ]
        )
        assert rc == 0
        receipt = json.loads(capsys.readouterr().out)
        assert receipt["key_id"] == old_id
        assert receipt["replacement_key_id"] == new_id
    finally:
        daemon.stop()

    lifecycle = [row for row in _records(short_home) if row.get("kind") in LIFECYCLE_KINDS]
    assert {row["kind"] for row in lifecycle} >= {
        "broker_start",
        "broker_stop",
        "key_issued",
        "key_rotated",
    }
    assert sum(row["kind"] == "key_issued" for row in lifecycle) == 2
    rotated = next(row for row in lifecycle if row["kind"] == "key_rotated")
    assert rotated["key_id"] == old_id
    assert rotated["replacement_key_id"] == new_id
    audit_text = _dump_audit(short_home)
    assert old_token not in audit_text
    assert new_token not in audit_text
    assert all(secret not in audit_text for secret in FORBIDDEN)


def _dump_audit(root: Path) -> str:
    chunks: list[str] = []
    for path in sorted((root / "audit").glob("audit-*.jsonl")):
        chunks.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(chunks)
