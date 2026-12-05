"""T09: In-process CLI key delivery, admin peer checks, and private-path hardening."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
from pathlib import Path

import pytest

from garak import cli
from garak.admin_socket import AdminSocketServer
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import SecurityPathError
from garak.keystore import KeyStore
from garak.master import FakeMasterProvider
from garak.security import (
    ensure_private_dir,
    validate_private_dir,
    validate_private_file,
)
from garak.service import GarakService
from garak.vault import FakeVaultAdapter
from tests.conftest import TestHarness, gen_disposable


def _service_for_admin(short_home: Path) -> tuple[GarakConfig, FakeVaultAdapter, GarakService]:
    clock = FakeClock()
    master = gen_disposable("master")
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18443),),
        allowed_peers=frozenset({"127.0.0.1"}),
        vault_url="https://127.0.0.1:18444",
        vault_account="fixture@example.invalid",
        vault_ca_cert=None,
        bw_binary="bw-fixture",
        keychain_service="fixture-master",
        keychain_account="fixture-account",
        keychain_helper=None,
    )
    config.validate()
    ensure_private_dir(config.home_dir)
    ensure_private_dir(config.bw_appdata_dir, root=config.home_dir)
    vault = FakeVaultAdapter(
        master_provider=FakeMasterProvider(master), expected_master=master, clock=clock
    )
    vault.add_login_item("fixture-smoke", "sample/credential", gen_disposable("smoke"))
    keystore = KeyStore(config.db_path, config.verifier_key_path, root=config.home_dir)
    audit = AuditWriter(config.audit_dir, config.state_dir, root=config.home_dir, clock=clock)
    alerts = AlertManager(config.alerts_dir, root=config.home_dir, clock=clock)
    return config, vault, GarakService(
        config, vault=vault, keystore=keystore, audit=audit, alerts=alerts, clock=clock
    )


def _socketpair_request(server: AdminSocketServer, payload: dict) -> dict:
    client, peer = socket.socketpair()
    thread = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
    thread.start()
    try:
        try:
            client.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        except BrokenPipeError:
            # An unauthorized peer is rejected before request parsing.
            pass
        chunks: list[bytes] = []
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
        return json.loads(b"".join(chunks).decode("utf-8"))
    finally:
        client.close()
        thread.join(timeout=2.0)


def test_t09_key_create_refuses_tty_and_supports_key_fd(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
):
    calls: list[str] = []

    class FakeAdminClient:
        def __init__(self, _path: Path):
            pass

        def key_create(self, **_kwargs):
            calls.append("create")
            return {
                "request_id": "req_fixture_create",
                "key": {"key_id": "gk_fixture", "agent_id": "fixture-agent"},
                "token": "gk_fixture.fixture-secret",
            }

    monkeypatch.setattr(cli, "AdminClient", FakeAdminClient)
    monkeypatch.setattr(cli, "is_fd_tty", lambda _fd: True)
    rc = cli.main(
        [
            "key",
            "--socket",
            str(tmp_path / "admin.sock"),
            "create",
            "--agent",
            "fixture-agent",
            "--scope",
            "*",
            "--key-fd",
            "1",
        ]
    )
    assert rc == 2
    assert "refused_tty_key_output" in capsys.readouterr().err
    assert calls == []

    # A pipe is a non-TTY descriptor: raw key bytes go only to that fd while
    # metadata remains on stdout and never contains the raw token.
    monkeypatch.setattr(cli, "is_fd_tty", lambda _fd: False)
    read_fd, write_fd = os.pipe()
    try:
        rc = cli.main(
            [
                "key",
                "--socket",
                str(tmp_path / "admin.sock"),
                "create",
                "--agent",
                "fixture-agent",
                "--scope",
                "fixture/item",
                "--key-fd",
                str(write_fd),
            ]
        )
        os.close(write_fd)
        write_fd = -1
        raw_key = os.read(read_fd, 4096).decode("utf-8")
    finally:
        os.close(read_fd)
        if write_fd != -1:
            os.close(write_fd)
    captured = capsys.readouterr()
    assert rc == 0
    assert raw_key == "gk_fixture.fixture-secret"
    assert "gk_fixture.fixture-secret" not in captured.out
    assert "gk_fixture" in captured.out


def test_t09_admin_socket_peer_uid_and_private_path_hardening(short_home: Path):
    config, vault, service = _service_for_admin(short_home)
    try:
        # Anonymous AF_UNIX socketpairs preserve the admin request/response and
        # peer-UID checks without binding a named endpoint.
        denied = AdminSocketServer(
            config.admin_socket_path,
            service,
            root=short_home,
            allowed_uid=os.geteuid(),
            peer_uid_fn=lambda _conn: 99999,
        )
        response = _socketpair_request(denied, {"action": "status"})
        assert response == {"ok": False, "error": "unauthorized_uid"}

        allowed = AdminSocketServer(
            config.admin_socket_path,
            service,
            root=short_home,
            allowed_uid=os.geteuid(),
            peer_uid_fn=lambda _conn: os.geteuid(),
        )
        # Status reads the last completed health observation; seed it explicitly.
        service.poll_health_once()
        status = _socketpair_request(allowed, {"action": "status"})
        assert status["ok"] is True
        assert status["data"]["state"] == "ready"

        # Persistent state files remain owner-only even though the transport is
        # anonymous in this test.
        assert stat.S_IMODE(config.home_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(config.state_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(config.audit_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(config.alerts_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(config.bw_appdata_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(config.verifier_key_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(config.db_path.stat().st_mode) == 0o600

        bad_dir = short_home / "permissive-dir"
        bad_dir.mkdir(mode=0o755)
        os.chmod(bad_dir, 0o755)
        with pytest.raises(SecurityPathError):
            validate_private_dir(bad_dir, root=short_home)

        link_file = short_home / "sym-file"
        link_file.symlink_to(config.verifier_key_path)
        with pytest.raises(SecurityPathError):
            validate_private_file(link_file, root=short_home)
    finally:
        service.shutdown()
        assert vault.lock_count == 1
        assert vault.logout_count == 0


def test_t09_and_t10_simulated_smoke_gate_in_process(harness: TestHarness):
    """Exercise the release flow without a TCP listener or external CLI binary."""
    uid = os.geteuid()
    pilot = harness.service.admin_create_key(
        agent_id="fixture-pilot", agent_name="Fixture Pilot", scopes=["*"], peer_uid=uid
    )
    control = harness.service.admin_create_key(
        agent_id="fixture-control", agent_name="Fixture Control", scopes=["*"], peer_uid=uid
    )

    def fetch(token: str):
        return harness.service.handle_fetch(
            peer_ip="127.0.0.1",
            auth_header=f"Bearer {token}",
            content_type="application/json",
            raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        )

    first = fetch(pilot["token"])
    assert first.status == 200
    assert first.body["value"] == harness.smoke_value
    request_id = first.body["request_id"]
    assert harness.smoke_value not in json.dumps(harness.read_all_audit_records())

    revoked = harness.service.admin_revoke_key(
        key_id=pilot["key"]["key_id"], peer_uid=uid
    )
    assert revoked["already_revoked"] is False
    denied = fetch(pilot["token"])
    assert denied.status == 401
    assert "value" not in denied.body

    still_allowed = fetch(control["token"])
    assert still_allowed.status == 200
    assert still_allowed.body["value"] == harness.smoke_value

    listed = harness.service.admin_list_keys(peer_uid=uid)
    assert {row["agent_id"] for row in listed["keys"]} == {
        "fixture-pilot",
        "fixture-control",
    }
    assert all(pilot["token"] not in json.dumps(row) for row in listed["keys"])
    assert all(control["token"] not in json.dumps(row) for row in listed["keys"])
    # Admin status is cached and does not launch a blocking health probe.
    harness.service.poll_health_once()
    status = harness.service.admin_status(peer_uid=uid)
    assert status["ready"] is True
    assert any(record["request_id"] == request_id for record in harness.read_all_audit_records())
