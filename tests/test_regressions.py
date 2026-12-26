"""Public, host-neutral regression coverage for request and lifecycle edges."""

from __future__ import annotations

import inspect
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from garak import (
    DEFAULT_BW_BINARY,
    DEFAULT_CA_CERT,
    DEFAULT_CLIENT_TIMEOUT_SECONDS,
    DEFAULT_VAULT_URL,
)
from garak.cli import _build_parser
from garak.client import fetch_secret
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import AmbiguousMatchError, VaultUnavailableError
from garak.master import FakeMasterProvider
from garak.vault import (
    BW_GET_TIMEOUT,
    BW_LIST_TIMEOUT,
    BW_STATUS_TIMEOUT,
    BW_SYNC_TIMEOUT,
    BW_UNLOCK_TIMEOUT,
    BitwardenCLIAdapter,
    FieldSelector,
    extract_field_from_item,
    parse_bw_json,
    parse_env_notes,
)
from tests.conftest import gen_disposable


def _config(home: Path, **overrides) -> GarakConfig:
    values = {
        "home_dir": home,
        "listeners": (ListenerAddress("127.0.0.1", 18110),),
        "allowed_peers": frozenset({"127.0.0.1"}),
    }
    values.update(overrides)
    return GarakConfig(**values)


def test_defaults_tls_cert_and_pinned_bw_binary(tmp_path: Path):
    assert DEFAULT_VAULT_URL == "https://127.0.0.1:8443"
    assert DEFAULT_BW_BINARY == "bw"
    assert DEFAULT_CA_CERT == ""
    config = GarakConfig(home_dir=tmp_path / "home")
    config.validate()
    assert config.vault_url == DEFAULT_VAULT_URL
    assert config.bw_binary == DEFAULT_BW_BINARY
    assert config.vault_ca_cert is None
    assert config.read_timeout_seconds == 105.0
    assert DEFAULT_CLIENT_TIMEOUT_SECONDS == 120.0


def test_bw_child_receives_node_extra_ca_certs(short_home: Path):
    master = gen_disposable("master")
    secret_value = gen_disposable("ca-secret")
    fake_bw = short_home.parent / "fake-bw-ca"
    env_log = short_home.parent / "ca-env.jsonl"
    custom_cert = short_home.parent / "fixture-ca.pem"
    custom_cert.write_text(
        "-----BEGIN CERTIFICATE-----\nFIXTURE\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    fake_bw.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
with open({str(env_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"argv": sys.argv[1:], "ca": os.environ.get("NODE_EXTRA_CA_CERTS")}}) + "\\n")
cmd = sys.argv[1]
if cmd == "status":
    print(json.dumps({{"serverUrl": "https://127.0.0.1:8443", "userEmail": "fixture@example.invalid", "status": "locked"}}))
elif cmd == "unlock":
    print("fixture-session")
elif cmd == "sync":
    print("Syncing complete.")
elif cmd == "list":
    print(json.dumps([{{"id": "11111111-1111-4111-8111-000000000001", "name": "fixture/smoke"}}]))
elif cmd == "get":
    print(json.dumps({{"id": "11111111-1111-4111-8111-000000000001", "type": 1, "name": "fixture/smoke", "login": {{"password": {secret_value!r}}}}}))
elif cmd == "lock":
    print("fixture vault locked")
""",
        encoding="utf-8",
    )
    fake_bw.chmod(0o700)
    config = _config(
        short_home,
        bw_binary=str(fake_bw),
        vault_ca_cert=custom_cert,
        vault_account="fixture@example.invalid",
    )
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master=master))
    assert (
        adapter.fetch_field(
            "fixture/smoke",
            FieldSelector("password"),
            arrival_monotonic=time.monotonic(),
            timeout_seconds=120.0,
            max_value_bytes=65536,
        )
        == secret_value
    )
    adapter.lock_on_shutdown()
    entries = [json.loads(line) for line in env_log.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 6
    assert all(entry["ca"] == str(custom_cert) for entry in entries)


def test_deadline_based_per_step_bw_timeouts_and_120s_client_default(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    assert inspect.signature(fetch_secret).parameters["timeout"].default == 120.0
    assert _build_parser().parse_args(["get", "fixture/smoke"]).timeout == 120.0

    clock = FakeClock(monotonic_start=1000.0)
    master = gen_disposable("master")
    secret_value = gen_disposable("deadline-secret")
    config = _config(short_home)
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master=master), clock=clock)
    recorded: list[tuple[str, float]] = []

    def fake_run_bw(args, *, timeout, session=None, master=None):
        command = args[0]
        recorded.append((command, timeout))
        if command == "status":
            clock.advance(5.0)
            return 0, json.dumps({"serverUrl": config.vault_url, "userEmail": config.vault_account, "status": "locked"}).encode(), b""
        if command == "unlock":
            clock.advance(10.0)
            return 0, b"fixture-session\n", b""
        if command == "sync":
            clock.advance(35.0)
            return 0, b"Syncing complete.\n", b""
        if command == "list":
            clock.advance(30.0)
            return 0, json.dumps([{"id": "11111111-1111-4111-8111-000000000001", "name": "fixture/smoke"}]).encode(), b""
        if command == "get":
            clock.advance(5.0)
            return 0, json.dumps({"id": "11111111-1111-4111-8111-000000000001", "type": 1, "name": "fixture/smoke", "login": {"password": secret_value}}).encode(), b""
        raise AssertionError(f"unexpected command {args}")

    monkeypatch.setattr(adapter, "_run_bw", fake_run_bw)
    assert (
        adapter.fetch_field(
            "fixture/smoke",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=120.0,
            max_value_bytes=65536,
        )
        == secret_value
    )
    assert recorded == [
        ("status", BW_STATUS_TIMEOUT),
        ("unlock", BW_UNLOCK_TIMEOUT),
        ("sync", BW_SYNC_TIMEOUT),
        ("list", BW_LIST_TIMEOUT),
        ("get", 40.0),
    ]
    assert BW_GET_TIMEOUT == 90.0

    recorded.clear()

    def slow_sync(args, *, timeout, session=None, master=None):
        recorded.append((args[0], timeout))
        clock.advance(50.0)
        return 0, b"Syncing complete.\n", b""

    monkeypatch.setattr(adapter, "_run_bw", slow_sync)
    with pytest.raises(VaultUnavailableError, match="read_timeout"):
        adapter.fetch_field(
            "fixture/smoke",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=10.0,
            max_value_bytes=65536,
        )
    assert recorded == [("sync", 10.0)]


def test_parse_bw_json_skips_leading_warning_lines(short_home: Path):
    noisy_status = (
        b"fixture warning [token] {meta}\n"
        b"Warning: fixture profile\n"
        b'{"serverUrl":"https://127.0.0.1:1","status":"locked"}\n'
    )
    assert parse_bw_json(noisy_status, expected_start="{")["status"] == "locked"
    noisy_list = b"fixture warning [token]\n[{\"id\":\"fixture-id\",\"name\":\"fixture/item\"}]\n"
    assert parse_bw_json(noisy_list, expected_start="[")[0]["id"] == "fixture-id"

    master = gen_disposable("master")
    secret_value = gen_disposable("noisy-secret")
    fake_bw = short_home.parent / "fake-bw-noisy"
    fake_bw.write_text(
        f"""#!/usr/bin/env python3
import json, sys
cmd = sys.argv[1]
if cmd == "status":
    print("fixture warning {{meta}}")
    print(json.dumps({{"serverUrl": "https://127.0.0.1:8443", "status": "locked"}}))
elif cmd == "unlock":
    print("fixture warning [unlock]")
    print("fixture-session")
elif cmd == "sync":
    print("Syncing complete.")
elif cmd == "list":
    print("fixture warning [list]")
    print(json.dumps([{{"id": "11111111-1111-4111-8111-000000000001", "name": "fixture/smoke"}}]))
elif cmd == "get":
    print("fixture warning {{get}}")
    print(json.dumps({{"id": "11111111-1111-4111-8111-000000000001", "type": 1, "name": "fixture/smoke", "login": {{"password": {secret_value!r}}}}}))
""",
        encoding="utf-8",
    )
    fake_bw.chmod(0o700)
    config = _config(short_home, bw_binary=str(fake_bw))
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master=master))
    assert (
        adapter.fetch_field(
            "fixture/smoke",
            FieldSelector("password"),
            arrival_monotonic=time.monotonic(),
            timeout_seconds=120.0,
            max_value_bytes=65536,
        )
        == secret_value
    )


def test_secure_note_env_extraction_matches_vault_lookup():
    bot_value = gen_disposable("note-bot")
    app_value = gen_disposable("note-app")
    quoted_value = gen_disposable("note-equals")
    notes = (
        "# Fixture secure note\n"
        f"FIXTURE_BOT={bot_value}\n"
        f'export FIXTURE_APP="{app_value}"\n'
        f"FIXTURE_QUOTED = '{quoted_value}'\n"
        "EMPTY_KEY=\n"
        "DUP_KEY=one\n"
        "export DUP_KEY=two\n"
    )
    assert parse_env_notes(notes, "FIXTURE_BOT") == bot_value
    assert parse_env_notes(notes, "FIXTURE_APP") == app_value
    assert parse_env_notes(notes, "FIXTURE_QUOTED") == quoted_value
    assert parse_env_notes(notes, "ABSENT") is None
    with pytest.raises(AmbiguousMatchError):
        parse_env_notes(notes, "DUP_KEY")

    item = {"name": "fixture/note", "type": 2, "notes": notes}
    assert extract_field_from_item(item, "fixture/note", FieldSelector("custom", "FIXTURE_BOT")) == bot_value
    assert extract_field_from_item(item, "fixture/note", FieldSelector("custom", "FIXTURE_APP")) == app_value
    explicit = {
        "name": "fixture/precedence",
        "type": 2,
        "notes": "TOKEN=from-note\n",
        "fields": [{"name": "TOKEN", "type": 1, "value": gen_disposable("field") }],
    }
    assert extract_field_from_item(explicit, "fixture/precedence", FieldSelector("custom", "TOKEN")).startswith("fixture-field-")


def test_hermes_fetch_works_in_posix_dash_if_installed(tmp_path: Path):
    wrapper = Path(__file__).resolve().parents[1] / "examples" / "hermes_fetch.sh"
    fake_client = tmp_path / "fixture-garak"
    expected = "fixture-hermes-value\nline-two\n"
    fake_client.write_text(
        "#!/bin/sh\nprintf 'fixture-hermes-value\\nline-two\\n'\n",
        encoding="utf-8",
    )
    fake_client.chmod(0o700)
    shells = ["/bin/sh"]
    dash = shutil.which("dash")
    if dash:
        shells.append(dash)
    for shell in shells:
        result = subprocess.run(
            [
                shell,
                "-c",
                f'set -- "fixture/item" && . "{wrapper}" && [ "$GARAK_FETCHED_SECRET" = "$EXPECTED" ]',
            ],
            env={
                **os.environ,
                "GARAK_BIN": str(fake_client),
                "EXPECTED": expected,
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        assert result.returncode == 0
        assert result.stdout == b""


def test_disconnect_monitor_detects_eof_and_wakes_immediately_without_50ms_stall():
    import socket
    from garak.http_server import _DisconnectMonitor, _start_disconnect_watcher

    monitor = _DisconnectMonitor()
    try:
        # 1. Normal completion unregisters immediately (far below the old 50ms select stall).
        s1, s2 = socket.socketpair()
        try:
            t0 = time.monotonic()
            with monitor.watch(s1) as cancel_event:
                assert not cancel_event.is_set()
            elapsed = time.monotonic() - t0
            assert not cancel_event.is_set()
            assert elapsed < 0.04
        finally:
            s1.close()
            s2.close()

        # 2. Peer EOF triggers cancel_event promptly.
        s1, s2 = socket.socketpair()
        try:
            with monitor.watch(s1) as cancel_event:
                s2.close()
                assert cancel_event.wait(timeout=1.0)
        finally:
            s1.close()
            try:
                s2.close()
            except OSError:
                pass
    finally:
        monitor.stop()

    # 3. Standalone wakeup-pipe fallback also exits promptly without stalling 50ms
    # and never writes to a closed/reused fd if stop_ev.set() is called after EOF.
    s1, s2 = socket.socketpair()
    try:
        cancel_ev, stop_ev, thread = _start_disconnect_watcher(s1)
        t0 = time.monotonic()
        stop_ev.set()
        thread.join(timeout=1.0)
        assert not thread.is_alive()
        assert not cancel_ev.is_set()
        assert (time.monotonic() - t0) < 0.04
    finally:
        s1.close()
        s2.close()

    # 4. EOF closes fallback pipes; subsequent stop_ev.set() must not inject bytes
    # into a newly opened replacement pipe sharing the recycled fd.
    s1, s2 = socket.socketpair()
    r_rep = w_rep = None
    try:
        cancel_ev, stop_ev, thread = _start_disconnect_watcher(s1)
        s2.close()
        assert cancel_ev.wait(timeout=1.0)
        thread.join(timeout=1.0)
        r_rep, w_rep = os.pipe()
        os.set_blocking(r_rep, False)
        stop_ev.set()
        try:
            leaked = os.read(r_rep, 16)
        except BlockingIOError:
            leaked = b""
        assert leaked == b""
    finally:
        s1.close()
        for fd in (r_rep, w_rep):
            if fd is not None:
                os.close(fd)

    # 5. Monitor selector failure fails closed: cancels active and future watches.
    failing_monitor = _DisconnectMonitor()
    s1, s2 = socket.socketpair()
    try:
        def boom(*_args, **_kwargs):
            raise OSError("synthetic selector failure")

        failing_monitor._selector.select = boom  # type: ignore[method-assign]
        with failing_monitor.watch(s1) as cancel_ev:
            assert cancel_ev.wait(timeout=1.0)
        with failing_monitor.watch(s1) as post_fail_ev:
            assert post_fail_ev.is_set()
    finally:
        failing_monitor.stop()
        s1.close()
        s2.close()


def test_invalid_credentials_fetch_stays_401_when_alert_storage_fails(
    harness, monkeypatch
):
    def explode(*_args, **_kwargs):
        raise OSError("synthetic alert disk failure")

    monkeypatch.setattr(harness.alerts, "record_auth_or_scope_denial", explode)
    status, _headers, body = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=b'{"name":"sample/credential"}',
        headers={
            "Authorization": f"Bearer gk_0123456789abcdef.{'A' * 43}",
            "Content-Type": "application/json",
        },
    )
    assert status == 401
    assert body["error"]["code"] == "unauthorized"


def test_keystore_role_bulk_lookup_and_db_error_boundary(harness):
    import sqlite3
    from garak.errors import StateUnavailableError

    uid = os.geteuid()
    harness.service.admin_create_key(
        agent_id="Agent-Alpha", agent_name="Alpha", scopes=["*"], peer_uid=uid
    )
    harness.service.admin_create_key(
        agent_id="Agent-Beta", agent_name="Beta", scopes=["*"], peer_uid=uid
    )
    harness.service.admin_set_role(
        agent_id="Agent-Alpha", role="read-write", peer_uid=uid
    )

    assert harness.keystore.get_agent_roles_for_agents(["Agent-Alpha", "Agent-Beta"]) == {
        "agent-alpha": "read-write"
    }
    roles = harness.keystore.list_roles()
    assert roles == [
        {"agent_id": "agent-alpha", "role": "read-write"},
        {"agent_id": "agent-beta", "role": "read-only"},
    ]
    listed = harness.service.admin_list_keys(peer_uid=uid)
    by_agent = {row["agent_id"]: row["role"] for row in listed["keys"]}
    assert by_agent == {"Agent-Alpha": "read-write", "Agent-Beta": "read-only"}

    # Simulate SQLite read error on role lookup: must fail closed to StateUnavailableError.
    class BrokenConn:
        def execute(self, *_args, **_kwargs):
            raise sqlite3.DatabaseError("synthetic corruption")

        def close(self):
            pass

    harness.keystore._conn = BrokenConn()  # type: ignore[assignment]
    with pytest.raises(StateUnavailableError):
        harness.keystore.get_agent_role("agent-alpha")
    assert not harness.keystore.is_healthy


def test_rate_limiter_evicts_expired_buckets():
    from garak.clock import FakeClock
    from garak.ratelimit import SlidingWindowRateLimiter

    clock = FakeClock(monotonic_start=100.0)
    limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60.0, clock=clock)
    for i in range(300):
        allowed, retry = limiter.check_and_record(f"gk_{i:016x}")
        assert allowed and retry == 0
    assert len(limiter._buckets) == 300
    clock.advance(61.0)
    allowed, retry = limiter.check_and_record("gk_fresh_00000001")
    assert allowed and retry == 0
    assert list(limiter._buckets.keys()) == ["gk_fresh_00000001"]
