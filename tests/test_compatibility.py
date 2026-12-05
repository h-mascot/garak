"""Public, host-neutral regression coverage for compatibility edges.

These tests exercise the in-process broker and isolated fake CLI only.  They
never start an HTTP listener or consult a host keychain/vault.
"""

from __future__ import annotations

import json
import os
import sqlite3
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import garak.cli as cli_module
from garak.cli import main as cli_main
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import ConfigError, VaultUnavailableError
from garak.http_server import _GarakRequestHandler
from garak.keystore import KeyStore
from garak.master import FakeMasterProvider
from garak.service import GarakService
from garak.vault import BitwardenCLIAdapter, FakeVaultAdapter, FieldSelector
from tests.conftest import gen_disposable


def _config(home: Path) -> GarakConfig:
    return GarakConfig(
        home_dir=home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
    )


def _service(home: Path) -> tuple[GarakService, GarakConfig, FakeClock, FakeVaultAdapter]:
    clock = FakeClock()
    master = gen_disposable("master")
    config = _config(home)
    config.validate()
    provider = FakeMasterProvider(master=master)
    vault = FakeVaultAdapter(
        master_provider=provider, expected_master=master, clock=clock
    )
    keystore = KeyStore(config.db_path, config.verifier_key_path, root=config.home_dir)
    audit = AuditWriter(
        config.audit_dir,
        config.state_dir,
        root=config.home_dir,
        max_bytes=config.audit_max_bytes,
        clock=clock,
    )
    alerts = AlertManager(config.alerts_dir, root=config.home_dir, clock=clock)
    service = GarakService(
        config,
        vault=vault,
        keystore=keystore,
        audit=audit,
        alerts=alerts,
        clock=clock,
    )
    return service, config, clock, vault


def _audit_records(config: GarakConfig) -> list[dict]:
    records: list[dict] = []
    for segment in sorted(config.audit_dir.glob("audit-*.jsonl")):
        for line in segment.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    return records


def _handler_exchange(raw_request: bytes, service: object | None = None) -> tuple[str, dict]:
    """Exercise the HTTP parser over an anonymous socketpair, never a listener."""
    client, server_side = socket.socketpair()
    server = SimpleNamespace(
        service=service or SimpleNamespace(),
        header_read_deadline=1.0,
    )
    try:
        def send_request() -> None:
            try:
                client.sendall(raw_request)
            except OSError:
                pass

        sender = threading.Thread(target=send_request, daemon=True)
        sender.start()
        _GarakRequestHandler(server_side, ("127.0.0.1", 0), server)
        sender.join(timeout=2.0)
        chunks: list[bytes] = []
        client.settimeout(2.0)
        while True:
            data = client.recv(4096)
            if not data:
                break
            chunks.append(data)
    finally:
        client.close()
        try:
            server_side.close()
        except OSError:
            pass
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = raw.partition("\r\n\r\n")
    return head, json.loads(body)


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://example.invalid",
        "https://example.invalid:8222",
        "http://127.0.0.1:8222@example.invalid",
        "https://127.0.0.1:8222@example.invalid:443",
        "http://user:pass@127.0.0.1:8222",
        "http://localhost:8222",
        "http://127.0.0.1",
        "https://127.0.0.1",
        "http://127.0.0.1:8222/extra",
        "http://127.0.0.1:8222?foo=bar",
        "http://127.0.0.1:0",
        "ftp://127.0.0.1:8222",
        "http://[::1]:8222",
    ],
)
def test_vault_url_rejects_non_loopback_userinfo_and_missing_port(
    short_home: Path, bad_url: str
):
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        vault_url=bad_url,
    )
    with pytest.raises(ConfigError):
        config.validate()


@pytest.mark.parametrize(
    "good_url",
    ["http://127.0.0.1:8222", "https://127.0.0.1:8443", "http://127.0.0.2:8222"],
)
def test_vault_url_accepts_explicit_loopback_ipv4_with_port(
    short_home: Path, good_url: str
):
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        vault_url=good_url,
    )
    config.validate()


def test_bw_timeout_drains_pipes_and_does_not_chain_secret_payload(
    short_home: Path,
):
    master = gen_disposable("master")
    leaked_stdout = gen_disposable("timeout-stdout")
    leaked_stderr = gen_disposable("timeout-stderr")
    fake_bw = short_home.parent / "fake-bw-timeout"
    fake_bw.write_text(
        f"""#!/usr/bin/env python3
import sys, time
sys.stdout.write({leaked_stdout!r} + "\\n")
sys.stdout.flush()
sys.stderr.write({leaked_stderr!r} + "\\n")
sys.stderr.flush()
time.sleep(10.0)
""",
        encoding="utf-8",
    )
    fake_bw.chmod(0o700)

    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(fake_bw),
        read_timeout_seconds=0.3,
    )
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master=master))

    with pytest.raises(VaultUnavailableError) as exc_info:
        adapter.fetch_field(
            "fixture/item",
            FieldSelector("password"),
            arrival_monotonic=time.monotonic(),
            timeout_seconds=0.25,
            max_value_bytes=65536,
        )

    error = exc_info.value
    assert error.reason == "bw_timeout"
    assert error.__cause__ is None
    assert error.__suppress_context__ is True
    if error.__context__ is not None:
        assert getattr(error.__context__, "output", None) is None
        assert getattr(error.__context__, "stderr", None) is None
    for surface in (str(error), repr(error), repr(error.__context__)):
        assert leaked_stdout not in surface
        assert leaked_stderr not in surface


def test_http_parser_limits_json_errors_no_reflection_and_swallowed_tracebacks():
    probe = f"FIXTURE_NO_REFLECT_{gen_disposable('header')}"
    head, body = _handler_exchange(
        f"BADREQUEST /{probe}?secret={probe} NOTHTTP\r\n\r\n".encode()
    )
    assert head.startswith("HTTP/1.1 400 ")
    assert "application/json" in head.lower()
    assert "cache-control: no-store" in head.lower()
    assert body["error"]["code"] == "bad_request"
    assert probe not in head and probe not in json.dumps(body)

    head2, body2 = _handler_exchange(
        f"GET /{probe}{'a' * 2200} HTTP/1.1\r\nHost: fixture\r\n\r\n".encode()
    )
    assert head2.startswith("HTTP/1.1 400 ")
    assert body2["error"]["code"] == "bad_request"
    assert probe not in json.dumps(body2)

    for count in (70, 110):
        headers = "".join(f"X-Fixture-{i}: value-{i}\r\n" for i in range(count))
        head_h, body_h = _handler_exchange(
            f"GET /health HTTP/1.1\r\nHost: fixture\r\n{headers}\r\n".encode()
        )
        assert head_h.startswith(("HTTP/1.1 400 ", "HTTP/1.1 431 "))
        assert body_h["error"]["code"] == "bad_request"

    class ExplodingService:
        def handle_health(self, _peer: str):
            raise RuntimeError(f"internal_{probe}")

    head3, body3 = _handler_exchange(
        b"GET /health HTTP/1.1\r\nHost: fixture\r\n\r\n", ExplodingService()
    )
    assert head3.startswith("HTTP/1.1 503 ")
    assert body3["error"]["code"] == "unavailable"
    assert probe not in json.dumps(body3)


def test_http_client_disconnect_cancels_queued_and_pre_release_fetch(short_home: Path):
    service, _config_value, _clock, vault = _service(short_home)
    try:
        vault.add_login_item("fixture-id", "fixture/item", gen_disposable("value"))
        key = service.admin_create_key(
            agent_id="fixture-cancel-agent",
            agent_name="FixtureCancelAgent",
            scopes=["*"],
            peer_uid=os.geteuid(),
        )["token"]
        body = json.dumps({"name": "fixture/item"}).encode()
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        vault.lookup_delay_seconds = 0.25
        first_started = False

        def hold_first() -> None:
            service.handle_fetch(
                peer_ip="127.0.0.1",
                auth_header=headers["Authorization"],
                content_type=headers["Content-Type"],
                raw_body=body,
            )

        first = threading.Thread(target=hold_first)
        first.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            with service._queue_cond:
                if service._worker_busy:
                    first_started = True
                    break
            time.sleep(0.01)
        assert first_started
        queued_cancel = threading.Event()
        queued_cancel.set()
        queued = service.handle_fetch(
            peer_ip="127.0.0.1",
            auth_header=headers["Authorization"],
            content_type=headers["Content-Type"],
            raw_body=body,
            cancel_event=queued_cancel,
        )
        assert queued.status == 503
        first.join(timeout=5.0)
        assert any(r.get("reason") == "cancelled_in_queue" for r in _audit_records(_config_value))

        vault.lookup_delay_seconds = 0.0
        cancel_before_release = threading.Event()

        def cancel_hook(_request_id: str, _key_id: str, _name: str) -> None:
            cancel_before_release.set()

        service.pre_release_hook = cancel_hook
        released = service.handle_fetch(
            peer_ip="127.0.0.1",
            auth_header=headers["Authorization"],
            content_type=headers["Content-Type"],
            raw_body=body,
            cancel_event=cancel_before_release,
        )
        assert released.status == 503
        assert any(r.get("reason") == "cancelled_before_release" for r in _audit_records(_config_value))
    finally:
        service.shutdown()


def test_hermes_wrapper_preserves_trailing_newlines_and_exit_codes(
    tmp_path: Path,
):
    wrapper = Path(__file__).resolve().parents[1] / "examples" / "hermes_fetch.sh"
    fake_client = tmp_path / "fixture-client"
    secret = "fixture-secret\nline-two\n\n"
    fake_client.write_text(
        "#!/bin/sh\nprintf 'fixture-secret\\nline-two\\n\\n'\n",
        encoding="utf-8",
    )
    fake_client.chmod(0o700)
    env = {**os.environ, "GARAK_BIN": str(fake_client), "EXPECTED": secret}
    result = subprocess.run(
        ["/bin/sh", "-c", f'set -- "fixture/item" && . "{wrapper}" && [ "$GARAK_FETCHED_SECRET" = "$EXPECTED" ]'],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
    )
    assert result.returncode == 0
    assert result.stdout == b""
    assert secret.encode() not in result.stderr

    fail_client = tmp_path / "fixture-client-fail"
    fail_client.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    fail_client.chmod(0o700)
    failed = subprocess.run(
        ["/bin/sh", "-c", f'set -- "fixture/item" && . "{wrapper}"'],
        env={**env, "GARAK_BIN": str(fail_client)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
    )
    assert failed.returncode == 3
    assert failed.stdout == b""


def test_cli_key_create_revokes_key_when_delivery_write_fails(
    monkeypatch: pytest.MonkeyPatch,
):
    class FakeAdminClient:
        revoked: list[str] = []

        def __init__(self, _path: Path):
            pass

        def key_create(self, **_kwargs):
            return {
                "request_id": "fixture-request",
                "key": {"key_id": "fixture-key-id"},
                "token": "fixture-key-token",
            }

        def key_revoke(self, *, key_id: str):
            self.revoked.append(key_id)
            return {"ok": True}

    fake_client = FakeAdminClient(Path("fixture.sock"))
    monkeypatch.setattr(cli_module, "AdminClient", lambda _path: fake_client)
    read_fd, write_fd = os.pipe()
    real_write = os.write

    def fail_write(fd: int, data: bytes) -> int:
        if fd == write_fd:
            raise BrokenPipeError("fixture closed delivery")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", fail_write)
    try:
        result = cli_main(
            [
                "key",
                "--socket",
                "fixture.sock",
                "create",
                "--agent",
                "fixture-agent",
                "--scope",
                "*",
                "--key-fd",
                str(write_fd),
            ]
        )
        assert result == 1
        assert fake_client.revoked == ["fixture-key-id"]
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_alert_io_failure_after_ok_audit_commit_still_returns_200_json(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    service, config, clock, vault = _service(short_home)
    try:
        key = service.admin_create_key(
            agent_id="fixture-alert-agent",
            agent_name="FixtureAlertAgent",
            scopes=["*"],
            peer_uid=os.geteuid(),
        )["token"]
        values: list[str] = []
        for index in range(10):
            value = gen_disposable(f"alert-{index}")
            values.append(value)
            vault.add_login_item(
                f"fixture-alert-{index}",
                f"fixture/item-{index}",
                value,
            )
        body = lambda name: json.dumps({"name": name}).encode("utf-8")
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        for index in range(9):
            response = service.handle_fetch(
                peer_ip="127.0.0.1",
                auth_header=headers["Authorization"],
                content_type=headers["Content-Type"],
                raw_body=body(f"fixture/item-{index}"),
            )
            assert response.status == 200

        monkeypatch.setattr(
            service.alerts,
            "_append_log_locked",
            lambda _entry: (_ for _ in ()).throw(OSError("fixture disk full")),
        )
        monkeypatch.setattr(
            service.alerts,
            "_save_state_locked",
            lambda: (_ for _ in ()).throw(OSError("fixture disk full")),
        )
        response = service.handle_fetch(
            peer_ip="127.0.0.1",
            auth_header=headers["Authorization"],
            content_type=headers["Content-Type"],
            raw_body=body("fixture/item-9"),
        )
        assert response.status == 200
        assert response.headers.get("Cache-Control") == "no-store"
        assert response.body["value"] == values[9]
        request_id = response.body["request_id"]
        matched = [r for r in _audit_records(config) if r.get("request_id") == request_id]
        assert len(matched) == 1
        assert matched[0]["result"] == "ok"
        assert matched[0]["item_name"] == "fixture/item-9"
        assert clock.monotonic() >= 0
    finally:
        service.shutdown()


@pytest.mark.parametrize("bad_verifier", ["fixture-corrupt", "short-hex", "z" * 64])
def test_corrupt_verifier_hex_fails_keystore_closed_and_returns_503(
    short_home: Path, bad_verifier: str
):
    service, config, _clock, vault = _service(short_home)
    try:
        secret = gen_disposable("smoke")
        vault.add_login_item("fixture-smoke", "fixture/smoke", secret)
        created = service.admin_create_key(
            agent_id="fixture-corrupt-agent",
            agent_name="FixtureCorruptAgent",
            scopes=["*"],
            peer_uid=os.geteuid(),
        )
        key_id = created["key"]["key_id"]
        conn = sqlite3.connect(str(config.db_path))
        try:
            conn.execute(
                "UPDATE keys SET verifier_hex = ? WHERE key_id = ?",
                (bad_verifier, key_id),
            )
            conn.commit()
        finally:
            conn.close()

        response = service.handle_fetch(
            peer_ip="127.0.0.1",
            auth_header=f"Bearer {created['token']}",
            content_type="application/json",
            raw_body=json.dumps({"name": "fixture/smoke"}).encode("utf-8"),
        )
        assert response.status == 503
        assert response.body["error"]["code"] == "unavailable"
        assert service.keystore.is_healthy is False
        health = service.handle_health("127.0.0.1")
        assert health.status == 503
        assert health.body["state"] == "state_unavailable"
    finally:
        service.shutdown()
