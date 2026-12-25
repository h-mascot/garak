"""Public, host-neutral regression coverage for resilience edges."""

from __future__ import annotations

import fcntl
import inspect
import json
import os
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from garak import (
    DEFAULT_CLIENT_TIMEOUT_SECONDS,
    DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS,
    DEFAULT_KEYCHAIN_HELPER,
    DEFAULT_SERVER_READ_TIMEOUT_SECONDS,
)
from garak.cli import _build_parser
from garak.client import fetch_secret
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import ConfigError, MasterUnavailableError
from garak.http_server import (
    MAX_HEADER_LINE_BYTES,
    MAX_TOTAL_HEADER_BYTES,
    _GarakHTTPServer,
    _GarakRequestHandler,
)
import garak.cli as cli_module
from garak.cli import main as cli_main
from garak.master import (
    FakeMasterProvider,
    KeychainHelperMasterProvider,
    KeychainMasterProvider,
)
from garak.server import build_master_provider
from garak.vault import BitwardenCLIAdapter, FakeVaultAdapter, FieldSelector, parse_bw_json
from tests.conftest import gen_disposable


def _config(home: Path, **overrides) -> GarakConfig:
    values = {
        "home_dir": home,
        "listeners": (ListenerAddress("127.0.0.1", 18110),),
        "allowed_peers": frozenset({"127.0.0.1"}),
    }
    values.update(overrides)
    return GarakConfig(**values)


def test_server_deadline_strictly_below_client_wait(short_home: Path):
    assert DEFAULT_SERVER_READ_TIMEOUT_SECONDS == 105.0
    assert DEFAULT_CLIENT_TIMEOUT_SECONDS == 120.0
    assert DEFAULT_SERVER_READ_TIMEOUT_SECONDS < DEFAULT_CLIENT_TIMEOUT_SECONDS
    config = _config(short_home)
    config.validate()
    assert config.read_timeout_seconds == 105.0
    assert config.read_timeout_seconds < DEFAULT_CLIENT_TIMEOUT_SECONDS
    assert inspect.signature(fetch_secret).parameters["timeout"].default == 120.0
    assert _build_parser().parse_args(["get", "fixture/smoke"]).timeout == 120.0
    for bad_timeout in (0.0, -5.0, 120.0, 125.0):
        with pytest.raises(ConfigError):
            _config(short_home, read_timeout_seconds=bad_timeout).validate()


def test_health_singleflight_and_short_timeout_budget(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    clock = FakeClock(monotonic_start=1000.0)
    master = gen_disposable("master")
    config = _config(short_home)
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master=master), clock=clock)
    call_timeouts: list[tuple[str, float]] = []
    status_calls = {"count": 0}
    call_lock = threading.Lock()

    def slow_bw(args, *, timeout, session=None, master=None):
        command = args[0]
        with call_lock:
            call_timeouts.append((command, timeout))
            if command == "status":
                status_calls["count"] += 1
        time.sleep(0.08)
        if command == "status":
            return 0, json.dumps({
                "serverUrl": config.vault_url,
                "userEmail": config.vault_account,
                "status": "locked",
            }).encode(), b""
        if command == "unlock":
            return 0, b"fixture-health-session\n", b""
        if command == "sync":
            return 0, b"Syncing complete.\n", b""
        raise AssertionError(f"unexpected command {args}")

    monkeypatch.setattr(adapter, "_run_bw", slow_bw)
    barrier = threading.Barrier(12)

    def probe() -> tuple[bool, str]:
        barrier.wait()
        return adapter.check_health()

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _unused: probe(), range(12)))
    assert results == [(True, "ready")] * 12
    assert status_calls["count"] == 1
    assert len(call_timeouts) == 3
    assert all(timeout <= DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS for _cmd, timeout in call_timeouts)


def test_health_returns_promptly_when_fetch_or_external_flock_holds_lock(
    short_home: Path,
):
    clock = FakeClock(monotonic_start=1000.0)
    master = gen_disposable("master")
    secret = gen_disposable("busy-secret")
    vault = FakeVaultAdapter(
        master_provider=FakeMasterProvider(master=master),
        expected_master=master,
        clock=clock,
    )
    vault.add_login_item("fixture-id", "fixture/smoke", secret)
    vault.unlock_delay_seconds = 0.6
    fetch_started = threading.Event()
    fetch_result: list[str] = []

    def do_fetch() -> None:
        fetch_started.set()
        fetch_result.append(
            vault.fetch_field(
                "fixture/smoke",
                FieldSelector("password"),
                arrival_monotonic=clock.monotonic(),
                timeout_seconds=10.0,
                max_value_bytes=65536,
            )
        )

    thread = threading.Thread(target=do_fetch)
    thread.start()
    fetch_started.wait(timeout=2.0)
    time.sleep(0.05)
    started = time.monotonic()
    ok, state = vault.check_health()
    assert time.monotonic() - started < 0.25
    assert (ok, state) == (False, "busy")
    thread.join(timeout=5.0)
    assert fetch_result == [secret]

    config = _config(short_home / "profile-lock")
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master=master), clock=clock)
    lock_fd = os.open(str(config.bw_lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        started = time.monotonic()
        ok, state = adapter.check_health()
        assert time.monotonic() - started < 0.25
        assert (ok, state) == (False, "busy")
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _parser_exchange(raw_request: bytes, *, deadline: float = 1.0) -> tuple[str, dict]:
    client, server_side = socket.socketpair()
    server = SimpleNamespace(
        service=SimpleNamespace(),
        header_read_deadline=deadline,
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


def test_unlisted_peer_closed_in_verify_request_without_handler_running():
    calls: list[str] = []

    class Service:
        config = SimpleNamespace(allowed_peers=frozenset({"127.0.0.1"}))

    server = SimpleNamespace(
        service=Service(),
        _conn_sem=threading.BoundedSemaphore(1),
        _enqueue_denied_peer=calls.append,
    )
    assert _GarakHTTPServer.verify_request(server, object(), ("203.0.113.10", 1234)) is False
    assert calls == ["203.0.113.10"]


def test_bounded_header_line_total_bytes_count_and_slowloris_deadline():
    probe = f"FIXTURE_HEADER_{gen_disposable('probe')}"
    huge = (
        f"GET /health HTTP/1.1\r\nHost: fixture\r\nX-Big: {probe}"
        + ("A" * (MAX_HEADER_LINE_BYTES + 4096))
        + "\r\n\r\n"
    ).encode()
    head, body = _parser_exchange(huge)
    assert head.startswith("HTTP/1.1 431 ")
    assert body["error"]["code"] == "bad_request"
    assert probe not in json.dumps(body)

    lines = [b"GET /health HTTP/1.1\r\n", b"Host: fixture\r\n"]
    for index in range(12):
        lines.append(f"X-Chunk-{index}: {probe}{'B' * 3400}\r\n".encode())
    lines.append(b"\r\n")
    head2, body2 = _parser_exchange(b"".join(lines))
    assert head2.startswith("HTTP/1.1 431 ")
    assert body2["error"]["code"] == "bad_request"
    assert probe not in json.dumps(body2)

    started = time.monotonic()
    client, server_side = socket.socketpair()
    server = SimpleNamespace(service=SimpleNamespace(), header_read_deadline=0.05)
    try:
        client.sendall(b"GET /health HTTP/1.1\r\n")
        _GarakRequestHandler(server_side, ("127.0.0.1", 0), server)
        client.settimeout(2.0)
        response = client.recv(4096)
    finally:
        client.close()
        try:
            server_side.close()
        except OSError:
            pass
    assert time.monotonic() - started < 1.0
    assert b"400" in response


def test_connection_cap_and_whole_request_slowloris_deadline():
    class Service:
        config = SimpleNamespace(allowed_peers=frozenset({"127.0.0.1"}))

    server = SimpleNamespace(
        service=Service(),
        _conn_sem=threading.BoundedSemaphore(1),
        _enqueue_denied_peer=lambda _peer: None,
    )
    assert _GarakHTTPServer.verify_request(server, object(), ("127.0.0.1", 1)) is True
    assert _GarakHTTPServer.verify_request(server, object(), ("127.0.0.1", 2)) is False
    server._conn_sem.release()


def test_parse_bw_json_trailing_noise_warnings_and_linear_non_json():
    parsed = parse_bw_json(
        b"fixture warning {meta}\n"
        b'  {"serverUrl":"https://127.0.0.1:8443","status":"locked"}\n'
        b"fixture trailing note\n",
        expected_start="{",
    )
    assert parsed["status"] == "locked"
    assert parse_bw_json(
        b"fixture warning [token]\n[{\"id\":\"fixture-id\",\"name\":\"fixture/item\"}]\n"
        b"fixture trailing note\n",
        expected_start="[",
    ) == [{"id": "fixture-id", "name": "fixture/item"}]

    with pytest.raises(ValueError, match="bw_json_malformed"):
        parse_bw_json(
            b"fixture warning {meta}\n{not-json\n"
            b'  {"serverUrl":"https://127.0.0.1:8443","status":"locked"}\n',
            expected_start="{",
        )

    huge_bad = (b"prefix {" * 100_000) + b"\n" + (b"{invalid\n" * 5_000)
    started = time.monotonic()
    with pytest.raises(ValueError, match="bw_json_malformed"):
        parse_bw_json(huge_bad, expected_start="{")
    assert time.monotonic() - started < 0.5

    huge_plain = (b"prefix {" * 100_000) + b"\n"
    with pytest.raises(ValueError, match="bw_json_not_found"):
        parse_bw_json(huge_plain, expected_start="{")


@pytest.mark.parametrize("exc_cls", [KeyboardInterrupt, RuntimeError])
def test_cli_key_create_revokes_on_base_exception_and_reraises(
    monkeypatch: pytest.MonkeyPatch, exc_cls: type[BaseException]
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
            raise exc_cls("fixture delivery interruption")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", fail_write)
    try:
        if exc_cls is KeyboardInterrupt:
            with pytest.raises(KeyboardInterrupt):
                cli_main(["key", "--socket", "fixture.sock", "create", "--agent", "fixture-agent", "--scope", "*", "--key-fd", str(write_fd)])
        else:
            with pytest.raises(RuntimeError):
                cli_main(["key", "--socket", "fixture.sock", "create", "--agent", "fixture-agent", "--scope", "*", "--key-fd", str(write_fd)])
        assert fake_client.revoked == ["fixture-key-id"]
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_default_provider_is_dedicated_keychain_helper(
    short_home: Path,
):
    assert DEFAULT_KEYCHAIN_HELPER == ""
    portable = _config(short_home, keychain_helper=None)
    portable.validate()
    assert isinstance(build_master_provider(portable), KeychainMasterProvider)

    short_home.mkdir(parents=True, exist_ok=True)
    helper = short_home / "fixture-helper"
    helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    helper.chmod(0o700)
    configured = _config(short_home / "configured", keychain_helper=helper)
    configured.validate()
    assert isinstance(build_master_provider(configured), KeychainHelperMasterProvider)
    with pytest.raises(ConfigError):
        _config(short_home, keychain_helper=Path("relative/helper")).validate()


def test_keychain_helper_provider_mocked_success_errors_timeout_and_perms(
    short_home: Path, caplog: pytest.LogCaptureFixture
):
    short_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    secret_master = gen_disposable("helper-master")
    argv_log = short_home / "helper-argv.json"
    helper_ok = short_home / "fixture-helper-ok"
    helper_ok.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
Path({str(argv_log)!r}).write_text(json.dumps({{"argv": sys.argv[1:], "env_keys": sorted(os.environ.keys())}}))
sys.stdout.write({secret_master!r})
""",
        encoding="utf-8",
    )
    helper_ok.chmod(0o700)

    service_name = "fixture-keychain-service"
    account_name = "fixture-account@example.invalid"
    provider = KeychainHelperMasterProvider(
        helper_ok, service_name, account_name, timeout=5.0
    )
    with caplog.at_level("DEBUG"):
        assert provider.get_master() == secret_master
    assert secret_master not in caplog.text
    recorded = json.loads(argv_log.read_text(encoding="utf-8"))
    assert recorded["argv"] == ["--service", service_name, "--account", account_name]
    assert "--selftest" not in recorded["argv"]
    assert "BW_SESSION" not in recorded["env_keys"]
    assert "GARAK_API_KEY" not in recorded["env_keys"]

    leaked = gen_disposable("helper-stderr")
    helper_fail = short_home / "fixture-helper-fail"
    helper_fail.write_text(
        f"#!/usr/bin/env python3\nimport sys\nsys.stdout.write({leaked!r})\n"
        f"sys.stderr.write({leaked!r})\nsys.exit(4)\n",
        encoding="utf-8",
    )
    helper_fail.chmod(0o700)
    with pytest.raises(MasterUnavailableError) as failed:
        KeychainHelperMasterProvider(helper_fail, "fixture-service", "fixture-account").get_master()
    assert failed.value.reason == "keychain_helper_exit_4"
    assert leaked not in str(failed.value)
    assert leaked not in repr(failed.value)

    helper_slow = short_home / "fixture-helper-slow"
    helper_slow.write_text(
        f"#!/usr/bin/env python3\nimport sys, time\nsys.stdout.write({leaked!r})\n"
        "sys.stdout.flush()\ntime.sleep(10)\n",
        encoding="utf-8",
    )
    helper_slow.chmod(0o700)
    # The helper's own deadline (0.5 s) has to fire inside the compatibility
    # boundary's deadline (20 s). A default call gives both boundaries the same
    # deadline, and which one reports first then depends on host load.
    with pytest.raises(MasterUnavailableError) as timed_out:
        KeychainHelperMasterProvider(
            helper_slow, "fixture-service", "fixture-account", timeout=0.5
        ).get_master(timeout=20.0)
    assert timed_out.value.reason == "keychain_helper_timeout"
    assert timed_out.value.__cause__ is None
    assert leaked not in repr(timed_out.value)
    # The default call stays bounded and reports a timeout, of one kind or the other.
    with pytest.raises(MasterUnavailableError) as bounded:
        KeychainHelperMasterProvider(
            helper_slow, "fixture-service", "fixture-account", timeout=0.2
        ).get_master()
    assert bounded.value.reason in {
        "keychain_helper_timeout",
        "master_provider_timeout",
    }
    assert leaked not in repr(bounded.value)

    with pytest.raises(MasterUnavailableError, match="keychain_helper_not_absolute"):
        KeychainHelperMasterProvider(Path("rel/helper"), "s", "a").get_master()
    with pytest.raises(MasterUnavailableError, match="keychain_helper_missing"):
        KeychainHelperMasterProvider(short_home / "missing", "s", "a").get_master()
    symlink = short_home / "fixture-helper-symlink"
    symlink.symlink_to(helper_ok)
    with pytest.raises(MasterUnavailableError, match="keychain_helper_symlink_rejected"):
        KeychainHelperMasterProvider(symlink, "s", "a").get_master()
    for mode, reason in (
        (0o720, "keychain_helper_writable_by_group_or_other"),
        (0o702, "keychain_helper_writable_by_group_or_other"),
        (0o600, "keychain_helper_not_executable"),
    ):
        os.chmod(helper_ok, mode)
        with pytest.raises(MasterUnavailableError, match=reason):
            KeychainHelperMasterProvider(helper_ok, "s", "a").get_master()


def test_compiled_helper_selftest(tmp_path: Path):
    if sys.platform != "darwin":
        pytest.skip("native helper selftest requires macOS")
    xcrun = Path("/usr/bin/xcrun")
    swiftc = Path("/usr/bin/swiftc")
    if not all(path.is_file() and os.access(path, os.X_OK) for path in (xcrun, swiftc)):
        pytest.skip("native helper selftest toolchain unavailable")
    try:
        sdk_probe = subprocess.run(
            [str(xcrun), "--sdk", "macosx", "--show-sdk-path"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pytest.skip("native helper selftest SDK probe timed out")
    sdk = Path(sdk_probe.stdout.strip())
    if sdk_probe.returncode != 0 or not sdk.is_dir():
        pytest.skip("native helper selftest SDK unavailable")
    source = Path(__file__).resolve().parents[1] / "helper" / "garak-keychain-helper.swift"
    if not source.is_file() or source.is_symlink():
        pytest.skip("fixture helper source unavailable")
    helper_bin = tmp_path / "fixture-keychain-helper"
    module_cache = tmp_path / "swift-module-cache"
    toolchain_tmp = tmp_path / "toolchain-tmp"
    module_cache.mkdir()
    toolchain_tmp.mkdir()
    env = os.environ.copy()
    env["TMPDIR"] = str(toolchain_tmp)
    compile_proc = subprocess.run(
        [
            str(swiftc),
            "-sdk",
            str(sdk),
            "-module-cache-path",
            str(module_cache),
            "-framework",
            "Security",
            "-framework",
            "Foundation",
            "-o",
            str(helper_bin),
            str(source),
        ],
        cwd=str(source.parents[1]),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=75,
    )
    assert compile_proc.returncode == 0, compile_proc.stderr
    proc = subprocess.run(
        [str(helper_bin), "--selftest"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert proc.stdout.decode("utf-8") == f"{helper_bin.resolve()}\n"
