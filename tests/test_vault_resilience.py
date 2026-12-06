"""Malformed vault output and health-monitor recovery behavior."""

from __future__ import annotations

import json
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import garak.master as master_module
import garak.vault as vault_module
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import (
    MasterUnavailableError,
    VaultMalformedResponseError,
    VaultUnauthenticatedError,
    VaultUnavailableError,
    VaultWrongServerError,
)
from garak.keystore import KeyStore
from garak.master import FakeMasterProvider, KeychainHelperMasterProvider
from garak.service import GarakService
from garak.vault import BitwardenCLIAdapter


def _config(home: Path) -> GarakConfig:
    config = GarakConfig(
        home_dir=home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
    )
    config.validate()
    return config


@pytest.mark.parametrize(
    "status_output",
    [
        b"not-json\n",
        b"{\xff\"status\":\"locked\"}\n",
        json.dumps({"serverUrl": 123, "status": "locked"}).encode(),
        json.dumps([]).encode(),
    ],
)
def test_malformed_or_wrongly_typed_status_is_fixed_not_ready(
    short_home: Path, monkeypatch: pytest.MonkeyPatch, status_output: bytes
):
    config = _config(short_home)
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master="fixture-master"), clock=FakeClock()
    )

    def fake_run_bw(args: list[str], **_kwargs: Any):
        assert args[0] == "status"
        return 0, status_output, b""

    monkeypatch.setattr(adapter, "_run_bw", fake_run_bw)
    assert adapter.check_health() == (False, "vault_unavailable")
    assert adapter._last_health_state == "vault_unavailable"

    with pytest.raises(VaultMalformedResponseError) as exc_info:
        adapter._check_status_locked(1010.0)
    assert exc_info.value.reason == "bw_output_invalid"
    assert exc_info.value.__cause__ is None


def test_invalid_unlock_encoding_is_fixed_not_ready(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = _config(short_home)
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master="fixture-master"), clock=FakeClock()
    )

    def fake_run_bw(args: list[str], **_kwargs: Any):
        if args[0] == "status":
            return (
                0,
                json.dumps(
                    {
                        "serverUrl": config.vault_url,
                        "status": "locked",
                    }
                ).encode(),
                b"",
            )
        assert args[0] == "unlock"
        return 0, b"\xff\xfe", b""

    monkeypatch.setattr(adapter, "_run_bw", fake_run_bw)
    assert adapter.check_health() == (False, "vault_unavailable")
    assert adapter._last_health_state == "vault_unavailable"


def test_unlock_control_characters_are_rejected_before_child_environment(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = _config(short_home)
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master="fixture-master"), clock=FakeClock()
    )
    calls: list[tuple[str, str | None]] = []

    def fake_run_bw(args: list[str], **kwargs: Any):
        calls.append((args[0], kwargs.get("session")))
        if args[0] == "status":
            return (
                0,
                json.dumps(
                    {
                        "serverUrl": config.vault_url,
                        "status": "locked",
                    }
                ).encode(),
                b"",
            )
        assert args[0] == "unlock"
        return 0, b"session\x00with-control\n", b""

    monkeypatch.setattr(adapter, "_run_bw", fake_run_bw)
    assert adapter.check_health() == (False, "vault_unavailable")
    assert adapter._session is None
    assert calls == [("status", None), ("unlock", None)]


def test_bw_child_stdout_is_capped_while_running(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = replace(_config(short_home), bw_binary=Path(sys.executable))
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master="fixture-master"), clock=FakeClock()
    )
    monkeypatch.setattr(vault_module, "BW_MAX_STDOUT_BYTES", 1024)

    with pytest.raises(VaultUnavailableError, match="bw_output_too_large"):
        adapter._run_bw(
            ["-c", "import sys; sys.stdout.write('x' * 4096); sys.stdout.flush()"],
            timeout=2.0,
        )


def test_bw_child_preserves_large_legitimate_stdout(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = replace(_config(short_home), bw_binary=Path(sys.executable))
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master="fixture-master"), clock=FakeClock()
    )
    monkeypatch.setattr(vault_module, "BW_MAX_STDOUT_BYTES", 16 * 1024)
    expected = "valid" * 1024

    _rc, stdout, _stderr = adapter._run_bw(
        ["-c", f"import sys; sys.stdout.write({expected!r})"], timeout=2.0
    )
    assert stdout.decode("ascii") == expected


def test_keychain_helper_stdout_is_capped_while_running(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    helper = short_home.parent / "synthetic-helper"
    helper.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.stdout.write('x' * 4096)\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )
    helper.chmod(0o700)
    monkeypatch.setattr(master_module, "HELPER_MAX_STDOUT_BYTES", 1024)

    provider = KeychainHelperMasterProvider(
        helper, "synthetic-service", "synthetic-account", timeout=2.0
    )
    with pytest.raises(MasterUnavailableError, match="output_too_large"):
        provider.get_master()


def test_unlock_provider_receives_remaining_request_budget(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = _config(short_home)

    class _Provider:
        timeout: float | None = None

        def get_master(self, *, timeout: float | None = None) -> str:
            self.timeout = timeout
            return "fixture-master"

    provider = _Provider()
    adapter = BitwardenCLIAdapter(config, provider, clock=FakeClock(monotonic_start=1000.0))
    monkeypatch.setattr(
        adapter,
        "_run_bw",
        lambda args, **_kwargs: (0, b"synthetic-session\n", b""),
    )

    adapter._unlock_locked(1001.5)
    assert provider.timeout is not None
    assert 0 < provider.timeout <= 1.5


def test_legacy_provider_is_supported_and_ignored_deadline_is_bounded(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = _config(short_home)

    class _LegacyProvider:
        def __init__(self) -> None:
            self.calls = 0
            self.started = threading.Event()
            self.release = threading.Event()

        def get_master(self) -> str:
            self.calls += 1
            self.started.set()
            # Long enough that returning at the 0.05 s deadline and waiting for
            # the provider stay far apart on a loaded host.
            self.release.wait(timeout=30.0)
            return "fixture-master"

    provider = _LegacyProvider()
    adapter = BitwardenCLIAdapter(
        config, provider, clock=FakeClock(monotonic_start=1000.0)
    )
    monkeypatch.setattr(
        adapter,
        "_run_bw",
        lambda args, **_kwargs: (0, b"synthetic-session\n", b""),
    )

    started = time.monotonic()
    with pytest.raises(MasterUnavailableError, match="master_provider_timeout"):
        adapter._unlock_locked(1000.05)
    elapsed = time.monotonic() - started
    assert provider.started.wait(timeout=5.0)
    # Returns near its deadline (0.05 s), long before the provider's own wait ends.
    assert elapsed < 5.0

    # A timed-out legacy call remains in flight and cannot be duplicated.
    with pytest.raises(MasterUnavailableError, match="master_provider_busy"):
        adapter._unlock_locked(1000.25)
    assert provider.calls == 1
    provider.release.set()


def test_legacy_provider_success_keeps_original_no_timeout_signature(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    config = _config(short_home)

    class _LegacyProvider:
        def get_master(self) -> str:
            return "fixture-master"

    adapter = BitwardenCLIAdapter(
        config,
        _LegacyProvider(),
        clock=FakeClock(monotonic_start=1000.0),
    )
    monkeypatch.setattr(
        adapter,
        "_run_bw",
        lambda args, **_kwargs: (0, b"synthetic-session\n", b""),
    )
    assert adapter._unlock_locked(1001.5) == "synthetic-session"


class _FailOnceVault:
    def __init__(self) -> None:
        self.probe_count = 0
        self.recovered = threading.Event()

    def check_health(self) -> tuple[bool, str]:
        self.probe_count += 1
        if self.probe_count == 1:
            raise RuntimeError("synthetic poll failure")
        self.recovered.set()
        return True, "ready"

    def fetch_field(self, *_args: Any, **_kwargs: Any) -> str:
        raise AssertionError("fetch is not part of this monitor test")

    def lock_on_shutdown(self) -> None:
        return None

    def metrics(self) -> dict[str, Any]:
        return {}


def test_health_monitor_survives_one_failed_iteration_and_recovers(
    short_home: Path,
):
    config = _config(short_home)
    vault = _FailOnceVault()
    keystore = KeyStore(config.db_path, config.verifier_key_path, root=config.home_dir)
    clock = FakeClock()
    audit = AuditWriter(config.audit_dir, config.state_dir, root=config.home_dir, clock=clock)
    alerts = AlertManager(config.alerts_dir, root=config.home_dir, clock=clock)
    service = GarakService(
        config,
        vault=vault,
        keystore=keystore,
        audit=audit,
        alerts=alerts,
        clock=clock,
    )
    service._health_poll_interval = lambda: 0.01  # type: ignore[method-assign]
    try:
        service.start_health_monitor()
        assert vault.recovered.wait(timeout=1.0)
        assert vault.probe_count >= 2
        assert service._health_monitor_thread is not None
        assert service._health_monitor_thread.is_alive()
    finally:
        service.stop_health_monitor(timeout=1.0)
        service.shutdown()


def test_logged_out_profile_reports_unauthenticated_for_the_real_cli_shape(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    """The CLI prints a null serverUrl and no account for a logged-out profile.

    Shape captured from the vendored CLI on a logged-out isolated profile (2026-12-05). Earlier fixtures gave a
    logged-out profile a string serverUrl, so the state fell through to ``vault_unavailable`` and the recovery hint
    for a missing login never reached an operator.
    """
    config = _config(short_home)
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master="fixture-master"), clock=FakeClock()
    )
    logged_out = json.dumps(
        {"serverUrl": None, "lastSync": None, "status": "unauthenticated"}
    ).encode() + b"\n"

    def fake_run_bw(args: list[str], **_kwargs: Any):
        assert args[0] == "status"
        return 0, logged_out, b""

    monkeypatch.setattr(adapter, "_run_bw", fake_run_bw)
    assert adapter.check_health() == (False, "unauthenticated")
    assert adapter._last_health_state == "unauthenticated"
    with pytest.raises(VaultUnauthenticatedError) as exc_info:
        adapter._check_status_locked(1010.0)
    assert exc_info.value.reason == "unauthenticated"


def test_wrong_server_with_a_logged_in_profile_is_still_wrong_server(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    """The logged-out shortcut must not swallow a logged-in profile that points elsewhere."""
    config = _config(short_home)
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master="fixture-master"), clock=FakeClock()
    )
    elsewhere = json.dumps(
        {
            "serverUrl": "https://127.0.0.1:19999",
            "status": "locked",
            "userEmail": "fixture@example.invalid",
        }
    ).encode()

    def fake_run_bw(args: list[str], **_kwargs: Any):
        assert args[0] == "status"
        return 0, elsewhere, b""

    monkeypatch.setattr(adapter, "_run_bw", fake_run_bw)
    with pytest.raises(VaultWrongServerError) as exc_info:
        adapter._check_status_locked(1010.0)
    assert exc_info.value.reason == "wrong_server_url"
    assert adapter._last_health_state == "wrong_server"
