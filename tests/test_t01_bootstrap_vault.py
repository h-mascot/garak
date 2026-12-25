"""T01: Bootstrap, master providers, profile isolation, concurrent unlock, and recovery."""

from __future__ import annotations

import ctypes
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import (
    MasterUnavailableError,
    VaultLockedError,
    VaultUnavailableError,
)
from garak.master import (
    FakeMasterProvider,
    KeychainMasterProvider,
    PasswordFileMasterProvider,
)
from garak.vault import BitwardenCLIAdapter, FakeVaultAdapter, FieldSelector
from tests.conftest import gen_disposable


def _write_fake_bw_script(script_path: Path, *, state_dir: Path, log_path: Path) -> None:
    """Create an executable fake CLI to test adapter subprocess behavior."""
    code = f"""#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path

appdata = os.environ.get("BITWARDENCLI_APPDATA_DIR", "")
log_file = Path({str(log_path)!r})
# Record argv and env presence (never secret values!) for assertions.
entry = {{
    "argv": sys.argv[1:],
    "appdata": appdata,
    "node_no_warnings": os.environ.get("NODE_NO_WARNINGS"),
    "has_session": "BW_SESSION" in os.environ,
    "has_master_env": "GARAK_BW_MASTER" in os.environ,
}}
with open(log_file, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(entry) + "\\n")

if not appdata:
    sys.stderr.write("missing BITWARDENCLI_APPDATA_DIR\\n")
    sys.exit(2)

profile_file = Path(appdata) / "fake_state.json"
if not profile_file.exists():
    sys.stderr.write("profile state missing\\n")
    sys.exit(1)

state = json.loads(profile_file.read_text(encoding="utf-8"))
args = sys.argv[1:]
cmd = args[0] if args else ""

if state.get("sleep_seconds"):
    time.sleep(float(state["sleep_seconds"]))

if cmd == "status":
    out = {{
        "serverUrl": state.get("serverUrl"),
        "userEmail": state.get("userEmail"),
        "status": state.get("status", "unauthenticated"),
    }}
    sys.stdout.write(json.dumps(out))
    sys.exit(0)

if cmd == "unlock":
    if "--passwordenv" not in args:
        sys.stderr.write("expected --passwordenv\\n")
        sys.exit(1)
    env_name = args[args.index("--passwordenv") + 1]
    provided = os.environ.get(env_name, "")
    if provided != state.get("expected_master"):
        sys.stderr.write("Invalid master password.\\n")
        sys.exit(1)
    if state.get("unlock_sleep"):
        time.sleep(float(state["unlock_sleep"]))
    sess = state.get("valid_session", "sess-1")
    state["active_session"] = sess
    state["unlock_calls"] = state.get("unlock_calls", 0) + 1
    profile_file.write_text(json.dumps(state), encoding="utf-8")
    sys.stdout.write(sess + "\\n")
    sys.exit(0)

if cmd == "lock":
    state["active_session"] = None
    state["lock_calls"] = state.get("lock_calls", 0) + 1
    profile_file.write_text(json.dumps(state), encoding="utf-8")
    sys.stdout.write("Your vault is locked.\\n")
    sys.exit(0)

if cmd == "logout":
    state["logout_calls"] = state.get("logout_calls", 0) + 1
    profile_file.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)

# Commands requiring valid session:
sess = os.environ.get("BW_SESSION")
if not sess or sess != state.get("active_session") or state.get("invalidate_once"):
    if state.get("invalidate_once"):
        state["invalidate_once"] = False
        state["active_session"] = None
        state["valid_session"] = state.get("valid_session", "sess-1") + "-recovered"
        profile_file.write_text(json.dumps(state), encoding="utf-8")
    sys.stderr.write("Vault is locked.\\n")
    sys.exit(1)

if cmd == "sync":
    if state.get("sync_fail"):
        sys.stderr.write("sync failed upstream\\n")
        sys.exit(1)
    # Plain text sync output (adapter must NEVER JSON-parse this!)
    sys.stdout.write("Syncing complete.\\n")
    sys.exit(0)

if cmd == "list" and len(args) >= 2 and args[1] == "items":
    sys.stdout.write(json.dumps(state.get("items", [])))
    sys.exit(0)

if cmd == "get" and len(args) >= 3 and args[1] == "item":
    tid = args[2]
    for it in state.get("items", []):
        if it.get("id") == tid:
            sys.stdout.write(json.dumps(it))
            sys.exit(0)
    sys.stderr.write("Not found.\\n")
    sys.exit(1)

sys.stderr.write(f"unsupported command: {{args}}\\n")
sys.exit(1)
"""
    script_path.write_text(code, encoding="utf-8")
    os.chmod(script_path, 0o700)


def test_t01_fake_vault_bootstrap_states_and_never_unlocks_unauthenticated():
    clock = FakeClock()
    master = gen_disposable("master")
    mp = FakeMasterProvider(master=master)

    # 1. Unauthenticated must NEVER call master provider or attempt unlock.
    vault = FakeVaultAdapter(
        master_provider=mp,
        expected_master=master,
        authenticated=False,
        clock=clock,
    )
    ok, state = vault.check_health()
    assert not ok
    assert state == "unauthenticated"
    assert mp.call_count == 0
    assert vault.unlock_count == 0

    # 2. Wrong server blocks readiness without unlocking.
    vault_ws = FakeVaultAdapter(
        master_provider=mp,
        expected_master=master,
        actual_server_url="https://127.0.0.1:18445",
        authenticated=True,
        clock=clock,
    )
    ok, state = vault_ws.check_health()
    assert not ok
    assert state == "wrong_server"
    assert mp.call_count == 0

    # 3. Wrong account blocks readiness without unlocking.
    vault_wa = FakeVaultAdapter(
        master_provider=mp,
        expected_master=master,
        actual_account="wrong@example.com",
        authenticated=True,
        clock=clock,
    )
    ok, state = vault_wa.check_health()
    assert not ok
    assert state == "wrong_server"
    assert mp.call_count == 0

    # 4. Missing / inaccessible master yields master_unavailable.
    bad_mp = FakeMasterProvider(fail_reason="keychain_locked")
    vault_nm = FakeVaultAdapter(
        master_provider=bad_mp,
        expected_master=master,
        authenticated=True,
        clock=clock,
    )
    ok, state = vault_nm.check_health()
    assert not ok
    assert state == "master_unavailable"


def test_t01_twenty_concurrent_cold_callers_trigger_exactly_one_unlock():
    clock = FakeClock()
    master = gen_disposable("master")
    secret_val = gen_disposable("secret")
    mp = FakeMasterProvider(master=master)
    vault = FakeVaultAdapter(
        master_provider=mp,
        expected_master=master,
        authenticated=True,
        clock=clock,
    )
    vault.unlock_delay_seconds = 0.05
    vault.add_login_item("u-1", "sample/credential", secret_val)

    barrier = threading.Barrier(20)

    def caller() -> str:
        barrier.wait()
        return vault.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=10.0,
            max_value_bytes=65536,
        )

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda _: caller(), range(20)))

    assert results == [secret_val] * 20
    assert vault.unlock_count == 1
    assert mp.call_count == 1


def test_t01_session_invalidation_recovers_once_and_backs_off_on_failure():
    clock = FakeClock()
    master = gen_disposable("master")
    secret_val = gen_disposable("secret")
    mp = FakeMasterProvider(master=master)
    vault = FakeVaultAdapter(
        master_provider=mp,
        expected_master=master,
        authenticated=True,
        clock=clock,
        recovery_backoff_seconds=30.0,
    )
    vault.add_login_item("u-1", "sample/credential", secret_val)

    # Initial unlock + fetch succeeds.
    assert (
        vault.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=10.0,
            max_value_bytes=65536,
        )
        == secret_val
    )
    assert vault.unlock_count == 1

    # Simulate legacy job invalidating session: single recovery succeeds.
    vault.invalidate_session()
    clock.advance(1.0)
    assert (
        vault.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=10.0,
            max_value_bytes=65536,
        )
        == secret_val
    )
    assert vault.unlock_count == 2
    assert vault.unlock_recovery_count == 1

    # Now fail master during recovery -> must back off for 30s without retrying per request.
    vault.invalidate_session()
    mp.fail_reason = "keychain_denied"
    calls_before = mp.call_count
    clock.advance(1.0)
    with pytest.raises(MasterUnavailableError):
        vault.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=10.0,
            max_value_bytes=65536,
        )
    assert mp.call_count == calls_before + 1

    # Subsequent request within 30s backoff must NOT hammer master provider.
    clock.advance(10.0)
    with pytest.raises(VaultLockedError):
        vault.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=10.0,
            max_value_bytes=65536,
        )
    assert mp.call_count == calls_before + 1

    # After 30s backoff expires and master is restored, recovery works again.
    clock.advance(25.0)
    mp.fail_reason = None
    assert (
        vault.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=10.0,
            max_value_bytes=65536,
        )
        == secret_val
    )


def test_t01_bw_cli_adapter_profile_isolation_argv_safety_and_lock_not_logout(
    short_home: Path,
):
    master = gen_disposable("master")
    secret_val = gen_disposable("secret")
    fake_bw = short_home.parent / "fake-bw"
    bw_log = short_home.parent / "bw-calls.jsonl"
    _write_fake_bw_script(fake_bw, state_dir=short_home.parent, log_path=bw_log)

    cfg = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 0),),
        allowed_peers=frozenset({"127.0.0.1"}),
        vault_url="https://127.0.0.1:18444",
        vault_account="fixture@example.invalid",
        vault_ca_cert=None,
        bw_binary=str(fake_bw),
        keychain_service="fixture-master",
        keychain_account="fixture-account",
        keychain_helper=None,
        allow_ephemeral_ports=True,
    )
    cfg.validate()

    # Create a separate legacy profile directory to verify coexistence!
    legacy_profile = short_home.parent / "legacy-bw-profile"
    legacy_profile.mkdir(mode=0o700)
    legacy_state_file = legacy_profile / "fake_state.json"
    legacy_state = {
        "serverUrl": cfg.vault_url,
        "userEmail": cfg.vault_account,
        "status": "locked",
        "expected_master": master,
        "active_session": "legacy-sess-still-valid",
        "valid_session": "legacy-sess-still-valid",
        "items": [],
    }
    legacy_state_file.write_text(json.dumps(legacy_state), encoding="utf-8")

    mp = FakeMasterProvider(master=master)
    adapter = BitwardenCLIAdapter(cfg, mp)

    garak_state_file = cfg.bw_appdata_dir / "fake_state.json"
    garak_state = {
        "serverUrl": cfg.vault_url,
        "userEmail": cfg.vault_account,
        "status": "locked",
        "expected_master": master,
        "valid_session": gen_disposable("sess"),
        "invalidate_once": True,
        "items": [
            {
                "id": "11111111-1111-4111-8111-000000000001",
                "type": 1,
                "name": "sample/credential",
                "login": {"password": secret_val},
            }
        ],
    }
    garak_state_file.write_text(json.dumps(garak_state), encoding="utf-8")

    # Fetch triggers unlock, sync (invalidated once -> recovers once -> syncs -> fetches).
    val = adapter.fetch_field(
        "sample/credential",
        FieldSelector("password"),
        arrival_monotonic=time.monotonic(),
        timeout_seconds=10.0,
        max_value_bytes=65536,
    )
    assert val == secret_val
    assert adapter.metrics()["unlock_recovery_count"] == 1

    # Shutdown locks Garak's private profile, NEVER logs out, and leaves legacy profile intact!
    adapter.lock_on_shutdown()

    final_garak_state = json.loads(garak_state_file.read_text(encoding="utf-8"))
    final_legacy_state = json.loads(legacy_state_file.read_text(encoding="utf-8"))
    assert final_garak_state["active_session"] is None
    assert final_garak_state["lock_calls"] == 1
    assert final_garak_state.get("logout_calls", 0) == 0
    assert final_legacy_state["active_session"] == "legacy-sess-still-valid"

    # Verify argv and environment invariants across every single bw call.
    calls = [json.loads(line) for line in bw_log.read_text(encoding="utf-8").splitlines()]
    assert len(calls) >= 5
    for call in calls:
        assert call["appdata"] == str(cfg.bw_appdata_dir)
        assert call["node_no_warnings"] == "1"
        assert master not in " ".join(call["argv"])
        assert secret_val not in " ".join(call["argv"])
        assert "logout" not in call["argv"]


def test_t01_bw_cli_adapter_kills_timed_out_child(short_home: Path):
    master = gen_disposable("master")
    fake_bw = short_home.parent / "fake-bw-slow"
    bw_log = short_home.parent / "bw-slow.jsonl"
    _write_fake_bw_script(fake_bw, state_dir=short_home.parent, log_path=bw_log)

    cfg = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 0),),
        allowed_peers=frozenset({"127.0.0.1"}),
        vault_url="https://127.0.0.1:18444",
        vault_account="fixture@example.invalid",
        vault_ca_cert=None,
        bw_binary=str(fake_bw),
        keychain_service="fixture-master",
        keychain_account="fixture-account",
        keychain_helper=None,
        read_timeout_seconds=0.3,
        allow_ephemeral_ports=True,
    )
    adapter = BitwardenCLIAdapter(cfg, FakeMasterProvider(master=master))
    (cfg.bw_appdata_dir / "fake_state.json").write_text(
        json.dumps(
            {
                "serverUrl": cfg.vault_url,
                "userEmail": cfg.vault_account,
                "status": "locked",
                "expected_master": master,
                "sleep_seconds": 5.0,
            }
        ),
        encoding="utf-8",
    )

    t0 = time.monotonic()
    with pytest.raises(VaultUnavailableError):
        adapter.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=t0,
            timeout_seconds=0.25,
            max_value_bytes=65536,
        )
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0


def test_t01_keychain_provider_mocked_ctypes_and_password_file_permissions(short_home: Path):
    # 1. Mocked Keychain Security.framework (never touches real macOS Keychain!)
    secret_master = gen_disposable("kc-master")
    buf = ctypes.create_string_buffer(secret_master.encode("utf-8"))
    freed: list[int] = []
    interaction_flag: list[bool] = []

    class FakeSecurityLib:
        def SecKeychainSetUserInteractionAllowed(self, allowed: bool) -> int:
            interaction_flag.append(allowed)
            return 0

        def SecKeychainFindGenericPassword(
            self, _kc, _slen, _s, _alen, _a, pw_len_ptr, pw_data_ptr, _item
        ) -> int:
            pw_len_ptr._obj.value = len(secret_master.encode("utf-8"))
            pw_data_ptr._obj.value = ctypes.addressof(buf)
            return 0

        def SecKeychainItemFreeContent(self, _attr, data_ptr) -> int:
            freed.append(int(data_ptr.value))
            return 0

    kc = KeychainMasterProvider(
        "fixture-master", "fixture-account", security_lib=FakeSecurityLib()
    )
    assert kc.get_master() == secret_master
    assert interaction_flag == [False]
    assert len(freed) == 1

    # Error status -> MasterUnavailableError
    class FailingSecurityLib(FakeSecurityLib):
        def SecKeychainFindGenericPassword(self, *args) -> int:
            return -25300  # errSecItemNotFound

    kc_fail = KeychainMasterProvider(
        "fixture-master", "fixture-account", security_lib=FailingSecurityLib()
    )
    with pytest.raises(MasterUnavailableError):
        kc_fail.get_master()

    # 2. Opt-in 0600 password file provider rejects permissive perms and symlinks.
    short_home.mkdir(mode=0o700, parents=True)
    pw_file = short_home / "master"
    pw_file.write_text(secret_master + "\n", encoding="utf-8")
    os.chmod(pw_file, 0o600)
    assert PasswordFileMasterProvider(pw_file, root=short_home).get_master() == secret_master

    os.chmod(pw_file, 0o644)
    with pytest.raises(MasterUnavailableError):
        PasswordFileMasterProvider(pw_file, root=short_home).get_master()

    link_path = short_home / "master-link"
    link_path.symlink_to(pw_file)
    with pytest.raises(MasterUnavailableError):
        PasswordFileMasterProvider(link_path, root=short_home).get_master()
