"""Opt-in sync reuse and metadata-only name-to-id cache coverage."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from garak.config import GarakConfig, ListenerAddress
from garak.errors import ConfigError, ItemNotFoundError, VaultUnavailableError
from garak.master import FakeMasterProvider
from garak.vault import BitwardenCLIAdapter, FieldSelector
from tests.conftest import gen_disposable


def _fake_bw(root: Path) -> tuple[Path, Path, Path]:
    items = root / "items.json"
    calls = root / "calls.log"
    binary = root / "fake-bw-cache"
    binary.write_text(
        f"""#!/usr/bin/env python3
import json, sys
with open({str(calls)!r}, "a", encoding="utf-8") as stream:
    stream.write(sys.argv[1] + "\\n")
with open({str(items)!r}, encoding="utf-8") as stream:
    values = json.load(stream)
command = sys.argv[1]
if command == "status":
    print(json.dumps({{"serverUrl": "https://127.0.0.1:8443", "userEmail": "fixture@example.invalid", "status": "locked"}}))
elif command == "unlock":
    print("fixture-session")
elif command == "sync":
    print("Syncing complete.")
elif command == "list":
    print(json.dumps([item for item in values if not item.get("deletedDate")]))
elif command == "get":
    matches = [item for item in values if item["id"] == sys.argv[3]]
    if not matches:
        print("fixture item not found", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif command == "lock":
    print("fixture vault locked")
""",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    return binary, items, calls


def _setup(short_home: Path, **overrides):
    binary, items, calls = _fake_bw(short_home.parent)
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        **overrides,
    )
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master=gen_disposable("master")))
    return adapter, items, calls


def _set(items: Path, values: list[dict]) -> None:
    items.write_text(json.dumps(values), encoding="utf-8")


def _calls(calls: Path) -> list[str]:
    values = calls.read_text(encoding="utf-8").split() if calls.exists() else []
    calls.write_text("", encoding="utf-8")
    return values


def _get(adapter: BitwardenCLIAdapter, name: str) -> str:
    return adapter.fetch_field(
        name,
        FieldSelector("password"),
        arrival_monotonic=time.monotonic(),
        timeout_seconds=60.0,
        max_value_bytes=65536,
    )


def test_default_config_keeps_sync_and_list_on_every_fetch(short_home: Path):
    adapter, items, calls = _setup(short_home)
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["status", "unlock", "sync", "list", "get"]
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["sync", "list", "get"]


def test_enabled_reuses_recent_sync_and_index(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["status", "unlock", "sync", "list", "get"]
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["get"]


def test_enabled_new_item_triggers_sync_and_rebuild(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    first, second = gen_disposable("first"), gen_disposable("second")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": first}}])
    _get(adapter, "fixture/item")
    _calls(calls)
    _set(items, [
        {"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": first}},
        {"id": "11111111-1111-4111-8111-00000000000b", "type": 1, "name": "fixture/new", "login": {"password": second}},
    ])
    assert _get(adapter, "fixture/new") == second
    assert _calls(calls) == ["sync", "list", "get"]


def test_enabled_rename_and_trash_never_return_stale_identity(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    _calls(calls)
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/renamed", "login": {"password": value}}])
    with pytest.raises(ItemNotFoundError):
        _get(adapter, "fixture/item")
    assert _calls(calls) == ["get", "sync", "list"]
    assert _get(adapter, "fixture/renamed") == value
    _calls(calls)
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/renamed", "deletedDate": "2026-01-01T00:00:00.000Z", "login": {"password": value}}])
    with pytest.raises(ItemNotFoundError):
        _get(adapter, "fixture/renamed")


def test_enabled_sync_age_expiry_forces_sync(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    _calls(calls)
    # Sync expiry triggers _sync_locked(), which also invalidates any pre-sync _index.
    adapter._last_sync_completed_at -= 61.0
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["sync", "list", "get"]
    # Index TTL expiry within a fresh sync window rebuilds the index without syncing.
    adapter._index_built_at -= 601.0
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["list", "get"]


def test_enabled_failed_sync_still_denies(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    adapter._sync_ok = False
    _calls(calls)
    _get(adapter, "fixture/item")
    assert _calls(calls)[0] == "sync"


def test_config_bounds(tmp_path: Path):
    home = tmp_path / "home"
    with pytest.raises(ConfigError):
        GarakConfig(home_dir=home, fetch_sync_max_age_seconds=301.0).validate()
    with pytest.raises(ConfigError):
        GarakConfig(home_dir=home, item_index_ttl_seconds=-1.0).validate()


def test_background_sync_keeps_sync_fresh_and_stops_on_shutdown(short_home: Path):
    adapter, items, calls = _setup(
        short_home,
        fetch_sync_max_age_seconds=60.0,
        item_index_ttl_seconds=600.0,
        background_sync_interval_seconds=15.0,
    )
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    adapter.start_background_sync()
    assert adapter.background_sync_count == 0
    assert _get(adapter, "fixture/item") == value
    _calls(calls)
    # The worker is daemonized; exercise shutdown without waiting for a real network.
    adapter.lock_on_shutdown()
    assert adapter._bg_stop.is_set()


def test_background_sync_config_bounds(tmp_path: Path):
    home = tmp_path / "home"
    with pytest.raises(ConfigError):
        GarakConfig(home_dir=home, background_sync_interval_seconds=5.0).validate()
    GarakConfig(
        home_dir=home,
        background_sync_interval_seconds=45.0,
        fetch_sync_max_age_seconds=60.0,
    ).validate()


def test_health_slow_sync_reports_stale_ready_within_grace(short_home: Path):
    adapter, items, _calls_path = _setup(
        short_home,
        fetch_sync_max_age_seconds=60.0,
        item_index_ttl_seconds=600.0,
        health_slow_sync_grace_seconds=300.0,
    )
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    adapter._last_sync_completed_at -= 120.0
    original = adapter._sync_locked

    def slow(_deadline):
        raise VaultUnavailableError("bw_timeout")

    adapter._sync_locked = slow
    assert adapter._run_health_probe_locked() == (True, "ready_stale_sync")
    assert 119 <= adapter.last_sync_age_seconds() <= 125
    adapter._last_sync_completed_at -= 400.0
    assert adapter._run_health_probe_locked()[0] is False
    adapter._sync_locked = original


def test_health_real_sync_failure_still_fails(short_home: Path):
    adapter, items, _calls_path = _setup(short_home, health_slow_sync_grace_seconds=300.0)
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    adapter._last_sync_completed_at -= 120.0

    def fail(_deadline):
        raise VaultUnavailableError("fixture-sync-failed")

    adapter._sync_locked = fail
    assert adapter._run_health_probe_locked()[0] is False


def test_health_grace_default_off(short_home: Path):
    adapter, items, _calls_path = _setup(short_home)
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    adapter._last_sync_completed_at -= 120.0
    adapter._sync_locked = lambda _deadline: (_ for _ in ()).throw(VaultUnavailableError("bw_timeout"))
    assert adapter._run_health_probe_locked()[0] is False


def test_health_stays_ready_during_and_between_background_syncs_with_large_window_config(
    short_home: Path,
):
    import threading
    from garak.clock import FakeClock

    clock = FakeClock(monotonic_start=1000.0)
    binary, items, calls = _fake_bw(short_home.parent)
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        # Default sync_health_max_age_seconds (60.0) is intentionally left unset
        # as on a large installation while fetch/background/grace windows are larger.
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        background_sync_interval_seconds=120.0,
        health_slow_sync_grace_seconds=300.0,
    )
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    adapter.start_background_sync()
    try:
        value = gen_disposable("value")
        _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
        assert adapter.fetch_field(
            "fixture/item",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=60.0,
            max_value_bytes=65536,
        ) == value
        _calls(calls)

        # Within sync_health_max_age_seconds (45s < 60s), /health is (True, "ready").
        clock.advance(45.0)
        assert adapter.check_health() == (True, "ready")
        assert _calls(calls) == []

        # At t+90s (past 60s sync_health_max_age_seconds, before 120s bg sync),
        # with the background warmer running, uncontended /health
        # honestly reports (True, "ready_stale_sync") WITHOUT spawning a doomed 10s probe.
        clock.advance(45.0)
        assert adapter.check_health() == (True, "ready_stale_sync")
        assert _calls(calls) == []

        # At t+140s (mid-background-sync holding _op_lock from another thread),
        # /health returns (True, "ready_stale_sync") instead of flipping to (False, "busy").
        clock.advance(50.0)
        held = threading.Event()
        release = threading.Event()

        def hold_bg_lock() -> None:
            with adapter._op_lock:
                held.set()
                release.wait(timeout=5.0)

        holder = threading.Thread(target=hold_bg_lock)
        holder.start()
        try:
            assert held.wait(timeout=2.0)
            assert adapter.check_health() == (True, "ready_stale_sync")
        finally:
            release.set()
            holder.join(timeout=2.0)
    finally:
        adapter.lock_on_shutdown()

    # Even when fetch_sync_max_age_seconds == background_sync_interval_seconds (120s),
    # an in-flight background sync at t=145s (< 120s + 60s sync budget, within 300s grace)
    # stays HTTP 200 ready_stale_sync.
    config_tight = GarakConfig(
        home_dir=short_home / "tight",
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        fetch_sync_max_age_seconds=120.0,
        background_sync_interval_seconds=120.0,
        health_slow_sync_grace_seconds=300.0,
    )
    adapter_tight = BitwardenCLIAdapter(
        config_tight, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    adapter_tight.start_background_sync()
    try:
        assert adapter_tight.fetch_field(
            "fixture/item",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=60.0,
            max_value_bytes=65536,
        ) == value
        clock.advance(145.0)
        held2 = threading.Event()
        release2 = threading.Event()

        def hold_tight_lock() -> None:
            with adapter_tight._op_lock:
                held2.set()
                release2.wait(timeout=5.0)

        holder2 = threading.Thread(target=hold_tight_lock)
        holder2.start()
        try:
            assert held2.wait(timeout=2.0)
            assert adapter_tight.check_health() == (True, "ready_stale_sync")
        finally:
            release2.set()
            holder2.join(timeout=2.0)
    finally:
        adapter_tight.lock_on_shutdown()


def test_background_sync_timeout_preserves_sync_ok_within_grace_and_contended_stale_caches(
    short_home: Path,
):
    import threading
    from garak.clock import FakeClock

    clock = FakeClock(monotonic_start=2000.0)
    binary, items, calls = _fake_bw(short_home.parent)
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        fetch_sync_max_age_seconds=90.0,
        item_index_ttl_seconds=600.0,
        background_sync_interval_seconds=60.0,
        health_slow_sync_grace_seconds=300.0,
    )
    adapter = BitwardenCLIAdapter(
        config, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    assert adapter.fetch_field(
        "fixture/item",
        FieldSelector("password"),
        arrival_monotonic=clock.monotonic(),
        timeout_seconds=60.0,
        max_value_bytes=65536,
    ) == value
    _calls(calls)

    # Lock contention on _background_sync_once returns True so the warmer loop retries shortly.
    held = threading.Event()
    release = threading.Event()

    def hold_lock() -> None:
        with adapter._op_lock:
            held.set()
            release.wait(timeout=5.0)

    orig_lock = adapter._op_lock
    t = threading.Thread(target=hold_lock)
    t.start()
    try:
        assert held.wait(timeout=2.0)
        adapter._op_lock = type(
            "_NonBlockingView",
            (),
            {"acquire": lambda self, timeout=None: orig_lock.acquire(blocking=False)},
        )()
        assert adapter._background_sync_once() is True
    finally:
        adapter._op_lock = orig_lock
        release.set()
        t.join(timeout=2.0)

    # Slow background sync times out (`bw_timeout`): failure is counted, but _sync_ok stays True.
    clock.advance(40.0)
    orig_sync = adapter._sync_locked

    def timed_out_sync(_deadline: float) -> None:
        raise VaultUnavailableError("bw_timeout")

    adapter._sync_locked = timed_out_sync
    assert adapter._background_sync_once() is False
    assert adapter.background_sync_failures == 1
    assert adapter._sync_ok is True

    # Foreground read within fetch_sync_max_age_seconds (40s < 90s) still skips sync!
    adapter._sync_locked = orig_sync
    assert adapter.fetch_field(
        "fixture/item",
        FieldSelector("password"),
        arrival_monotonic=clock.monotonic(),
        timeout_seconds=60.0,
        max_value_bytes=65536,
    ) == value
    assert _calls(calls) == ["get"]

    # Advance past _effective_sync_health_max_age (120s = 60s + 60s) to t=200s (< 300s grace).
    clock.advance(160.0)
    adapter._sync_locked = timed_out_sync

    # Contended check_health() at t=200s during an ACTIVE sync reports (True, "ready_stale_sync")
    # instead of busy, whereas an ordinary non-sync lock holder reports (False, "busy").
    held_nonsync = threading.Event()
    release_nonsync = threading.Event()

    def hold_nonsync_lock() -> None:
        with adapter._op_lock:
            held_nonsync.set()
            release_nonsync.wait(timeout=5.0)

    t_nonsync = threading.Thread(target=hold_nonsync_lock)
    t_nonsync.start()
    try:
        assert held_nonsync.wait(timeout=2.0)
        assert adapter.check_health() == (False, "busy")
    finally:
        release_nonsync.set()
        t_nonsync.join(timeout=2.0)
    adapter._invalidate_health_cache()

    held2 = threading.Event()
    release2 = threading.Event()
    real_run_bw = adapter._run_bw

    def blocking_sync_bw(args, **kw):
        if args and args[0] == "sync":
            held2.set()
            release2.wait(timeout=5.0)
            return 0, b"Syncing complete.\n", b""
        return real_run_bw(args, **kw)

    adapter._sync_locked = orig_sync
    adapter._run_bw = blocking_sync_bw

    def run_active_sync() -> None:
        with adapter._op_lock:
            orig_sync(clock.monotonic() + 60.0)

    t2 = threading.Thread(target=run_active_sync)
    t2.start()
    try:
        assert held2.wait(timeout=2.0)
        assert adapter._sync_in_progress is True
        assert adapter.check_health() == (True, "ready_stale_sync")
        clock.advance(2.0)  # within 5s health_cache_ttl_seconds while active sync still runs!
        assert adapter.check_health() == (True, "ready_stale_sync")
    finally:
        release2.set()
        t2.join(timeout=2.0)
        adapter._run_bw = real_run_bw

    # Once active sync finished (at t=202s) without warmer, advance past sync_health_max_age (120s) again
    # to test probe-timeout grace and grace expiry.
    clock.advance(160.0)
    adapter._last_sync_completed_at = clock.monotonic() - 200.0
    adapter._invalidate_health_cache()

    probe_calls = {"n": 0}
    def counting_timeout(_deadline: float) -> None:
        probe_calls["n"] += 1
        raise VaultUnavailableError("bw_timeout")

    adapter._sync_locked = counting_timeout
    assert adapter.check_health() == (True, "ready_stale_sync")
    assert probe_calls["n"] == 1
    clock.advance(2.0)  # within 5s health_cache_ttl_seconds -> served from probe_timeout cache!
    assert adapter.check_health() == (True, "ready_stale_sync")
    assert probe_calls["n"] == 1

    clock.advance(10.0)  # cache expired, still within 300s grace -> probes and returns ready_stale_sync
    assert adapter.check_health() == (True, "ready_stale_sync")
    assert probe_calls["n"] == 2

    # Past 300s grace -> fails closed with (False, "vault_unavailable")!
    clock.advance(120.0)
    assert adapter.check_health() == (False, "vault_unavailable")


def test_important3_honest_sync_health_max_age_no_warmer_zero_grace_and_terminal_locked(
    short_home: Path,
):
    """IMPORTANT 3:
    - Explicit sync_health_max_age_seconds is honored (not silently widened).
    - Without a running warmer or when health_slow_sync_grace_seconds == 0, /health probes
      and never masks a dead server.
    - Timeout degradation is tracked separately (_sync_timed_out), preventing a recent
      timed-out sync from answering "ready" inside sync_health_max_age_seconds.
    - Terminal VaultLockedError invalidates _sync_ok = False and _session = None.
    """
    import threading
    from garak.clock import FakeClock
    from garak.errors import VaultLockedError

    clock = FakeClock(monotonic_start=5000.0)
    binary, items, calls = _fake_bw(short_home.parent)
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])

    # 1. Explicit sync_health_max_age_seconds=15.0 with no running warmer and grace=300:
    # past 15s, check_health() MUST probe (and if server is dead, fail closed immediately!).
    cfg_no_warmer = GarakConfig(
        home_dir=short_home / "no_warmer",
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        sync_health_max_age_seconds=15.0,
        fetch_sync_max_age_seconds=300.0,
        background_sync_interval_seconds=120.0,  # configured, but start_background_sync() NOT running!
        health_slow_sync_grace_seconds=300.0,
        min_free_disk_bytes=0,
    )
    adapter = BitwardenCLIAdapter(
        cfg_no_warmer, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    assert adapter.fetch_field(
        "fixture/item",
        FieldSelector("password"),
        arrival_monotonic=clock.monotonic(),
        timeout_seconds=60.0,
        max_value_bytes=65536,
    ) == value
    _calls(calls)

    clock.advance(10.0)  # < 15s explicit sync_health_max_age_seconds
    assert adapter.check_health() == (True, "ready")
    assert _calls(calls) == []

    # At t=20s (> 15s, well below 300s fetch/grace), no warmer is running and server dies:
    clock.advance(10.0)
    orig_sync = adapter._sync_locked

    def dead_server(_deadline: float) -> None:
        adapter._sync_ok = False
        raise VaultUnavailableError("sync_failed")

    adapter._sync_locked = dead_server
    assert adapter.check_health() == (False, "vault_unavailable")
    adapter._sync_locked = orig_sync

    # 2. health_slow_sync_grace_seconds == 0 + timeout degradation < sync_health_max_age_seconds:
    cfg_zero_grace = GarakConfig(
        home_dir=short_home / "zero_grace",
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        sync_health_max_age_seconds=60.0,
        fetch_sync_max_age_seconds=90.0,
        background_sync_interval_seconds=45.0,
        health_slow_sync_grace_seconds=0.0,
        min_free_disk_bytes=0,
    )
    adapter_zg = BitwardenCLIAdapter(
        cfg_zero_grace, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    assert adapter_zg.fetch_field(
        "fixture/item",
        FieldSelector("password"),
        arrival_monotonic=clock.monotonic(),
        timeout_seconds=60.0,
        max_value_bytes=65536,
    ) == value

    # At t+25s (< 60s sync_health_max_age_seconds!), warmer times out:
    clock.advance(25.0)
    adapter_zg._sync_locked = lambda _d: (_ for _ in ()).throw(VaultUnavailableError("bw_timeout"))
    adapter_zg._background_sync_once()
    assert adapter_zg._sync_ok is True  # reads within 90s can still use local vault
    assert adapter_zg._sync_timed_out is True  # timeout degradation tracked separately!
    # Because _sync_timed_out is True and grace == 0, /health does NOT answer "ready" — it probes and fails closed!
    assert adapter_zg.check_health() == (False, "vault_unavailable")

    # Contended check_health() past sync_health_max_age_seconds with grace == 0 returns (False, "busy").
    clock.advance(40.0)
    held = threading.Event()
    rel = threading.Event()

    def hold_zg() -> None:
        with adapter_zg._op_lock:
            held.set()
            rel.wait(timeout=5.0)

    th = threading.Thread(target=hold_zg)
    th.start()
    try:
        assert held.wait(timeout=2.0)
        assert adapter_zg.check_health() == (False, "busy")
    finally:
        rel.set()
        th.join(timeout=2.0)

    # 3. Terminal VaultLockedError (after recovery sync succeeded!) invalidates _sync_ok = False and _session = None.
    adapter_term = BitwardenCLIAdapter(
        cfg_no_warmer, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    assert adapter_term.fetch_field(
        "fixture/item",
        FieldSelector("password"),
        arrival_monotonic=clock.monotonic(),
        timeout_seconds=60.0,
        max_value_bytes=65536,
    ) == value
    assert adapter_term._sync_ok is True

    # Force lookup to raise VaultLockedError both before and AFTER recovery sync!
    adapter_term._lookup_field_locked = lambda *_a, **_kw: (_ for _ in ()).throw(
        VaultLockedError("session_invalidated")
    )
    with pytest.raises(VaultLockedError):
        adapter_term.fetch_field(
            "fixture/item",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=60.0,
            max_value_bytes=65536,
        )
    assert adapter_term._sync_ok is False
    assert adapter_term._session is None
    assert adapter_term._last_health_state == "locked"


def test_round2_i3_nonsync_lock_stopped_warmer_and_singleflight_probe_generation(
    short_home: Path,
):
    """Review pass 2 I3:
    1. Non-sync `_op_lock` holder (`list`, `_sync_in_progress == False`) without a running warmer
       at sync age 90s (sync_health_max_age=60, grace=300) returns `(False, "busy")`, NEVER `ready_stale_sync`.
    2. Stopped warmer invalidates cached `ready_stale_sync` immediately on cache revalidation (even within 5s TTL).
    3. Singleflight waiter bound to `_health_probe_gen`: when positive cache is expired and leader probe
       is delayed past waiter's timeout (including delay inside profile guard), waiter returns
       `(False, "vault_unavailable")` (HTTP 503), NEVER the expired cached `(True, "ready")`.
    """
    import threading
    from garak.alerts import AlertManager
    from garak.audit import AuditWriter
    from garak.clock import FakeClock
    from garak.keystore import KeyStore
    from garak.service import GarakService

    clock = FakeClock(monotonic_start=9000.0)
    binary, items, _calls_path = _fake_bw(short_home.parent)
    value = gen_disposable("value")
    _set(items, [{"id": "11111111-1111-4111-8111-00000000000a", "type": 1, "name": "fixture/item", "login": {"password": value}}])

    # 1. Non-sync lock holder (ordinary list holding _op_lock, age 90s, health_age 60s, grace 300s, no warmer):
    cfg = GarakConfig(
        home_dir=short_home / "i3_main",
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        sync_health_max_age_seconds=60.0,
        fetch_sync_max_age_seconds=300.0,
        background_sync_interval_seconds=120.0,
        health_slow_sync_grace_seconds=300.0,
        health_check_timeout_seconds=0.15,
        health_cache_ttl_seconds=5.0,
        min_free_disk_bytes=0,
    )
    adapter = BitwardenCLIAdapter(
        cfg, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    assert adapter.fetch_field(
        "fixture/item",
        FieldSelector("password"),
        arrival_monotonic=clock.monotonic(),
        timeout_seconds=60.0,
        max_value_bytes=65536,
    ) == value

    clock.advance(90.0)  # age 90s: past 60s health max age, inside 300s grace, warmer NOT running!
    list_started = threading.Event()
    list_release = threading.Event()
    real_run_bw = adapter._run_bw

    def slow_list_bw(args, **kw):
        if args[:2] == ["list", "items"]:
            list_started.set()
            list_release.wait(timeout=5.0)
        return real_run_bw(args, **kw)

    adapter._run_bw = slow_list_bw
    list_thread = threading.Thread(
        target=lambda: adapter.list_items(
            arrival_monotonic=clock.monotonic(), timeout_seconds=30.0
        )
    )
    list_thread.start()
    try:
        assert list_started.wait(timeout=2.0)
        assert adapter._sync_in_progress is False
        assert adapter.check_health() == (False, "busy")
    finally:
        list_release.set()
        list_thread.join(timeout=2.0)
        adapter._run_bw = real_run_bw

    # 2. Start warmer -> check_health() caches `(True, "ready_stale_sync")` on basis="warmer";
    #    stop warmer 1s later (within 5s health_cache_ttl_seconds!) -> cache hit MUST revalidate and miss!
    adapter.start_background_sync()
    try:
        assert adapter.check_health() == (True, "ready_stale_sync")
        assert adapter._health_cached_result == (True, "ready_stale_sync")
        clock.advance(1.0)  # only 1s < 5s cache TTL
        adapter._bg_stop.set()  # warmer stopped!
        orig_sync = adapter._sync_locked

        def dead_sync(_deadline: float) -> None:
            adapter._sync_ok = False
            raise VaultUnavailableError("sync_failed")

        adapter._sync_locked = dead_sync
        assert adapter.check_health() == (False, "vault_unavailable")
        adapter._sync_locked = orig_sync
    finally:
        adapter.lock_on_shutdown()

    # 3. Singleflight waiter + `_health_probe_gen` + expired positive cache with delayed leader:
    cfg_sf = GarakConfig(
        home_dir=short_home / "i3_sf",
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        sync_health_max_age_seconds=60.0,
        health_slow_sync_grace_seconds=0.0,
        health_check_timeout_seconds=0.12,
        health_cache_ttl_seconds=5.0,
        min_free_disk_bytes=0,
    )
    adapter_sf = BitwardenCLIAdapter(
        cfg_sf, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    store = KeyStore(cfg_sf.db_path, cfg_sf.verifier_key_path, root=cfg_sf.home_dir)
    audit = AuditWriter(
        cfg_sf.audit_dir, cfg_sf.state_dir, root=cfg_sf.home_dir, max_bytes=cfg_sf.audit_max_bytes, clock=clock
    )
    alerts = AlertManager(cfg_sf.alerts_dir, root=cfg_sf.home_dir, clock=clock)
    service = GarakService(
        cfg_sf, vault=adapter_sf, keystore=store, audit=audit, alerts=alerts, clock=clock
    )
    try:
        assert adapter_sf.fetch_field(
            "fixture/item",
            FieldSelector("password"),
            arrival_monotonic=clock.monotonic(),
            timeout_seconds=60.0,
            max_value_bytes=65536,
        ) == value
        # Populate positive cached `(True, "ready")`.
        assert adapter_sf.check_health() == (True, "ready")
        assert adapter_sf._health_cached_result == (True, "ready")

        # Expire BOTH the 5s health cache AND the 60s sync_health_max_age_seconds.
        clock.advance(70.0)
        gen_before = adapter_sf._health_probe_gen

        leader_entered = threading.Event()
        leader_release = threading.Event()
        real_before_bw = adapter_sf._profile.before_bw

        def delayed_before_bw(command: str) -> None:
            real_before_bw(command)
            if command == "sync":
                leader_entered.set()
                # Delay inside profile guard longer than health_check_timeout_seconds (0.12s),
                # and advance FakeClock past leader's probe_deadline too!
                leader_release.wait(timeout=0.45)
                clock.advance(1.0)

        adapter_sf._profile.before_bw = delayed_before_bw
        leader_out: list[tuple[bool, str]] = []
        leader_thread = threading.Thread(target=lambda: leader_out.append(adapter_sf.check_health()))
        leader_thread.start()
        try:
            assert leader_entered.wait(timeout=2.0)
            assert adapter_sf._health_probe_gen == gen_before + 1
            # Waiter joins in-flight leader, times out after ~0.12s while leader is still blocked,
            # and returns 503 unavailable — NEVER the expired cached `(True, "ready")`!
            t0 = time.monotonic()
            resp = service.handle_health("127.0.0.1")
            elapsed = time.monotonic() - t0
            assert elapsed < 0.38
            assert resp.status == 503
            assert resp.body["state"] == "vault_unavailable"
        finally:
            leader_release.set()
            leader_thread.join(timeout=2.0)
            adapter_sf._profile.before_bw = real_before_bw

        # And because leader's budget started before lock acquisition / profile protection,
        # the delay inside before_bw exhausted probe_deadline and failed closed before spawning sync!
        assert leader_out == [(False, "vault_unavailable")]
    finally:
        service.shutdown()


def test_round10_i2_concurrent_health_callers_agree_when_sync_max_age_is_zero(
    short_home: Path,
):
    """Review pass 10 IMPORTANT 2:
    With `sync_health_max_age_seconds=0.0`, a leader executing a live probe and a
    coalesced waiter joining that same in-flight probe MUST both observe `ready`
    consistently (HTTP 200 / `(True, "ready")`) on a single sync probe, while a
    subsequent caller after completion still triggers a fresh probe.
    """
    import threading
    from garak.alerts import AlertManager
    from garak.audit import AuditWriter
    from garak.clock import FakeClock
    from garak.keystore import KeyStore
    from garak.service import GarakService

    clock = FakeClock(monotonic_start=10_000.0)
    binary, items, calls_path = _fake_bw(short_home.parent)
    value = gen_disposable("value")
    _set(
        items,
        [
            {
                "id": "11111111-1111-4111-8111-000000001020",
                "type": 1,
                "name": "fixture/item",
                "login": {"password": value},
            }
        ],
    )
    cfg = GarakConfig(
        home_dir=short_home / "r10_i2",
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_ca_cert=None,
        vault_account="fixture@example.invalid",
        sync_health_max_age_seconds=0.0,
        health_slow_sync_grace_seconds=0.0,
        health_check_timeout_seconds=5.0,
        health_cache_ttl_seconds=5.0,
        min_free_disk_bytes=0,
    )
    adapter = BitwardenCLIAdapter(
        cfg, FakeMasterProvider(master=gen_disposable("master")), clock=clock
    )
    store = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    audit = AuditWriter(
        cfg.audit_dir,
        cfg.state_dir,
        root=cfg.home_dir,
        max_bytes=cfg.audit_max_bytes,
        clock=clock,
    )
    alerts = AlertManager(cfg.alerts_dir, root=cfg.home_dir, clock=clock)
    service = GarakService(
        cfg, vault=adapter, keystore=store, audit=audit, alerts=alerts, clock=clock
    )
    try:
        sync_entered = threading.Event()
        release_sync = threading.Event()
        real_run_bw = adapter._run_bw
        sync_calls = {"n": 0}

        def coordinated_run_bw(args, **kw):
            if args[:1] == ["sync"]:
                sync_calls["n"] += 1
                if sync_calls["n"] == 1:
                    sync_entered.set()
                    assert release_sync.wait(timeout=3.0)
            return real_run_bw(args, **kw)

        adapter._run_bw = coordinated_run_bw
        leader_res: list[tuple[int, str]] = []
        waiter_res: list[tuple[int, str]] = []

        def run_leader() -> None:
            resp = service.handle_health("127.0.0.1")
            leader_res.append((resp.status, resp.body["state"]))

        def run_waiter() -> None:
            resp = service.handle_health("127.0.0.1")
            waiter_res.append((resp.status, resp.body["state"]))

        t_leader = threading.Thread(target=run_leader)
        t_leader.start()
        assert sync_entered.wait(timeout=2.0)

        t_waiter = threading.Thread(target=run_waiter)
        t_waiter.start()
        # Give waiter time to enter inflight.event.wait() while leader holds the flight.
        time.sleep(0.05)
        release_sync.set()

        t_leader.join(timeout=3.0)
        t_waiter.join(timeout=3.0)
        assert leader_res == [(200, "ready")]
        assert waiter_res == [(200, "ready")]
        assert sync_calls["n"] == 1

        # Subsequent caller after probe completion MUST trigger a fresh probe when max_age == 0.
        resp_after = service.handle_health("127.0.0.1")
        assert resp_after.status == 200
        assert resp_after.body["state"] == "ready"
        assert sync_calls["n"] == 2
        assert _calls(calls_path).count("sync") == 2
    finally:
        service.shutdown()

    # Also verify FakeVaultAdapter matches the same concurrent coalescing contract.
    from garak.vault import FakeVaultAdapter

    fake_master = gen_disposable("fake-master")
    fake = FakeVaultAdapter(
        master_provider=FakeMasterProvider(master=fake_master),
        expected_master=fake_master,
        clock=clock,
        sync_health_max_age_seconds=0.0,
        health_check_timeout_seconds=5.0,
        health_cache_ttl_seconds=5.0,
    )
    fake_entered = threading.Event()
    fake_release = threading.Event()
    orig_fake_sync = fake._sync_locked
    fake_sync_n = {"n": 0}

    def slow_fake_sync(timeout: float) -> None:
        fake_sync_n["n"] += 1
        if fake_sync_n["n"] == 1:
            fake_entered.set()
            assert fake_release.wait(timeout=3.0)
        return orig_fake_sync(timeout)

    fake._sync_locked = slow_fake_sync
    f_leader: list[tuple[bool, str]] = []
    f_waiter: list[tuple[bool, str]] = []
    tl = threading.Thread(target=lambda: f_leader.append(fake.check_health()))
    tl.start()
    assert fake_entered.wait(timeout=2.0)
    tw = threading.Thread(target=lambda: f_waiter.append(fake.check_health()))
    tw.start()
    time.sleep(0.05)
    fake_release.set()
    tl.join(timeout=3.0)
    tw.join(timeout=3.0)
    assert f_leader == [(True, "ready")]
    assert f_waiter == [(True, "ready")]
    assert fake.health_probe_count == 1
    assert fake.check_health() == (True, "ready")
    assert fake.health_probe_count == 2
