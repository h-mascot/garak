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
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["status", "unlock", "sync", "list", "get"]
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["sync", "list", "get"]


def test_enabled_reuses_recent_sync_and_index(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    value = gen_disposable("value")
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["status", "unlock", "sync", "list", "get"]
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["get"]


def test_enabled_new_item_triggers_sync_and_rebuild(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    first, second = gen_disposable("first"), gen_disposable("second")
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": first}}])
    _get(adapter, "fixture/item")
    _calls(calls)
    _set(items, [
        {"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": first}},
        {"id": "fixture-b", "type": 1, "name": "fixture/new", "login": {"password": second}},
    ])
    assert _get(adapter, "fixture/new") == second
    assert _calls(calls) == ["sync", "list", "get"]


def test_enabled_rename_and_trash_never_return_stale_identity(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    value = gen_disposable("value")
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    _calls(calls)
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/renamed", "login": {"password": value}}])
    with pytest.raises(ItemNotFoundError):
        _get(adapter, "fixture/item")
    assert _calls(calls) == ["get", "sync", "list"]
    assert _get(adapter, "fixture/renamed") == value
    _calls(calls)
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/renamed", "deletedDate": "fixture-deleted", "login": {"password": value}}])
    with pytest.raises(ItemNotFoundError):
        _get(adapter, "fixture/renamed")


def test_enabled_sync_age_expiry_forces_sync(short_home: Path):
    adapter, items, calls = _setup(
        short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0
    )
    value = gen_disposable("value")
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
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
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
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
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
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
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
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
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    adapter._last_sync_completed_at -= 120.0

    def fail(_deadline):
        raise VaultUnavailableError("fixture-sync-failed")

    adapter._sync_locked = fail
    assert adapter._run_health_probe_locked()[0] is False


def test_health_grace_default_off(short_home: Path):
    adapter, items, _calls_path = _setup(short_home)
    value = gen_disposable("value")
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
    _get(adapter, "fixture/item")
    adapter._last_sync_completed_at -= 120.0
    adapter._sync_locked = lambda _deadline: (_ for _ in ()).throw(VaultUnavailableError("bw_timeout"))
    assert adapter._run_health_probe_locked()[0] is False


def test_health_stays_ready_during_and_between_background_syncs_with_enterprise_config(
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
        # as on Enterprise while fetch/background/grace windows are larger.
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
        _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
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
        # with the Enterprise background warmer running, uncontended /health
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
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])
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

    # Contended check_health() at t=200s reports (True, "ready_stale_sync") instead of busy,
    # and caches that result within health_cache_ttl_seconds (5s).
    held2 = threading.Event()
    release2 = threading.Event()

    def hold_lock2() -> None:
        with adapter._op_lock:
            held2.set()
            release2.wait(timeout=5.0)

    t2 = threading.Thread(target=hold_lock2)
    t2.start()
    try:
        assert held2.wait(timeout=2.0)
        assert adapter.check_health() == (True, "ready_stale_sync")
    finally:
        release2.set()
        t2.join(timeout=2.0)

    probe_calls = {"n": 0}
    def counting_timeout(_deadline: float) -> None:
        probe_calls["n"] += 1
        raise VaultUnavailableError("bw_timeout")

    adapter._sync_locked = counting_timeout
    clock.advance(2.0)  # within 5s health_cache_ttl_seconds -> served from cache!
    assert adapter.check_health() == (True, "ready_stale_sync")
    assert probe_calls["n"] == 0

    clock.advance(10.0)  # cache expired, still within 300s grace -> probes and returns ready_stale_sync
    assert adapter.check_health() == (True, "ready_stale_sync")
    assert probe_calls["n"] == 1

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
    _set(items, [{"id": "fixture-a", "type": 1, "name": "fixture/item", "login": {"password": value}}])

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
