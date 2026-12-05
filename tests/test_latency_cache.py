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
    adapter._last_sync_completed_at -= 61.0
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["sync", "get"]
    adapter._index_built_at -= 601.0
    adapter._last_sync_completed_at -= 61.0
    assert _get(adapter, "fixture/item") == value
    assert _calls(calls) == ["sync", "list", "get"]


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
