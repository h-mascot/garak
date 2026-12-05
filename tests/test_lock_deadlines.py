"""Request deadlines bound process-local and profile file locks."""

from __future__ import annotations

import fcntl
import json
import os
import time
from dataclasses import replace
from pathlib import Path

import pytest

from garak.config import GarakConfig, ListenerAddress
from garak.errors import VaultUnavailableError
from garak.master import FakeMasterProvider
from garak.vault import BitwardenCLIAdapter, FieldSelector


def _adapter(home: Path) -> BitwardenCLIAdapter:
    config = GarakConfig(
        home_dir=home,
        listeners=(ListenerAddress("127.0.0.1", 18111),),
        allowed_peers=frozenset({"127.0.0.1"}),
    )
    config.validate()
    return BitwardenCLIAdapter(config, FakeMasterProvider(master="fixture-master"))


def _assert_read_timeout(adapter: BitwardenCLIAdapter) -> float:
    started = time.monotonic()
    with pytest.raises(VaultUnavailableError, match="read_timeout"):
        adapter.fetch_field(
            "fixture/item",
            FieldSelector("password"),
            arrival_monotonic=started,
            timeout_seconds=0.08,
            max_value_bytes=65536,
        )
    return time.monotonic() - started


def test_contended_process_lock_returns_before_request_deadline(short_home: Path):
    adapter = _adapter(short_home)
    assert adapter._op_lock.acquire(blocking=False)
    try:
        elapsed = _assert_read_timeout(adapter)
    finally:
        adapter._op_lock.release()
    assert elapsed < 0.25


def test_contended_profile_flock_returns_before_request_deadline(short_home: Path):
    adapter = _adapter(short_home)
    lock_fd = os.open(str(adapter._config.bw_lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        elapsed = _assert_read_timeout(adapter)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
    assert elapsed < 0.25


def test_stale_arrival_deadline_is_not_restarted_at_worker_start(short_home: Path):
    adapter = _adapter(short_home)
    started = time.monotonic()
    with pytest.raises(VaultUnavailableError, match="read_timeout"):
        adapter.fetch_field(
            "sample/credential",
            FieldSelector("password"),
            arrival_monotonic=started - 0.2,
            timeout_seconds=0.05,
            max_value_bytes=65536,
        )


def _service_fetch(harness, token: str):
    return harness.service.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {token}",
        content_type="application/json",
        raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
    )


def test_service_worker_lock_is_bounded_and_cleans_queue_state(harness):
    token = harness.service.admin_create_key(
        agent_id="fixture-worker-lock",
        agent_name="Worker lock",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )["token"]
    harness.service.config = replace(harness.service.config, read_timeout_seconds=0.08)
    assert harness.service._worker_lock.acquire(blocking=False)
    try:
        started = time.monotonic()
        response = _service_fetch(harness, token)
        elapsed = time.monotonic() - started
    finally:
        harness.service._worker_lock.release()

    assert response.status == 503
    assert response.body["error"]["code"] == "unavailable"
    assert elapsed < 0.25
    with harness.service._queue_cond:
        assert harness.service._worker_busy is False
        assert harness.service._queued_reads == 0


def test_service_release_lock_is_bounded_and_worker_lock_is_released(harness):
    token = harness.service.admin_create_key(
        agent_id="fixture-release-lock",
        agent_name="Release lock",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )["token"]
    harness.service.config = replace(harness.service.config, read_timeout_seconds=0.08)
    assert harness.service._release_lock.acquire(blocking=False)
    try:
        started = time.monotonic()
        response = _service_fetch(harness, token)
        elapsed = time.monotonic() - started
    finally:
        harness.service._release_lock.release()

    assert response.status == 503
    assert response.body["error"]["code"] == "unavailable"
    assert elapsed < 0.25
    assert harness.service._worker_lock.acquire(blocking=False)
    harness.service._worker_lock.release()
