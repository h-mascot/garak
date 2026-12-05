"""Bounded local admin socket requests, replies, and concurrency."""

from __future__ import annotations

import json
import hashlib
import os
import socket
import threading
import time
from pathlib import Path

import pytest

import garak.admin_client as admin_client
import garak.admin_socket as admin_socket
import garak.cli as cli_module
from garak.admin_client import AdminClient, AdminClientError
from garak.admin_socket import AdminSocketServer
from garak.service import AdminPeerError
from tests.conftest import TestHarness


class _CaptureConn:
    def __init__(self):
        self.payload: bytes | None = None

    def sendall(self, payload: bytes) -> None:
        self.payload = payload


def test_admin_socket_caps_oversized_replies():
    server = AdminSocketServer(Path("admin.sock"), service=None)
    conn = _CaptureConn()
    server._send_json(conn, {"ok": True, "data": {"blob": "x" * admin_socket.MAX_ADMIN_REPLY_BYTES}})

    assert conn.payload is not None
    assert len(conn.payload) <= admin_socket.MAX_ADMIN_REPLY_BYTES
    assert json.loads(conn.payload) == {"ok": False, "error": "response_too_large"}


def test_admin_client_rejects_oversized_replies(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    class FakeSocket:
        def __init__(self):
            self.response = b'{"ok":true,"data":{"blob":"' + b"x" * admin_client.MAX_ADMIN_REPLY_BYTES + b'"}}\n'
            self.offset = 0

        def settimeout(self, _value: float) -> None:
            return None

        def connect(self, _path: str) -> None:
            return None

        def sendall(self, _payload: bytes) -> None:
            return None

        def recv(self, size: int) -> bytes:
            chunk = self.response[self.offset : self.offset + size]
            self.offset += len(chunk)
            return chunk

        def close(self) -> None:
            return None

    fake = FakeSocket()
    monkeypatch.setattr(admin_client, "validate_private_file", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(admin_client.socket, "socket", lambda *_args, **_kwargs: fake)

    with pytest.raises(AdminClientError, match="admin_response_too_large"):
        AdminClient(tmp_path / "admin.sock").request({"action": "status"})


def test_admin_socket_deadline_covers_dispatch(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(admin_socket, "ADMIN_REQUEST_DEADLINE_SECONDS", 0.05)
    server = AdminSocketServer(
        Path("admin.sock"),
        service=None,
        allowed_uid=0,
        peer_uid_fn=lambda _conn: 0,
    )

    def slow_dispatch(_req: dict, *, peer_uid: int) -> dict:
        del peer_uid
        time.sleep(0.2)
        return {"ok": True, "data": {}}

    server._dispatch = slow_dispatch
    client, peer = socket.socketpair()
    started = time.monotonic()
    thread = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
    thread.start()
    try:
        client.sendall(b'{"action":"status"}\n')
        response = json.loads(client.recv(4096).decode("utf-8"))
    finally:
        client.close()
        thread.join(timeout=1.0)

    assert response == {"ok": False, "error": "request_timeout"}
    # The patched 50 ms budget returns the fixed timeout before accepting the
    # synthetic dispatch result; interpreter scheduling can be coarser than
    # that budget in the hermetic runner.
    assert time.monotonic() - started < 0.5


def test_admin_socket_returns_fixed_error_when_dispatch_raises():
    server = AdminSocketServer(
        Path("admin.sock"),
        service=None,
        allowed_uid=0,
        peer_uid_fn=lambda _conn: 0,
    )

    def raising_dispatch(_req: dict, *, peer_uid: int) -> dict:
        del peer_uid
        raise RuntimeError("synthetic dispatch failure")

    server._dispatch = raising_dispatch
    client, peer = socket.socketpair()
    thread = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
    thread.start()
    try:
        client.sendall(b'{"action":"status"}\n')
        response = json.loads(client.recv(4096).decode("utf-8"))
    finally:
        client.close()
        thread.join(timeout=1.0)

    assert response == {"ok": False, "error": "internal_error"}


def test_admin_socket_connection_slots_are_bounded():
    server = AdminSocketServer(Path("admin.sock"), service=None)
    acquired = [
        server._connection_slots.acquire(blocking=False)
        for _index in range(admin_socket.MAX_ADMIN_CONNECTIONS)
    ]
    try:
        assert all(acquired)
        assert not server._connection_slots.acquire(blocking=False)
    finally:
        for slot in acquired:
            if slot:
                server._connection_slots.release()


def test_admin_socket_peer_close_during_delayed_dispatch_is_bounded():
    server = AdminSocketServer(
        Path("admin.sock"),
        service=None,
        allowed_uid=0,
        peer_uid_fn=lambda _conn: 0,
    )

    def delayed_dispatch(_req: dict, *, peer_uid: int, request_context=None) -> dict:
        del peer_uid, request_context
        time.sleep(0.15)
        return {"ok": True, "data": {}}

    server._dispatch = delayed_dispatch
    client, peer = socket.socketpair()
    thread = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
    thread.start()
    client.sendall(b'{"action":"status"}\n')
    client.close()
    thread.join(timeout=1.0)
    assert not thread.is_alive()


def test_admin_key_create_deadline_cancels_before_commit_and_returns_fixed_timeout(
    harness: TestHarness, monkeypatch: pytest.MonkeyPatch
):
    controlled_now = [100.0]

    def controlled_monotonic() -> float:
        return controlled_now[0]

    monkeypatch.setattr(admin_socket.time, "monotonic", controlled_monotonic)
    monkeypatch.setattr(admin_socket, "ADMIN_REQUEST_DEADLINE_SECONDS", 1.0)
    entered = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    original_create = harness.keystore.create_key

    def delayed_create(**kwargs):
        entered.set()
        try:
            assert release.wait(timeout=2.0)
            return original_create(**kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(harness.keystore, "create_key", delayed_create)
    server = AdminSocketServer(
        Path("admin.sock"),
        harness.service,
        allowed_uid=os.geteuid(),
        peer_uid_fn=lambda _conn: os.geteuid(),
    )
    client, peer = socket.socketpair()
    thread = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
    thread.start()
    client.sendall(
        b'{"action":"key.create","agent_id":"fixture-delayed",'
        b'"agent_name":"Fixture Delayed","scopes":["*"]}\n'
    )
    assert entered.wait(timeout=1.0)
    # Advance the clock only after the worker enters the fallible create path;
    # this preserves the timeout contract without a scheduler-dependent sleep.
    controlled_now[0] += 2.0
    response = json.loads(client.recv(4096).decode("utf-8"))
    assert response == {"ok": False, "error": "request_timeout"}
    thread.join(timeout=1.0)
    assert not thread.is_alive()
    release.set()
    assert finished.wait(timeout=2.0)
    thread.join(timeout=1.0)
    client.close()
    assert harness.keystore.list_keys() == []


def test_admin_key_create_reply_write_failure_revokes_and_audits(
    harness: TestHarness,
):
    class FailingReplySocket:
        def __init__(self, inner: socket.socket) -> None:
            self.inner = inner

        def fileno(self) -> int:
            return self.inner.fileno()

        def settimeout(self, value: float) -> None:
            self.inner.settimeout(value)

        def recv(self, size: int) -> bytes:
            return self.inner.recv(size)

        def sendall(self, _payload: bytes) -> None:
            raise BrokenPipeError("synthetic reply write failure")

        def close(self) -> None:
            self.inner.close()

    server = AdminSocketServer(
        Path("admin.sock"),
        harness.service,
        allowed_uid=os.geteuid(),
        peer_uid_fn=lambda _conn: os.geteuid(),
    )
    client, raw_peer = socket.socketpair()
    peer = FailingReplySocket(raw_peer)
    thread = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
    thread.start()
    client.sendall(
        b'{"action":"key.create","agent_id":"fixture-write-fail",'
        b'"agent_name":"Fixture Write Fail","scopes":["*"]}\n'
    )
    thread.join(timeout=1.0)
    client.close()
    assert not thread.is_alive()
    records = harness.keystore.list_keys()
    assert len(records) == 1
    assert records[0].is_revoked
    audit_rows = []
    for path in sorted(harness.config.audit_dir.glob("audit-*.jsonl")):
        audit_rows.extend(json.loads(line) for line in path.read_text().splitlines())
    assert any(row.get("reason") == "key_undelivered_revoked" for row in audit_rows)


def test_admin_create_failed_handoff_revokes_and_replays_fixed_audit(
    harness: TestHarness,
):
    class CancelAfterCommit:
        def __init__(self) -> None:
            self.calls = 0

        def before_commit(self) -> None:
            self.calls += 1
            if self.calls >= 3:
                raise AdminPeerError()

    def fail_undelivered(record: dict) -> None:
        if record.get("operation") == "admin_key_undelivered_revoked":
            raise OSError("synthetic audit outage")

    harness.audit.fault_hook = fail_undelivered
    context = CancelAfterCommit()
    with pytest.raises(AdminPeerError):
        harness.service.admin_create_key(
            agent_id="fixture-undelivered",
            agent_name="Fixture Undelivered",
            scopes=["*"],
            peer_uid=os.geteuid(),
            request_context=context,
        )

    records = harness.keystore.list_keys()
    assert len(records) == 1
    assert records[0].is_revoked
    assert len(harness.keystore.list_pending_admin_events()) == 1

    harness.audit.fault_hook = None
    assert harness.service.flush_pending_admin_events() == 1
    assert harness.keystore.list_pending_admin_events() == []
    audit_rows = []
    for path in sorted(harness.config.audit_dir.glob("audit-*.jsonl")):
        audit_rows.extend(json.loads(line) for line in path.read_text().splitlines())
    assert any(row.get("reason") == "key_undelivered_revoked" for row in audit_rows)


def test_admin_key_list_pagination_fit_is_exact_and_signals_next_offset():
    row = {
        "key_id": "gk_oversized",
        "agent_id": "fixture-agent",
        "agent_name": "x" * (admin_socket.MAX_ADMIN_REPLY_BYTES * 2),
        "scopes": ["fixture/scope"],
        "created_at": "2026-12-04T00:00:00Z",
        "revoked_at": None,
    }
    response = AdminSocketServer._fit_key_list_reply(
        {
            "ok": True,
            "data": {"request_id": "req_fixture", "keys": [row], "offset": 7},
        }
    )
    encoded = (
        json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    assert len(encoded) <= admin_socket.MAX_ADMIN_REPLY_BYTES
    assert response["data"]["truncated"] is True
    assert response["data"]["next_offset"] == 8


def test_admin_key_list_fit_counts_array_brackets_and_cursor_bytes():
    def row(agent_name: str, index: int) -> dict:
        return {
            "key_id": f"gk_{index:016x}",
            "agent_id": "fixture-agent",
            "agent_name": agent_name,
            "scopes": ["fixture/scope"],
            "created_at": "2026-12-04T00:00:00Z",
            "revoked_at": None,
        }

    def encoded(rows: list[dict]) -> int:
        return len(
            (
                json.dumps(
                    {
                        "ok": True,
                        "data": {
                            "request_id": "req_fixture",
                            "keys": rows,
                            "limit": 100,
                            "offset": 7,
                            "truncated": True,
                            "next_offset": 9,
                        },
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
        )

    first = row("fixture-agent", 0)
    low, high = 0, admin_socket.MAX_ADMIN_REPLY_BYTES
    while low < high:
        middle = (low + high) // 2
        if encoded([first, row("x" * middle, 1)]) > admin_socket.MAX_ADMIN_REPLY_BYTES:
            high = middle
        else:
            low = middle + 1
    second = row("x" * low, 1)
    assert encoded([first, second]) > admin_socket.MAX_ADMIN_REPLY_BYTES
    assert encoded([first, second]) - 2 <= admin_socket.MAX_ADMIN_REPLY_BYTES

    response = AdminSocketServer._fit_key_list_reply(
        {
            "ok": True,
            "data": {
                "request_id": "req_fixture",
                "keys": [first, second],
                "limit": 100,
                "offset": 7,
                "truncated": True,
                "next_offset": 9,
            },
        }
    )
    wire = (
        json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    wire_size = len(wire)
    assert wire_size <= admin_socket.MAX_ADMIN_REPLY_BYTES
    assert response["data"]["keys"] == [first]
    assert response["data"]["next_offset"] == 8


def test_admin_key_list_fit_rejects_lone_oversized_paged_row():
    row = {
        "key_id": "gk_0000000000000000",
        "agent_id": "fixture-agent",
        "agent_name": "x" * (admin_socket.MAX_ADMIN_REPLY_BYTES * 2),
        "scopes": ["fixture/scope"],
        "created_at": "2026-12-04T00:00:00Z",
        "revoked_at": None,
    }
    assert AdminSocketServer._fit_key_list_reply(
        {
            "ok": True,
            "data": {
                "request_id": "req_fixture",
                "keys": [row],
                "limit": 1,
                "offset": 0,
                "truncated": False,
            },
        }
    ) == {"ok": False, "error": "response_too_large"}


def test_admin_key_list_fit_keeps_three_rows_when_final_cursor_page_fits():
    def row(agent_name: str, index: int) -> dict:
        return {
            "key_id": f"gk_{index:016x}",
            "agent_id": "fixture-agent",
            "agent_name": agent_name,
            "scopes": ["fixture/scope"],
            "created_at": "2026-12-04T00:00:00Z",
            "revoked_at": None,
        }

    first = row("fixture-agent-a", 0)
    second = row("fixture-agent-b", 1)

    def encoded(rows: list[dict]) -> int:
        return len(
            (
                json.dumps(
                    {
                        "ok": True,
                        "data": {
                            "request_id": "req_fixture",
                            "keys": rows,
                            "limit": 100,
                            "offset": 7,
                            "truncated": True,
                            "next_offset": 10,
                        },
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
        )

    low, high = 0, admin_socket.MAX_ADMIN_REPLY_BYTES
    while low < high:
        middle = (low + high) // 2
        if encoded([first, second, row("x" * middle, 2)]) > admin_socket.MAX_ADMIN_REPLY_BYTES:
            high = middle
        else:
            low = middle + 1
    third = row("x" * (low - 1), 2)
    rows = [first, second, third]
    wire_size = encoded(rows)
    assert wire_size <= admin_socket.MAX_ADMIN_REPLY_BYTES

    response = AdminSocketServer._fit_key_list_reply(
        {
            "ok": True,
            "data": {
                "request_id": "req_fixture",
                "keys": rows,
                "limit": 100,
                "offset": 7,
                "truncated": True,
                "next_offset": 10,
            },
        }
    )
    assert response["data"]["keys"] == rows
    assert response["data"]["next_offset"] == 10


def test_admin_key_list_fit_keeps_exact_cursorless_final_page():
    def row(agent_name: str) -> dict:
        return {
            "key_id": "gk_0000000000000000",
            "agent_id": "fixture-agent",
            "agent_name": agent_name,
            "scopes": ["fixture/scope"],
            "created_at": "2026-12-04T00:00:00Z",
            "revoked_at": None,
        }

    def encoded(key: dict) -> int:
        return len(
            (
                json.dumps(
                    {
                        "ok": True,
                        "data": {
                            "request_id": "req_fixture",
                            "keys": [key],
                            "limit": 1,
                            "offset": 0,
                            "truncated": False,
                        },
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
        )

    low, high = 0, admin_socket.MAX_ADMIN_REPLY_BYTES
    while low < high:
        middle = (low + high) // 2
        if encoded(row("x" * middle)) > admin_socket.MAX_ADMIN_REPLY_BYTES:
            high = middle
        else:
            low = middle + 1
    final_row = row("x" * (low - 1))
    original = {
        "ok": True,
        "data": {
            "request_id": "req_fixture",
            "keys": [final_row],
            "limit": 1,
            "offset": 0,
            "truncated": False,
        },
    }
    wire_size = encoded(final_row)
    assert wire_size <= admin_socket.MAX_ADMIN_REPLY_BYTES
    assert AdminSocketServer._fit_key_list_reply(original) == original


def test_admin_key_list_fit_preserves_existing_empty_paged_continuation():
    row = {
        "key_id": "gk_0000000000000000",
        "agent_id": "fixture-agent",
        "agent_name": "x" * (admin_socket.MAX_ADMIN_REPLY_BYTES * 2),
        "scopes": ["fixture/scope"],
        "created_at": "2026-12-04T00:00:00Z",
        "revoked_at": None,
    }
    response = AdminSocketServer._fit_key_list_reply(
        {
            "ok": True,
            "data": {
                "request_id": "req_fixture",
                "keys": [row],
                "limit": 100,
                "offset": 7,
                "truncated": True,
                "next_offset": 8,
            },
        }
    )
    assert response == {
        "ok": True,
        "data": {
            "request_id": "req_fixture",
            "keys": [],
            "limit": 100,
            "offset": 7,
            "truncated": True,
            "next_offset": 8,
        },
    }


def test_admin_status_prefers_cached_health_snapshot(harness: TestHarness):
    harness.service.poll_health_once()

    def blocking_health() -> tuple[bool, str]:
        raise AssertionError("admin status used blocking health probe")

    harness.vault.check_health = blocking_health  # type: ignore[method-assign]
    status = harness.service.admin_status(peer_uid=os.geteuid())
    assert status["ready"] is True


def test_admin_status_reports_pending_health_without_starting_probe(
    harness: TestHarness,
):
    def blocking_health() -> tuple[bool, str]:
        raise AssertionError("admin status started a health probe")

    harness.vault.check_health = blocking_health  # type: ignore[method-assign]
    status = harness.service.admin_status(peer_uid=os.geteuid())
    assert status["ready"] is False
    assert status["state"] == "starting"


def test_admin_status_does_not_mask_broker_fault_with_stale_vault_ready(
    harness: TestHarness, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(
        harness.service,
        "get_health_snapshot",
        lambda: (503, "audit_unavailable"),
    )
    monkeypatch.setattr(
        harness.vault,
        "get_health_snapshot",
        lambda: (True, "ready"),
        raising=False,
    )
    status = harness.service.admin_status(peer_uid=os.geteuid())
    assert status["ready"] is False
    assert status["state"] == "audit_unavailable"


def test_admin_socket_rejects_blank_display_name_after_strip():
    server = AdminSocketServer(Path("admin.sock"), service=None)
    result = server._dispatch(
        {
            "action": "key.create",
            "agent_id": "fixture-agent",
            "agent_name": " \t",
            "scopes": ["*"],
        },
        peer_uid=0,
    )
    assert result == {"ok": False, "error": "invalid_agent_name"}


def test_admin_key_handoff_gates_rotation_and_replays_terminal_request(harness: TestHarness):
    uid = os.geteuid()
    first = harness.service.admin_create_key(
        agent_id="fixture-handoff-agent",
        agent_name="Fixture Handoff Agent",
        scopes=["*"],
        peer_uid=uid,
        operation_id="caller supplied request / never echoed",
        handoff_required=True,
    )
    assert first["handoff_pending"] is True
    assert first["handoff_id"].startswith("create:op_")
    assert "caller supplied" not in first["handoff_id"]
    pending_replay = harness.service.admin_create_key(
        agent_id="fixture-handoff-agent",
        agent_name="Fixture Handoff Agent",
        scopes=["*"],
        peer_uid=uid,
        operation_id="caller supplied request / never echoed",
        handoff_required=True,
    )
    assert pending_replay["idempotent_replay"] is True
    assert pending_replay["key"]["key_id"] == first["key"]["key_id"]
    assert pending_replay["token"] is None

    replacement = harness.service.admin_create_key(
        agent_id="fixture-handoff-agent",
        agent_name="Fixture Handoff Agent",
        scopes=["*"],
        peer_uid=uid,
        operation_id="fixture replacement",
        handoff_required=True,
    )
    with pytest.raises(ValueError, match="replacement_key_handoff_pending"):
        harness.service.admin_revoke_key(
            key_id=first["key"]["key_id"],
            replacement_key_id=replacement["key"]["key_id"],
            peer_uid=uid,
        )

    ack = harness.service.admin_ack_key_handoff(
        key_id=replacement["key"]["key_id"],
        handoff_id=replacement["handoff_id"],
        peer_uid=uid,
    )
    assert ack["already_acknowledged"] is False
    retry_ack = harness.service.admin_ack_key_handoff(
        key_id=replacement["key"]["key_id"],
        handoff_id=replacement["handoff_id"],
        peer_uid=uid,
    )
    assert retry_ack["already_acknowledged"] is True
    with pytest.raises(ValueError, match="handoff_id_mismatch"):
        harness.service.admin_ack_key_handoff(
            key_id=replacement["key"]["key_id"],
            handoff_id="create:op_" + "0" * 32,
            peer_uid=uid,
        )
    acknowledged_replay = harness.service.admin_create_key(
        agent_id="fixture-handoff-agent",
        agent_name="Fixture Handoff Agent",
        scopes=["*"],
        peer_uid=uid,
        operation_id="fixture replacement",
        handoff_required=True,
    )
    assert acknowledged_replay["idempotent_replay"] is True
    assert acknowledged_replay["key"]["key_id"] == replacement["key"]["key_id"]
    assert acknowledged_replay["handoff_pending"] is False
    assert acknowledged_replay["token"] is None

    rotated = harness.service.admin_revoke_key(
        key_id=first["key"]["key_id"],
        replacement_key_id=replacement["key"]["key_id"],
        peer_uid=uid,
    )
    assert rotated["replacement_key_id"] == replacement["key"]["key_id"]

    replay = harness.service.admin_create_key(
        agent_id="fixture-handoff-agent",
        agent_name="Fixture Handoff Agent",
        scopes=["*"],
        peer_uid=uid,
        operation_id="caller supplied request / never echoed",
        handoff_required=True,
    )
    assert replay["idempotent_replay"] is True
    assert replay["key"]["key_id"] == first["key"]["key_id"]
    assert replay["token"] is None


def test_key_create_commits_request_mapping_and_handoff_marker_together(
    harness: TestHarness,
):
    op_id = "create:op_fixture_atomic"
    record, _token = harness.keystore.create_key(
        agent_id="fixture-atomic-agent",
        agent_name="Fixture Atomic Agent",
        scopes=["*"],
        created_at_iso="2026-02-14T09:30:00Z",
        operation_id=op_id,
        pending_event={
            "op_id": op_id,
            "event_type": "key_create",
            "payload": {
                "key_id": None,
                "agent_id": "fixture-atomic-agent",
                "handoff_pending": True,
            },
            "created_at": "2026-02-14T09:30:00Z",
        },
    )
    assert harness.keystore.get_key(record.key_id) is not None
    mapping = harness.keystore.get_key_operation(op_id)
    pending = harness.keystore.get_pending_key_handoff(record.key_id)
    assert mapping is not None and mapping["key_id"] == record.key_id
    assert pending is not None and pending["op_id"] == op_id


def test_admin_socket_rejects_rotation_extra_field_before_mutation():
    server = AdminSocketServer(Path("admin.sock"), service=None)
    result = server._dispatch(
        {
            "action": "key.revoke",
            "key_id": "gk_0000000000000000",
            "replacement_key_id": "gk_1111111111111111",
        },
        peer_uid=0,
    )
    assert result == {"ok": False, "error": "rotation_action_required"}


def test_admin_socket_bare_list_keeps_legacy_shape_and_rejects_zero_page():
    calls: list[dict] = []

    class Service:
        def admin_list_keys(self, **kwargs):
            calls.append(kwargs)
            return {"request_id": "req_fixture", "keys": []}

    server = AdminSocketServer(Path("admin.sock"), service=Service())
    assert server._dispatch({"action": "key.list"}, peer_uid=0)["ok"] is True
    assert calls == [{"peer_uid": 0, "limit": None}]
    assert server._dispatch({"action": "key.list", "limit": 0}, peer_uid=0) == {
        "ok": False,
        "error": "invalid_limit",
    }


def test_admin_bare_key_list_reads_bounded_chunks_before_wire_error(
    harness: TestHarness, monkeypatch: pytest.MonkeyPatch
):
    calls: list[tuple[int | None, int]] = []

    class FixtureRecord:
        def __init__(self, index: int):
            self.index = index

        def to_public_dict(self) -> dict:
            return {
                "key_id": f"gk_{self.index:016x}",
                "agent_id": "fixture-agent",
                "agent_name": "x" * 70000,
                "scopes": ["fixture/scope"],
                "created_at": "2026-12-04T00:00:00Z",
                "revoked_at": None,
            }

    def bounded_list(*, limit=None, offset=0):
        calls.append((limit, offset))
        return [FixtureRecord(offset + index) for index in range(limit or 0)]

    monkeypatch.setattr(harness.keystore, "list_keys", bounded_list)
    response = harness.service.admin_list_keys(peer_uid=os.geteuid(), limit=None)

    assert response["_wire_over_budget"] is True
    assert calls == [(16, 0)]


def test_admin_paged_key_list_preserves_empty_continuation_for_oversized_row(
    harness: TestHarness, monkeypatch: pytest.MonkeyPatch
):
    class FixtureRecord:
        def __init__(self, index: int, agent_name: str):
            self.index = index
            self.agent_name = agent_name

        def to_public_dict(self) -> dict:
            return {
                "key_id": f"gk_{self.index:016x}",
                "agent_id": "fixture-agent",
                "agent_name": self.agent_name,
                "scopes": ["fixture/scope"],
                "created_at": "2026-12-04T00:00:00Z",
                "revoked_at": None,
            }

    records = [
        FixtureRecord(0, "x" * (admin_socket.MAX_ADMIN_REPLY_BYTES * 2)),
        FixtureRecord(1, "fixture-agent-next"),
    ]

    def list_keys(*, limit=None, offset=0):
        return records[offset : offset + (limit or 0)]

    monkeypatch.setattr(harness.keystore, "list_keys", list_keys)
    response = harness.service.admin_list_keys(
        peer_uid=os.geteuid(), limit=1, offset=0
    )

    assert response["keys"] == []
    assert response["truncated"] is True
    assert response["next_offset"] == 1


def test_admin_client_bare_key_list_omits_pagination_fields(monkeypatch, tmp_path: Path):
    payloads: list[dict] = []

    def capture(_self, payload):
        payloads.append(payload)
        return {"request_id": "req_fixture", "keys": []}

    monkeypatch.setattr(AdminClient, "request", capture)
    AdminClient(tmp_path / "admin.sock").key_list()
    AdminClient(tmp_path / "admin.sock").key_list(limit=3, offset=2)
    assert payloads == [
        {"action": "key.list"},
        {"action": "key.list", "limit": 3, "offset": 2},
    ]


def test_admin_client_rotation_uses_distinct_action(monkeypatch, tmp_path: Path):
    payloads: list[dict] = []

    def capture(_self, payload):
        payloads.append(payload)
        return {"request_id": "req_fixture", "key_id": "gk_fixture"}

    monkeypatch.setattr(AdminClient, "request", capture)
    AdminClient(tmp_path / "admin.sock").key_revoke(
        key_id="gk_0000000000000000",
        replacement_key_id="gk_1111111111111111",
    )
    assert payloads == [
        {
            "action": "key.rotate",
            "key_id": "gk_0000000000000000",
            "replacement_key_id": "gk_1111111111111111",
        }
    ]


def test_admin_socket_timeout_releases_connection_slot_before_backend_finishes(
    monkeypatch: pytest.MonkeyPatch,
):
    clock = [100.0]

    def controlled_monotonic() -> float:
        return clock[0]

    monkeypatch.setattr(admin_socket.time, "monotonic", controlled_monotonic)
    monkeypatch.setattr(admin_socket, "ADMIN_REQUEST_DEADLINE_SECONDS", 1.0)
    server = AdminSocketServer(
        Path("admin.sock"),
        service=None,
        allowed_uid=0,
        peer_uid_fn=lambda _conn: 0,
    )
    release_backend = threading.Event()
    dispatch_started = threading.Event()
    backend_finished = threading.Event()

    def slow_dispatch(_req: dict, *, peer_uid: int, request_context=None) -> dict:
        del peer_uid, request_context
        dispatch_started.set()
        clock[0] = 102.0
        release_backend.wait(timeout=1.0)
        backend_finished.set()
        return {"ok": True, "data": {}}

    server._dispatch = slow_dispatch
    assert server._connection_slots.acquire(blocking=False)
    client, peer = socket.socketpair()
    thread = threading.Thread(target=server._run_conn, args=(peer,), daemon=True)
    thread.start()
    try:
        client.sendall(b'{"action":"status"}\n')
        assert dispatch_started.wait(timeout=1.0)
        assert json.loads(client.recv(4096).decode("utf-8")) == {
            "ok": False,
            "error": "request_timeout",
        }
        thread.join(timeout=1.0)
        assert not thread.is_alive()
        assert not backend_finished.is_set()
        assert server._connection_slots.acquire(blocking=False)
        server._connection_slots.release()
    finally:
        release_backend.set()
        client.close()
        thread.join(timeout=1.0)
        assert backend_finished.wait(timeout=1.0)


def test_legacy_v100_daemon_rejects_rotation_without_mutating_old_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    state = {"old_active": True}
    requests: list[str] = []

    class LegacySocket:
        def __init__(self) -> None:
            self.response = b""

        def settimeout(self, _value: float) -> None:
            return None

        def connect(self, _path: str) -> None:
            return None

        def sendall(self, payload: bytes) -> None:
            request = json.loads(payload.decode("utf-8"))
            action = request.get("action")
            requests.append(action)
            if action == "key.rotate":
                body = {"ok": False, "error": "unknown_action"}
            elif action == "key.revoke":
                state["old_active"] = False
                body = {
                    "ok": True,
                    "data": {
                        "request_id": "req_" + "0" * 24,
                        "key_id": request.get("key_id"),
                    },
                }
            else:
                body = {"ok": False, "error": "unknown_action"}
            self.response = (json.dumps(body, separators=(",", ":")) + "\n").encode()

        def recv(self, size: int) -> bytes:
            response, self.response = self.response[:size], self.response[size:]
            return response

        def close(self) -> None:
            return None

    monkeypatch.setattr(admin_client, "validate_private_file", lambda *_a, **_k: None)
    monkeypatch.setattr(admin_client.socket, "socket", lambda *_a, **_k: LegacySocket())
    client = AdminClient(tmp_path / "admin.sock")

    with pytest.raises(AdminClientError, match="unknown_action"):
        client.key_revoke(key_id="gk_old", replacement_key_id="gk_new")
    assert state["old_active"] is True

    # This is the old v1.0.0 wire shape: a replacement on key.revoke would
    # mutate state.  The shipped client never sends that shape for rotation.
    legacy = client.request(
        {"action": "key.revoke", "key_id": "gk_old", "replacement_key_id": "gk_new"}
    )
    assert legacy["key_id"] == "gk_old"
    assert state["old_active"] is False
    state["old_active"] = True

    assert cli_module.main(
        [
            "key",
            "--socket",
            str(tmp_path / "admin.sock"),
            "revoke",
            "gk_old",
            "--replaced-by",
            "gk_new",
        ]
    ) == 1
    assert state["old_active"] is True
    assert requests == ["key.rotate", "key.revoke", "key.rotate"]
    assert "unknown_action" in capsys.readouterr().err


def test_keystore_permission_preparation_failure_rolls_back(
    harness: TestHarness, monkeypatch: pytest.MonkeyPatch
):
    def fail_permissions() -> None:
        raise OSError("synthetic permission preparation failure")

    monkeypatch.setattr(harness.keystore, "_enforce_db_permissions", fail_permissions)
    with pytest.raises(OSError, match="synthetic permission preparation failure"):
        harness.keystore.create_key(
            agent_id="fixture-permission-agent",
            agent_name="Fixture Permission Agent",
            scopes=["fixture/item"],
            created_at_iso="2026-03-11T08:15:00Z",
        )
    assert harness.keystore.list_keys() == []
    assert harness.keystore.list_pending_admin_events() == []


def test_after_commit_failure_compensates_using_durable_original_id(
    harness: TestHarness, monkeypatch: pytest.MonkeyPatch
):
    captured: list[Any] = []
    original_create = harness.keystore.create_key

    def capture_create(**kwargs):
        result = original_create(**kwargs)
        captured.append(result[0])
        return result

    monkeypatch.setattr(harness.keystore, "create_key", capture_create)
    original_record = harness.keystore.record_pending_admin_event

    def fail_after_commit(**kwargs):
        if kwargs["payload"].get("audit_committed") is True:
            raise OSError("synthetic after-commit verification failure")
        return original_record(**kwargs)

    monkeypatch.setattr(harness.keystore, "record_pending_admin_event", fail_after_commit)
    with pytest.raises(OSError, match="synthetic after-commit verification failure"):
        harness.service.admin_create_key(
            agent_id="fixture-after-commit-agent",
            agent_name="Fixture After Commit Agent",
            scopes=["*"],
            peer_uid=os.geteuid(),
            request_context=object(),
            operation_id="fixture-after-commit",
            handoff_required=True,
        )

    assert len(captured) == 1
    record = captured[0]
    stored = harness.keystore.get_key(record.key_id)
    assert stored is not None and stored.is_revoked
    operation_id = "create:op_" + hashlib.sha256(
        b"fixture-after-commit"
    ).hexdigest()[:32]
    mapping = harness.keystore.get_key_operation(operation_id)
    assert mapping is not None
    assert mapping["key_id"] == record.key_id
    assert mapping["status"] == "compensated"
    assert harness.keystore.get_pending_admin_event(operation_id) is None


def test_failed_write_of_idempotent_replay_does_not_revoke_active_key(
    harness: TestHarness,
):
    created = harness.service.admin_create_key(
        agent_id="fixture-replay-agent",
        agent_name="Fixture Replay Agent",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )
    server = AdminSocketServer(Path("admin.sock"), harness.service)
    server._compensate_dispatch_result(
        {
            "ok": True,
            "data": {
                "key": created["key"],
                "token": None,
                "idempotent_replay": True,
            },
        },
        peer_uid=os.geteuid(),
    )
    current = harness.keystore.get_key(created["key"]["key_id"])
    assert current is not None and not current.is_revoked
