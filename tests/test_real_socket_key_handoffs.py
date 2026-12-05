"""Real Unix-socket key handoff regressions."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path

import pytest

from garak import cli
from garak.admin_client import AdminClient, AdminClientError
from garak.admin_socket import AdminSocketServer
from garak.clock import FakeClock
from garak.config import GarakConfig
from garak.master import FakeMasterProvider
from garak.server import GarakDaemon
from garak.vault import FakeVaultAdapter
from tests.conftest import gen_disposable


HANDOFF_ID_RE = re.compile(r"create:op_[0-9a-f]{32}\Z")


@pytest.fixture
def admin_client(short_home, monkeypatch: pytest.MonkeyPatch):
    clock = FakeClock()
    master = gen_disposable("socket-master")
    smoke_value = gen_disposable("socket-smoke")
    item_id = gen_disposable("socket-item-id")
    item_name = gen_disposable("socket-item-name")
    config = GarakConfig(home_dir=short_home)
    vault = FakeVaultAdapter(
        master_provider=FakeMasterProvider(master),
        expected_master=master,
        clock=clock,
    )
    vault.add_login_item(item_id, item_name, smoke_value)
    previous_umask = os.umask(0)
    os.umask(previous_umask)
    daemon: GarakDaemon | None = None
    try:
        daemon = GarakDaemon(config, vault=vault, clock=clock)
        monkeypatch.setattr(daemon.http_server, "start", lambda: None)
        daemon.start()
        yield (
            AdminClient(config.admin_socket_path),
            daemon.service,
            smoke_value,
            item_name,
        )
    finally:
        if daemon is not None:
            daemon.stop()
        os.umask(previous_umask)


def _fetch(service, token: str, item_name: str):
    return service.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {token}",
        content_type="application/json",
        raw_body=json.dumps({"name": item_name}).encode("utf-8"),
    )


def _ack(client: AdminClient, created: dict) -> None:
    handoff_id = created["handoff_id"]
    assert HANDOFF_ID_RE.fullmatch(handoff_id)
    client.key_handoff(key_id=created["key"]["key_id"], handoff_id=handoff_id)


def test_real_socket_create_ack_fetch_has_opaque_handoff(admin_client):
    client, service, smoke_value, item_name = admin_client

    created = client.key_create(
        agent_id="fixture-socket-create",
        agent_name="Fixture Socket Create",
        scopes=["*"],
    )

    assert HANDOFF_ID_RE.fullmatch(created["handoff_id"])
    assert created["handoff_id"] != f"create:{created['request_id']}"
    acknowledged = client.key_handoff(
        key_id=created["key"]["key_id"], handoff_id=created["handoff_id"]
    )
    assert acknowledged["handoff_id"] == created["handoff_id"]

    fetched = _fetch(service, created["token"], item_name)
    assert fetched.status == 200
    assert fetched.body["value"] == smoke_value
    assert service.keystore.get_pending_key_handoff(created["key"]["key_id"]) is None
    assert service.keystore.count_pending_admin_events() == 0


def test_real_cli_key_fd_acknowledges_socket_handoff(
    admin_client,
    capsys: pytest.CaptureFixture[str],
):
    _client, service, _smoke_value, item_name = admin_client
    read_fd, write_fd = os.pipe()
    try:
        rc = cli.main(
            [
                "key",
                "--socket",
                str(service.config.admin_socket_path),
                "create",
                "--agent",
                "fixture-socket-cli",
                "--scope",
                "*",
                "--key-fd",
                str(write_fd),
            ]
        )
        os.close(write_fd)
        write_fd = -1
        token = os.read(read_fd, 4096).decode("utf-8")
    finally:
        if write_fd != -1:
            os.close(write_fd)
        os.close(read_fd)

    captured = capsys.readouterr()
    assert rc == 0, captured.err
    meta = json.loads(captured.out)
    assert token
    assert token.startswith("gk_")
    assert meta["key"]["agent_id"] == "fixture-socket-cli"
    assert token not in captured.out
    assert _fetch(service, token, item_name).status == 200
    assert service.keystore.get_pending_key_handoff(meta["key"]["key_id"]) is None
    assert service.keystore.count_pending_admin_events() == 0


def test_real_socket_rotate_after_handoff_completes(admin_client):
    client, service, _smoke_value, item_name = admin_client

    old = client.key_create(
        agent_id="fixture-socket-rotate",
        agent_name="Fixture Socket Rotate",
        scopes=["*"],
    )
    _ack(client, old)
    replacement = client.key_create(
        agent_id="fixture-socket-rotate",
        agent_name="Fixture Socket Rotate",
        scopes=["*"],
    )
    _ack(client, replacement)

    rotated = client.key_rotate(
        key_id=old["key"]["key_id"],
        replacement_key_id=replacement["key"]["key_id"],
    )
    assert rotated["key_id"] == old["key"]["key_id"]
    assert rotated["replacement_key_id"] == replacement["key"]["key_id"]
    assert _fetch(service, replacement["token"], item_name).status == 200
    assert _fetch(service, old["token"], item_name).status == 401
    assert service.keystore.count_pending_admin_events() == 0


def test_real_socket_replay_reuses_opaque_handoff_id(admin_client):
    client, service, _smoke_value, _item_name = admin_client
    caller_operation_id = gen_disposable("socket-replay-operation")
    first = client.key_create(
        agent_id="fixture-socket-replay",
        agent_name="Fixture Socket Replay",
        scopes=["*"],
        idempotency_key=caller_operation_id,
    )
    replay = client.key_create(
        agent_id="fixture-socket-replay",
        agent_name="Fixture Socket Replay",
        scopes=["*"],
        idempotency_key=caller_operation_id,
    )

    assert HANDOFF_ID_RE.fullmatch(first["handoff_id"])
    assert replay["handoff_id"] == first["handoff_id"]
    assert replay["key"]["key_id"] == first["key"]["key_id"]
    assert replay["token"] is None
    assert replay["idempotent_replay"] is True
    assert replay["handoff_pending"] is True

    _ack(client, first)
    assert service.keystore.get_pending_key_handoff(first["key"]["key_id"]) is None


def test_failed_reply_compensation_leaves_key_pending_until_operator_revoke(
    admin_client,
    monkeypatch: pytest.MonkeyPatch,
):
    client, service, smoke_value, item_name = admin_client
    sent_success: dict[str, object] = {}
    compensation_attempted: list[str] = []

    original_send_json = AdminSocketServer._send_json

    def fail_key_reply(
        server: AdminSocketServer,
        conn: object,
        payload: dict[str, object],
        *,
        deadline: float | None = None,
    ) -> bool:
        data = payload.get("data")
        token = data.get("token") if isinstance(data, dict) else None
        if payload.get("ok") is True and isinstance(token, str):
            sent_success.update(data)
            raise OSError("synthetic failed reply")
        return original_send_json(server, conn, payload, deadline=deadline)

    def fail_tombstone(key_id: str, *_args: object, **_kwargs: object) -> object:
        compensation_attempted.append(key_id)
        raise sqlite3.OperationalError("synthetic tombstone failure")

    original_commit_revocation = service.keystore.commit_revocation
    monkeypatch.setattr(AdminSocketServer, "_send_json", fail_key_reply)
    monkeypatch.setattr(service.keystore, "commit_revocation", fail_tombstone)

    with pytest.raises(AdminClientError):
        client.key_create(
            agent_id="fixture-failed-reply",
            agent_name="Fixture Failed Reply",
            scopes=[item_name],
        )

    assert sent_success["token"]
    records = service.keystore.list_keys()
    assert len(records) == 1
    record = records[0]
    assert compensation_attempted == [record.key_id]
    assert record.revoked_at is None
    pending = service.keystore.get_pending_key_handoff(record.key_id)
    assert pending is not None
    assert pending["payload"]["handoff_pending"] is True

    fetched = _fetch(service, str(sent_success["token"]), item_name)
    assert fetched.status == 200
    assert fetched.body["value"] == smoke_value

    operations: list[str] = []
    for path in service.config.audit_dir.glob("audit-*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                operations.append(str(json.loads(line)["operation"]))
    assert "admin_key_undelivered_revoked" not in operations

    monkeypatch.setattr(
        service.keystore, "commit_revocation", original_commit_revocation
    )
    listed = client.key_list()
    assert any(row["key_id"] == record.key_id for row in listed["keys"])
    revoked = client.key_revoke(key_id=record.key_id)
    assert revoked["key_id"] == record.key_id
    assert service.keystore.get_key(record.key_id).is_revoked
    assert service.keystore.get_pending_key_handoff(record.key_id) is None

    docs = " ".join(
        Path(__file__)
        .resolve()
        .parents[1]
        .joinpath("README.md")
        .read_text(encoding="utf-8")
        .split()
    )
    assert (
        "If the compensating revocation fails before committing, the key stays active "
        "and its handoff remains pending. The key can authorize requests within its "
        "scope before acknowledgement. List the issued key and explicitly revoke it "
        "before retrying issuance."
    ) in docs
