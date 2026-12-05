"""Key metadata, handoff lifecycle, and SQLite commit-boundary regressions."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import socket
import threading
from pathlib import Path

import pytest

from garak import cli
from garak.admin_client import AdminClient, AdminClientError, _safe_admin_error
from garak.admin_socket import AdminRequestContext, AdminSocketServer
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.errors import AuditUnavailableError, StateUnavailableError
from garak.keystore import KeyStore
from garak.service import AdminRequestTimeout
from garak.service import GarakService
from garak.security import generate_agent_key


def test_credential_shaped_agent_metadata_is_rejected_at_socket_ingress(harness):
    _key_id, _secret, credential = generate_agent_key()
    server = AdminSocketServer(Path("admin.sock"), service=harness.service)

    by_name = server._dispatch(
        {
            "action": "key.create",
            "agent_id": "fixture-safe-agent",
            "agent_name": credential,
            "scopes": ["*"],
        },
        peer_uid=os.geteuid(),
    )
    by_id = server._dispatch(
        {
            "action": "key.create",
            "agent_id": credential,
            "agent_name": "Fixture Safe Name",
            "scopes": ["*"],
        },
        peer_uid=os.geteuid(),
    )

    assert by_name == {"ok": False, "error": "invalid_agent_name"}
    assert by_id == {"ok": False, "error": "invalid_agent_id"}
    assert credential not in json.dumps(by_name)
    assert credential not in json.dumps(by_id)


def test_credential_shaped_scope_is_rejected_without_echo(harness):
    _key_id, _secret, credential = generate_agent_key()
    server = AdminSocketServer(Path("admin.sock"), service=harness.service)

    response = server._dispatch(
        {
            "action": "key.create",
            "agent_id": "fixture-scope-agent",
            "agent_name": "Fixture Scope Agent",
            "scopes": [credential],
        },
        peer_uid=os.geteuid(),
    )

    assert response == {"ok": False, "error": "invalid_argument:credential_shaped"}
    assert credential not in json.dumps(response)
    assert harness.keystore.list_keys() == []


def test_legacy_credential_scope_projects_but_still_authorizes(
    harness, monkeypatch: pytest.MonkeyPatch
):
    created = harness.service.admin_create_key(
        agent_id="fixture-legacy-scope-agent",
        agent_name="Fixture Legacy Scope Agent",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )
    key_id = created["key"]["key_id"]
    _key_id, _secret, credential = generate_agent_key()
    ordinary_scope = "fixture/ordinary-scope"
    harness.vault.add_login_item("fixture-legacy-scope", credential, "fixture-scope-value")
    conn = harness.keystore._conn
    assert conn is not None
    conn.execute(
        "UPDATE keys SET scopes_json = ? WHERE key_id = ?",
        (json.dumps([credential, ordinary_scope]), key_id),
    )

    listed = harness.service.admin_list_keys(peer_uid=os.geteuid())
    public = next(row for row in listed["keys"] if row["key_id"] == key_id)
    assert public["scopes"] == ["redacted", ordinary_scope]
    assert credential not in json.dumps(public)

    status, _headers, body = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": credential}).encode("utf-8"),
        headers={
            "authorization": f"Bearer {created['token']}",
            "content-type": "application/json",
        },
    )
    assert status == 200
    assert body["value"] == "fixture-scope-value"

    monkeypatch.setattr(harness.keystore, "clear_pending_admin_event", lambda _op: None)
    revoked = harness.service.admin_revoke_key(key_id=key_id, peer_uid=os.geteuid())
    assert revoked["scopes"] == ["redacted", ordinary_scope]
    assert credential not in json.dumps(revoked)
    revoke_event = next(
        event
        for event in harness.keystore.list_pending_admin_events()
        if event["event_type"] == "key_revoke"
    )
    assert revoke_event["payload"]["scopes"] == ["redacted", ordinary_scope]
    assert credential not in json.dumps(revoke_event)


def test_scope_projection_is_verbatim_on_new_handoff_and_rotation_replies(
    harness, monkeypatch: pytest.MonkeyPatch
):
    scope = "fixture/scope ordinary"
    created = harness.service.admin_create_key(
        agent_id="fixture-scope-projection",
        agent_name="Fixture Scope Projection",
        scopes=[scope],
        peer_uid=os.geteuid(),
        handoff_required=True,
    )
    assert created["key"]["scopes"] == [scope]
    create_event = harness.keystore.get_pending_admin_event(created["handoff_id"])
    assert create_event is not None
    assert create_event["payload"]["scopes"] == [scope]

    replacement = harness.service.admin_create_key(
        agent_id="fixture-scope-projection",
        agent_name="Fixture Scope Projection",
        scopes=[scope],
        peer_uid=os.geteuid(),
    )
    monkeypatch.setattr(harness.keystore, "clear_pending_admin_event", lambda _op: None)
    rotated = harness.service.admin_revoke_key(
        key_id=created["key"]["key_id"],
        replacement_key_id=replacement["key"]["key_id"],
        peer_uid=os.geteuid(),
    )
    assert rotated["scopes"] == [scope]
    revoke_event = next(
        event
        for event in harness.keystore.list_pending_admin_events()
        if event["event_type"] == "key_revoke"
    )
    assert revoke_event["payload"]["scopes"] == [scope]


def test_real_socket_revoke_preserves_unrecorded_create_for_audit_replay(
    harness, monkeypatch: pytest.MonkeyPatch
):
    def fail_create_audit(record):
        if record.get("operation") == "admin_key_create":
            raise AuditUnavailableError("audit_unavailable")

    harness.audit.fault_hook = fail_create_audit
    created: list[dict] = []
    for suffix in ("one", "two"):
        with pytest.raises(AuditUnavailableError):
            harness.service.admin_create_key(
                agent_id=f"fixture-audit-{suffix}",
                agent_name=f"Fixture Audit {suffix}",
                scopes=["fixture/scope"],
                peer_uid=os.geteuid(),
                handoff_required=True,
                operation_id=f"fixture-audit-operation-{suffix}",
            )
        op_id = "create:op_" + hashlib.sha256(
            f"fixture-audit-operation-{suffix}".encode("utf-8")
        ).hexdigest()[:32]
        event = harness.keystore.get_pending_admin_event(op_id)
        assert event is not None
        created.append(
            {
                "key_id": event["payload"]["key_id"],
                "handoff_id": op_id,
            }
        )

    target = created[0]
    control = created[1]
    harness.service.shutdown()
    always_fail = lambda _record: (_ for _ in ()).throw(
        AuditUnavailableError("audit_unavailable")
    )
    reopened_keystore = KeyStore(
        harness.config.db_path,
        harness.config.verifier_key_path,
        root=harness.home_dir,
    )
    reopened_audit = AuditWriter(
        harness.config.audit_dir,
        harness.config.state_dir,
        root=harness.home_dir,
        clock=harness.clock,
        fault_hook=always_fail,
    )
    reopened_audit._healthy = False
    reopened_alerts = AlertManager(
        harness.config.alerts_dir,
        root=harness.home_dir,
        clock=harness.clock,
    )
    reopened_service = GarakService(
        harness.config,
        vault=harness.vault,
        keystore=reopened_keystore,
        audit=reopened_audit,
        alerts=reopened_alerts,
        clock=harness.clock,
    )
    harness.service = reopened_service
    harness.keystore = reopened_keystore
    harness.audit = reopened_audit
    harness.alerts = reopened_alerts
    os.chmod(harness.home_dir, 0o700)
    socket_path = harness.home_dir / "fixture-admin.sock"
    server = AdminSocketServer(
        socket_path,
        harness.service,
        root=harness.home_dir,
        allowed_uid=os.geteuid(),
    )
    server.start()
    try:
        with pytest.raises(AdminClientError, match="audit_unavailable"):
            AdminClient(socket_path).key_revoke(key_id=target["key_id"])
    finally:
        server.stop()

    revoked = harness.keystore.get_key(target["key_id"])
    assert revoked is not None and revoked.is_revoked
    mapping = harness.keystore.get_key_operation(target["handoff_id"])
    assert mapping is not None and mapping["status"] == "compensated"
    assert harness.keystore.get_pending_key_handoff(target["key_id"]) is None
    audit_only = harness.keystore.get_pending_admin_event(
        f"create:{target['key_id']}"
    )
    assert audit_only is not None
    assert audit_only["payload"]["handoff_pending"] is False
    encoded = json.dumps(audit_only)
    assert "token" not in encoded and "handoff_id" not in encoded
    assert harness.keystore.get_pending_admin_event(target["handoff_id"]) is None
    assert harness.keystore.get_pending_key_handoff(control["key_id"]) is not None

    harness.audit.fault_hook = None
    assert harness.audit.probe_and_recover()
    assert harness.service.flush_pending_admin_events() == 3
    records = harness.read_all_audit_records()
    key_events = {
        (row["operation"], row.get("key_id"))
        for row in records
        if row["operation"] in {"admin_key_create", "admin_key_revoke"}
    }
    assert sum(
        row["operation"] == "admin_key_create" and row.get("key_id") == target["key_id"]
        for row in records
    ) == 1
    assert sum(
        row["operation"] == "admin_key_revoke" and row.get("key_id") == target["key_id"]
        for row in records
    ) == 1
    assert sum(
        row["operation"] == "admin_key_create" and row.get("key_id") == control["key_id"]
        for row in records
    ) == 1
    assert ("admin_key_create", target["key_id"]) in key_events
    assert ("admin_key_revoke", target["key_id"]) in key_events
    assert ("admin_key_create", control["key_id"]) in key_events


def test_revoke_defensively_rejects_nonmapping_handoff_payload(harness):
    created = harness.service.admin_create_key(
        agent_id="fixture-malformed-handoff",
        agent_name="Fixture Malformed Handoff",
        scopes=["fixture/scope"],
        peer_uid=os.geteuid(),
        handoff_required=True,
    )
    handoff_id = created["handoff_id"]
    conn = harness.keystore._conn
    assert conn is not None
    conn.execute(
        "UPDATE pending_admin_events SET payload_json = ? WHERE op_id = ?",
        (json.dumps(["fixture-fake-payload"]), handoff_id),
    )

    response = AdminSocketServer(Path("private-admin.sock"), harness.service)._dispatch(
        {"action": "key.revoke", "key_id": created["key"]["key_id"]},
        peer_uid=os.geteuid(),
    )
    assert response == {"ok": False, "error": "state_unavailable"}
    current = harness.keystore.get_key(created["key"]["key_id"])
    assert current is not None and not current.is_revoked
    mapping = harness.keystore.get_key_operation(handoff_id)
    assert mapping is not None and mapping["status"] == "pending"


def test_public_projection_preserves_valid_display_names(harness):
    created = harness.service.admin_create_key(
        agent_id="fixture-unicode-agent",
        agent_name="Fixture Δ name / punctuation!",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )
    listed = harness.service.admin_list_keys(peer_uid=os.geteuid())
    public = next(
        row for row in listed["keys"] if row["key_id"] == created["key"]["key_id"]
    )
    assert public["agent_name"] == "Fixture Δ name / punctuation!"


def test_legacy_credential_metadata_uses_one_public_projection_for_list_revoke_outbox(
    harness, monkeypatch: pytest.MonkeyPatch
):
    created = harness.service.admin_create_key(
        agent_id="fixture-legacy-agent",
        agent_name="Fixture Legacy Name",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )
    key_id = created["key"]["key_id"]
    _key_id, _secret, credential = generate_agent_key()
    conn = harness.keystore._conn
    assert conn is not None
    conn.execute(
        "UPDATE keys SET agent_id = ?, agent_name = ? WHERE key_id = ?",
        (credential, credential, key_id),
    )

    listed = harness.service.admin_list_keys(peer_uid=os.geteuid())
    public = next(row for row in listed["keys"] if row["key_id"] == key_id)
    assert public["agent_id"] == "unknown"
    assert public["agent_name"] == "redacted"
    assert credential not in json.dumps(public)

    # Keep the newly-written revoke outbox row available for inspection.
    monkeypatch.setattr(harness.keystore, "clear_pending_admin_event", lambda _op: None)
    revoked = harness.service.admin_revoke_key(key_id=key_id, peer_uid=os.geteuid())
    assert revoked["agent_id"] == public["agent_id"]
    assert revoked["agent_name"] == public["agent_name"]
    assert credential not in json.dumps(revoked)

    revoke_event = next(
        event
        for event in harness.keystore.list_pending_admin_events()
        if event["event_type"] == "key_revoke"
    )
    assert revoke_event["payload"]["agent_id"] == public["agent_id"]
    assert revoke_event["payload"]["agent_name"] == public["agent_name"]
    assert credential not in json.dumps(revoke_event)


def test_revoke_terminalizes_pending_handoff_and_keeps_replay_tokenless(harness):
    operation = "fixture-terminal-handoff"
    created = harness.service.admin_create_key(
        agent_id="fixture-terminal-agent",
        agent_name="Fixture Terminal Agent",
        scopes=["*"],
        peer_uid=os.geteuid(),
        operation_id=operation,
        handoff_required=True,
    )
    key_id = created["key"]["key_id"]
    handoff_id = created["handoff_id"]
    assert harness.keystore.get_pending_key_handoff(key_id) is not None

    revoked = harness.service.admin_revoke_key(key_id=key_id, peer_uid=os.geteuid())
    assert revoked["key_id"] == key_id
    assert harness.keystore.get_pending_key_handoff(key_id) is None
    mapping = harness.keystore.get_key_operation(handoff_id)
    assert mapping is not None and mapping["status"] == "compensated"

    replay = harness.service.admin_create_key(
        agent_id="fixture-terminal-agent",
        agent_name="Fixture Terminal Agent",
        scopes=["*"],
        peer_uid=os.geteuid(),
        operation_id=operation,
        handoff_required=True,
    )
    assert replay["idempotent_replay"] is True
    assert replay["token"] is None
    assert replay["handoff_pending"] is False
    assert replay["key"]["revoked_at"] is not None


def test_socket_handoff_cancellation_runs_after_keystore_permission_prep(
    harness, monkeypatch: pytest.MonkeyPatch
):
    created = harness.service.admin_create_key(
        agent_id="fixture-cancel-handoff",
        agent_name="Fixture Cancel Handoff",
        scopes=["*"],
        peer_uid=os.geteuid(),
        handoff_required=True,
    )
    key_id = created["key"]["key_id"]
    events: list[str] = []
    original_permissions = harness.keystore._enforce_db_permissions

    def record_permissions() -> None:
        events.append("permissions")
        original_permissions()

    def cancel_before_commit(_context: AdminRequestContext) -> None:
        events.append("guard")
        raise AdminRequestTimeout()

    monkeypatch.setattr(harness.keystore, "_enforce_db_permissions", record_permissions)
    monkeypatch.setattr(AdminRequestContext, "before_commit", cancel_before_commit)
    server = AdminSocketServer(
        Path("admin.sock"),
        harness.service,
        allowed_uid=os.geteuid(),
        peer_uid_fn=lambda _conn: os.geteuid(),
    )
    client, peer = socket.socketpair()
    worker = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
    worker.start()
    try:
        client.sendall(
            (
                json.dumps(
                    {
                        "action": "key.handoff",
                        "key_id": key_id,
                        "handoff_id": created["handoff_id"],
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
        response = json.loads(client.recv(4096).decode("utf-8"))
    finally:
        client.close()
        worker.join(timeout=2.0)

    assert response == {"ok": False, "error": "request_timeout"}
    assert events == ["permissions", "guard"]
    current = harness.keystore.get_key(key_id)
    assert current is not None and current.handoff_at is None
    operation = harness.keystore.get_key_operation(created["handoff_id"])
    assert operation is not None and operation["status"] == "pending"
    assert harness.keystore.get_pending_key_handoff(key_id) is not None


def test_create_cancellation_after_permission_prep_does_not_commit(
    harness, monkeypatch: pytest.MonkeyPatch
):
    events: list[str] = []
    original_permissions = harness.keystore._enforce_db_permissions

    def record_permissions() -> None:
        events.append("permissions")
        original_permissions()

    class CancelOnSecondGuard:
        calls = 0

        def before_commit(self) -> None:
            self.calls += 1
            events.append(f"guard-{self.calls}")
            if self.calls == 2:
                raise AdminRequestTimeout()

    monkeypatch.setattr(harness.keystore, "_enforce_db_permissions", record_permissions)
    with pytest.raises(AdminRequestTimeout):
        harness.service.admin_create_key(
            agent_id="fixture-cancel-create",
            agent_name="Fixture Cancel Create",
            scopes=["*"],
            peer_uid=os.geteuid(),
            request_context=CancelOnSecondGuard(),
            handoff_required=True,
        )

    assert events == ["guard-1", "permissions", "guard-2"]
    assert harness.keystore.list_keys() == []
    assert harness.keystore.list_pending_admin_events() == []


def test_revoke_cancellation_after_permission_prep_does_not_commit(
    harness, monkeypatch: pytest.MonkeyPatch
):
    created = harness.service.admin_create_key(
        agent_id="fixture-cancel-revoke",
        agent_name="Fixture Cancel Revoke",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )
    key_id = created["key"]["key_id"]
    events: list[str] = []
    original_permissions = harness.keystore._enforce_db_permissions

    def record_permissions() -> None:
        events.append("permissions")
        original_permissions()

    class CancelOnSecondGuard:
        calls = 0

        def before_commit(self) -> None:
            self.calls += 1
            events.append(f"guard-{self.calls}")
            if self.calls == 2:
                raise AdminRequestTimeout()

    monkeypatch.setattr(harness.keystore, "_enforce_db_permissions", record_permissions)
    with pytest.raises(AdminRequestTimeout):
        harness.service.admin_revoke_key(
            key_id=key_id,
            peer_uid=os.geteuid(),
            request_context=CancelOnSecondGuard(),
        )

    assert events == ["guard-1", "permissions", "guard-2"]
    current = harness.keystore.get_key(key_id)
    assert current is not None and not current.is_revoked
    assert harness.keystore.list_pending_admin_events() == []


def test_admin_client_preserves_distinct_allowlisted_handoff_reasons():
    for reason in (
        "replacement_key_handoff_pending",
        "rotation_not_pending",
        "invalid_pending_rotation",
        "handoff_not_pending",
        "handoff_id_mismatch",
    ):
        assert _safe_admin_error(f"invalid_argument:{reason}") == reason
    assert _safe_admin_error("invalid_argument:fixture-secret") == "invalid_argument"


def test_cli_unconfirmed_handoff_receipt_is_fixed_and_actionable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
):
    class FailingHandoffClient:
        def __init__(self, _path: Path):
            pass

        def key_create(self, **_kwargs):
            return {
                "request_id": "req_" + "a" * 24,
                "key": {"key_id": "gk_" + "b" * 16, "agent_id": "fixture-agent"},
                "token": "gk_" + "c" * 16 + "." + "d" * 43,
                "handoff_id": "create:op_" + "e" * 32,
            }

        def key_handoff(self, **_kwargs):
            raise AdminClientError("request_timeout")

    monkeypatch.setattr(cli, "AdminClient", FailingHandoffClient)
    read_fd, write_fd = os.pipe()
    try:
        rc = cli.main(
            [
                "key",
                "--socket",
                str(tmp_path / "admin.sock"),
                "create",
                "--agent",
                "fixture-agent",
                "--scope",
                "*",
                "--key-fd",
                str(write_fd),
            ]
        )
    finally:
        os.close(write_fd)
        os.close(read_fd)

    captured = capsys.readouterr()
    assert rc == 1
    assert captured.err == (
        "error: key_handoff_unconfirmed; list and revoke the issued key "
        "before retrying\n"
    )
    assert captured.out == ""


def test_post_commit_sqlite_fault_compensates_using_durable_tombstone(harness):
    conn = harness.keystore._conn
    assert conn is not None
    insert_count = 0

    def authorizer(action, arg1, _arg2, _db, _source):
        nonlocal insert_count
        if action == sqlite3.SQLITE_INSERT and arg1 == "pending_admin_events":
            insert_count += 1
            # The first marker is inserted in the create transaction.  Deny
            # the actual post-commit INSERT OR REPLACE used to mark its audit
            # as durable, then allow the compensating revoke transaction.
            if insert_count == 2:
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    conn.set_authorizer(authorizer)
    try:
        with pytest.raises(StateUnavailableError, match="db_write_error"):
            harness.service.admin_create_key(
                agent_id="fixture-sqlite-fault-agent",
                agent_name="Fixture SQLite Fault Agent",
                scopes=["*"],
                peer_uid=os.geteuid(),
                request_context=object(),
                operation_id="fixture-sqlite-fault",
                handoff_required=True,
            )
    finally:
        if harness.keystore.is_healthy:
            conn.set_authorizer(None)

    assert insert_count >= 2
    records = harness.keystore.list_keys()
    assert len(records) == 1
    record = records[0]
    assert record.is_revoked
    operation = harness.keystore.get_key_operation(
        "create:op_" + hashlib.sha256(b"fixture-sqlite-fault").hexdigest()[:32]
    )
    assert operation is not None and operation["status"] == "compensated"
    assert harness.keystore.get_pending_key_handoff(record.key_id) is None
