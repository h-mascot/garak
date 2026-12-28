"""v1.2.2 capability 2 + 3: vault entry rename with RBAC, scope, and structured ambiguity."""

from __future__ import annotations

import copy
import json
import os

from garak.errors import AuditUnavailableError
from garak.service import parse_and_validate_rename_body
from tests import v122_helpers as fx
from tests.conftest import TestHarness

RENAME = "/v1/secrets/rename"


def _setup(harness: TestHarness) -> dict[str, str]:
    fx.populate_vault(harness)
    return fx.issue_keys(harness)


def _rename_records(harness: TestHarness) -> list[dict]:
    return [r for r in harness.read_all_audit_records() if r["operation"] == "rename"]


def test_rename_success_changes_only_the_name(harness: TestHarness):
    keys = _setup(harness)
    before = copy.deepcopy(harness.vault._upstream_items)
    status, headers, body = fx.post(
        harness,
        RENAME,
        {"name": "apple.com", "new_name": "apple.com (bob)", "match_username": fx.USERNAME_BOB.upper(), "item_id": None},
        keys["star"],
    )
    assert status == 200
    assert headers["cache-control"] == "no-store"
    assert body == {
        "item_id": fx.ID_APPLE_BOB,
        "old_name": "apple.com",
        "new_name": "apple.com (bob)",
        "request_id": body["request_id"],
    }
    assert body["request_id"].startswith("req_")
    after = harness.vault._upstream_items
    assert len(after) == len(before)
    for old_item, new_item in zip(before, after):
        expected = dict(old_item)
        if old_item["id"] == fx.ID_APPLE_BOB:
            expected["name"] = "apple.com (bob)"
        assert new_item == expected  # only name changed, everything else identical
    assert harness.vault.rename_calls == [(fx.ID_APPLE_BOB, "apple.com", "apple.com (bob)")]

    # Post-rename: the new name fetches uniquely, the old name now resolves to the remaining item.
    harness.clock.advance(1.0)
    status, _, fetched = fx.post(harness, "/v1/secrets/fetch", {"name": "apple.com (bob)"}, keys["star"])
    assert status == 200 and fetched["value"] == fx.PW_APPLE_BOB
    status, _, fetched = fx.post(harness, "/v1/secrets/fetch", {"name": "apple.com"}, keys["star"])
    assert status == 200 and fetched["value"] == fx.PW_APPLE_ALICE

    # Audit: durable pending record then the committed rename, never a value.
    records = _rename_records(harness)
    assert [(r["result"], r["reason"], r["outcome"], r["http_status"]) for r in records] == [
        ("pending", "write_started", "pending", None),
        ("ok", "ok", "renamed", 200),
    ]
    done = records[-1]
    assert done["request_id"] == body["request_id"]
    assert done["old_name"] == "apple.com" and done["item_name"] == "apple.com (bob)"
    assert done["role"] == "read-write" and done["agent_id"] == "v122-star"
    assert done["item_name_digest"] and done["new_name_digest"]
    audit_blob = json.dumps(harness.read_all_audit_records())
    fx.assert_no_secrets(audit_blob, "audit")
    assert all(u not in audit_blob for u in fx.USERNAMES)
    # Alert: the rename write rule, informational on success.
    alerts_blob = json.dumps(harness.alerts.list_alerts())
    recorded = harness.alerts.list_alerts()
    rename_alerts = [e for e in recorded if e["rule"] == "secret_rename"]
    assert len(rename_alerts) == 1 and rename_alerts[0]["severity"] == "info"
    assert rename_alerts[0]["request_id"] == body["request_id"]
    fx.assert_no_secrets(alerts_blob, "alerts")
    assert all(u not in alerts_blob for u in fx.USERNAMES)


def test_rename_by_item_id(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (bob)", "item_id": fx.ID_APPLE_BOB}, keys["star"])
    assert status == 200 and body["item_id"] == fx.ID_APPLE_BOB
    # Wrong name for the id -> 404, nothing renamed further.
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com (bob)", "new_name": "x", "item_id": fx.ID_AMEX}, keys["star"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com (bob)", "new_name": "x", "item_id": fx.uuid(42)}, keys["star"])
    assert status == 404
    assert harness.vault.rename_calls == [(fx.ID_APPLE_BOB, "apple.com", "apple.com (bob)")]
    reasons = [r["reason"] for r in _rename_records(harness) if r["http_status"] == 404]
    assert reasons == ["item_name_mismatch", "item_not_found"]


def test_read_only_role_is_denied_before_parsing_or_lookup(harness: TestHarness):
    keys = _setup(harness)
    for body in (
        {"name": "apple.com", "new_name": "apple.com (bob)", "match_username": fx.USERNAME_BOB},
        b"{not json",
        {"name": "env note", "new_name": "x"},
    ):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        status, _, resp = fx.post(harness, RENAME, raw, keys["narrow_ro"])
        assert status == 403
        assert resp["error"] == {"code": "role_denied"}
        assert "message" not in resp and "candidates" not in resp
    assert harness.vault.rename_calls == []
    denied = [r for r in _rename_records(harness)]
    assert [(r["result"], r["reason"], r["outcome"]) for r in denied] == [("denied", "role_denied", "denied")] * 3
    assert all(r["item_name"] is None and "old_name" not in r for r in denied)
    alerts = [e for e in harness.alerts.list_alerts() if e["rule"] == "secret_rename"]
    assert len(alerts) == 3 and all(a["severity"] == "critical" for a in alerts)
    fx.assert_no_secrets(json.dumps(harness.alerts.list_alerts()), "alerts")
    fx.assert_no_secrets(json.dumps(harness.read_all_audit_records()), "audit")


def test_out_of_scope_old_or_new_name_is_403_without_lookup(harness: TestHarness):
    keys = _setup(harness)
    # narrow_rw may write "apple.com" and "env note" only.
    cases = (
        ({"name": "Amex UK", "new_name": "apple.com (x)"}, "scope_denied"),  # old name out of scope
        ({"name": "apple.com", "new_name": "Amex UK"}, "scope_denied"),  # new name out of scope
        ({"name": "apple.com", "new_name": "apple.com (bob)", "item_id": fx.ID_AMEX}, "scope_denied"),  # selector cannot escape scope
        ({"name": "does-not-exist", "new_name": "apple.com (bob)"}, "scope_denied"),  # unknown old name is out of scope too
    )
    for body, expected in cases:
        status, _, resp = fx.post(harness, RENAME, body, keys["narrow_rw"])
        assert status == 403, body
        assert resp["error"] == {"code": expected}
    assert harness.vault.rename_calls == []
    reasons = [r["reason"] for r in _rename_records(harness)]
    assert reasons == ["scope_denied"] * 4
    # The same names are fine for the unscoped read-write key.
    status, _, resp = fx.post(harness, RENAME, {"name": "Amex UK", "new_name": "apple.com (x)"}, keys["star"])
    assert status == 200


def test_target_name_exists_conflict(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "Amex UK", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 409 and body["error"] == {"code": "target_name_exists"}
    # Case-insensitive and whitespace-insensitive conflict detection, like create.
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": " amex uk ", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 409 and body["error"] == {"code": "target_name_exists"}
    # A trashed item does not block the name.
    harness.vault.add_login_item("trashed-amex", "Trashed Name", "x", item_type=1)
    harness.vault._upstream_items[-1]["deletedDate"] = "2026-01-01"
    harness.clock.advance(1.0)
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "Trashed Name", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 200
    assert harness.vault.rename_calls == [(fx.ID_APPLE_BOB, "apple.com", "Trashed Name")]
    # Renaming the only holder to a case variant of its own name is not a conflict.
    harness.clock.advance(1.0)
    status, _, body = fx.post(harness, RENAME, {"name": "Trashed Name", "new_name": "trashed name"}, keys["star"])
    assert status == 200
    reasons = [r["reason"] for r in _rename_records(harness) if r["http_status"] == 409]
    assert reasons == ["target_name_exists"] * 2


def test_ambiguous_source_returns_structured_409(harness: TestHarness):
    keys = _setup(harness)
    status, headers, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (renamed)"}, keys["star"])
    assert status == 409 and headers["cache-control"] == "no-store"
    assert body["error"] == "ambiguous_item"
    assert body["truncated"] is False
    assert body["candidates"] == [
        {"item_id": fx.ID_APPLE_ALICE, "username": fx.USERNAME_ALICE, "item_type": "login"},
        {"item_id": fx.ID_APPLE_BOB, "username": fx.USERNAME_BOB, "item_type": "login"},
    ]
    assert harness.vault.rename_calls == []
    record = _rename_records(harness)[-1]
    assert record["result"] == "denied" and record["reason"] == "ambiguous_item"
    assert record["candidate_count"] == 2 and record["http_status"] == 409
    assert record["request_id"] == body["request_id"]
    audit_blob = json.dumps(harness.read_all_audit_records())
    assert all(u not in audit_blob for u in fx.USERNAMES)
    fx.assert_no_secrets(audit_blob, "audit")
    fx.assert_no_secrets(json.dumps(body), "409 body")


def test_not_found_variants(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, RENAME, {"name": "missing", "new_name": "whatever"}, keys["star"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "whatever", "match_username": "nobody"}, keys["star"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    assert harness.vault.rename_calls == []
    reasons = [r["reason"] for r in _rename_records(harness) if r["http_status"] == 404]
    assert reasons == ["item_not_found", "username_not_found"]
    assert all(r["outcome"] == "denied" for r in _rename_records(harness) if r["http_status"] == 404)


def test_rename_request_validation(harness: TestHarness):
    keys = _setup(harness)
    bad = [
        b"{}",
        b'{"name":"apple.com"}',
        b'{"new_name":"x"}',
        b'{"name":"apple.com","new_name":""}',
        b'{"name":"apple.com","new_name":"bad\\u0007"}',
        json.dumps({"name": "apple.com", "new_name": "x" * 513}).encode(),
        b'{"name":"apple.com","new_name":"x","match_username":"a","item_id":"' + fx.ID_APPLE_BOB.encode() + b'"}',
        b'{"name":"apple.com","new_name":"x","match_username":5}',
        b'{"name":"apple.com","new_name":"x","item_id":"nope"}',
        b'{"name":"apple.com","new_name":"x","other":1}',
        b'{"name":"apple.com","new_name":"x","name":"apple.com"}',
        b"[1]",
    ]
    for raw in bad:
        status, _, body = fx.post(harness, RENAME, raw, keys["star"])
        assert status == 400, raw
        assert body["error"]["code"] == "bad_request"
    resp = harness.service.handle_rename(peer_ip="192.0.2.9", auth_header="Bearer " + keys["star"], content_type="application/json", raw_body=b'{"name":"apple.com","new_name":"x"}')
    assert resp.status == 403 and resp.body["error"]["code"] == "source_denied"
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "x"}, None)
    assert status == 401 and body["error"]["code"] == "unauthorized"
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "x"}, "gk_bogus.token")
    assert status == 401 and body["error"]["code"] == "unauthorized"
    assert harness.vault.rename_calls == []
    parsed = parse_and_validate_rename_body(
        "application/json",
        json.dumps({"name": "a", "new_name": " b ", "match_username": None, "item_id": None}).encode(),
        max_body_bytes=4096,
        max_item_name_bytes=512,
    )
    assert parsed.name == "a" and parsed.new_name == " b "  # names are exact, never trimmed
    assert parsed.match_username is None and parsed.item_id is None


def test_role_and_revocation_are_rechecked_under_the_release_lock(harness: TestHarness, monkeypatch):
    import dataclasses

    keys = _setup(harness)
    service = harness.service
    record = service.keystore.authenticate_token(keys["star"]).record
    assert record is not None
    original_authorize = service.keystore.authorize_action
    state = {"calls": 0}

    def downgrade_once(rec, action):
        state["calls"] += 1
        # Authorized at admission, denied at the release-locked re-check, as if
        # the agent's role had been lowered in between.
        return original_authorize(rec, action) if state["calls"] == 1 else False

    monkeypatch.setattr(service.keystore, "authorize_action", downgrade_once)
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (bob)", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 403 and body["error"] == {"code": "role_denied"}
    assert harness.vault.rename_calls == []
    monkeypatch.setattr(service.keystore, "authorize_action", original_authorize)

    original_get = service.keystore.get_key

    def revoke_once(key_id):
        current = original_get(key_id)
        return current if state["calls"] >= 2 else dataclasses.replace(current, revoked_at="2026-01-01T00:00:00Z")

    state["calls"] = 0
    monkeypatch.setattr(service.keystore, "get_key", revoke_once)
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (bob)", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 401 and body["error"] == {"code": "unauthorized"}
    assert harness.vault.rename_calls == []
    monkeypatch.setattr(service.keystore, "get_key", original_get)

    # A key revoked before the request is refused at admission like any other.
    service.admin_revoke_key(key_id=record.key_id, peer_uid=os.geteuid())
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (bob)"}, keys["star"])
    assert status == 401 and body["error"]["code"] == "unauthorized"
    assert harness.vault.rename_calls == []


def test_audit_outage_blocks_the_write(harness: TestHarness, monkeypatch):
    keys = _setup(harness)

    def fail(record):
        raise AuditUnavailableError("unavailable")

    monkeypatch.setattr(harness.service.audit, "write", fail)
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (bob)", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 503 and body["error"]["code"] == "unavailable"
    assert harness.vault.rename_calls == []


def test_rate_limit_applies_to_rename(harness: TestHarness, monkeypatch):
    keys = _setup(harness)
    monkeypatch.setattr(harness.service.rate_limiter, "check_and_record", lambda _key: (False, 7))
    status, headers, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (bob)", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 429 and body["error"]["code"] == "rate_limited"
    assert headers["retry-after"] == "7"
    assert harness.vault.rename_calls == []


def test_vault_error_maps_to_503_without_partial_audit_success(harness: TestHarness, monkeypatch):
    keys = _setup(harness)
    from garak.errors import VaultUnavailableError

    def boom(**_kwargs):
        raise VaultUnavailableError("upstream_down")

    monkeypatch.setattr(harness.vault, "rename_item", boom)
    status, _, body = fx.post(harness, RENAME, {"name": "apple.com", "new_name": "apple.com (bob)", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 503 and body["error"]["code"] == "unavailable"
    records = _rename_records(harness)
    assert [(r["result"], r["reason"], r["outcome"]) for r in records] == [
        ("pending", "write_started", "pending"),
        ("error", "vault_unavailable", "error"),
    ]
    fx.assert_no_secrets(json.dumps(harness.read_all_audit_records()), "audit")
