"""v1.2.2 capability 1 + 3: username/item-id qualified fetch and structured 409s."""

from __future__ import annotations

import json

from garak.service import (
    parse_and_validate_fetch_body,
    parse_fetch_request,
)
from garak.vault import CANDIDATES_CAP, FieldSelector
from tests import v122_helpers as fx
from tests.conftest import TestHarness

FETCH = "/v1/secrets/fetch"


def _setup(harness: TestHarness) -> dict[str, str]:
    fx.populate_vault(harness)
    return fx.issue_keys(harness)


def test_match_username_selects_one_of_two_duplicates_case_insensitively(harness: TestHarness):
    keys = _setup(harness)
    for supplied in (fx.USERNAME_BOB, fx.USERNAME_BOB.upper(), f"  {fx.USERNAME_BOB}  "):
        status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "match_username": supplied}, keys["star"])
        assert status == 200
        assert body == {"value": fx.PW_APPLE_BOB, "request_id": body["request_id"]}
    status, _, body = fx.post(
        harness,
        FETCH,
        {"name": "apple.com", "match_username": fx.USERNAME_ALICE, "selector": {"kind": "username"}},
        keys["narrow_ro"],
    )
    assert status == 200 and body["value"] == fx.USERNAME_ALICE
    status, _, body = fx.post(
        harness, FETCH, {"name": "apple.com", "match_username": fx.USERNAME_ALICE, "check": True}, keys["narrow_ro"]
    )
    assert status == 200 and body["ok"] is True and "value" not in body


def test_item_id_selects_item_but_requires_matching_name(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "item_id": fx.ID_APPLE_BOB}, keys["star"])
    assert status == 200 and body["value"] == fx.PW_APPLE_BOB
    # Uppercase UUID is accepted and normalised.
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "item_id": fx.ID_APPLE_ALICE.upper()}, keys["star"])
    assert status == 200 and body["value"] == fx.PW_APPLE_ALICE
    # An item id whose item carries a different name is indistinguishable from absent.
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "item_id": fx.ID_AMEX}, keys["star"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "item_id": fx.uuid(99)}, keys["star"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    reasons = [r["reason"] for r in harness.read_all_audit_records() if r["operation"] == "fetch" and r["result"] == "not_found"]
    assert reasons == ["item_name_mismatch", "item_not_found"]


def test_zero_matches_and_username_not_found_are_plain_404s(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, FETCH, {"name": "nope.example", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "match_username": "nobody@example.invalid"}, keys["star"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    # The public shape is identical; only the audit reason distinguishes them.
    reasons = [r["reason"] for r in harness.read_all_audit_records() if r["operation"] == "fetch" and r["result"] == "not_found"]
    assert reasons == ["item_not_found", "username_not_found"]
    fx.assert_no_secrets(json.dumps(harness.read_all_audit_records()), "audit")


def test_non_login_items_are_ignored_by_match_username(harness: TestHarness):
    keys = _setup(harness)
    # A secure note sharing the name does not make a unique login ambiguous...
    harness.vault.add_secure_note("note-apple", "apple.com", "NOTE-VALUE-NOT-A-CANDIDATE")
    status, _, body = fx.post(
        harness, FETCH, {"name": "apple.com", "match_username": fx.USERNAME_BOB}, keys["star"]
    )
    assert status == 200 and body["value"] == fx.PW_APPLE_BOB
    # ...and a note alone can never satisfy a username selector.
    harness.vault.set_items(
        [{"id": "note-only", "type": 2, "name": "apple.com", "notes": "x"}]
    )
    harness.clock.advance(1.0)
    status, _, body = fx.post(
        harness, FETCH, {"name": "apple.com", "match_username": fx.USERNAME_BOB}, keys["star"]
    )
    assert status == 404 and body["error"] == {"code": "not_found"}


def test_plain_name_ambiguity_returns_structured_409_with_value_free_candidates(harness: TestHarness):
    keys = _setup(harness)
    harness.vault.add_secure_note("note-apple", "apple.com", "NOTE-VALUE-NOT-A-CANDIDATE", fields=[{"name": "h", "type": 1, "value": "x"}])
    harness.vault.add_login_item("card-apple", "apple.com", None, item_type=3)
    harness.clock.advance(1.0)
    status, headers, body = fx.post(harness, FETCH, {"name": "apple.com"}, keys["star"])
    assert status == 409
    assert headers["cache-control"] == "no-store"
    assert body["error"] == "ambiguous_item"
    assert body["truncated"] is False
    assert body["request_id"].startswith("req_")
    assert isinstance(body["message"], str) and "match_username" in body["message"]
    assert body["candidates"] == [
        {"item_id": fx.ID_APPLE_ALICE, "username": fx.USERNAME_ALICE, "item_type": "login"},
        {"item_id": fx.ID_APPLE_BOB, "username": fx.USERNAME_BOB, "item_type": "login"},
        {"item_id": "note-apple", "username": None, "item_type": "secure_note"},
        {"item_id": "card-apple", "username": None, "item_type": "card"},
    ]
    # The deleted duplicate is not a candidate.
    assert fx.ID_DELETED not in json.dumps(body)
    blob = json.dumps(body)
    fx.assert_no_secrets(blob, "409 body")
    assert "NOTE-VALUE" not in blob and "Hidden answer" not in blob
    records = [r for r in harness.read_all_audit_records() if r["http_status"] == 409 and r["operation"] == "fetch"]
    assert records[-1]["reason"] == "ambiguous_item"
    assert records[-1]["candidate_count"] == 4
    assert records[-1]["request_id"] == body["request_id"]
    audit_blob = json.dumps(harness.read_all_audit_records())
    fx.assert_no_secrets(audit_blob, "audit")
    assert all(username not in audit_blob for username in fx.USERNAMES)


def test_same_name_and_username_twice_is_ambiguous_under_match_username(harness: TestHarness):
    keys = _setup(harness)
    harness.vault.add_login_item("dup-username", "apple.com", "fixture-pw-dup-5f7")
    harness.vault._upstream_items[-1]["login"]["username"] = fx.USERNAME_BOB.upper()
    harness.clock.advance(1.0)
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "match_username": fx.USERNAME_BOB}, keys["star"])
    assert status == 409 and body["error"] == "ambiguous_item"
    assert [c["item_id"] for c in body["candidates"]] == [fx.ID_APPLE_BOB, "dup-username"]
    assert all(c["username"] == fx.USERNAME_BOB.upper() or c["item_id"] == fx.ID_APPLE_BOB for c in body["candidates"])
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "match_username": fx.USERNAME_ALICE}, keys["star"])
    assert status == 200 and body["value"] == fx.PW_APPLE_ALICE


def test_candidate_list_is_capped_at_25(harness: TestHarness):
    keys = _setup(harness)
    many = [{"id": fx.uuid(100 + i), "type": 2, "name": "crowded", "notes": f"n{i}"} for i in range(CANDIDATES_CAP + 5)]
    harness.vault.set_items(many)
    harness.clock.advance(1.0)
    status, _, body = fx.post(harness, FETCH, {"name": "crowded"}, keys["star"])
    assert status == 409 and body["error"] == "ambiguous_item"
    assert len(body["candidates"]) == CANDIDATES_CAP
    assert body["truncated"] is True
    assert "truncated" in body["message"]
    record = [r for r in harness.read_all_audit_records() if r["http_status"] == 409][-1]
    assert record["candidate_count"] == CANDIDATES_CAP + 5


def test_scope_check_runs_before_any_lookup_for_qualified_fetch(harness: TestHarness, monkeypatch):
    keys = _setup(harness)
    calls: list[tuple[str, str | None, str | None]] = []
    original = harness.vault.fetch_field

    def spy(name, selector, **kwargs):
        calls.append((name, kwargs.get("match_username"), kwargs.get("item_id")))
        return original(name, selector, **kwargs)

    monkeypatch.setattr(harness.vault, "fetch_field", spy)
    # Out-of-scope name, even with a real in-scope item id -> 404 scope_denied, no lookup.
    status, _, body = fx.post(harness, FETCH, {"name": "env note", "item_id": fx.ID_APPLE_BOB}, keys["one_apple"])
    assert status == 404 and body["error"] == {"code": "not_found"}
    status, _, body = fx.post(harness, FETCH, {"name": "env note", "match_username": fx.USERNAME_BOB}, keys["one_apple"])
    assert status == 404
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "match_username": fx.USERNAME_BOB}, keys["empty"])
    assert status == 404
    assert calls == []
    records = [r for r in harness.read_all_audit_records() if r["operation"] == "fetch" and r["http_status"] == 404]
    assert [r["reason"] for r in records] == ["scope_denied"] * 3
    assert all(r["item_name"] is None for r in records)
    # In scope: the lookup runs with the selector.
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "item_id": fx.ID_APPLE_BOB}, keys["one_apple"])
    assert status == 200
    assert calls == [("apple.com", None, fx.ID_APPLE_BOB)]


def test_fetch_body_validation_for_selectors(harness: TestHarness):
    keys = _setup(harness)
    bad_bodies = [
        {"name": "apple.com", "match_username": fx.USERNAME_BOB, "item_id": fx.ID_APPLE_BOB},  # both
        {"name": "apple.com", "match_username": 5},
        {"name": "apple.com", "match_username": ""},
        {"name": "apple.com", "match_username": "   "},
        {"name": "apple.com", "match_username": "bad\u0007ctrl"},
        {"name": "apple.com", "match_username": "u" * 257},
        {"name": "apple.com", "item_id": "not-a-uuid"},
        {"name": "apple.com", "item_id": 12},
        {"name": "apple.com", "item_id": ""},
        {"name": "apple.com", "selector": "username"},
        {"name": "apple.com", "extra": True},
    ]
    for body in bad_bodies:
        status, _, resp = fx.post(harness, FETCH, body, keys["star"])
        assert status == 400, body
        assert resp["error"]["code"] == "bad_request"
    # null selectors are equivalent to omitted ones.
    status, _, resp = fx.post(harness, FETCH, {"name": "apple.com", "match_username": None, "item_id": None}, keys["star"])
    assert status == 409 and resp["error"] == "ambiguous_item"
    # 256 characters is the accepted maximum for match_username.
    long_ok = "u" * 256
    status, _, resp = fx.post(harness, FETCH, {"name": "apple.com", "match_username": long_ok}, keys["star"])
    assert status == 404
    fx.assert_no_secrets(json.dumps(harness.read_all_audit_records()), "audit")


def test_parse_fetch_request_contract():
    request = parse_fetch_request(
        "application/json; charset=utf-8",
        json.dumps({"name": " N ", "match_username": " User@Example ", "check": True}).encode(),
        max_body_bytes=4096,
        max_item_name_bytes=512,
        max_field_name_bytes=128,
    )
    assert request.name == " N "  # names stay exact
    assert request.match_username == "User@Example"
    assert request.is_check is True
    assert request.item_id is None
    assert request.selector == FieldSelector(kind="password", name=None)
    # Historical 3-tuple projection still works.
    name, selector, is_check = parse_and_validate_fetch_body(
        "application/json", b'{"name":"x"}', max_body_bytes=4096, max_item_name_bytes=512, max_field_name_bytes=128
    )
    assert (name, selector, is_check) == ("x", FieldSelector(kind="password", name=None), False)


def test_qualified_fetch_success_audit_and_alerts(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, FETCH, {"name": "apple.com", "match_username": fx.USERNAME_BOB}, keys["narrow_ro"])
    assert status == 200
    ok = [r for r in harness.read_all_audit_records() if r["operation"] == "fetch" and r["result"] == "ok"]
    assert ok[-1]["request_id"] == body["request_id"]
    assert ok[-1]["item_name"] == "apple.com"
    assert "match_username" not in json.dumps(ok)
    fx.assert_no_secrets(json.dumps(harness.read_all_audit_records()), "audit")
    assert fx.USERNAME_BOB not in json.dumps(harness.read_all_audit_records())


def test_qualified_fetch_never_leaks_values_in_error_surfaces(harness: TestHarness):
    keys = _setup(harness)
    events: list[dict] = []
    harness.alerts.notifier = events.append  # type: ignore[assignment]
    for body in (
        {"name": "apple.com"},
        {"name": "apple.com", "match_username": "nobody"},
        {"name": "env note", "item_id": fx.ID_APPLE_ALICE},
        {"name": "hidden only", "match_username": "x"},
    ):
        status, _, resp = fx.post(harness, FETCH, body, keys["star"])
        assert status in (404, 409)
        fx.assert_no_secrets(json.dumps(resp), "error body")
    fx.assert_no_secrets(json.dumps(events), "alerts")
    fx.assert_no_secrets(json.dumps(harness.read_all_audit_records()), "audit")

