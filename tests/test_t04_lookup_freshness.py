"""Exact field lookup, input validation, freshness, and generated scale."""

from __future__ import annotations

import json
import os
import time

from tests.conftest import TestHarness, gen_disposable


def _fetch(harness: TestHarness, token: str, payload: dict | bytes, content_type="application/json"):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    return harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": content_type,
        },
    )


def test_t04_exact_match_special_names_custom_fields_newlines_and_limits(
    harness: TestHarness,
):
    uid = os.geteuid()
    key = harness.service.admin_create_key(
        agent_id="agent-t04", agent_name="T04", scopes=["*"], peer_uid=uid
    )["token"]

    pw_multiline = f"line1-{gen_disposable('ml')}\nline2\n  trailing  \n"
    cf_text = gen_disposable("cftext")
    cf_hidden = gen_disposable("cfhid")
    oversized = "X" * 65537  # 64 KiB + 1 byte

    harness.vault.add_login_item(
        "u-special",
        "Prod / API Key (v2) — Spaces & Punct!",
        pw_multiline,
        fields=[
            {"name": "text_field", "type": 0, "value": cf_text},
            {"name": "Hidden Field", "type": 1, "value": cf_hidden},
            {"name": "bool_field", "type": 2, "value": "true"},
            {"name": "empty_field", "type": 0, "value": ""},
            {"name": "dup_field", "type": 0, "value": "a"},
            {"name": "dup_field", "type": 1, "value": "b"},
            {"name": "huge_field", "type": 0, "value": oversized},
        ],
    )
    # Duplicate item names
    harness.vault.add_login_item("u-dup-1", "dup/item", gen_disposable("d1"))
    harness.vault.add_login_item("u-dup-2", "dup/item", gen_disposable("d2"))
    # Non-login item (secure note, type=2)
    harness.vault.add_login_item("u-note", "note/item", None, item_type=2)
    # Empty login password
    harness.vault.add_login_item("u-emptypw", "empty/pw", "")

    # Exact human-readable name with spaces/punctuation/slash + newline preservation.
    st, _, body = _fetch(harness, key, {"name": "Prod / API Key (v2) — Spaces & Punct!"})
    assert st == 200
    assert body["value"] == pw_multiline

    # Case sensitivity: mismatched case -> 404.
    st, _, body = _fetch(harness, key, {"name": "prod / api key (v2) — spaces & punct!"})
    assert st == 404

    # Explicit password selector works.
    st, _, body = _fetch(
        harness,
        key,
        {"name": "Prod / API Key (v2) — Spaces & Punct!", "selector": {"kind": "password"}},
    )
    assert st == 200
    assert body["value"] == pw_multiline

    # Custom text & hidden fields work.
    st, _, body = _fetch(
        harness,
        key,
        {
            "name": "Prod / API Key (v2) — Spaces & Punct!",
            "selector": {"kind": "custom", "name": "text_field"},
        },
    )
    assert st == 200 and body["value"] == cf_text

    st, _, body = _fetch(
        harness,
        key,
        {
            "name": "Prod / API Key (v2) — Spaces & Punct!",
            "selector": {"kind": "custom", "name": "Hidden Field"},
        },
    )
    assert st == 200 and body["value"] == cf_hidden

    # Unsupported field type (boolean=2), empty custom field, missing custom field,
    # non-login item password, and empty password -> 404.
    for sel_req in (
        {"name": "Prod / API Key (v2) — Spaces & Punct!", "selector": {"kind": "custom", "name": "bool_field"}},
        {"name": "Prod / API Key (v2) — Spaces & Punct!", "selector": {"kind": "custom", "name": "empty_field"}},
        {"name": "Prod / API Key (v2) — Spaces & Punct!", "selector": {"kind": "custom", "name": "absent_field"}},
        {"name": "note/item"},
        {"name": "empty/pw"},
    ):
        st, _, body = _fetch(harness, key, sel_req)
        assert st == 404 and body["error"]["code"] == "not_found"

    # Duplicate items -> structured 409 ambiguous_item (never select first!);
    # duplicate custom fields within one item keep the historical 409 ambiguous.
    st, _, body = _fetch(harness, key, {"name": "dup/item"})
    assert st == 409
    assert body["error"] == "ambiguous_item"
    assert body["truncated"] is False
    assert [c["item_id"] for c in body["candidates"]] == ["u-dup-1", "u-dup-2"]
    assert all(c["item_type"] == "login" and "password" not in c for c in body["candidates"])

    st, _, body = _fetch(
        harness,
        key,
        {
            "name": "Prod / API Key (v2) — Spaces & Punct!",
            "selector": {"kind": "custom", "name": "dup_field"},
        },
    )
    assert st == 409 and body["error"]["code"] == "ambiguous"

    # Oversized (> 64 KiB UTF-8) -> 409 unsupported_value (no truncation!).
    st, _, body = _fetch(
        harness,
        key,
        {
            "name": "Prod / API Key (v2) — Spaces & Punct!",
            "selector": {"kind": "custom", "name": "huge_field"},
        },
    )
    assert st == 409 and body["error"]["code"] == "unsupported_value"


def test_t04_strict_input_validation_and_no_listing_or_write_routes(harness: TestHarness):
    uid = os.geteuid()
    key = harness.service.admin_create_key(
        agent_id="agent-val", agent_name="Val", scopes=["*"], peer_uid=uid
    )["token"]

    bad_payloads = [
        b"{not json",
        b'{"name":"a","name":"b"}',  # duplicate JSON key
        b'{"name":"a","extra":1}',  # extra property
        b'[{"name":"a"}]',  # batch input
        b'{"name":""}',  # empty name
        b'{"name":"bad\\u0007ctrl"}',  # control char
        json.dumps({"name": "a" * 513}).encode("utf-8"),  # > 512 UTF-8 bytes
        json.dumps({"name": "sample/credential", "check": "yes"}).encode("utf-8"),
        json.dumps({"name": "sample/credential", "selector": {"kind": "totp"}}).encode("utf-8"),
        json.dumps(
            {"name": "sample/credential", "selector": {"kind": "custom", "name": "f" * 129}}
        ).encode("utf-8"),
        b'{"name":"' + (b"x" * 4100) + b'"}',  # > 4 KiB body
    ]
    for raw in bad_payloads:
        st, _, body = _fetch(harness, key, raw)
        assert st == 400 and body["error"]["code"] == "bad_request"

    # Wrong content type -> 400.
    st, _, body = _fetch(harness, key, {"name": "sample/credential"}, content_type="text/plain")
    assert st == 400 and body["error"]["code"] == "bad_request"

    # No listing or write routes exist (404 / 405, never reflect path!).
    for method, path in (
        ("GET", "/v1/secrets"),
        ("GET", "/v1/items/secret-path-probe"),
        ("PUT", "/v1/secrets/fetch"),
        ("DELETE", "/v1/secrets/fetch"),
        ("POST", "/health"),
    ):
        st, _, body = harness.http_request(method, path)
        assert st in (404, 405)
        assert "secret-path-probe" not in json.dumps(body)


def test_t04_freshness_rename_rotate_delete_and_generated_item_scale(harness: TestHarness):
    uid = os.geteuid()
    key = harness.service.admin_create_key(
        agent_id="agent-fresh", agent_name="Fresh", scopes=["*"], peer_uid=uid
    )["token"]

    v1 = gen_disposable("v1")
    v2 = gen_disposable("v2")
    harness.vault.set_items(
        [{"id": "u-mut", "type": 1, "name": "mut/item", "login": {"password": v1}}]
    )
    st, _, body = _fetch(harness, key, {"name": "mut/item"})
    assert st == 200 and body["value"] == v1

    # Rotate value upstream -> next sync reflects rotation.
    harness.clock.advance(1.0)
    harness.vault.set_items(
        [{"id": "u-mut", "type": 1, "name": "mut/item", "login": {"password": v2}}]
    )
    st, _, body = _fetch(harness, key, {"name": "mut/item"})
    assert st == 200 and body["value"] == v2

    # Rename upstream -> old name 404, new name 200.
    harness.clock.advance(1.0)
    harness.vault.set_items(
        [{"id": "u-mut", "type": 1, "name": "mut/item-renamed", "login": {"password": v2}}]
    )
    st, _, _ = _fetch(harness, key, {"name": "mut/item"})
    assert st == 404
    st, _, body = _fetch(harness, key, {"name": "mut/item-renamed"})
    assert st == 200 and body["value"] == v2

    # Delete upstream -> 404.
    harness.clock.advance(1.0)
    harness.vault.set_items([])
    st, _, _ = _fetch(harness, key, {"name": "mut/item-renamed"})
    assert st == 404

    # Generated scale fixture resolves within the bounded lookup budget.
    target_val = gen_disposable("scale1200")
    bulk_items = [
        {
            "id": f"u-{i:04d}",
            "type": 1,
            "name": f"service/{i:04d} (Item {i})",
            "login": {"password": f"val-{i}"},
        }
        for i in range(1199)
    ]
    bulk_items.append(
        {
            "id": "u-1200",
            "type": 1,
            "name": "sample/credential",
            "login": {"password": target_val},
        }
    )
    harness.vault.set_items(bulk_items)
    harness.clock.advance(1.0)
    t0 = time.monotonic()
    st, _, body = _fetch(harness, key, {"name": "sample/credential"})
    elapsed = time.monotonic() - t0
    assert st == 200 and body["value"] == target_val
    assert elapsed < 2.0
