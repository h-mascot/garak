"""v1.2.2 capabilities 4 + 5: partial-name/tag search, item listing, admin inventory."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from garak.admin_client import AdminClient, AdminClientError
from garak.admin_socket import AdminSocketServer
from garak.service import parse_and_validate_list_body, parse_and_validate_search_body
from tests import v122_helpers as fx
from tests.conftest import TestHarness

SEARCH = "/v1/secrets/search"
LIST = "/v1/secrets/list"


def _setup(harness: TestHarness) -> dict[str, str]:
    fx.populate_vault(harness)
    return fx.issue_keys(harness)


def test_search_query_is_case_insensitive_substring_on_name(harness: TestHarness):
    keys = _setup(harness)
    status, headers, body = fx.post(harness, SEARCH, {"query": "APPLE"}, keys["star"])
    assert status == 200 and headers["cache-control"] == "no-store"
    assert body["total_matched"] == 2 and body["truncated"] is False
    assert [m["item_id"] for m in body["matches"]] == [fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB]
    assert body["matches"][0] == {
        "item_id": fx.ID_APPLE_ALICE,
        "name": "apple.com",
        "item_type": "login",
        "username": fx.USERNAME_ALICE,
        "folder": "Personal",
        "tags": ["personal", "email"],
        "duplicate_name": True,
    }
    assert body["matches"][1]["tags"] == []  # hidden "tag" field is never indexed
    status, _, body = fx.post(harness, SEARCH, {"query": "ame"}, keys["star"])
    assert [m["name"] for m in body["matches"]] == ["Amex UK"]
    assert body["matches"][0]["folder"] is None and body["matches"][0]["duplicate_name"] is False
    status, _, body = fx.post(harness, SEARCH, {"query": "zzz"}, keys["star"])
    assert status == 200 and body["matches"] == [] and body["total_matched"] == 0
    fx.assert_no_secrets(json.dumps(body), "search body")


def test_search_tag_matches_folder_collection_or_non_hidden_custom_tag(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, SEARCH, {"tag": "PERSONAL"}, keys["star"])
    # Both apple.com items are in the "Personal" folder; the hidden "tag" value on
    # the second item is not what matched it, and nothing else matches.
    assert [m["item_id"] for m in body["matches"]] == [fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB]
    status, _, body = fx.post(harness, SEARCH, {"tag": "email"}, keys["star"])
    assert [m["item_id"] for m in body["matches"]] == [fx.ID_APPLE_ALICE]
    status, _, body = fx.post(harness, SEARCH, {"tag": "work"}, keys["star"])
    assert [m["item_id"] for m in body["matches"]] == [fx.ID_AMEX]
    status, _, body = fx.post(harness, SEARCH, {"tag": "env"}, keys["star"])
    assert [m["item_id"] for m in body["matches"]] == [fx.ID_ENV_NOTE]
    # A hidden field's value never acts as a tag.
    status, _, body = fx.post(harness, SEARCH, {"tag": "personal-hidden-not-a-tag"}, keys["star"])
    assert body["matches"] == [] and body["total_matched"] == 0
    status, _, body = fx.post(harness, SEARCH, {"tag": fx.HIDDEN_VALUE}, keys["star"])
    assert body["matches"] == []
    # Tag matching is exact, not substring.
    status, _, body = fx.post(harness, SEARCH, {"tag": "person"}, keys["star"])
    assert body["matches"] == []
    # Only a tag request asks the adapter for collection names.
    calls: list[bool] = []
    original = harness.vault.list_items

    def spy(**kwargs):
        calls.append(kwargs.get("include_collections", False))
        return original(**kwargs)

    harness.service.vault.list_items = spy  # type: ignore[method-assign]
    fx.post(harness, SEARCH, {"query": "a"}, keys["star"])
    fx.post(harness, SEARCH, {"tag": "a"}, keys["star"])
    assert calls == [False, True]


def test_search_query_and_tag_are_anded(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, SEARCH, {"query": "apple", "tag": "personal"}, keys["star"])
    assert [m["item_id"] for m in body["matches"]] == [fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB]
    status, _, body = fx.post(harness, SEARCH, {"query": "amex", "tag": "personal"}, keys["star"])
    assert body["matches"] == [] and body["total_matched"] == 0
    status, _, body = fx.post(harness, SEARCH, {"query": "amex", "tag": "work"}, keys["star"])
    assert [m["item_id"] for m in body["matches"]] == [fx.ID_AMEX]


def test_search_is_scope_filtered_before_counting(harness: TestHarness):
    keys = _setup(harness)
    # narrow_ro sees apple.com (both), Amex UK, env note; not hidden only / empty card / empty login.
    status, _, body = fx.post(harness, SEARCH, {"query": "a"}, keys["narrow_ro"])
    names = [m["name"] for m in body["matches"]]
    assert names == ["Amex UK", "apple.com", "apple.com"]  # "env note" has no "a"
    assert body["total_matched"] == 3
    # Scopes are name-based, so a key permitted "apple.com" sees the whole
    # duplicate pair and is told so; the trashed third copy stays invisible.
    status, _, body = fx.post(harness, SEARCH, {"query": "apple"}, keys["one_apple"])
    assert body["total_matched"] == 2
    assert {m["item_id"] for m in body["matches"]} == {fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB}
    assert all(m["duplicate_name"] is True for m in body["matches"])
    # An empty scope sees nothing, without error.
    status, _, body = fx.post(harness, SEARCH, {"query": "apple"}, keys["empty"])
    assert status == 200 and body["matches"] == [] and body["total_matched"] == 0
    # Deleted items are excluded for everyone.
    assert all(m["item_id"] != fx.ID_DELETED for m in body["matches"])
    audit_blob = json.dumps(harness.read_all_audit_records())
    fx.assert_no_secrets(audit_blob, "audit")
    assert all(u not in audit_blob for u in fx.USERNAMES)
    search_blob = json.dumps([r for r in harness.read_all_audit_records() if r["operation"] == "search"])
    assert "apple" not in search_blob and "Amex" not in search_blob  # query text is never logged


def test_search_limit_and_truncation_with_deterministic_order(harness: TestHarness):
    keys = _setup(harness)
    extra = [
        {"id": fx.uuid(200 + i), "type": 2, "name": f"Zed-{i:02d}", "notes": "x"}
        for i in range(5)
    ]
    extra.append({"id": fx.uuid(300), "type": 2, "name": "zed-00", "notes": "x"})
    harness.vault.set_items(fx.standard_items() + extra)
    harness.clock.advance(1.0)
    status, _, body = fx.post(harness, SEARCH, {"query": "zed"}, keys["star"])
    assert body["total_matched"] == 6 and body["truncated"] is False  # default limit 50
    assert [m["name"] for m in body["matches"]] == ["Zed-00", "zed-00", "Zed-01", "Zed-02", "Zed-03", "Zed-04"]
    assert [m["item_id"] for m in body["matches"]][:2] == [fx.uuid(200), fx.uuid(300)]  # casefold tie -> item id
    status, _, body = fx.post(harness, SEARCH, {"query": "zed", "limit": 2}, keys["star"])
    assert body["total_matched"] == 6 and body["truncated"] is True and len(body["matches"]) == 2
    status, _, body = fx.post(harness, SEARCH, {"query": "zed", "limit": 200}, keys["star"])
    assert body["truncated"] is False
    record = [r for r in harness.read_all_audit_records() if r["operation"] == "search"][-1]
    assert record["result"] == "ok" and record["matched"] == 6 and record["returned"] == 6
    assert record["has_query"] is True and record["has_tag"] is False


def test_search_validation_and_auth_precedence(harness: TestHarness):
    keys = _setup(harness)
    bad = [
        b"{}",
        b'{"query": null, "tag": null}',
        b'{"query": "", "tag": null}',
        b'{"query": "  "}',
        b'{"tag": ""}',
        b'{"query": "a", "limit": 0}',
        b'{"query": "a", "limit": 201}',
        b'{"query": "a", "limit": "5"}',
        b'{"query": "a", "limit": true}',
        b'{"query": "a", "limit": null, "tag": "x", "extra": 1}',
        b'{"query": "bad\\u0007"}',
        b'{"query": 5}',
        json.dumps({"query": "x" * 513}).encode(),
        b"{not json",
    ]
    for raw in bad:
        status, _, body = fx.post(harness, SEARCH, raw, keys["star"])
        assert status == 400, raw
        assert body["error"]["code"].startswith("bad_request")
    assert harness.vault.sync_count == 0  # nothing reached the vault
    status, _, body = fx.post(harness, SEARCH, {"query": "a"}, None)
    assert status == 401 and body["error"]["code"] == "unauthorized"
    resp = harness.service.handle_search(peer_ip="192.0.2.9", auth_header="Bearer " + keys["star"], content_type="application/json", raw_body=b'{"query":"a"}')
    assert resp.status == 403 and resp.body["error"]["code"] == "source_denied"
    monkey = harness.service.rate_limiter
    saved = monkey.check_and_record
    monkey.check_and_record = lambda _key: (False, 3)  # type: ignore[method-assign]
    status, headers, body = fx.post(harness, SEARCH, {"query": "a"}, keys["star"])
    assert status == 429 and headers["retry-after"] == "3"
    monkey.check_and_record = saved  # type: ignore[method-assign]
    # Defaults and bounds via the pure parser.
    assert parse_and_validate_search_body("application/json", b'{"query":"a"}', max_body_bytes=4096, max_text_bytes=512) == ("a", None, 50)
    assert parse_and_validate_search_body("application/json", b'{"tag":" T "}', max_body_bytes=4096, max_text_bytes=512) == (None, "T", 50)


def test_list_summary_items_and_filters(harness: TestHarness):
    keys = _setup(harness)
    status, headers, body = fx.post(harness, LIST, {}, keys["star"])
    assert status == 200 and headers["cache-control"] == "no-store"
    # 7 live items (the trashed duplicate is excluded): apple x2, Amex, env note,
    # empty card, hidden only, empty login.
    assert body["summary"] == {
        "visible_total": 7,
        "readable_by_garak": 5,  # apple x2, Amex, env note, hidden only; card & empty login unreadable
        "readable_unambiguous": 3,  # Amex, env note, hidden only (the apple pair is ambiguous)
        "login_with_username": 3,
        "duplicate_name_groups": 1,
        "duplicate_items_total": 2,
        "vault_total": 7,
    }
    assert body["truncated"] is False
    names = [item["name"] for item in body["items"]]
    assert names == sorted(names, key=str.casefold) == ["Amex UK", "apple.com", "apple.com", "empty card", "empty login", "env note", "hidden only"]
    assert len(body["items"]) == 7  # deleted item is never listed
    by_id = {item["item_id"]: item for item in body["items"]}
    assert by_id[fx.ID_APPLE_ALICE] == {
        "item_id": fx.ID_APPLE_ALICE,
        "name": "apple.com",
        "item_type": "login",
        "username": fx.USERNAME_ALICE,
        "readable_by_garak": True,
        "readable_fields": ["password", "username", "tags"],
        "duplicate_name": True,
        "unreadable_reason": None,
    }
    assert by_id[fx.ID_EMPTY_CARD]["readable_by_garak"] is False
    assert by_id[fx.ID_EMPTY_CARD]["unreadable_reason"] == "unsupported_item_type"
    assert by_id[fx.ID_EMPTY_LOGIN]["unreadable_reason"] == "no_readable_field"
    assert by_id[fx.ID_HIDDEN_ONLY]["readable_by_garak"] is True
    assert by_id[fx.ID_HIDDEN_ONLY]["readable_fields"] == []  # hidden field names are never listed
    assert by_id[fx.ID_ENV_NOTE]["readable_fields"] == ["tag"]  # its text tag field; note KEYs are never parsed into names
    assert by_id[fx.ID_ENV_NOTE]["readable_by_garak"] is True
    assert by_id[fx.ID_AMEX]["duplicate_name"] is False
    fx.assert_no_secrets(json.dumps(body), "list body")
    assert "Hidden answer" not in json.dumps(body) and fx.ENV_KEY not in json.dumps(body)

    status, _, body = fx.post(harness, LIST, {"filter": "readable"}, keys["star"])
    assert all(item["readable_by_garak"] for item in body["items"]) and len(body["items"]) == 5
    status, _, body = fx.post(harness, LIST, {"filter": "unreadable"}, keys["star"])
    assert {item["name"] for item in body["items"]} == {"empty card", "empty login"}
    status, _, body = fx.post(harness, LIST, {"filter": "duplicates"}, keys["star"])
    assert [item["item_id"] for item in body["items"]] == [fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB]
    record = [r for r in harness.read_all_audit_records() if r["operation"] == "list"][-1]
    assert record["result"] == "ok" and record["filter"] == "duplicates" and record["returned"] == 2


def test_list_scope_filters_and_hides_vault_total(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, LIST, {}, keys["narrow_ro"])
    assert body["summary"]["visible_total"] == 4
    assert body["summary"]["vault_total"] is None
    assert body["summary"]["duplicate_name_groups"] == 1 and body["summary"]["duplicate_items_total"] == 2
    assert {item["name"] for item in body["items"]} == {"apple.com", "Amex UK", "env note"}
    status, _, body = fx.post(harness, LIST, {}, keys["one_apple"])
    assert body["summary"]["vault_total"] is None
    assert body["summary"]["visible_total"] == 2
    assert body["summary"]["duplicate_name_groups"] == 1
    assert body["summary"]["readable_unambiguous"] == 0
    assert all(item["duplicate_name"] is True for item in body["items"])
    status, _, body = fx.post(harness, LIST, {}, keys["empty"])
    assert status == 200
    assert body["items"] == [] and body["summary"]["visible_total"] == 0 and body["summary"]["vault_total"] is None
    audit_blob = json.dumps(harness.read_all_audit_records())
    fx.assert_no_secrets(audit_blob, "audit")
    assert all(u not in audit_blob for u in fx.USERNAMES)


def test_list_pagination_is_deterministic(harness: TestHarness):
    keys = _setup(harness)
    status, _, body = fx.post(harness, LIST, {"limit": 3, "offset": 0}, keys["star"])
    assert [i["name"] for i in body["items"]] == ["Amex UK", "apple.com", "apple.com"] and body["truncated"] is True
    status, _, body = fx.post(harness, LIST, {"limit": 3, "offset": 3}, keys["star"])
    assert [i["name"] for i in body["items"]] == ["empty card", "empty login", "env note"] and body["truncated"] is True
    status, _, body = fx.post(harness, LIST, {"limit": 3, "offset": 6}, keys["star"])
    assert [i["name"] for i in body["items"]] == ["hidden only"] and body["truncated"] is False
    status, _, body = fx.post(harness, LIST, {"limit": 3, "offset": 100}, keys["star"])
    assert body["items"] == [] and body["truncated"] is False
    # The summary always describes the whole visible set, not the page.
    assert body["summary"]["visible_total"] == 7


def test_list_validation_and_auth(harness: TestHarness):
    keys = _setup(harness)
    bad = [
        b"[]",
        b'{"filter": "everything"}',
        b'{"filter": 3}',
        b'{"limit": 0}',
        b'{"limit": 1001}',
        b'{"limit": "5"}',
        b'{"offset": -1}',
        b'{"offset": 1.5}',
        b'{"filter": "all", "extra": true}',
        b"{not json",
        b'{"limit": null, "offset": null, "filter": null, "x": 1}',
    ]
    for raw in bad:
        status, _, body = fx.post(harness, LIST, raw, keys["star"])
        assert status == 400, raw
        assert body["error"]["code"].startswith("bad_request")
    assert harness.vault.sync_count == 0
    status, _, body = fx.post(harness, LIST, {"filter": None, "limit": None, "offset": None}, keys["star"])
    assert status == 200 and body["summary"]["visible_total"] == 7
    status, _, body = fx.post(harness, LIST, {}, "gk_bogus.token")
    assert status == 401 and body["error"]["code"] == "unauthorized"
    resp = harness.service.handle_list(peer_ip="192.0.2.9", auth_header="Bearer " + keys["star"], content_type="application/json", raw_body=b"{}")
    assert resp.status == 403 and resp.body["error"]["code"] == "source_denied"
    assert parse_and_validate_list_body("application/json", b"{}", max_body_bytes=4096) == ("all", 200, 0)


def test_search_and_list_fail_closed_on_audit_or_vault_errors(harness: TestHarness, monkeypatch):
    keys = _setup(harness)
    from garak.errors import AuditUnavailableError

    def fail(_record):
        raise AuditUnavailableError("unavailable")

    monkeypatch.setattr(harness.service.audit, "write", fail)
    for path, body in ((SEARCH, {"query": "a"}), (LIST, {})):
        status, _, resp = fx.post(harness, path, body, keys["star"])
        assert status == 503 and resp["error"]["code"] == "unavailable"
    monkeypatch.undo()
    harness.service.vault.upstream_down = True
    harness.clock.advance(1000.0)
    for path, body in ((SEARCH, {"query": "a"}), (LIST, {})):
        status, _, resp = fx.post(harness, path, body, keys["star"])
        assert status == 503 and resp["error"]["code"] == "unavailable", path
        assert "matches" not in resp and "items" not in resp


def test_admin_inventory_over_unix_socket(harness: TestHarness):
    _setup(harness)
    harness.home_dir.chmod(0o700)
    server = AdminSocketServer(harness.config.admin_socket_path, harness.service, root=harness.home_dir)
    server.start()
    try:
        client = AdminClient(harness.config.admin_socket_path)
        inventory = client.inventory()
        assert set(inventory) == {"request_id", "summary", "duplicate_name_groups", "truncated"}
        # Unscoped: every live item counts, vault_total included.
        assert inventory["summary"] == {
            "visible_total": 7,
            "readable_by_garak": 5,
            "readable_unambiguous": 3,
            "login_with_username": 3,
            "duplicate_name_groups": 1,
            "duplicate_items_total": 2,
            "vault_total": 7,
        }
        assert inventory["duplicate_name_groups"] == [
            {
                "name": "apple.com",
                "count": 2,
                "items": [
                    {"item_id": fx.ID_APPLE_ALICE, "item_type": "login"},
                    {"item_id": fx.ID_APPLE_BOB, "item_type": "login"},
                ],
            }
        ]
        assert inventory["truncated"] is False
        blob = json.dumps(inventory)
        fx.assert_no_secrets(blob, "inventory")
        assert all(u not in blob for u in fx.USERNAMES)  # usernames stay out of the admin report
        record = [r for r in harness.read_all_audit_records() if r["operation"] == "admin_inventory"][-1]
        assert record["result"] == "ok" and record["peer_uid"] == os.geteuid()
        assert record["request_id"] == inventory["request_id"] and record["duplicate_name_groups"] == 1
        fx.assert_no_secrets(json.dumps(harness.read_all_audit_records()), "audit")

        # `garak report --inventory` reads the same data over the socket.
        env = dict(os.environ, GARAK_ADMIN_SOCKET=str(harness.config.admin_socket_path))
        script = Path(__file__).resolve().parents[1] / "bin" / "garak"
        for extra in (["--json"], []):
            proc = subprocess.run(
                [sys.executable, str(script), "report", "--inventory", *extra],
                capture_output=True, text=True, env=env, timeout=30,
            )
            assert proc.returncode == 0, proc.stderr
            assert fx.ID_APPLE_BOB in proc.stdout and fx.PW_APPLE_BOB not in proc.stdout
            fx.assert_no_secrets(proc.stdout + proc.stderr, "cli report --inventory")
            assert all(u not in proc.stdout for u in fx.USERNAMES)
            if extra == ["--json"]:
                parsed = json.loads(proc.stdout)
                assert parsed["summary"]["vault_total"] == 7
                assert parsed["duplicate_name_groups"][0]["name"] == "apple.com"
            else:
                assert "duplicate_name_groups=1" in proc.stdout and "vault_total=7" in proc.stdout
                assert "apple.com x2" in proc.stdout

        # Vault failures map to a fixed admin error, never a traceback.
        harness.service.vault.upstream_down = True
        harness.clock.advance(1000.0)
        with pytest.raises(AdminClientError) as exc:
            client.inventory()
        assert "vault_unavailable" in str(exc.value)
    finally:
        server.stop()


def test_inventory_groups_are_capped(harness: TestHarness):
    from garak.inventory import INVENTORY_GROUP_CAP, duplicate_name_groups
    from garak.vault import summarize_live_items

    items = []
    for i in range(INVENTORY_GROUP_CAP + 3):
        items.append({"id": fx.uuid(1000 + 2 * i), "type": 1, "name": f"dup-{i:04d}", "login": {"password": "x"}})
        items.append({"id": fx.uuid(1001 + 2 * i), "type": 2, "name": f"dup-{i:04d}", "notes": "y"})
    groups, truncated = duplicate_name_groups(summarize_live_items(items))
    assert truncated is True and len(groups) == INVENTORY_GROUP_CAP
    assert groups[0] == {
        "name": "dup-0000",
        "count": 2,
        "items": [
            {"item_id": fx.uuid(1000), "item_type": "login"},
            {"item_id": fx.uuid(1001), "item_type": "secure_note"},
        ],
    }


def test_new_routes_are_post_only_json_endpoints(harness: TestHarness) -> None:
    keys = _setup(harness)
    for path in ("/v1/secrets/rename", "/v1/secrets/search", "/v1/secrets/list"):
        status, _, body = harness.http_request("GET", path)
        assert status == 405 and body["error"] == {"code": "method_not_allowed"}
        status, _, body = harness.http_request("DELETE", path)
        assert status == 405
        bad_body = b'{"filter": "bogus"}' if path.endswith("/list") else b"{}"  # `{}` is a valid list request
        status, _, body = fx.post(harness, path, bad_body, keys["star"])
        assert status == 400 and body["error"]["code"].startswith("bad_request")
        status, _, body = harness.http_request(
            "POST", path, body=b"{}", headers={"Authorization": f"Bearer {keys['star']}", "Content-Type": "text/plain"}
        )
        assert status == 400 and body["error"]["code"].startswith("bad_request")
    for path in ("/v1/secrets", "/v1/items", "/v1/secrets/search/x", "/v1/secrets/list-all"):
        status, _, body = harness.http_request("POST", path, body=b"{}", headers={"Authorization": f"Bearer {keys['star']}", "Content-Type": "application/json"})
        assert status == 404 and body["error"] == {"code": "not_found"}
    assert harness.vault.sync_count == 0
