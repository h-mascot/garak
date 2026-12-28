"""v1.2.2 CLI surface and client transport for get/rename/search/list."""

from __future__ import annotations

import io
import json

import pytest

from garak import client
from garak.cli import _build_parser, main
from garak.client import (
    EXIT_AUTH_OR_SOURCE,
    EXIT_NOT_FOUND_OR_UNSUPPORTED,
    EXIT_OK,
    EXIT_TRANSIENT_OR_TRANSPORT,
    EXIT_USAGE_OR_UNSAFE,
    ClientResult,
    list_secrets,
    rename_secret,
    search_secrets,
)
from tests import v122_helpers as fx


def test_parser_get_and_rename_item_selectors() -> None:
    parser = _build_parser()
    args = parser.parse_args(["get", "apple.com", "--match-username", fx.USERNAME_BOB])
    assert (args.name, args.match_username, args.item_id, args.field_name, args.username) == (
        "apple.com", fx.USERNAME_BOB, None, None, False
    )
    args = parser.parse_args(["get", "apple.com", "--item-id", fx.ID_APPLE_BOB.upper(), "--username", "--check"])
    assert args.item_id == fx.ID_APPLE_BOB and args.username and args.check
    args = parser.parse_args(["rename", "apple.com", "apple.com (bob)", "--item-id", fx.ID_APPLE_BOB])
    assert (args.name, args.new_name, args.item_id, args.match_username) == ("apple.com", "apple.com (bob)", fx.ID_APPLE_BOB, None)
    for argv in (
        ["get", "apple.com", "--match-username", "a", "--item-id", fx.ID_APPLE_BOB],
        ["get", "apple.com", "--item-id", "not-a-uuid"],
        ["rename", "a", "b", "--match-username", "a", "--item-id", fx.ID_APPLE_BOB],
        ["search", "--limit", "0"],
        ["search", "--limit", "201"],
        ["list", "--limit", "1001"],
        ["list", "--filter", "everything"],
        ["list", "--offset", "-1"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)


def test_parser_search_list_and_report_inventory() -> None:
    parser = _build_parser()
    args = parser.parse_args(["search"])
    assert (args.query, args.tag, args.limit, args.json) == (None, None, None, False)
    args = parser.parse_args(["search", "--query", "apple", "--tag", "Personal", "--limit", "10", "--json"])
    assert (args.query, args.tag, args.limit, args.json) == ("apple", "Personal", 10, True)
    args = parser.parse_args(["list"])
    assert (args.item_filter, args.limit, args.offset, args.summary_only, args.json) == ("all", None, None, False, False)
    args = parser.parse_args(["list", "--filter", "duplicates", "--summary-only", "--limit", "5", "--offset", "2", "--json"])
    assert (args.item_filter, args.limit, args.offset, args.summary_only, args.json) == ("duplicates", 5, 2, True, True)
    args = parser.parse_args(["report", "--inventory", "--json", "--socket", "/tmp/x.sock"])
    assert args.inventory and args.json and str(args.socket) == "/tmp/x.sock"
    args = parser.parse_args(["report"])
    assert args.inventory is False


def _env() -> dict[str, str]:
    return {"GARAK_URL": "http://127.0.0.1:18110", "GARAK_API_KEY": "gk_fixture"}


def test_get_prints_structured_candidates_to_stderr_and_exits_4(monkeypatch) -> None:
    candidates = (
        {"item_id": fx.ID_APPLE_ALICE, "username": fx.USERNAME_ALICE, "item_type": "login"},
        {"item_id": fx.ID_APPLE_BOB, "username": fx.USERNAME_BOB, "item_type": "login"},
    )

    def fake_fetch(**kwargs):
        assert kwargs["match_username"] is None and kwargs["item_id"] is None
        return ClientResult(EXIT_NOT_FOUND_OR_UNSUPPORTED, 409, "req_5123456789abcdef01234567", "ambiguous_item", candidates=candidates, truncated=False)

    monkeypatch.setattr(client, "fetch_secret", fake_fetch)
    out, err = io.BytesIO(), io.StringIO()
    code = client.run_get_command(item_name="apple.com", env=_env(), stdout_bin=out, stderr_txt=err, stdout_is_tty=False)
    assert code == 4 and out.getvalue() == b""
    lines = err.getvalue().splitlines()
    assert lines[0] == "ambiguous_item request_id=req_5123456789abcdef01234567"
    assert lines[1] == f"  candidate 1: item_id={fx.ID_APPLE_ALICE} item_type=login username={fx.USERNAME_ALICE}"
    assert lines[2] == f"  candidate 2: item_id={fx.ID_APPLE_BOB} item_type=login username={fx.USERNAME_BOB}"
    assert lines[3] == "hint: retry with --match-username USERNAME or --item-id UUID"


def test_get_passes_selectors_and_keeps_legacy_error_lines(monkeypatch) -> None:
    seen: dict[str, object] = {}

    def fake_fetch(**kwargs):
        seen.update(kwargs)
        return ClientResult(EXIT_OK, 200, "req_5123456789abcdef01234567", "ok", value=fx.PW_APPLE_BOB, ok=True)

    monkeypatch.setattr(client, "fetch_secret", fake_fetch)
    out, err = io.BytesIO(), io.StringIO()
    code = client.run_get_command(item_name="apple.com", match_username=fx.USERNAME_BOB, env=_env(), stdout_bin=out, stderr_txt=err, stdout_is_tty=False)
    assert code == 0 and out.getvalue() == fx.PW_APPLE_BOB.encode()
    assert seen["match_username"] == fx.USERNAME_BOB and seen["item_id"] is None
    # The legacy single-line failure format is unchanged for non-structured errors.
    monkeypatch.setattr(client, "fetch_secret", lambda **_k: ClientResult(EXIT_AUTH_OR_SOURCE, 403, None, "role_denied"))
    err = io.StringIO()
    code = client.run_get_command(item_name="x", env=_env(), stdout_bin=io.BytesIO(), stderr_txt=err, stdout_is_tty=False)
    assert code == 3 and err.getvalue() == "role_denied\n"


def test_rename_command_output_and_exit_codes(monkeypatch) -> None:
    seen: dict[str, object] = {}

    def ok(**kwargs):
        seen.update(kwargs)
        return ClientResult(EXIT_OK, 200, "req_5123456789abcdef01234567", "renamed", ok=True, data={
            "item_id": fx.ID_APPLE_BOB, "old_name": "apple.com", "new_name": "apple.com (bob)", "request_id": "req_5123456789abcdef01234567"})

    monkeypatch.setattr(client, "rename_secret", ok)
    out, err = io.StringIO(), io.StringIO()
    code = client.run_rename_command(item_name="apple.com", new_name="apple.com (bob)", item_id=fx.ID_APPLE_BOB, env=_env(), stdout_txt=out, stderr_txt=err)
    assert code == 0 and err.getvalue() == ""
    assert out.getvalue() == f"renamed item_id={fx.ID_APPLE_BOB} old_name=apple.com new_name=apple.com (bob) request_id=req_5123456789abcdef01234567\n"
    assert seen["item_id"] == fx.ID_APPLE_BOB and seen["match_username"] is None
    for result, expected in (
        (ClientResult(EXIT_AUTH_OR_SOURCE, 403, None, "role_denied"), (3, "role_denied\n")),
        (ClientResult(EXIT_AUTH_OR_SOURCE, 403, None, "scope_denied"), (3, "scope_denied\n")),
        (ClientResult(EXIT_NOT_FOUND_OR_UNSUPPORTED, 404, None, "not_found"), (4, "not_found\n")),
        (ClientResult(EXIT_NOT_FOUND_OR_UNSUPPORTED, 409, None, "target_name_exists"), (4, "target_name_exists\n")),
    ):
        monkeypatch.setattr(client, "rename_secret", (lambda r: lambda **_k: r)(result))
        err = io.StringIO()
        code = client.run_rename_command(item_name="a", new_name="b", env=_env(), stdout_txt=io.StringIO(), stderr_txt=err)
        assert (code, err.getvalue()) == expected
    err = io.StringIO()
    code = client.run_rename_command(item_name="a", new_name="b", env={}, stdout_txt=io.StringIO(), stderr_txt=err)
    assert code == EXIT_USAGE_OR_UNSAFE and err.getvalue() == "missing_env\n"


def test_search_and_list_command_rendering(monkeypatch) -> None:
    payload = {
        "matches": [
            {"item_id": fx.ID_APPLE_ALICE, "name": "apple.com", "item_type": "login", "username": fx.USERNAME_ALICE, "folder": "Personal", "tags": ["personal", "email"], "duplicate_name": True},
            {"item_id": fx.ID_ENV_NOTE, "name": "env note", "item_type": "secure_note", "username": None, "folder": None, "tags": [], "duplicate_name": False},
        ],
        "total_matched": 3,
        "truncated": True,
        "request_id": "req_5123456789abcdef01234567",
    }
    seen: dict[str, object] = {}

    def fake_search(**kwargs):
        seen.update(kwargs)
        return ClientResult(EXIT_OK, 200, payload["request_id"], "ok", ok=True, data=payload)

    monkeypatch.setattr(client, "search_secrets", fake_search)
    out, err = io.StringIO(), io.StringIO()
    code = client.run_search_command(query="apple", tag="personal", limit=2, env=_env(), stdout_txt=out, stderr_txt=err)
    assert code == 0
    assert out.getvalue().splitlines() == [
        f"apple.com\tlogin\t{fx.USERNAME_ALICE}\tPersonal\tpersonal,email [duplicate]",
        "env note\tsecure_note\t-\t-\t-",
    ]
    assert err.getvalue().startswith("matched 3 items, showing 2 (truncated")
    assert seen == {"query": "apple", "tag": "personal", "limit": 2, "timeout": seen["timeout"], "broker_url": _env()["GARAK_URL"], "api_key": "gk_fixture"}
    out, err = io.StringIO(), io.StringIO()
    code = client.run_search_command(query="apple", as_json=True, env=_env(), stdout_txt=out, stderr_txt=err)
    assert code == 0 and json.loads(out.getvalue()) == payload and err.getvalue() == ""

    list_payload = {
        "summary": {"visible_total": 2, "readable_by_garak": 2, "readable_unambiguous": 1, "login_with_username": 1, "duplicate_name_groups": 1, "duplicate_items_total": 1, "vault_total": None},
        "items": [
            {"item_id": fx.ID_APPLE_ALICE, "name": "apple.com", "item_type": "login", "username": fx.USERNAME_ALICE, "readable_by_garak": True, "readable_fields": ["password", "username"], "duplicate_name": True, "unreadable_reason": None},
            {"item_id": fx.ID_EMPTY_CARD, "name": "empty card", "item_type": "card", "username": None, "readable_by_garak": False, "readable_fields": [], "duplicate_name": False, "unreadable_reason": "unsupported_item_type"},
        ],
        "truncated": False,
        "request_id": "req_5123456789abcdef01234567",
    }
    monkeypatch.setattr(client, "list_secrets", lambda **_k: ClientResult(EXIT_OK, 200, list_payload["request_id"], "ok", ok=True, data=list_payload))
    out, err = io.StringIO(), io.StringIO()
    code = client.run_list_command(item_filter="duplicates", limit=1, offset=1, env=_env(), stdout_txt=out, stderr_txt=err)
    assert code == 0
    lines = out.getvalue().splitlines()
    assert lines[0] == "visible_total=2 readable_by_garak=2 readable_unambiguous=1 login_with_username=1 duplicate_name_groups=1 duplicate_items_total=1 vault_total=none"
    assert lines[1] == f"apple.com\tlogin\t{fx.USERNAME_ALICE}\treadable\tpassword,username\t- [duplicate]"
    assert lines[2] == "empty card\tcard\t-\tunreadable\t-\tunsupported_item_type"
    assert err.getvalue() == "filter=duplicates request_id=req_5123456789abcdef01234567\n"
    out, err = io.StringIO(), io.StringIO()
    code = client.run_list_command(summary_only=True, env=_env(), stdout_txt=out, stderr_txt=err)
    assert code == 0 and len(out.getvalue().splitlines()) == 1
    out, err = io.StringIO(), io.StringIO()
    code = client.run_list_command(as_json=True, env=_env(), stdout_txt=out, stderr_txt=err)
    assert code == 0 and json.loads(out.getvalue()) == list_payload


def test_search_requires_a_filter_at_the_cli_level(monkeypatch) -> None:
    err = io.StringIO()
    monkeypatch.setattr("sys.stderr", err)
    monkeypatch.setattr("sys.stdout", io.StringIO())
    assert main(["search"]) == EXIT_USAGE_OR_UNSAFE
    assert "requires --query and/or --tag" in err.getvalue()
    err = io.StringIO()
    monkeypatch.setattr("sys.stderr", err)
    assert main(["rename", "a", "b"]) == EXIT_USAGE_OR_UNSAFE  # missing env
    assert err.getvalue() == "missing_env\n"


def test_client_validation_labels_before_any_socket() -> None:
    base = {"broker_url": "http://127.0.0.1:18110", "api_key": "gk_x"}
    assert rename_secret(**base, item_name="a", new_name="b", match_username="u", item_id=fx.ID_APPLE_BOB).label == "conflicting_item_selector"
    assert rename_secret(**base, item_name="a", new_name="").label == "missing_new_name"
    assert search_secrets(**base).label == "missing_search_filter"
    assert search_secrets(**base, query="a", limit=0).label == "invalid_limit"
    assert search_secrets(**base, query="a", limit=201).label == "invalid_limit"
    assert search_secrets(**base, query="a", limit=True).label == "invalid_limit"
    assert list_secrets(**base, item_filter="nope").label == "invalid_filter"
    assert list_secrets(**base, limit=1001).label == "invalid_limit"
    assert list_secrets(**base, offset=-1).label == "invalid_offset"
    assert list_secrets(broker_url="http://127.0.0.1:18110", api_key="").label == "missing_configuration"
    for result in (
        rename_secret(**base, item_name="a", new_name="b", match_username="u", item_id=fx.ID_APPLE_BOB),
        search_secrets(**base),
        list_secrets(**base, item_filter="nope"),
    ):
        assert result.exit_code == EXIT_USAGE_OR_UNSAFE


def test_client_error_envelope_parsing_and_candidate_sanitizing() -> None:
    assert client._safe_broker_error({"error": {"code": "not_found"}}) == "not_found"
    assert client._safe_broker_error({"error": "ambiguous_item"}) == "ambiguous_item"
    assert client._safe_broker_error({"error": "made-up-code"}) == "error"
    assert client._safe_broker_error({"error": {"code": "made-up-code"}, "message": "x"}) == "error"
    assert client._safe_broker_error(None) == "error"
    raw = {
        "error": "ambiguous_item",
        "candidates": [
            {"item_id": fx.ID_APPLE_BOB, "username": fx.USERNAME_BOB, "item_type": "login"},
            {"item_id": "bad id with spaces", "username": "x", "item_type": "login"},
            {"item_id": fx.ID_AMEX, "username": 5, "item_type": "weird"},
            "not a dict",
        ],
        "truncated": "yes",
    }
    candidates, truncated = client._safe_candidates(raw)
    assert candidates == (
        {"item_id": fx.ID_APPLE_BOB, "username": fx.USERNAME_BOB, "item_type": "login"},
        {"item_id": fx.ID_AMEX, "username": None, "item_type": "other"},
    )
    assert truncated is False
    many = {"error": "ambiguous_item", "candidates": [{"item_id": fx.uuid(i), "username": None, "item_type": "login"} for i in range(40)], "truncated": True}
    candidates, truncated = client._safe_candidates(many)
    assert len(candidates) == 25 and truncated is True
    assert client._safe_candidates({"error": "not_found"}) == ((), False)


class _FakeConnection:
    def __init__(self, response):
        self.requests: list[tuple[str, dict]] = []
        self._response = response

    def request(self, method, path, body=None, headers=None, **_kw):
        self.requests.append((path, json.loads(body.decode()) if body else None))

    def getresponse(self):
        return self._response

    def close(self):
        return None


class _FakeResponse:
    def __init__(self, status: int, payload: bytes) -> None:
        self.status = status
        self._payload = payload

    def read(self, _limit: int = -1) -> bytes:
        return self._payload


def test_client_posts_exact_payloads_to_the_new_routes(monkeypatch) -> None:
    conn = _FakeConnection(_FakeResponse(200, json.dumps({"item_id": fx.ID_APPLE_BOB, "old_name": "a", "new_name": "b", "request_id": "req_5123456789abcdef01234567"}).encode()))
    monkeypatch.setattr(client.http.client, "HTTPConnection", lambda *_a, **_k: conn)
    result = rename_secret(broker_url="http://127.0.0.1:18110", api_key="gk_x", item_name="a", new_name="b")
    assert result.exit_code == 0 and result.ok and result.data["item_id"] == fx.ID_APPLE_BOB
    assert conn.requests == [("/v1/secrets/rename", {"name": "a", "new_name": "b", "match_username": None, "item_id": None})]

    conn = _FakeConnection(_FakeResponse(200, json.dumps({"matches": [], "total_matched": 0, "truncated": False, "request_id": "req_5123456789abcdef01234567"}).encode()))
    monkeypatch.setattr(client.http.client, "HTTPConnection", lambda *_a, **_k: conn)
    result = search_secrets(broker_url="http://127.0.0.1:18110", api_key="gk_x", tag="Personal")
    assert result.exit_code == 0 and result.data["total_matched"] == 0
    assert conn.requests == [("/v1/secrets/search", {"tag": "Personal"})]

    conn = _FakeConnection(_FakeResponse(200, json.dumps({"summary": {}, "items": [], "truncated": False, "request_id": "req_5123456789abcdef01234567"}).encode()))
    monkeypatch.setattr(client.http.client, "HTTPConnection", lambda *_a, **_k: conn)
    result = list_secrets(broker_url="http://127.0.0.1:18110", api_key="gk_x")
    assert result.exit_code == 0
    assert conn.requests == [("/v1/secrets/list", {"filter": "all"})]

    # A malformed 200 is an invalid response, never a crash or a leaked body.
    conn = _FakeConnection(_FakeResponse(200, b'{"unexpected": true}'))
    monkeypatch.setattr(client.http.client, "HTTPConnection", lambda *_a, **_k: conn)
    result = list_secrets(broker_url="http://127.0.0.1:18110", api_key="gk_x")
    assert result.exit_code == EXIT_TRANSIENT_OR_TRANSPORT and result.label == "invalid_response"

    # A structured 409 reaches the caller with candidates; other 4xx keep codes.
    conn = _FakeConnection(_FakeResponse(409, json.dumps({"error": "ambiguous_item", "message": "m", "request_id": "req_5123456789abcdef01234567", "candidates": [{"item_id": fx.ID_APPLE_BOB, "username": fx.USERNAME_BOB, "item_type": "login"}], "truncated": False}).encode()))
    monkeypatch.setattr(client.http.client, "HTTPConnection", lambda *_a, **_k: conn)
    result = rename_secret(broker_url="http://127.0.0.1:18110", api_key="gk_x", item_name="a", new_name="b")
    assert result.exit_code == 4 and result.label == "ambiguous_item" and result.candidates[0]["item_id"] == fx.ID_APPLE_BOB
    conn = _FakeConnection(_FakeResponse(403, b'{"error":{"code":"role_denied"},"request_id":"req_5123456789abcdef01234567"}'))
    monkeypatch.setattr(client.http.client, "HTTPConnection", lambda *_a, **_k: conn)
    result = search_secrets(broker_url="http://127.0.0.1:18110", api_key="gk_x", query="a")
    assert result.exit_code == 3 and result.label == "role_denied"
    conn = _FakeConnection(_FakeResponse(302, b""))
    monkeypatch.setattr(client.http.client, "HTTPConnection", lambda *_a, **_k: conn)
    result = list_secrets(broker_url="http://127.0.0.1:18110", api_key="gk_x")
    assert result.exit_code == EXIT_TRANSIENT_OR_TRANSPORT and result.label == "redirect_rejected"
