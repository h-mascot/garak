from __future__ import annotations

import io
import json
import pytest

from garak.cli import _build_parser
from garak.client import EXIT_USAGE_OR_UNSAFE, fetch_secret
from garak.errors import ItemNotFoundError
from garak.service import parse_and_validate_fetch_body
from garak.vault import BW_ITEM_LOGIN, FieldSelector, extract_field_from_item


def test_extract_username_from_login_item() -> None:
    item = {
        "id": "item-1",
        "type": BW_ITEM_LOGIN,
        "name": "Amex UK",
        "login": {"username": "henry.user", "password": "secret-password"},
    }
    assert (
        extract_field_from_item(item, "Amex UK", FieldSelector(kind="username"))
        == "henry.user"
    )
    assert (
        extract_field_from_item(item, "Amex UK", FieldSelector(kind="password"))
        == "secret-password"
    )


def test_extract_username_missing_or_non_login() -> None:
    no_user = {
        "id": "item-2",
        "type": BW_ITEM_LOGIN,
        "name": "NoUser",
        "login": {"username": "", "password": "pw"},
    }
    with pytest.raises(ItemNotFoundError):
        extract_field_from_item(no_user, "NoUser", FieldSelector(kind="username"))

    note_item = {
        "id": "item-3",
        "type": 2,
        "name": "NoteItem",
        "notes": "KEY=VAL",
    }
    with pytest.raises(ItemNotFoundError):
        extract_field_from_item(note_item, "NoteItem", FieldSelector(kind="username"))


def test_parse_fetch_body_username_selector() -> None:
    body = json.dumps({"name": "Amex UK", "selector": {"kind": "username"}}).encode()
    name, selector, is_check = parse_and_validate_fetch_body(
        content_type="application/json",
        raw_body=body,
        max_body_bytes=4096,
        max_item_name_bytes=512,
        max_field_name_bytes=128,
    )
    assert name == "Amex UK"
    assert selector == FieldSelector(kind="username", name=None)
    assert is_check is False

    bad = json.dumps(
        {"name": "Amex UK", "selector": {"kind": "username", "name": "extra"}}
    ).encode()
    with pytest.raises(ValueError, match="extra_selector_properties"):
        parse_and_validate_fetch_body(
            content_type="application/json",
            raw_body=bad,
            max_body_bytes=4096,
            max_item_name_bytes=512,
            max_field_name_bytes=128,
        )


def test_cli_username_flag_and_mutual_exclusion() -> None:
    parser = _build_parser()
    args = parser.parse_args(["get", "Amex UK", "--username"])
    assert args.name == "Amex UK"
    assert args.username is True
    assert args.field_name is None

    with pytest.raises(SystemExit):
        parser.parse_args(["get", "Amex UK", "--username", "--field", "foo"])

    res = fetch_secret(
        broker_url="http://127.0.0.1:18110",
        api_key="gk_test",
        item_name="Amex UK",
        field_name="foo",
        username=True,
    )
    assert res.exit_code == EXIT_USAGE_OR_UNSAFE
    assert res.label == "conflicting_selector"
