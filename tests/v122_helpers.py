"""Shared v1.2.2 fixtures: standard vault items, keys, and secret sentinels.

Every password, custom field value, and note value below is a sentinel that
must never appear in an error body, metadata response, audit record, alert, or
CLI stderr line.
"""

from __future__ import annotations

import json
import os
from typing import Any

from tests.conftest import TestHarness

UUID_PREFIX = "11111111-1111-4111-8111-"


def uuid(n: int) -> str:
    return f"{UUID_PREFIX}{n:012d}"


ID_APPLE_ALICE = uuid(1)
ID_APPLE_BOB = uuid(2)
ID_AMEX = uuid(3)
ID_ENV_NOTE = uuid(4)
ID_EMPTY_CARD = uuid(5)
ID_DELETED = uuid(6)
ID_HIDDEN_ONLY = uuid(7)
ID_EMPTY_LOGIN = uuid(8)

USERNAME_ALICE = "alice.user@example.invalid"
USERNAME_BOB = "bob.user@example.invalid"
USERNAME_AMEX = "amex-user@example.invalid"

PW_APPLE_ALICE = "fixture-pw-apple-alice-5f1"
PW_APPLE_BOB = "fixture-pw-apple-bob-5f2"
PW_AMEX = "fixture-pw-amex-5f3"
PW_DELETED = "fixture-pw-deleted-5f4"
HIDDEN_VALUE = "fixture-hidden-value-5f5"
ENV_VALUE = "fixture-env-value-5f6"
ENV_KEY = "FIXTURE_API_KEY"

SECRET_SENTINELS = (
    PW_APPLE_ALICE,
    PW_APPLE_BOB,
    PW_AMEX,
    PW_DELETED,
    HIDDEN_VALUE,
    ENV_VALUE,
)
USERNAMES = (USERNAME_ALICE, USERNAME_BOB, USERNAME_AMEX)


def standard_items() -> list[dict[str, Any]]:
    """Two duplicate apple.com logins, a unique login, a tagged .env note, an
    unreadable card, plus deleted/hidden-only/empty edge items."""
    return [
        {
            "id": ID_APPLE_ALICE,
            "type": 1,
            "name": "apple.com",
            "login": {"username": USERNAME_ALICE, "password": PW_APPLE_ALICE},
            "folderId": "folder-personal",
            "fields": [
                {"name": "tags", "type": 0, "value": "personal, email"},
                {"name": "Hidden answer", "type": 1, "value": HIDDEN_VALUE},
            ],
        },
        {
            "id": ID_APPLE_BOB,
            "type": 1,
            "name": "apple.com",
            "login": {"username": USERNAME_BOB, "password": PW_APPLE_BOB},
            "folderId": "folder-personal",
            "fields": [
                {"name": "tag", "type": 1, "value": "personal-hidden-not-a-tag"},
            ],
        },
        {
            "id": ID_AMEX,
            "type": 1,
            "name": "Amex UK",
            "login": {"username": USERNAME_AMEX, "password": PW_AMEX},
            "collectionIds": ["coll-work"],
        },
        {
            "id": ID_ENV_NOTE,
            "type": 2,
            "name": "env note",
            "notes": f"# comment\nexport {ENV_KEY}={ENV_VALUE}\n",
            "fields": [{"name": "tag", "type": 0, "value": "env"}],
        },
        {"id": ID_EMPTY_CARD, "type": 3, "name": "empty card", "card": {}},
        {
            "id": ID_DELETED,
            "type": 1,
            "name": "apple.com",
            "login": {"password": PW_DELETED},
            "deletedDate": "2026-01-01T00:00:00.000Z",
        },
        {
            "id": ID_HIDDEN_ONLY,
            "type": 2,
            "name": "hidden only",
            "fields": [{"name": "Secret", "type": 1, "value": HIDDEN_VALUE}],
        },
        {"id": ID_EMPTY_LOGIN, "type": 1, "name": "empty login", "login": {}},
    ]


def populate_vault(harness: TestHarness) -> None:
    harness.vault.set_items(standard_items())
    harness.vault.folders = {"folder-personal": "Personal"}
    harness.vault.collections = {"coll-work": "Work"}


def issue_keys(harness: TestHarness) -> dict[str, dict[str, Any]]:
    """Return tokens: unscoped read-write, narrow read-only, narrow read-write, empty scope."""
    service = harness.service
    uid = os.geteuid()
    star = service.admin_create_key(agent_id="v122-star", agent_name="Star", scopes=["*"], peer_uid=uid)
    service.admin_set_role(agent_id="v122-star", role="read-write", peer_uid=uid)
    narrow_ro = service.admin_create_key(
        agent_id="v122-narrow-ro", agent_name="Narrow RO", scopes=["apple.com", "Amex UK", "env note"], peer_uid=uid
    )
    narrow_rw = service.admin_create_key(
        agent_id="v122-narrow-rw", agent_name="Narrow RW", scopes=["apple.com", "env note"], peer_uid=uid
    )
    service.admin_set_role(agent_id="v122-narrow-rw", role="read-write", peer_uid=uid)
    one_apple = service.admin_create_key(
        agent_id="v122-one-name", agent_name="Single Name", scopes=["apple.com"], peer_uid=uid
    )
    empty = service.admin_create_key(agent_id="v122-empty", agent_name="Empty", scopes=[], peer_uid=uid)
    return {
        "star": star["token"],
        "narrow_ro": narrow_ro["token"],
        "narrow_rw": narrow_rw["token"],
        "one_apple": one_apple["token"],
        "empty": empty["token"],
    }


def post(
    harness: TestHarness,
    path: str,
    body: Any,
    token: str | None,
    *,
    peer: str = "127.0.0.1",
) -> tuple[int, dict[str, str], dict[str, Any]]:
    raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    status, resp_headers, resp_body = harness.http_request("POST", path, body=raw, headers=headers)
    return status, resp_headers, resp_body


def assert_no_secrets(blob: str, surface: str) -> None:
    for sentinel in SECRET_SENTINELS:
        assert sentinel not in blob, f"LEAK on {surface}: {sentinel[:20]!r}"
