"""v1.2.2 BitwardenCLIAdapter against a stateful fake ``bw`` executable.

Covers the exact CLI call sequences, stdin-only transport of the encoded item,
index invalidation after rename, and recovery when the post-edit sync loses the
session.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from garak.config import GarakConfig, ListenerAddress
from garak.errors import AmbiguousMatchError, ItemNotFoundError, TargetNameExistsError
from garak.master import FakeMasterProvider
from garak.vault import BitwardenCLIAdapter, FieldSelector
from tests import v122_helpers as fx

FAKE_BW = '''#!/usr/bin/env python3
import base64, json, sys
state_path = {state!r}
calls_path = {calls!r}
with open(state_path, encoding="utf-8") as fh:
    state = json.load(fh)
a = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
def save():
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
def record(stdin=b""):
    with open(calls_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"argv": a, "stdin": base64.b64encode(stdin).decode()}}) + "\\n")
try:
    stdin
except NameError:
    stdin = b""
record(stdin)
if a[0] == "status":
    print(json.dumps({{"serverUrl": {url!r}, "userEmail": {account!r}, "status": "locked"}}))
elif a[0] == "unlock":
    print("fixture-session")
elif a[0] == "sync":
    if state.get("invalidate_sync_after_edit") and state.get("edited"):
        # One session loss, on the first sync after an edit committed.
        state["invalidate_sync_after_edit"] = False
        save()
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    print("Syncing complete.")
elif a[0] == "lock":
    print("fixture vault locked")
elif a[0] == "encode":
    print(base64.b64encode(stdin).decode())
elif a[0] == "list":
    print(json.dumps(state[a[1]]))
elif a[0] == "get":
    matches = [item for item in state["items"] if item["id"] == a[2]]
    if not matches:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == "edit":
    if a[1] == "item" and a[2] in state.get("edit_fail_ids", []):
        print("Edit failed.", file=sys.stderr)
        sys.exit(1)
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    state["items"] = [obj if item["id"] == a[2] else item for item in state["items"]]
    state["edited"] = True
    save()
    print(json.dumps(obj))
else:
    print("unknown command", a, file=sys.stderr)
    sys.exit(1)
'''


def _setup(short_home: Path, **overrides):
    root = short_home.parent
    state = root / "vault.json"
    calls = root / "calls.jsonl"
    binary = root / "fake-bw-v122"
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110)),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_url="https://127.0.0.1:8443",
        vault_account="fixture@example.invalid",
        **overrides,
    )
    state.write_text(json.dumps({
        "items": fx.standard_items(),
        "folders": [{"object": "folder", "id": "folder-personal", "name": "Personal"}],
        "collections": [{"object": "collection", "id": "coll-work", "name": "Work"}],
    }))
    binary.write_text(FAKE_BW.format(state=str(state), calls=str(calls), url=config.vault_url, account=config.vault_account))
    binary.chmod(0o700)
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master="fixture-master"))
    return adapter, state, calls


def _calls(calls: Path) -> list[dict]:
    if not calls.exists():
        return []
    return [json.loads(line) for line in calls.read_text().splitlines() if line.strip()]


def _argv(calls: Path) -> list[list[str]]:
    return [c["argv"] for c in _calls(calls)]


LIST_ITEMS = ["list", "items", "--nointeraction"]
LIST_FOLDERS = ["list", "folders", "--nointeraction"]
LIST_COLLECTIONS = ["list", "collections", "--nointeraction"]
STATUS = ["status", "--nointeraction"]
SYNC = ["sync", "--nointeraction"]
ENCODE = ["encode"]
UNLOCK = ["unlock", "--passwordenv", "GARAK_BW_MASTER", "--raw", "--nointeraction"]


def _get_item(item_id: str) -> list[str]:
    return ["get", "item", item_id, "--nointeraction"]


def _edit_item(item_id: str) -> list[str]:
    return ["edit", "item", item_id, "--nointeraction"]


def _get(adapter: BitwardenCLIAdapter, name: str, **kwargs) -> str:
    return adapter.fetch_field(
        name,
        FieldSelector("password"),
        arrival_monotonic=adapter._clock.monotonic(),
        timeout_seconds=20.0,
        max_value_bytes=65536,
        **kwargs,
    )


def test_qualified_fetch_call_sequences(short_home: Path):
    adapter, _state, calls = _setup(short_home)
    assert _get(adapter, "apple.com", match_username=fx.USERNAME_N3.upper()) == fx.PW_APPLE_N3
    assert _argv(calls) == [STATUS, UNLOCK, SYNC, LIST_ITEMS, _get_item(fx.ID_APPLE_N3)]
    _calls(calls)
    calls.unlink()
    assert _get(adapter, "apple.com", item_id=fx.ID_APPLE_HENRY) == fx.PW_APPLE_HENRY
    assert _argv(calls) == [SYNC, _get_item(fx.ID_APPLE_HENRY)]  # no listing for an explicit id
    calls.unlink()
    with pytest.raises(ItemNotFoundError) as exc:
        _get(adapter, "apple.com", item_id=fx.uuid(404))
    assert exc.value.reason == "item_not_found"
    with pytest.raises(ItemNotFoundError) as exc:
        _get(adapter, "apple.com", item_id=fx.ID_AMEX)
    assert exc.value.reason == "item_name_mismatch"
    with pytest.raises(ItemNotFoundError) as exc:
        _get(adapter, "apple.com", item_id=fx.ID_DELETED)
    assert exc.value.reason == "item_name_mismatch"  # trashed items are never served
    with pytest.raises(ItemNotFoundError) as exc:
        _get(adapter, "apple.com", match_username="nobody")
    assert exc.value.reason == "username_not_found"
    with pytest.raises(AmbiguousMatchError) as exc:
        _get(adapter, "apple.com")
    assert exc.value.reason == "ambiguous_item"
    assert [c["item_id"] for c in exc.value.candidates] == [fx.ID_APPLE_HENRY, fx.ID_APPLE_N3]
    # Only ids, usernames, and types were ever retained from the listing.
    assert all(set(c) == {"item_id", "username", "item_type"} for c in exc.value.candidates)


def test_rename_edits_only_the_name_over_stdin_and_invalidates_index(short_home: Path):
    adapter, state, calls = _setup(short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0)
    original = json.loads(state.read_text())["items"]
    # Warm the name->UUID index through a normal fetch.
    assert _get(adapter, "Amex UK") == fx.PW_AMEX
    assert adapter._index is not None and adapter._index.get("apple.com") == [fx.ID_APPLE_HENRY, fx.ID_APPLE_N3]
    calls.unlink()

    result = adapter.rename_item(
        name="apple.com",
        new_name="apple.com (n3)",
        match_username=fx.USERNAME_N3,
        timeout_seconds=20.0,
    )
    assert result == {"item_id": fx.ID_APPLE_N3, "old_name": "apple.com", "new_name": "apple.com (n3)"}
    assert adapter._index is None  # dropped before anything else could resolve through it
    assert _argv(calls) == [SYNC, LIST_ITEMS, _get_item(fx.ID_APPLE_N3), ENCODE, _edit_item(fx.ID_APPLE_N3), SYNC]

    logged = _calls(calls)
    edit_call = next(c for c in logged if c["argv"][:2] == ["edit", "item"])
    assert edit_call["argv"] == _edit_item(fx.ID_APPLE_N3)
    # The log stores each call's stdin base64-wrapped; the edit's stdin is
    # itself the `bw encode` output, hence the second decode.
    encoded = base64.b64decode(edit_call["stdin"]).decode()
    sent = json.loads(base64.b64decode(encoded))
    source = next(item for item in original if item["id"] == fx.ID_APPLE_N3)
    assert sent == {**source, "name": "apple.com (n3)"}  # full item, name only changed
    encode_call = next(c for c in logged if c["argv"] == ENCODE)
    assert base64.b64decode(encode_call["stdin"]) == json.dumps(sent, separators=(",", ":"), ensure_ascii=False).encode()
    # The encoded (secret-bearing) item never travels in argv.
    assert all(encoded[:24] not in " ".join(c["argv"]) for c in logged)
    assert all(base64.b64encode(fx.PW_APPLE_N3.encode()).decode()[:20] not in " ".join(c["argv"]) for c in logged)

    stored = json.loads(state.read_text())["items"]
    renamed = next(item for item in stored if item["id"] == fx.ID_APPLE_N3)
    assert renamed == {**source, "name": "apple.com (n3)"}
    assert [item for item in stored if item["id"] != fx.ID_APPLE_N3] == [item for item in original if item["id"] != fx.ID_APPLE_N3]

    # Post-rename lookups use a fresh listing: new name unique, old name resolves to the other item.
    assert _get(adapter, "apple.com (n3)") == fx.PW_APPLE_N3
    assert _get(adapter, "apple.com") == fx.PW_APPLE_HENRY


def test_rename_conflicts_and_failures(short_home: Path):
    adapter, state, calls = _setup(short_home)
    with pytest.raises(TargetNameExistsError):
        adapter.rename_item(name="apple.com", new_name="amex uk", match_username=fx.USERNAME_N3, timeout_seconds=20.0)
    with pytest.raises(ItemNotFoundError):
        adapter.rename_item(name="missing", new_name="x", timeout_seconds=20.0)
    with pytest.raises(ItemNotFoundError) as exc:
        adapter.rename_item(name="apple.com", new_name="x", item_id=fx.ID_AMEX, timeout_seconds=20.0)
    assert exc.value.reason == "item_name_mismatch"
    with pytest.raises(AmbiguousMatchError) as exc:
        adapter.rename_item(name="apple.com", new_name="x", timeout_seconds=20.0)
    assert exc.value.candidates and len(exc.value.candidates) == 2
    assert not any(c["argv"][0] == "edit" for c in _calls(calls))
    assert not any(c["argv"][0] == "encode" for c in _calls(calls))
    assert json.loads(state.read_text())["items"] == fx.standard_items()

    # A failing edit surfaces as a vault error and leaves the index gone.
    data = json.loads(state.read_text())
    data["edit_fail_ids"] = [fx.ID_APPLE_HENRY]
    state.write_text(json.dumps(data))
    from garak.errors import VaultError

    with pytest.raises(VaultError) as exc2:
        adapter.rename_item(name="apple.com", new_name="apple.com (henry)", match_username=fx.USERNAME_HENRY, timeout_seconds=20.0)
    assert exc2.value.reason == "edit_operation_failed"
    assert adapter._index is None


def test_rename_recovers_when_post_edit_sync_loses_the_session(short_home: Path):
    adapter, state, calls = _setup(short_home)
    data = json.loads(state.read_text())
    data["invalidate_sync_after_edit"] = 1
    state.write_text(json.dumps(data))
    result = adapter.rename_item(name="apple.com", new_name="apple.com (n3)", match_username=fx.USERNAME_N3, timeout_seconds=20.0)
    assert result["item_id"] == fx.ID_APPLE_N3
    argv = _argv(calls)
    assert argv.count(_edit_item(fx.ID_APPLE_N3)) == 1  # the retry recognised the committed rename
    assert argv.count(UNLOCK) == 2  # status + unlock recovery
    assert argv[-3:] == [UNLOCK, SYNC, LIST_ITEMS]
    assert argv[7:10] == [SYNC, STATUS, UNLOCK]  # failed sync, then recovery
    renamed = next(item for item in json.loads(state.read_text())["items"] if item["id"] == fx.ID_APPLE_N3)
    assert renamed["name"] == "apple.com (n3)" and renamed["login"]["password"] == fx.PW_APPLE_N3


def test_list_items_builds_value_free_catalog(short_home: Path):
    adapter, _state, calls = _setup(short_home)
    catalog = adapter.list_items(arrival_monotonic=adapter._clock.monotonic(), timeout_seconds=20.0)
    assert _argv(calls) == [STATUS, UNLOCK, SYNC, LIST_ITEMS, LIST_FOLDERS]
    assert catalog.folder_names == {"folder-personal": "Personal"}
    assert catalog.collection_names == {}
    by_id = {s.item_id: s for s in catalog.items}
    assert set(by_id) == {fx.ID_APPLE_HENRY, fx.ID_APPLE_N3, fx.ID_AMEX, fx.ID_ENV_NOTE, fx.ID_EMPTY_CARD, fx.ID_HIDDEN_ONLY, fx.ID_EMPTY_LOGIN}
    assert by_id[fx.ID_APPLE_HENRY].tags == ("personal", "email")
    assert by_id[fx.ID_APPLE_N3].tags == ()  # hidden field never indexed
    assert by_id[fx.ID_ENV_NOTE].tags == ("env",) and by_id[fx.ID_ENV_NOTE].has_env_notes
    assert by_id[fx.ID_APPLE_HENRY].text_fields == ("tags",) and by_id[fx.ID_APPLE_HENRY].has_hidden_fields
    assert by_id[fx.ID_AMEX].collection_ids == ("coll-work",)
    assert not any(sentinel in repr(catalog) for sentinel in fx.SECRET_SENTINELS)
    calls.unlink()
    catalog = adapter.list_items(arrival_monotonic=adapter._clock.monotonic(), timeout_seconds=20.0, include_collections=True)
    assert _argv(calls) == [SYNC, LIST_ITEMS, LIST_FOLDERS, LIST_COLLECTIONS]
    assert _calls(calls)[-1]["argv"] == LIST_COLLECTIONS
    assert catalog.collection_names == {"coll-work": "Work"}


def test_get_item_not_found_marker_is_a_404_not_a_503(short_home: Path):
    adapter, _state, _calls_ = _setup(short_home)
    with pytest.raises(ItemNotFoundError):
        _get(adapter, "apple.com", item_id=fx.uuid(777))
    assert _get(adapter, "Amex UK", item_id=fx.ID_AMEX) == fx.PW_AMEX

