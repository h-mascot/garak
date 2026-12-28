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
    matches = [item for item in state["items"] if item.get("id") == a[2]]
    if not matches:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == "create":
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = "aaaaaaaa-aaaa-4aaa-8aaa-%012x" % (len(state[a[1] + "s"]) + 1)
    state[a[1] + "s"].append(obj)
    save()
    print(json.dumps(obj))
elif a[0] == "edit":
    if a[1] == "item" and a[2] in state.get("edit_fail_ids", []):
        print("Edit failed.", file=sys.stderr)
        sys.exit(1)
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    state["items"] = [obj if item.get("id") == a[2] else item for item in state["items"]]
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
    assert _get(adapter, "apple.com", match_username=fx.USERNAME_BOB.upper()) == fx.PW_APPLE_BOB
    assert _argv(calls) == [STATUS, UNLOCK, SYNC, LIST_ITEMS, _get_item(fx.ID_APPLE_BOB)]
    _calls(calls)
    calls.unlink()
    assert _get(adapter, "apple.com", item_id=fx.ID_APPLE_ALICE) == fx.PW_APPLE_ALICE
    assert _argv(calls) == [SYNC, _get_item(fx.ID_APPLE_ALICE)]  # no listing for an explicit id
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
    assert [c["item_id"] for c in exc.value.candidates] == [fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB]
    # Only ids, usernames, and types were ever retained from the listing.
    assert all(set(c) == {"item_id", "username", "item_type"} for c in exc.value.candidates)


def test_rename_edits_only_the_name_over_stdin_and_invalidates_index(short_home: Path):
    adapter, state, calls = _setup(short_home, fetch_sync_max_age_seconds=60.0, item_index_ttl_seconds=600.0)
    original = json.loads(state.read_text())["items"]
    # Warm the name->UUID index through a normal fetch.
    assert _get(adapter, "Amex UK") == fx.PW_AMEX
    assert adapter._index is not None and adapter._index.get("apple.com") == [fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB]
    calls.unlink()

    result = adapter.rename_item(
        name="apple.com",
        new_name="apple.com (bob)",
        match_username=fx.USERNAME_BOB,
        timeout_seconds=20.0,
    )
    assert result == {"item_id": fx.ID_APPLE_BOB, "old_name": "apple.com", "new_name": "apple.com (bob)"}
    assert adapter._index is None  # dropped before anything else could resolve through it
    assert _argv(calls) == [SYNC, LIST_ITEMS, _get_item(fx.ID_APPLE_BOB), _edit_item(fx.ID_APPLE_BOB), SYNC]

    logged = _calls(calls)
    edit_call = next(c for c in logged if c["argv"][:2] == ["edit", "item"])
    assert edit_call["argv"] == _edit_item(fx.ID_APPLE_BOB)
    # The log stores each call's stdin base64-wrapped; the edit's stdin is
    # itself the base64-encoded UTF-8 JSON payload, hence the second decode.
    encoded = base64.b64decode(edit_call["stdin"]).decode()
    sent = json.loads(base64.b64decode(encoded))
    source = next(item for item in original if item["id"] == fx.ID_APPLE_BOB)
    assert sent == {**source, "name": "apple.com (bob)"}  # full item, name only changed
    assert base64.b64decode(encoded) == json.dumps(sent, separators=(",", ":"), ensure_ascii=False).encode()
    # The encoded (secret-bearing) item never travels in argv.
    assert all(encoded[:24] not in " ".join(c["argv"]) for c in logged)
    assert all(base64.b64encode(fx.PW_APPLE_BOB.encode()).decode()[:20] not in " ".join(c["argv"]) for c in logged)

    stored = json.loads(state.read_text())["items"]
    renamed = next(item for item in stored if item["id"] == fx.ID_APPLE_BOB)
    assert renamed == {**source, "name": "apple.com (bob)"}
    assert [item for item in stored if item["id"] != fx.ID_APPLE_BOB] == [item for item in original if item["id"] != fx.ID_APPLE_BOB]

    # Post-rename lookups use a fresh listing: new name unique, old name resolves to the other item.
    assert _get(adapter, "apple.com (bob)") == fx.PW_APPLE_BOB
    assert _get(adapter, "apple.com") == fx.PW_APPLE_ALICE


def test_rename_conflicts_and_failures(short_home: Path):
    adapter, state, calls = _setup(short_home)
    with pytest.raises(TargetNameExistsError):
        adapter.rename_item(name="apple.com", new_name="amex uk", match_username=fx.USERNAME_BOB, timeout_seconds=20.0)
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
    data["edit_fail_ids"] = [fx.ID_APPLE_ALICE]
    state.write_text(json.dumps(data))
    from garak.errors import VaultError

    with pytest.raises(VaultError) as exc2:
        adapter.rename_item(name="apple.com", new_name="apple.com (alice)", match_username=fx.USERNAME_ALICE, timeout_seconds=20.0)
    assert exc2.value.reason == "edit_operation_failed"
    assert adapter._index is None


def test_rename_recovers_when_post_edit_sync_loses_the_session(short_home: Path):
    adapter, state, calls = _setup(short_home)
    data = json.loads(state.read_text())
    data["invalidate_sync_after_edit"] = 1
    state.write_text(json.dumps(data))
    result = adapter.rename_item(name="apple.com", new_name="apple.com (bob)", match_username=fx.USERNAME_BOB, timeout_seconds=20.0)
    assert result["item_id"] == fx.ID_APPLE_BOB
    argv = _argv(calls)
    assert argv.count(_edit_item(fx.ID_APPLE_BOB)) == 1  # never retries bw edit item post-commit
    assert argv.count(UNLOCK) == 2  # status + unlock recovery
    assert argv[-3:] == [STATUS, UNLOCK, SYNC]  # strictly read-only post-edit sync reconciliation
    assert argv[6:9] == [SYNC, STATUS, UNLOCK]  # failed sync, then recovery
    renamed = next(item for item in json.loads(state.read_text())["items"] if item["id"] == fx.ID_APPLE_BOB)
    assert renamed["name"] == "apple.com (bob)" and renamed["login"]["password"] == fx.PW_APPLE_BOB


def test_rename_b3_replacement_explicit_id_disconnect_and_precommit_pinning(
    short_home: Path,
):
    """Review pass 2 B3:
    - Post-edit recovery when original row A is replaced by row B holding the old name:
      completes read-only sync reconciliation, edits A once and B ZERO times!
    - Explicit `item_id` rename succeeds cleanly when post-edit sync loses session (no item_name_mismatch).
    - Client disconnect (`cancel_event.set()`) during post-edit recovery never aborts as cancelled_before_write
      and never edits B.
    - Pre-commit recovery (when `bw get item A` loses session before edit) stays pinned to A and never edits B.
    """
    import threading

    root = short_home.parent
    state = root / "b3-rename-vault.json"
    calls = root / "b3-rename-calls.jsonl"
    binary = root / "fake-bw-b3-rename"
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_url="https://127.0.0.1:8443",
        vault_account="fixture@example.invalid",
        min_free_disk_bytes=0,
    )
    id_a = fx.uuid(901)
    id_b = fx.uuid(902)
    id_c = fx.uuid(903)
    binary.write_text(
        f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
calls_path = {str(calls)!r}
st = json.load(open(state_path, encoding="utf-8"))
a = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
with open(calls_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(a) + "\\n")
if a[0] == "status":
    print(json.dumps({{"serverUrl": {config.vault_url!r}, "userEmail": {config.vault_account!r}, "status": "locked"}}))
elif a[0] == "unlock":
    print("fixture-session")
elif a[0] == "sync":
    if st.get("post_edit_lock_and_replace") and st.get("edited"):
        st["post_edit_lock_and_replace"] = False
        # Replace edited row A with brand-new row B holding the old name!
        st["items"] = [it for it in st["items"] if it["id"] != {id_a!r}]
        st["items"].append({{"id": {id_b!r}, "type": 1, "name": "target-svc", "login": {{"username": "u", "password": "pw-b"}}}})
        json.dump(st, open(state_path, "w"))
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    if st.get("post_edit_lock_only") and st.get("edited"):
        st["post_edit_lock_only"] = False
        json.dump(st, open(state_path, "w"))
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    print("Syncing complete.")
elif a[0] == "list":
    print(json.dumps(st[a[1]]))
elif a[0] == "get":
    if st.get("pre_edit_get_lock_and_replace") and a[2] == {id_a!r}:
        st["pre_edit_get_lock_and_replace"] = False
        st["items"] = [it for it in st["items"] if it["id"] != {id_a!r}]
        st["items"].append({{"id": {id_b!r}, "type": 1, "name": "target-svc", "login": {{"username": "u", "password": "pw-b"}}}})
        json.dump(st, open(state_path, "w"))
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    matches = [it for it in st["items"] if it["id"] == a[2]]
    if not matches:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == "edit":
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    st["items"] = [obj if it["id"] == a[2] else it for it in st["items"]]
    st["edited"] = True
    json.dump(st, open(state_path, "w"))
    print(json.dumps(obj))
else:
    sys.exit(1)
''',
        encoding="utf-8",
    )
    binary.chmod(0o700)
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master="fixture-master"))

    # 1. Pre-commit session loss on `get item A` when A is replaced by B: pinned to A -> 404, 0 edits of A or B!
    state.write_text(json.dumps({
        "items": [{"id": id_a, "type": 1, "name": "target-svc", "login": {"username": "u", "password": "pw-a"}}],
        "folders": [],
        "pre_edit_get_lock_and_replace": True,
    }))
    calls.write_text("")
    with pytest.raises(ItemNotFoundError):
        adapter.rename_item(name="target-svc", new_name="renamed-svc", timeout_seconds=20.0)
    recorded_pre = [json.loads(ln) for ln in calls.read_text().splitlines()]
    assert not any(cmd[0] == "edit" for cmd in recorded_pre)
    assert next(it for it in json.loads(state.read_text())["items"] if it["id"] == id_b)["name"] == "target-svc"

    # 2. Post-edit session loss + replacement of A by B + client disconnect (`cancel_event.set()`):
    #    1 edit of A, 0 edits of B, returns success for A!
    state.write_text(json.dumps({
        "items": [{"id": id_a, "type": 1, "name": "target-svc", "login": {"username": "u", "password": "pw-a"}}],
        "folders": [],
        "post_edit_lock_and_replace": True,
    }))
    calls.write_text("")
    cancel_ev = threading.Event()
    real_run_bw = adapter._run_bw
    sync_seen = {"n": 0}

    def disconnect_on_post_edit_sync(args, **kw):
        if args and args[0] == "sync":
            sync_seen["n"] += 1
            if sync_seen["n"] == 2:
                # Client disconnects right as post-edit sync loses session!
                cancel_ev.set()
        return real_run_bw(args, **kw)

    adapter._run_bw = disconnect_on_post_edit_sync
    try:
        res = adapter.rename_item(
            name="target-svc",
            new_name="renamed-svc",
            timeout_seconds=20.0,
            cancel_event=cancel_ev,
        )
    finally:
        adapter._run_bw = real_run_bw
    assert res == {"item_id": id_a, "old_name": "target-svc", "new_name": "renamed-svc"}
    recorded_post = [json.loads(ln) for ln in calls.read_text().splitlines()]
    assert recorded_post.count(_edit_item(id_a)) == 1
    assert recorded_post.count(_edit_item(id_b)) == 0
    assert next(it for it in json.loads(state.read_text())["items"] if it["id"] == id_b)["name"] == "target-svc"

    # 3. Explicit `item_id` rename when post-edit sync loses session -> succeeds cleanly (no item_name_mismatch)!
    state.write_text(json.dumps({
        "items": [{"id": id_c, "type": 1, "name": "explicit-old", "login": {"username": "u", "password": "pw-c"}}],
        "folders": [],
        "post_edit_lock_only": True,
    }))
    calls.write_text("")
    res_explicit = adapter.rename_item(
        name="explicit-old",
        new_name="explicit-new",
        item_id=id_c,
        timeout_seconds=20.0,
    )
    assert res_explicit == {"item_id": id_c, "old_name": "explicit-old", "new_name": "explicit-new"}
    recorded_exp = [json.loads(ln) for ln in calls.read_text().splitlines()]
    assert recorded_exp.count(_edit_item(id_c)) == 1


def test_rename_i5_post_edit_sync_timeout_or_deadline_expiry_invalidates_freshness(
    short_home: Path,
):
    """Review pass 2 I5:
    - Separate remote vs local snapshots (list/get read local; only sync copies remote -> local).
    - Once `bw edit item` commits to remote, pre-edit `_sync_ok` and `_index` are cleared BEFORE
      post-edit sync runs. If post-edit sync times out OR deadline expires before post-edit sync spawns,
      a subsequent `fetch_field` cannot reuse pre-edit freshness and must sync remote -> local!
    """
    from garak.clock import FakeClock
    from garak.errors import VaultUnavailableError

    clock = FakeClock(monotonic_start=500.0)
    root = short_home.parent
    state = root / "i5-rename-vault.json"
    calls = root / "i5-rename-calls.jsonl"
    binary = root / "fake-bw-i5-rename"
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_url="https://127.0.0.1:8443",
        vault_account="fixture@example.invalid",
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    item_id = fx.uuid(950)
    state.write_text(json.dumps({
        "remote_items": [{"id": item_id, "type": 1, "name": "before-rename", "login": {"password": "pw-i5"}}],
        "local_items": [],
        "timeout_next_post_edit_sync": False,
    }))
    binary.write_text(
        f'''#!/usr/bin/env python3
import base64, copy, json, sys, time
state_path = {str(state)!r}
calls_path = {str(calls)!r}
st = json.load(open(state_path, encoding="utf-8"))
a = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
with open(calls_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(a) + "\\n")
if a[0] == "status":
    print(json.dumps({{"serverUrl": {config.vault_url!r}, "userEmail": {config.vault_account!r}, "status": "locked"}}))
elif a[0] == "unlock":
    print("sess-i5")
elif a[0] == "sync":
    if st.get("timeout_next_post_edit_sync"):
        st["timeout_next_post_edit_sync"] = False
        json.dump(st, open(state_path, "w"))
        time.sleep(3.0)
        sys.exit(0)
    st["local_items"] = copy.deepcopy(st["remote_items"])
    json.dump(st, open(state_path, "w"))
    print("Syncing complete.")
elif a[0] == "list":
    print(json.dumps(st["local_items"]))
elif a[0] == "get":
    matches = [it for it in st["local_items"] if it["id"] == a[2]]
    if not matches:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == "edit":
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    # Commit ONLY to remote_items; local_items still holds old snapshot until post-edit sync succeeds!
    st["remote_items"] = [obj if it["id"] == a[2] else it for it in st["remote_items"]]
    if st.get("arm_sync_timeout_on_edit"):
        st["arm_sync_timeout_on_edit"] = False
        st["timeout_next_post_edit_sync"] = True
    json.dump(st, open(state_path, "w"))
    print(json.dumps(obj))
else:
    sys.exit(1)
''',
        encoding="utf-8",
    )
    binary.chmod(0o700)
    adapter = BitwardenCLIAdapter(config, FakeMasterProvider(master="fixture-master"), clock=clock)

    # Warm session, sync freshness, and index.
    assert adapter.fetch_field(
        "before-rename", FieldSelector("password"),
        arrival_monotonic=clock.monotonic(), timeout_seconds=20.0, max_value_bytes=65536,
    ) == "pw-i5"
    assert adapter._sync_ok is True and adapter._index is not None

    # 1. Post-edit sync times out (`bw_timeout`): `_sync_ok` MUST be False and `_index` None!
    st = json.loads(state.read_text())
    st["arm_sync_timeout_on_edit"] = True
    state.write_text(json.dumps(st))
    with pytest.raises(VaultUnavailableError, match="bw_timeout"):
        adapter.rename_item(
            name="before-rename",
            new_name="after-timeout-rename",
            timeout_seconds=1.5,
            deadline=clock.monotonic() + 1.5,
        )
    assert adapter._sync_ok is False
    assert adapter._index is None
    # Local snapshot still has "before-rename", so if fetch reused pre-edit freshness it would fail to sync.
    calls.write_text("")
    assert adapter.fetch_field(
        "after-timeout-rename", FieldSelector("password"),
        arrival_monotonic=clock.monotonic(), timeout_seconds=20.0, max_value_bytes=65536,
    ) == "pw-i5"
    assert [json.loads(x)[0] for x in calls.read_text().splitlines()][0] == "sync"

    # 2. Deadline expires right after `bw edit item` BEFORE post-edit sync spawns (`read_timeout`):
    real_run_bw = adapter._run_bw

    def expire_after_edit(args, **kw):
        res = real_run_bw(args, **kw)
        if args and args[0] == "edit":
            clock.advance(50.0)  # expire deadline before post-edit _sync_locked!
        return res

    adapter._run_bw = expire_after_edit
    try:
        with pytest.raises(VaultUnavailableError, match="read_timeout"):
            adapter.rename_item(
                name="after-timeout-rename",
                new_name="after-deadline-rename",
                timeout_seconds=10.0,
            )
    finally:
        adapter._run_bw = real_run_bw
    assert adapter._sync_ok is False
    assert adapter._index is None
    calls.write_text("")
    assert adapter.fetch_field(
        "after-deadline-rename", FieldSelector("password"),
        arrival_monotonic=clock.monotonic(), timeout_seconds=20.0, max_value_bytes=65536,
    ) == "pw-i5"
    assert [json.loads(x)[0] for x in calls.read_text().splitlines()][0] == "sync"


def test_round2_i4_idless_collisions_rejected_cold_and_warm_across_fetch_rename_create(
    short_home: Path,
):
    """Review pass 2 I4:
    - Mixed valid + ID-less live rows (`mixed-dup`) and lone ID-less live rows (`solo-idless`)
      are rejected consistently across `fetch_field` (unqualified & match_username, cold & warm),
      `rename_item` (source `name` and target `new_name`), `create_item`, and `FakeVaultAdapter`.
    """
    from garak.clock import FakeClock
    from garak.errors import VaultMalformedResponseError
    from garak.vault import FakeVaultAdapter

    clock = FakeClock(monotonic_start=100.0)
    valid_dup_id = fx.uuid(960)
    clean_id = fx.uuid(961)
    items_fixture = [
        {
            "id": clean_id,
            "type": 1,
            "name": "clean-item",
            "login": {"username": "clean-u", "password": "clean-pw"},
        },
        {
            "id": valid_dup_id,
            "type": 1,
            "name": "mixed-dup",
            "login": {"username": "alice", "password": "pw-valid"},
        },
        {
            "id": "",
            "type": 1,
            "name": "mixed-dup",
            "login": {"username": "bob", "password": "pw-idless"},
        },
        {
            "type": 1,
            "name": "solo-idless",
            "login": {"username": "solo", "password": "pw-solo"},
        },
    ]

    for mode, overrides in (
        ("cold", {"fetch_sync_max_age_seconds": 0.0, "item_index_ttl_seconds": 0.0}),
        ("warm", {"fetch_sync_max_age_seconds": 300.0, "item_index_ttl_seconds": 600.0}),
    ):
        mode_root = short_home.parent / mode
        mode_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        adapter, state, calls = _setup(
            mode_root / ".garak", min_free_disk_bytes=0, **overrides
        )
        adapter._clock = clock
        data = json.loads(state.read_text())
        data["items"] = items_fixture
        data["folders"] = [{"id": "folder-1", "name": "agent-created"}]
        state.write_text(json.dumps(data))

        if mode == "warm":
            # Warm _sync_ok and _index first!
            assert (
                adapter.fetch_field(
                    "clean-item",
                    FieldSelector("password"),
                    arrival_monotonic=clock.monotonic(),
                    timeout_seconds=20.0,
                    max_value_bytes=65536,
                )
                == "clean-pw"
            )
            assert adapter._index is not None
            assert adapter._index["mixed-dup"] == [valid_dup_id, ""]
            assert adapter._index["solo-idless"] == [""]

        # 1. fetch_field rejects mixed valid + ID-less collision (both unqualified and match_username):
        with pytest.raises(AmbiguousMatchError) as exc_u:
            adapter.fetch_field(
                "mixed-dup",
                FieldSelector("password"),
                arrival_monotonic=clock.monotonic(),
                timeout_seconds=20.0,
                max_value_bytes=65536,
            )
        assert exc_u.value.reason == "ambiguous"
        with pytest.raises(AmbiguousMatchError) as exc_q:
            adapter.fetch_field(
                "mixed-dup",
                FieldSelector("password"),
                arrival_monotonic=clock.monotonic(),
                timeout_seconds=20.0,
                max_value_bytes=65536,
                match_username="alice",
            )
        assert exc_q.value.reason == "ambiguous"

        # 2. fetch_field rejects lone ID-less live row as malformed (never 404):
        with pytest.raises(VaultMalformedResponseError):
            adapter.fetch_field(
                "solo-idless",
                FieldSelector("password"),
                arrival_monotonic=clock.monotonic(),
                timeout_seconds=20.0,
                max_value_bytes=65536,
            )

        # 3. rename_item rejects incomplete source matching sets AND refuses renaming into ID-less target names:
        calls.write_text("")
        with pytest.raises(AmbiguousMatchError):
            adapter.rename_item(name="mixed-dup", new_name="free-target", timeout_seconds=20.0)
        with pytest.raises(AmbiguousMatchError):
            adapter.rename_item(
                name="mixed-dup", new_name="free-target", match_username="alice", timeout_seconds=20.0
            )
        with pytest.raises(VaultMalformedResponseError):
            adapter.rename_item(name="solo-idless", new_name="free-target", timeout_seconds=20.0)
        with pytest.raises(TargetNameExistsError):
            adapter.rename_item(name="clean-item", new_name="  SOLO-IDLESS  ", timeout_seconds=20.0)
        with pytest.raises(TargetNameExistsError):
            adapter.rename_item(name="clean-item", new_name="MIXED-DUP", timeout_seconds=20.0)
        assert not any(c["argv"][0] == "edit" for c in _calls(calls))

        # 4. create_item rejects both mixed-dup and solo-idless:
        with pytest.raises(FileExistsError):
            adapter.create_item({"name": "MIXED-DUP", "type": 1, "login": {"password": "x"}}, timeout_seconds=20.0)
        with pytest.raises(FileExistsError):
            adapter.create_item({"name": "solo-idless", "type": 1, "login": {"password": "x"}}, timeout_seconds=20.0)

    # 5. Parity check on FakeVaultAdapter:
    fake = FakeVaultAdapter(
        master_provider=FakeMasterProvider(master="m"), expected_master="m", clock=clock
    )
    fake.set_items(items_fixture)
    with pytest.raises(AmbiguousMatchError):
        fake.fetch_field(
            "mixed-dup", FieldSelector("password"),
            arrival_monotonic=clock.monotonic(), timeout_seconds=20.0, max_value_bytes=65536,
        )
    with pytest.raises(VaultMalformedResponseError):
        fake.fetch_field(
            "solo-idless", FieldSelector("password"),
            arrival_monotonic=clock.monotonic(), timeout_seconds=20.0, max_value_bytes=65536,
        )
    with pytest.raises(TargetNameExistsError):
        fake.rename_item(name="clean-item", new_name="SOLO-IDLESS", timeout_seconds=20.0)


def test_list_items_builds_value_free_catalog(short_home: Path):
    adapter, _state, calls = _setup(short_home)
    catalog = adapter.list_items(arrival_monotonic=adapter._clock.monotonic(), timeout_seconds=20.0)
    assert _argv(calls) == [STATUS, UNLOCK, SYNC, LIST_ITEMS, LIST_FOLDERS]
    assert catalog.folder_names == {"folder-personal": "Personal"}
    assert catalog.collection_names == {}
    by_id = {s.item_id: s for s in catalog.items}
    assert set(by_id) == {fx.ID_APPLE_ALICE, fx.ID_APPLE_BOB, fx.ID_AMEX, fx.ID_ENV_NOTE, fx.ID_EMPTY_CARD, fx.ID_HIDDEN_ONLY, fx.ID_EMPTY_LOGIN}
    assert by_id[fx.ID_APPLE_ALICE].tags == ("personal", "email")
    assert by_id[fx.ID_APPLE_BOB].tags == ()  # hidden field never indexed
    assert by_id[fx.ID_ENV_NOTE].tags == ("env",) and by_id[fx.ID_ENV_NOTE].has_env_notes
    assert by_id[fx.ID_APPLE_ALICE].text_fields == ("tags",) and by_id[fx.ID_APPLE_ALICE].has_hidden_fields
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


def test_round4_important1_pre_edit_recovery_rechecks_source_ambiguity_and_idless_collision(
    short_home: Path,
):
    """Review pass 4 IMPORTANT 1 (I4 pre-edit recovery on name-based rename) + NIT:
    - During pre-edit recovery (when `bw get item A` loses session before `bw edit`), an originally
      name-based rename MUST re-run full source ambiguity, ID-less collision, and username selection,
      and require the sole selected ID to equal `pinned_id`.
    - Retaining `A` + adding an ID-less live row with the same source name aborts with `AmbiguousMatchError`
      and ZERO edits!
    - Retaining `A` + adding a second valid live row `B` with the same source name aborts with
      `AmbiguousMatchError` and ZERO edits!
    - Removing `A` + leaving a lone ID-less live row aborts with `VaultMalformedResponseError` and ZERO edits!
    - Username shift selecting `B != pinned_id` while `A` still exists aborts with `ItemNotFoundError` and ZERO edits!
    - Explicit `item_id` rename is unaffected by same-name siblings during pre-edit recovery.
    - Unused `_health_cached_gen` attribute is absent on both `BitwardenCLIAdapter` and `FakeVaultAdapter`.
    """
    from garak.errors import VaultMalformedResponseError
    from garak.vault import FakeVaultAdapter

    root = short_home.parent
    state = root / "r4-i4-rename-vault.json"
    calls = root / "r4-i4-rename-calls.jsonl"
    binary = root / "fake-bw-r4-i4-rename"
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_url="https://127.0.0.1:8443",
        vault_account="fixture@example.invalid",
        min_free_disk_bytes=0,
    )
    id_a = fx.uuid(981)
    id_b = fx.uuid(982)
    binary.write_text(
        f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
calls_path = {str(calls)!r}
st = json.load(open(state_path, encoding="utf-8"))
a = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
with open(calls_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(a) + "\\n")
if a[0] == "status":
    print(json.dumps({{"serverUrl": {config.vault_url!r}, "userEmail": {config.vault_account!r}, "status": "locked"}}))
elif a[0] == "unlock":
    print("fixture-session-r4")
elif a[0] == "sync":
    print("Syncing complete.")
elif a[0] == "list":
    print(json.dumps(st[a[1]]))
elif a[0] == "get":
    mutation = st.get("on_first_get")
    if mutation and a[2] == {id_a!r}:
        st["on_first_get"] = None
        if mutation == "retain_a_and_add_idless":
            st["items"].append({{"id": "", "type": 1, "name": "target-svc", "login": {{"username": "other", "password": "pw-idless"}}}})
        elif mutation == "retain_a_and_add_valid_b":
            st["items"].append({{"id": {id_b!r}, "type": 1, "name": "target-svc", "login": {{"username": "u", "password": "pw-b"}}}})
        elif mutation == "replace_a_with_lone_idless":
            st["items"] = [{{"type": 1, "name": "target-svc", "login": {{"username": "u", "password": "pw-idless"}}}}]
        elif mutation == "shift_username_to_b":
            for it in st["items"]:
                if it.get("id") == {id_a!r}:
                    it["login"]["username"] = "moved-away"
            st["items"].append({{"id": {id_b!r}, "type": 1, "name": "target-svc", "login": {{"username": "u", "password": "pw-b"}}}})
        json.dump(st, open(state_path, "w"))
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    matches = [it for it in st["items"] if it.get("id") == a[2]]
    if not matches:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == "edit":
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    st["items"] = [obj if it.get("id") == a[2] else it for it in st["items"]]
    json.dump(st, open(state_path, "w"))
    print(json.dumps(obj))
else:
    sys.exit(1)
''',
        encoding="utf-8",
    )
    binary.chmod(0o700)
    master = FakeMasterProvider(master="fixture-master")
    adapter = BitwardenCLIAdapter(config, master)
    fake_adapter = FakeVaultAdapter(master_provider=master, expected_master="fixture-master")
    assert not hasattr(adapter, "_health_cached_gen")
    assert not hasattr(fake_adapter, "_health_cached_gen")

    # 1. Retain A + add an ID-less live row with the same source name during pre-edit recovery -> AmbiguousMatchError, 0 edits!
    state.write_text(json.dumps({
        "items": [{"id": id_a, "type": 1, "name": "target-svc", "login": {"username": "u", "password": "pw-a"}}],
        "folders": [],
        "on_first_get": "retain_a_and_add_idless",
    }))
    calls.write_text("")
    with pytest.raises(AmbiguousMatchError) as exc_idless:
        adapter.rename_item(name="target-svc", new_name="renamed-svc", timeout_seconds=20.0)
    assert exc_idless.value.reason == "ambiguous"
    recorded_1 = [json.loads(ln) for ln in calls.read_text().splitlines()]
    assert sum(cmd[0] == "list" for cmd in recorded_1) == 2
    assert sum(cmd[0] == "get" for cmd in recorded_1) == 1  # aborts on second list before second get/edit!
    assert not any(cmd[0] == "edit" for cmd in recorded_1)
    assert next(it for it in json.loads(state.read_text())["items"] if it.get("id") == id_a)["name"] == "target-svc"

    # 2. Retain A + add valid B with same source name & username during pre-edit recovery -> AmbiguousMatchError, 0 edits!
    state.write_text(json.dumps({
        "items": [{"id": id_a, "type": 1, "name": "target-svc", "login": {"username": "u", "password": "pw-a"}}],
        "folders": [],
        "on_first_get": "retain_a_and_add_valid_b",
    }))
    calls.write_text("")
    with pytest.raises(AmbiguousMatchError) as exc_amb:
        adapter.rename_item(name="target-svc", new_name="renamed-svc", match_username="u", timeout_seconds=20.0)
    assert exc_amb.value.reason == "ambiguous_item"
    assert not any(json.loads(ln)[0] == "edit" for ln in calls.read_text().splitlines())

    # 3. Replace A with lone ID-less live row during pre-edit recovery -> VaultMalformedResponseError, 0 edits!
    state.write_text(json.dumps({
        "items": [{"id": id_a, "type": 1, "name": "target-svc", "login": {"username": "u", "password": "pw-a"}}],
        "folders": [],
        "on_first_get": "replace_a_with_lone_idless",
    }))
    calls.write_text("")
    with pytest.raises(VaultMalformedResponseError):
        adapter.rename_item(name="target-svc", new_name="renamed-svc", timeout_seconds=20.0)
    assert not any(json.loads(ln)[0] == "edit" for ln in calls.read_text().splitlines())

    # 4. Retain A (username shifted away) + add B matching `match_username="u"` -> selected B != pinned A -> ItemNotFoundError, 0 edits!
    state.write_text(json.dumps({
        "items": [{"id": id_a, "type": 1, "name": "target-svc", "login": {"username": "u", "password": "pw-a"}}],
        "folders": [],
        "on_first_get": "shift_username_to_b",
    }))
    calls.write_text("")
    with pytest.raises(ItemNotFoundError):
        adapter.rename_item(name="target-svc", new_name="renamed-svc", match_username="u", timeout_seconds=20.0)
    assert not any(json.loads(ln)[0] == "edit" for ln in calls.read_text().splitlines())

    # 5. Explicit `item_id=id_a` request differs from name-based lookup and renames `id_a` cleanly even if an ID-less sibling appears.
    state.write_text(json.dumps({
        "items": [{"id": id_a, "type": 1, "name": "target-svc", "login": {"username": "u", "password": "pw-a"}}],
        "folders": [],
        "on_first_get": "retain_a_and_add_idless",
    }))
    calls.write_text("")
    res_exp = adapter.rename_item(
        name="target-svc",
        new_name="renamed-explicit",
        item_id=id_a,
        timeout_seconds=20.0,
    )
    assert res_exp["item_id"] == id_a
    assert sum(json.loads(ln)[0] == "edit" for ln in calls.read_text().splitlines()) == 1


def test_round5_blocker2_rename_checks_unresolved_item_reservations_across_restart_and_recovery(
    short_home: Path,
):
    """Review pass 5 BLOCKER 2:
    - Both name-based and explicit `item_id` renames (including pre-edit recovery passes) check
      the normalized destination name against unresolved `"item"` reservations under the profile lock.
    - Across adapter restart while pending: abort with `VaultUnavailableError("pending_mutation_unreconciled")`
      and perform ZERO edits.
    - Once revealed by sync: reconcile the reservation and fail with `TargetNameExistsError("target_name_exists")`
      and ZERO edits.
    """
    from garak.errors import VaultLockedError, VaultUnavailableError

    root = short_home.parent
    state = root / "r5-b2-vault.json"
    calls = root / "r5-b2-calls.jsonl"
    binary = root / "fake-bw-r5-b2"
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        allowed_peers=frozenset({"127.0.0.1"}),
        bw_binary=str(binary),
        vault_url="https://127.0.0.1:8443",
        vault_account="fixture@example.invalid",
        min_free_disk_bytes=0,
    )
    id_name_src = fx.uuid(991)
    id_explicit_src = fx.uuid(992)
    id_folder = fx.uuid(993)
    state.write_text(
        json.dumps(
            {
                "remote_items": [
                    {
                        "id": id_name_src,
                        "type": 1,
                        "name": "src-by-name",
                        "login": {"username": "alice", "password": "pw-1"},
                    },
                    {
                        "id": id_explicit_src,
                        "type": 1,
                        "name": "src-by-id",
                        "login": {"username": "bob", "password": "pw-2"},
                    },
                ],
                "remote_folders": [{"id": id_folder, "name": "agent-created"}],
                "pending_remote_items": [],
                "reveal_pending_on_sync": False,
                "local_items": [],
                "local_folders": [],
                "create_delayed": True,
                "lock_first_get": False,
                "seq": 1,
            }
        )
    )
    binary.write_text(
        f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
calls_path = {str(calls)!r}
st = json.load(open(state_path, encoding="utf-8"))
a = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
with open(calls_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(a) + "\\n")
if a[0] == "status":
    print(json.dumps({{"serverUrl": {config.vault_url!r}, "userEmail": {config.vault_account!r}, "status": "locked"}}))
elif a[0] == "unlock":
    print("sess-r5-b2")
elif a[0] == "sync":
    if st.get("reveal_pending_on_sync") and st.get("pending_remote_items"):
        st["remote_items"].extend(st["pending_remote_items"])
        st["pending_remote_items"] = []
    st["local_items"] = copy.deepcopy(st["remote_items"])
    st["local_folders"] = copy.deepcopy(st["remote_folders"])
    json.dump(st, open(state_path, "w"))
    print("Syncing complete.")
elif a[0] == "list":
    print(json.dumps(st["local_" + a[1]]))
elif a[0] == "get":
    if st.get("lock_first_get"):
        st["lock_first_get"] = False
        json.dump(st, open(state_path, "w"))
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    matches = [it for it in st["local_items"] if it.get("id") == a[2]]
    if not matches:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == "create" and a[1] == "item":
    obj = json.loads(base64.b64decode(stdin))
    st["seq"] += 1
    obj["id"] = f"99999999-aaaa-4bbb-8ccc-{{st['seq']:012x}}"
    if st.get("create_delayed"):
        st["create_delayed"] = False
        st["pending_remote_items"].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, "w"))
        print("HTTP 502 Bad Gateway; invalid session key", file=sys.stderr)
        sys.exit(1)
    st["remote_items"].append(copy.deepcopy(obj))
    st["local_items"].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, "w"))
    print(json.dumps(obj))
elif a[0] == "edit":
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    st["remote_items"] = [obj if it.get("id") == a[2] else it for it in st["remote_items"]]
    json.dump(st, open(state_path, "w"))
    print(json.dumps(obj))
else:
    sys.exit(1)
''',
        encoding="utf-8",
    )
    binary.chmod(0o700)
    master = FakeMasterProvider(master="fixture-master")
    adapter = BitwardenCLIAdapter(config, master)

    # Create an uncertain pending reservation for "pending-dest" (delayed visibility on sync).
    with pytest.raises(VaultLockedError):
        adapter.create_item(
            {"name": "pending-dest", "type": 1, "login": {"password": "pw-dest"}},
            timeout_seconds=20.0,
        )

    # Restart adapter while "pending-dest" is still unrevealed.
    restarted = BitwardenCLIAdapter(config, master)
    calls.write_text("")

    # 1. Name-based rename into normalized destination fails closed with 0 edits.
    with pytest.raises(VaultUnavailableError) as exc_name:
        restarted.rename_item(
            name="src-by-name",
            new_name="  PENDING-DEST  ",
            timeout_seconds=20.0,
        )
    assert exc_name.value.reason == "pending_mutation_unreconciled"

    # 2. Explicit `item_id` rename into normalized destination fails closed with 0 edits.
    with pytest.raises(VaultUnavailableError) as exc_id:
        restarted.rename_item(
            name="src-by-id",
            new_name="PENDING-DEST",
            item_id=id_explicit_src,
            timeout_seconds=20.0,
        )
    assert exc_id.value.reason == "pending_mutation_unreconciled"
    assert not any(json.loads(ln)[0] == "edit" for ln in calls.read_text().splitlines())

    # 3. Pre-edit recovery pass (both name-based and explicit `item_id`): when `bw get item` loses
    #    session on pass 1 and an unresolved reservation exists on pass 2, aborts with 0 edits!
    real_get = restarted._get_item_by_id_locked

    def inject_reservation_on_locked_get(target_id: str, deadline: float):
        try:
            return real_get(target_id, deadline)
        except Exception:
            restarted._record_spawn_reservation_locked(
                kind="item",
                key="recovery-dest",
                request_id="req_pre_edit_recovery",
                phase="item_spawned",
            )
            raise

    restarted._get_item_by_id_locked = inject_reservation_on_locked_get
    try:
        for kw in (
            {"name": "src-by-name", "new_name": "  RECOVERY-DEST "},
            {"name": "src-by-id", "new_name": "RECOVERY-DEST", "item_id": id_explicit_src},
        ):
            st = json.loads(state.read_text())
            st["lock_first_get"] = True
            state.write_text(json.dumps(st))
            restarted._resolve_reservation_locked(kind="item", key="recovery-dest")
            calls.write_text("")
            with pytest.raises(VaultUnavailableError) as exc_rec:
                restarted.rename_item(timeout_seconds=20.0, **kw)
            assert exc_rec.value.reason == "pending_mutation_unreconciled"
            assert not any(json.loads(ln)[0] == "edit" for ln in calls.read_text().splitlines())
    finally:
        restarted._get_item_by_id_locked = real_get
        restarted._resolve_reservation_locked(kind="item", key="recovery-dest")

    # 4. Reveal "pending-dest" on sync across another adapter restart -> reconciles reservation
    #    and raises TargetNameExistsError with 0 edits for both name-based and explicit `item_id`!
    st = json.loads(state.read_text())
    st["reveal_pending_on_sync"] = True
    state.write_text(json.dumps(st))
    restarted_after_reveal = BitwardenCLIAdapter(config, master)
    calls.write_text("")

    with pytest.raises(TargetNameExistsError) as exc_conf_name:
        restarted_after_reveal.rename_item(
            name="src-by-name",
            new_name="  PENDING-DEST  ",
            timeout_seconds=20.0,
        )
    assert exc_conf_name.value.reason == "target_name_exists"

    with pytest.raises(TargetNameExistsError) as exc_conf_id:
        restarted_after_reveal.rename_item(
            name="src-by-id",
            new_name="PENDING-DEST",
            item_id=id_explicit_src,
            timeout_seconds=20.0,
        )
    assert exc_conf_id.value.reason == "target_name_exists"
    assert not any(json.loads(ln)[0] == "edit" for ln in calls.read_text().splitlines())
    ledger_doc = json.loads(config.pending_mutations_path.read_text("utf-8"))
    assert ledger_doc["reservations"] == []
