"""v1.2.3 disk backup hardening: BitwardenCLIAdapter against a fake ``bw`` that owns a profile.

The fake CLI keeps ``bw-profile/data.json`` the way the real one does: it
reinitialises an absent or corrupt profile to a blank default, rewrites the
file non-atomically on ``unlock``/``sync``/``lock``, and can be told to run
out of space or wipe the profile on the next sync.  Every test runs on a
throwaway home; no real ``bw``, Keychain, or vault is involved.
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import stat
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import garak.server as garak_server
from garak import bw_profile
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.bw_profile import LKG_FILE_NAME, PROFILE_FILE_NAME, validate_profile_bytes
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import VaultLockedError, VaultLowDiskError, VaultUnauthenticatedError, VaultUnavailableError
from garak.keystore import KeyStore
from garak.master import FakeMasterProvider
from garak.report import build_report
from garak.server import GarakDaemon
from garak.service import GarakService
from garak.vault import BitwardenCLIAdapter, FieldSelector
from tests.bw_state_fixtures import (
    BW_BLANK_DEFAULT_JSON,
    bw_authenticated,
    bw_blank_default,
    bw_logged_out,
)
from tests.test_bw_profile_guard import (
    ACCOUNT,
    GIB,
    SERVER_URL,
    USER_ID,
    authenticated_profile,
    blank_default,
    encode,
    write_private,
)
from tests.conftest import make_short_tmpdir
from tests.test_monitoring import _SyntheticAdminSocket, _SyntheticHTTPServer
from tests import v122_helpers as fx

MASTER = "fixture-master-v123"
SESSION_KEY = "fixture-session-wrapped-key"
PROFILE_SENTINELS = (
    MASTER,
    SESSION_KEY,
    "fixture-access-token-sentinel-7a1",
    "fixture-refresh-token-sentinel-7a2",
    "fixture-private-key-sentinel-7a3",
    "fixture-user-key-sentinel-7a4",
    fx.PW_APPLE_ALICE,
    fx.PW_APPLE_BOB,
    fx.PW_AMEX,
)

FAKE_BW = """#!/usr/bin/env python3
import base64, json, os, sys
from pathlib import Path

state_path = Path("__STATE__")
calls_path = Path("__CALLS__")
flags_dir = Path("__FLAGS__")
blank_path = Path("__BLANK__")
uid = "__UID__"
server_url = "__URL__"
account = "__ACCOUNT__"
# "modern": the flat-key stateVersion 74 file bw 2026.1.0 keeps (accounts under
# global_account_*, tokens under user_<id>_token_*); "legacy": authenticatedAccounts.
layout = "__LAYOUT__"

state = json.loads(state_path.read_text(encoding="utf-8"))
appdata = os.environ["BITWARDENCLI_APPDATA_DIR"]
data_path = Path(appdata) / "data.json"
lkg_path = Path(appdata) / "data.json.lkg"
a = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""

def blank_default():
    if layout == "modern":
        return json.loads(blank_path.read_text(encoding="utf-8"))
    return {"global": {"environment": {"cloud": {"base": "https://api.bitwarden.com",
        "identity": "https://identity.bitwarden.com"}, "region": "US", "flags": [False] * 400},
        "installedVersion": "2025.12.1"}, "authenticatedAccounts": []}

def classify():
    try:
        raw = data_path.read_bytes()
    except OSError:
        return "missing", None
    try:
        doc = json.loads(raw)
    except ValueError:
        return "invalid", None
    if not isinstance(doc, dict):
        return "invalid", None
    if layout == "modern":
        # What the CLI's own AuthService asks: an active account with an access token.
        active = doc.get("global_account_activeAccountId")
        token = doc.get("user_%s_token_accessToken" % uid)
        if not (isinstance(active, str) and active and isinstance(token, str) and token):
            return "blank", doc
        return "valid", doc
    if not doc.get("authenticatedAccounts"):
        return "blank", doc
    return "valid", doc

def save(doc):
    # Like the CLI: truncate and rewrite in place, never atomically.
    with open(data_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    os.chmod(data_path, 0o600)

def truncate():
    raw = data_path.read_bytes()
    with open(data_path, "wb") as fh:
        fh.write(raw[: max(1, len(raw) // 3)])
    os.chmod(data_path, 0o600)

def session_key_set(doc):
    if layout == "modern":
        doc["user_%s_masterPassword_masterKeyEncryptedUserKey" % uid] = "__SESSION_KEY__"
    else:
        doc[uid]["keys"]["encrypted"]["masterKey_userKey_" + uid] = "__SESSION_KEY__"

def session_key_clear(doc):
    if layout == "modern":
        doc.pop("user_%s_masterPassword_masterKeyEncryptedUserKey" % uid, None)
    else:
        doc[uid]["keys"]["encrypted"].pop("masterKey_userKey_" + uid, None)

def sync_advance(doc, count):
    if layout == "modern":
        doc["user_%s_sync_lastSync" % uid] = "2026-12-13T08:00:%02d.000Z" % count
    else:
        doc[uid]["data"]["sync"]["count"] = count

def flag(name):
    path = flags_dir / name
    if path.exists():
        path.unlink()
        return True
    return False

def save_state():
    state_path.write_text(json.dumps(state), encoding="utf-8")

kind, doc = classify()
with open(calls_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"argv": a, "data": kind, "lkg": lkg_path.exists(),
                         "session": bool(os.environ.get("BW_SESSION"))}) + "\\n")

if a[0] == "status":
    if kind == "missing":
        save(blank_default())
        kind = "blank"
    elif kind == "invalid" or flag("reinit"):
        save(blank_default())
        kind = "blank"
    if kind == "blank":
        print(json.dumps({"serverUrl": "https://api.bitwarden.com", "userEmail": None, "status": "unauthenticated"}))
    else:
        print(json.dumps({"serverUrl": server_url, "userEmail": account, "status": "locked"}))
elif a[0] == "unlock":
    env_name = a[a.index("--passwordenv") + 1]
    if os.environ.get(env_name, "") != state["expected_master"]:
        print("Invalid master password.", file=sys.stderr)
        sys.exit(1)
    if flag("enospc"):
        truncate()
        print("ENOSPC: no space left on device, write", file=sys.stderr)
        sys.exit(1)
    session_key_set(doc)
    save(doc)
    state["unlock_calls"] = state.get("unlock_calls", 0) + 1
    state["active_session"] = "fixture-session-%d" % state["unlock_calls"]
    save_state()
    print(state["active_session"])
elif a[0] == "sync":
    if os.environ.get("BW_SESSION") != state.get("active_session"):
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    if state.get("invalidate_sync_once"):
        state["invalidate_sync_once"] = False
        state["active_session"] = None
        save_state()
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    if flag("enospc"):
        truncate()
        print("ENOSPC: no space left on device, write", file=sys.stderr)
        sys.exit(1)
    if flag("blank"):
        save(blank_default())
        print("Syncing complete.")
        sys.exit(0)
    if flag("garbage"):
        with open(data_path, "wb") as fh:
            fh.write(b"\\x00\\x01\\x02")
        print("Syncing complete.")
        sys.exit(0)
    state["sync_calls"] = state.get("sync_calls", 0) + 1
    save_state()
    sync_advance(doc, state["sync_calls"])
    save(doc)
    print("Syncing complete.")
elif a[0] == "lock":
    if kind == "valid":
        session_key_clear(doc)
        save(doc)
    print("Locked.")
elif a[0] == "encode":
    print(base64.b64encode(stdin).decode())
elif a[0] == "list":
    print(json.dumps(state[a[1]]))
elif a[0] == "get":
    if flag("lockget"):
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    matches = [item for item in state["items"] if item["id"] == a[2]]
    if not matches:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == "create":
    obj = json.loads(base64.b64decode(stdin))
    if a[1] == "folder":
        print(json.dumps({"object": "folder", "id": "bbbbbbbb-bbbb-4bbb-8bbb-000000000001", "name": obj["name"]}))
    else:
        obj["id"] = "11111111-1111-4111-8111-000000000042"
        state["items"].append(obj)
        save_state()
        print(json.dumps(obj))
elif a[0] == "edit":
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    state["items"] = [obj if item["id"] == a[2] else item for item in state["items"]]
    save_state()
    print(json.dumps(obj))
else:
    print("unknown command", a, file=sys.stderr)
    sys.exit(1)
"""


class Rig:
    """A real BitwardenCLIAdapter on a private home whose ``bw`` owns a profile.

    ``layout`` selects the data.json layout the fake CLI keeps: ``modern``
    (default) is the flat-key stateVersion 74 file bw 2026.1.0 writes,
    ``legacy`` the ``authenticatedAccounts`` file older CLIs keep.  The
    helpers below read either, so a test can run against both.
    """

    def __init__(
        self,
        short_home: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        layout: str = "modern",
        **overrides: Any,
    ) -> None:
        assert layout in ("modern", "legacy")
        self.layout = layout
        self.root = short_home.parent
        self.home = short_home
        self.state_path = self.root / "vault.json"
        self.calls_path = self.root / "calls.jsonl"
        self.flags_dir = self.root / "flags"
        self.flags_dir.mkdir(mode=0o700)
        self.blank_path = self.root / "blank-default.json"
        if layout == "modern":
            self.blank_path.write_text(BW_BLANK_DEFAULT_JSON, encoding="utf-8")
        binary = self.root / "fake-bw-v123"
        self.clock = FakeClock()
        self.config = GarakConfig(
            home_dir=short_home,
            listeners=(ListenerAddress("127.0.0.1", 18110),),
            allowed_peers=frozenset({"127.0.0.1"}),
            bw_binary=str(binary),
            vault_url=SERVER_URL,
            vault_account=ACCOUNT,
            master_source="file",
            master_file=self.root / "master",
            **overrides,
        )
        self.config.validate()
        self.state_path.write_text(json.dumps({
            "items": fx.standard_items(),
            "folders": [{"object": "folder", "id": "folder-personal", "name": "Personal"}],
            "collections": [{"object": "collection", "id": "coll-work", "name": "Work"}],
            "expected_master": MASTER,
        }))
        binary.write_text(
            FAKE_BW.replace("__STATE__", str(self.state_path))
            .replace("__CALLS__", str(self.calls_path))
            .replace("__FLAGS__", str(self.flags_dir))
            .replace("__BLANK__", str(self.blank_path))
            .replace("__UID__", USER_ID)
            .replace("__URL__", SERVER_URL)
            .replace("__ACCOUNT__", ACCOUNT)
            .replace("__SESSION_KEY__", SESSION_KEY)
            .replace("__LAYOUT__", layout)
        )
        binary.chmod(0o700)
        self.free = 1 << 40
        monkeypatch.setattr(bw_profile, "free_disk_bytes", lambda path, **_kwargs: self.free)
        self.adapter = BitwardenCLIAdapter(self.config, FakeMasterProvider(master=MASTER), clock=self.clock)
        self.adapter._profile.settle_seconds = 0.0
        self.profile_dir = short_home / "bw-profile"
        self.data_path = self.profile_dir / PROFILE_FILE_NAME
        self.lkg_path = self.profile_dir / LKG_FILE_NAME
        self.initial_profile = self.good_profile()
        self.write_profile(self.initial_profile)
        self.service: GarakService | None = None
        self.alerts: AlertManager | None = None

    # -- profiles in this rig's layout ---------------------------------------- #

    def good_profile(self, *, server: str = SERVER_URL, email: str = ACCOUNT) -> dict[str, Any]:
        """An authenticated profile the way this rig's CLI keeps it."""
        if self.layout == "modern":
            return bw_authenticated(user_id=USER_ID, email=email, server=server)
        return authenticated_profile(server=server, email=email)

    def blank_profile(self) -> dict[str, Any]:
        """The blank default this rig's CLI reinitialises a corrupt profile to."""
        if self.layout == "modern":
            return bw_blank_default()
        return blank_default()

    def restart(self) -> BitwardenCLIAdapter:
        """A fresh adapter on the same profile, as after a daemon restart (in-memory state gone)."""
        self.adapter = BitwardenCLIAdapter(self.config, FakeMasterProvider(master=MASTER), clock=self.clock)
        self.adapter._profile.settle_seconds = 0.0
        if self.service is not None:
            self.service.vault = self.adapter
            self.adapter.set_audit_sink(self.service._audit_bw_profile)
        return self.adapter

    # -- profile -------------------------------------------------------------- #

    def write_profile(self, payload: bytes | dict[str, Any], *, mode: int = 0o600, age: float = 30.0) -> None:
        write_private(self.data_path, payload, mode=mode, age=age)

    def profile_doc(self) -> dict[str, Any]:
        return json.loads(self.data_path.read_bytes())

    def sync_count(self, raw: bytes | None = None) -> int:
        """How many syncs a profile records (the layout's own marker)."""
        doc = json.loads(raw) if raw is not None else self.profile_doc()
        if self.layout == "modern":
            return int(doc[f"user_{USER_ID}_sync_lastSync"][17:19])
        return doc[USER_ID]["data"]["sync"]["count"]

    def session_key(self) -> str | None:
        """The wrapped user key an unlock stores and a lock removes, or None when locked."""
        doc = self.profile_doc()
        if self.layout == "modern":
            return doc.get(f"user_{USER_ID}_masterPassword_masterKeyEncryptedUserKey")
        return doc[USER_ID]["keys"]["encrypted"].get("masterKey_userKey_" + USER_ID)

    def profile_is_blank(self) -> bool:
        """Whether data.json is a logged-out blank default (the validator's own verdict)."""
        return validate_profile_bytes(self.data_path.read_bytes()) == "unauthenticated"

    def set_flag(self, name: str) -> None:
        (self.flags_dir / name).write_text("1")

    def set_free(self, gib: float) -> None:
        self.free = int(gib * GIB)

    # -- fake bw bookkeeping -------------------------------------------------- #

    def calls(self) -> list[dict[str, Any]]:
        if not self.calls_path.exists():
            return []
        return [json.loads(line) for line in self.calls_path.read_text().splitlines() if line.strip()]

    def argv(self) -> list[list[str]]:
        return [call["argv"] for call in self.calls()]

    # -- requests ------------------------------------------------------------- #

    def arrive(self) -> None:
        """Let the next request arrive after the previous sync started, as real requests do."""
        self.clock.advance(1.0)

    def fetch(self, name: str = "Amex UK", **kwargs: Any) -> str:
        self.arrive()
        return fetch(self.adapter, name, **kwargs)

    # -- service -------------------------------------------------------------- #

    def attach_service(self) -> GarakService:
        keystore = KeyStore(self.config.db_path, self.config.verifier_key_path, root=self.home)
        audit = AuditWriter(self.config.audit_dir, self.config.state_dir, root=self.home, clock=self.clock)
        alerts = AlertManager(self.config.alerts_dir, root=self.home, clock=self.clock)
        self.alerts = alerts
        self.service = GarakService(
            self.config, vault=self.adapter, keystore=keystore, audit=audit, alerts=alerts, clock=self.clock
        )
        return self.service

    def audit_rows(self, operation: str | None = None) -> list[dict[str, Any]]:
        assert self.service is not None
        rows: list[dict[str, Any]] = []
        for segment in sorted(self.config.audit_dir.glob("audit-*.jsonl")):
            for line in segment.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rows.append(json.loads(line))
        return [row for row in rows if operation is None or row.get("operation") == operation]

    def audit_text(self) -> str:
        assert self.service is not None
        return "\n".join(p.read_text(encoding="utf-8") for p in sorted(self.config.audit_dir.glob("audit-*.jsonl")))

    def shutdown(self) -> None:
        if self.service is not None:
            self.service.shutdown()
            self.service = None


@pytest.fixture
def make_rig(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Rig]:
    rigs: list[Rig] = []

    def factory(**overrides: Any) -> Rig:
        root = make_short_tmpdir("garak-v123-")
        created = Rig(root / ".garak", monkeypatch, **overrides)
        rigs.append(created)
        return created

    yield factory
    for created in rigs:
        created.shutdown()
        shutil.rmtree(created.root, ignore_errors=True)


def fetch(adapter: BitwardenCLIAdapter, name: str = "Amex UK", **kwargs: Any) -> str:
    return adapter.fetch_field(
        name,
        FieldSelector("password"),
        arrival_monotonic=adapter._clock.monotonic(),
        timeout_seconds=20.0,
        max_value_bytes=65536,
        **kwargs,
    )


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


STATUS = ["status", "--nointeraction"]
UNLOCK = ["unlock", "--passwordenv", "GARAK_BW_MASTER", "--raw", "--nointeraction"]
SYNC = ["sync", "--nointeraction"]
LOCK = ["lock", "--nointeraction"]


# --------------------------------------------------------------------------- #
# (a) Below the floor: no profile write is attempted, the refusal is audited
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("layout", ["legacy", "modern"])
def test_sync_is_skipped_below_the_disk_floor_and_audited(make_rig: Callable[..., Rig], layout: str) -> None:
    rig = make_rig(layout=layout)
    rig.set_free(5)
    rig.attach_service()

    with pytest.raises(VaultLowDiskError) as caught:
        rig.fetch()

    assert (caught.value.health_state, caught.value.reason) == ("low_disk", "low_disk")
    assert rig.calls() == []  # bw was never started, so nothing could touch data.json
    # The startup check protected the valid profile first; then the floor refused the write.
    assert [row["reason"] for row in rig.audit_rows("bw_profile")] == ["lkg_saved", "low_disk"]
    refusal = rig.audit_rows("bw_profile")[1]
    assert refusal["result"] == "error"
    assert refusal["command"] == "status"  # the first command a cold fetch would have run
    assert refusal["free_bytes"] == 5 * GIB
    assert refusal["min_free_bytes"] == 10 * GIB
    assert rig.profile_doc() == rig.initial_profile  # untouched
    assert rig.adapter.check_health() == (False, "low_disk")


def test_fetch_below_the_floor_is_a_clean_503_and_health_names_the_state(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.set_free(9.99)
    service = rig.attach_service()
    token = service.admin_create_key(agent_id="v123-low", agent_name="Low", scopes=["*"], peer_uid=os.geteuid())["token"]

    rig.arrive()
    response = service.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {token}",
        content_type="application/json",
        raw_body=json.dumps({"name": "Amex UK"}).encode(),
    )
    health = service.handle_health("127.0.0.1")

    assert (response.status, response.body["error"]) == (503, {"code": "unavailable"})
    assert (health.status, health.body["state"]) == (503, "low_disk")
    fetch_rows = [row for row in rig.audit_rows("fetch")]
    assert [(row["http_status"], row["reason"], row["result"]) for row in fetch_rows] == [(503, "low_disk", "error")]
    assert rig.calls() == []


@pytest.mark.parametrize("layout", ["legacy", "modern"])
def test_warm_session_serves_a_recent_sync_but_never_syncs_below_the_floor(make_rig: Callable[..., Rig], layout: str) -> None:
    rig = make_rig(layout=layout, fetch_sync_max_age_seconds=60.0)
    rig.set_free(50)
    assert rig.fetch() == fx.PW_AMEX  # establishes the session and the backup
    rig.set_free(1)
    # A read may reuse the fresh sync: only read-only commands run.
    assert rig.fetch() == fx.PW_AMEX
    assert rig.argv()[-2:] == [["list", "items", "--nointeraction"], ["get", "item", fx.ID_AMEX, "--nointeraction"]]
    assert SYNC not in rig.argv()[-3:]

    rig.clock.advance(120.0)  # the reuse window (60 s default in this rig) has passed
    with pytest.raises(VaultLowDiskError) as caught:
        rig.fetch()
    assert caught.value.health_state == "low_disk"
    assert rig.argv()[-1] == ["get", "item", fx.ID_AMEX, "--nointeraction"]  # no sync, no status after the refusal


def test_create_rename_and_shutdown_lock_are_refused_below_the_floor(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.set_free(50)
    assert rig.fetch() == fx.PW_AMEX
    rig.set_free(2)
    rig.calls_path.unlink()

    with pytest.raises(VaultLowDiskError):
        rig.adapter.create_item({"name": "new item", "type": 1, "login": {"password": "x"}}, timeout_seconds=20.0)
    with pytest.raises(VaultLowDiskError):
        rig.adapter.rename_item(name="Amex UK", new_name="Amex UK Ltd", timeout_seconds=20.0)
    rig.adapter.lock_on_shutdown()

    assert rig.calls() == []  # neither mutation nor the shutdown lock reached bw
    assert rig.adapter.metrics()["low_disk_refusals"] == 3


def test_background_sync_refused_by_the_floor_keeps_the_recent_sync_usable(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig(fetch_sync_max_age_seconds=60.0, background_sync_interval_seconds=45.0)
    assert rig.fetch() == fx.PW_AMEX  # establishes the session, the sync, and the backup
    rig.calls_path.unlink()
    rig.set_free(1)
    rig.clock.advance(30.0)  # the last sync is aging past interval / 2 but well inside the reuse window

    rig.adapter._background_sync_once()

    assert rig.calls() == []  # bw was never started
    assert rig.adapter.background_sync_failures == 1
    assert rig.adapter.background_sync_count == 0
    assert rig.adapter._sync_ok is True  # nothing ran and nothing failed: the last sync stands
    assert rig.adapter._last_health_state == "low_disk"
    # A read that needs no sync still reuses the recent sync instead of failing.
    assert rig.fetch() == fx.PW_AMEX
    assert rig.argv() == [["list", "items", "--nointeraction"], ["get", "item", fx.ID_AMEX, "--nointeraction"]]

    rig.clock.advance(120.0)  # the reuse window has passed: the refusal reaches the fetch
    with pytest.raises(VaultLowDiskError):
        rig.fetch()
    assert rig.argv()[-1] == ["get", "item", fx.ID_AMEX, "--nointeraction"]


def test_background_sync_that_really_fails_still_clears_the_sync(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig(fetch_sync_max_age_seconds=60.0, background_sync_interval_seconds=45.0)
    assert rig.fetch() == fx.PW_AMEX
    rig.calls_path.unlink()
    rig.set_flag("enospc")
    rig.clock.advance(30.0)

    rig.adapter._background_sync_once()

    assert rig.argv() == [SYNC]
    assert rig.adapter.background_sync_failures == 1
    assert rig.adapter._sync_ok is False  # a failed sync fails closed: the next read syncs itself
    assert rig.fetch() == fx.PW_AMEX
    assert rig.argv()[1] == SYNC  # not reused, unlike the refused sync above


def test_recovery_refused_by_the_floor_names_low_disk_during_the_backoff(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig(fetch_sync_max_age_seconds=60.0)
    assert rig.fetch() == fx.PW_AMEX
    assert rig.adapter._last_health_state == "ready"
    rig.calls_path.unlink()
    rig.set_free(1)
    rig.set_flag("lockget")  # the session is lost: the read-only lookup is all that runs below the floor

    with pytest.raises(VaultLowDiskError) as caught:
        rig.fetch()  # the recent sync is reused, the lookup fails locked, the recovery is refused

    assert (caught.value.health_state, caught.value.reason) == ("low_disk", "low_disk")
    assert rig.argv()[0] == ["list", "items", "--nointeraction"]
    assert STATUS not in rig.argv()  # the single recovery's status was refused before bw could run
    assert rig.adapter._recovery_backoff_until > rig.clock.monotonic()
    assert rig.adapter._last_health_state == "low_disk"  # not the stale "ready" of the last good sync
    assert rig.adapter.check_health() == (False, "low_disk")
    rig.clock.advance(60.0)  # past the backoff the state is probed again, still refused
    assert rig.adapter.check_health() == (False, "low_disk")


# --------------------------------------------------------------------------- #
# (a2) /health names low_disk at once; a recent sync never masks it
# --------------------------------------------------------------------------- #


def test_health_names_low_disk_at_once_after_a_refused_foreground_fetch(make_rig: Callable[..., Rig]) -> None:
    """The warm adapter of the review: the last sync is younger than ``sync_health_max_age_seconds``."""
    rig = make_rig()  # fetch_sync_max_age_seconds = 0: every fetch syncs, so every fetch is refused
    assert rig.fetch() == fx.PW_AMEX
    assert rig.adapter.check_health() == (True, "ready")
    assert rig.adapter._last_sync_completed_at is not None
    rig.calls_path.unlink()
    rig.set_free(1)

    with pytest.raises(VaultLowDiskError) as caught:
        rig.fetch()

    assert (caught.value.health_state, caught.value.reason) == ("low_disk", "low_disk")
    assert rig.calls() == []  # the sync was refused before bw could start
    assert rig.adapter._sync_ok is True  # nothing ran and nothing failed
    assert rig.clock.monotonic() - rig.adapter._last_sync_completed_at < 60.0  # inside the health max age
    assert rig.adapter.check_health() == (False, "low_disk")  # not (True, "ready") on the strength of that sync
    assert rig.calls() == []  # and the probe's own sync was refused too
    assert rig.adapter.metrics()["low_disk_refusals"] == 2

    # The same answer while a fetch holds the lock (the contention fast-path).
    assert rig.adapter._op_lock.acquire(blocking=False)
    try:
        assert rig.adapter.check_health() == (False, "low_disk")
    finally:
        rig.adapter._op_lock.release()

    # Recovery is automatic once space is freed: the probe syncs again and reports ready.
    rig.set_free(50)
    rig.clock.advance(10.0)  # past the health result cache
    assert rig.adapter.check_health() == (True, "ready")
    assert rig.argv() == [SYNC]
    assert rig.fetch() == fx.PW_AMEX


def test_health_names_low_disk_at_once_after_a_refused_background_sync(make_rig: Callable[..., Rig]) -> None:
    """The sequence of the review: the warmer's refusal kept ``_sync_ok`` and a ready fast-path answered /health."""
    rig = make_rig(fetch_sync_max_age_seconds=60.0, background_sync_interval_seconds=45.0)
    assert rig.fetch() == fx.PW_AMEX
    assert rig.adapter.check_health() == (True, "ready")  # a cached ready answer, too
    rig.calls_path.unlink()
    rig.set_free(1)
    rig.clock.advance(30.0)  # the last sync is aging past interval / 2 but well inside the reuse window

    rig.adapter._background_sync_once()

    assert rig.calls() == []  # bw was never started
    assert rig.adapter.background_sync_failures == 1
    assert rig.adapter._sync_ok is True  # nothing ran and nothing failed: the last sync stands
    assert rig.adapter._last_health_state == "low_disk"
    assert rig.clock.monotonic() - rig.adapter._last_sync_completed_at < 60.0  # inside sync_health_max_age_seconds
    assert rig.adapter.check_health() == (False, "low_disk")  # not (True, "ready") on the strength of that sync
    assert rig.calls() == []  # and the probe's own sync was refused before bw could start
    rig.clock.advance(10.0)  # past the health result cache: still refused, still named
    assert rig.adapter.check_health() == (False, "low_disk")

    # Recovery is automatic once space is freed: the probe syncs again and reports ready.
    rig.set_free(50)
    rig.clock.advance(10.0)
    assert rig.adapter.check_health() == (True, "ready")
    assert rig.argv() == [SYNC]


def test_health_names_low_disk_on_a_cold_adapter_refused_before_any_command(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.set_free(1)

    with pytest.raises(VaultLowDiskError):
        rig.fetch()

    assert rig.argv() == []
    assert rig.adapter._last_health_state == "low_disk"  # not the initial "locked"
    assert rig.adapter.check_health() == (False, "low_disk")
    assert rig.argv() == []


def test_service_health_and_alerts_name_low_disk_at_once_after_a_refused_fetch(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    service = rig.attach_service()
    assert rig.fetch() == fx.PW_AMEX
    assert service.poll_health_once() == (200, "ready")
    rig.set_free(1)

    with pytest.raises(VaultLowDiskError):
        rig.fetch()
    assert service.handle_health("127.0.0.1").status == 503  # no 60 s window of 200 ready
    assert service.poll_health_once() == (503, "low_disk")
    rig.clock.advance(300.0)  # past the alert grace window
    assert service.poll_health_once() == (503, "low_disk")
    assert [event["health_state"] for event in rig.alerts.list_alerts() if event["rule"] == "health_not_ready"] == ["low_disk"]


# --------------------------------------------------------------------------- #
# (a3) The profile directory is validated on every path, read-only ones included
# --------------------------------------------------------------------------- #


def swap_profile_dir_for_symlink(rig: Rig) -> Path:
    moved = rig.root / "moved-profile"
    rig.profile_dir.rename(moved)
    rig.profile_dir.symlink_to(moved, target_is_directory=True)
    return moved


def test_read_only_commands_never_read_through_a_profile_directory_swapped_for_a_symlink(make_rig: Callable[..., Rig]) -> None:
    """A warm session with the floor disabled: only read-only commands would run, and none does."""
    rig = make_rig(fetch_sync_max_age_seconds=60.0, min_free_disk_bytes=0)
    service = rig.attach_service()
    token = service.admin_create_key(agent_id="v123-symlink", agent_name="Symlink", scopes=["*"], peer_uid=os.geteuid())["token"]
    assert rig.fetch() == fx.PW_AMEX
    rig.calls_path.unlink()
    swap_profile_dir_for_symlink(rig)
    rig.arrive()

    response = service.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {token}",
        content_type="application/json",
        raw_body=json.dumps({"name": "Amex UK"}).encode(),
    )  # the recent sync is reused: list and get are all it would run

    assert (response.status, response.body["error"]) == (503, {"code": "unavailable"})
    assert rig.calls() == []  # bw never started, so nothing was read through the symlink
    assert [(row["http_status"], row["reason"]) for row in rig.audit_rows("fetch")] == [(503, "vault_unavailable")]
    assert service.handle_health("127.0.0.1").status == 503  # no 60 s window of 200 ready
    assert rig.adapter.check_health() == (False, "vault_unavailable")  # at once, while the last sync is still young
    assert rig.calls() == []


@pytest.mark.parametrize("error", [PermissionError(errno.EACCES, "permission denied"), NotADirectoryError(errno.ENOTDIR, "not a directory")], ids=["EACCES", "ENOTDIR"])
def test_a_profile_directory_that_cannot_be_inspected_fails_closed_before_bw_runs(
    make_rig: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch, error: OSError
) -> None:
    rig = make_rig()
    real_lstat = os.lstat

    def failing(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fspath(path) == str(rig.profile_dir):
            raise error
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", failing)

    with pytest.raises(VaultUnavailableError) as caught:
        rig.fetch()

    assert caught.value.reason == "profile_guard_failed"
    assert rig.calls() == []
    assert rig.adapter.check_health() == (False, "vault_unavailable")


def test_a_home_swapped_for_a_symlink_is_refused_even_where_no_profile_directory_exists_behind_it(make_rig: Callable[..., Rig]) -> None:
    """The swallow of the third review: ``validate_private_dir`` refused the symlinked home, but the
    missing ``bw-profile/`` behind it passed for a fresh install, and with the floor disabled and a
    warm session the read-only commands ran bw through the symlink."""
    rig = make_rig(fetch_sync_max_age_seconds=60.0, min_free_disk_bytes=0)
    assert rig.fetch() == fx.PW_AMEX
    rig.calls_path.unlink()
    moved = rig.root / "moved-home"
    rig.home.rename(moved)
    elsewhere = rig.root / "elsewhere"
    (elsewhere / "state").mkdir(mode=0o700, parents=True)  # a home the lock file can live in, without a profile
    rig.home.symlink_to(elsewhere, target_is_directory=True)
    assert not (rig.home / "bw-profile").exists()

    with pytest.raises(VaultUnavailableError) as caught:
        rig.fetch()  # the recent sync is reused: list and get are all it would run

    assert caught.value.reason == "profile_guard_failed"
    assert rig.calls() == []  # bw never started through the symlinked home
    assert not (rig.home / "bw-profile").exists()  # and nothing was created behind it
    assert sorted(p.name for p in (moved / "bw-profile").iterdir()) == [PROFILE_FILE_NAME, LKG_FILE_NAME]
    assert rig.adapter.check_health() == (False, "vault_unavailable")
    assert rig.calls() == []


# --------------------------------------------------------------------------- #
# (a4) An unsafe data.json is refused before bw runs, as the directory is;
#      a profile-guard refusal is named by /health at once
# --------------------------------------------------------------------------- #


def plant_unsafe_data(rig: Rig, obstacle: str) -> None:
    """What an operator or an attacker may leave in place of data.json."""
    rig.data_path.unlink()
    if obstacle == "symlink":
        os.symlink(rig.root / "elsewhere.json", rig.data_path)
    elif obstacle == "fifo":
        os.mkfifo(rig.data_path, 0o600)
    else:
        rig.data_path.mkdir(mode=0o700)


def remove_unsafe_data(rig: Rig, obstacle: str) -> None:
    if obstacle == "directory":
        os.rmdir(rig.data_path)
    else:
        os.unlink(rig.data_path)


@pytest.mark.parametrize("obstacle", ["symlink", "fifo", "directory"])
def test_bw_never_runs_against_an_unsafe_data_json_and_the_next_fetch_recovers_once_it_is_put_right(
    make_rig: Callable[..., Rig], obstacle: str
) -> None:
    """The blocker of the third review: the guard never wrote over such a file, but bw was still
    started against it, and Node would have followed the symlink or blocked on the FIFO."""
    rig = make_rig()
    rig.attach_service()
    assert rig.fetch() == fx.PW_AMEX
    backup = rig.lkg_path.read_bytes()
    rig.calls_path.unlink()
    plant_unsafe_data(rig, obstacle)

    with pytest.raises(VaultUnavailableError) as caught:
        rig.fetch()  # a warm session: the sync is the first command this fetch would run

    assert caught.value.reason == "profile_guard_failed"
    assert rig.calls() == []  # the CLI never saw the path
    assert rig.lkg_path.read_bytes() == backup  # never restored over whatever sits there
    st = os.lstat(rig.data_path)
    kind = {"symlink": stat.S_ISLNK, "fifo": stat.S_ISFIFO, "directory": stat.S_ISDIR}[obstacle]
    assert kind(st.st_mode)
    assert not (rig.root / "elsewhere.json").exists()  # nothing was created through the symlink
    assert rig.adapter.check_health() == (False, "vault_unavailable")
    assert rig.calls() == []  # the probe's own sync was refused before bw could start
    assert rig.adapter._sync_ok is False
    assert [
        (row["command"], row.get("profile_state"), row.get("backup_state"))
        for row in rig.audit_rows("bw_profile")
        if row["reason"] == "lkg_restore_failed"
    ] == [("sync", "unsafe", "not_consulted")]

    # An operator puts the file back: the next fetch runs against it, and health recovers.
    remove_unsafe_data(rig, obstacle)
    rig.write_profile(rig.initial_profile)
    assert rig.fetch() == fx.PW_AMEX
    assert rig.argv()[0] == SYNC
    assert rig.adapter.check_health() == (True, "ready")


@pytest.mark.parametrize("damage", ["symlinked_directory", "permissive_directory", "symlinked_data_json", "fifo_data_json"])
def test_health_names_vault_unavailable_at_once_after_a_profile_guard_refusal(make_rig: Callable[..., Rig], damage: str) -> None:
    """The warm adapter of the third review: a sync younger than ``sync_health_max_age_seconds`` kept
    answering ``ready`` for up to 60 s while every fetch failed ``profile_guard_failed``."""
    rig = make_rig(fetch_sync_max_age_seconds=60.0)
    assert rig.fetch() == fx.PW_AMEX
    assert rig.adapter.check_health() == (True, "ready")
    rig.calls_path.unlink()
    if damage == "symlinked_directory":
        swap_profile_dir_for_symlink(rig)
    elif damage == "permissive_directory":
        os.chmod(rig.profile_dir, 0o755)
    else:
        plant_unsafe_data(rig, damage.removesuffix("_data_json"))

    with pytest.raises(VaultUnavailableError) as caught:
        rig.fetch()  # the recent sync is reused: only list and get would run, and neither does

    assert caught.value.reason == "profile_guard_failed"
    assert rig.calls() == []  # bw never started
    assert rig.adapter._sync_ok is False
    assert rig.adapter._last_health_state == "vault_unavailable"
    assert rig.clock.monotonic() - rig.adapter._last_sync_completed_at < 60.0  # inside the health max age
    assert rig.adapter.check_health() == (False, "vault_unavailable")  # at once, not on the strength of that sync
    assert rig.calls() == []  # and the probe's own sync was refused before bw could start
    # The same answer while a fetch holds the lock (the contention fast-path).
    assert rig.adapter._op_lock.acquire(blocking=False)
    try:
        assert rig.adapter.check_health() == (False, "vault_unavailable")
    finally:
        rig.adapter._op_lock.release()


def test_daemon_start_with_an_unsafe_data_json_starts_fail_closed_and_names_it(make_rig: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig()
    plant_unsafe_data(rig, "symlink")
    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _SyntheticHTTPServer)
    monkeypatch.setattr(garak_server, "AdminSocketServer", _SyntheticAdminSocket)
    daemon = GarakDaemon(rig.config, vault=rig.adapter, clock=rig.clock)
    daemon.start()
    try:
        assert daemon.service.poll_health_once() == (503, "vault_unavailable")
        assert rig.calls() == []  # bw was never started against it, at startup or since
        assert os.readlink(rig.data_path) == str(rig.root / "elsewhere.json")  # left exactly as found
        assert not (rig.root / "elsewhere.json").exists()
    finally:
        daemon.stop()
    refusals = []
    for segment in sorted(rig.config.audit_dir.glob("audit-*.jsonl")):  # the daemon's own audit writer
        for line in segment.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if row.get("operation") == "bw_profile" and row.get("reason") == "lkg_restore_failed":
                    refusals.append((row["command"], row.get("profile_state")))
    assert refusals == [("startup", "unsafe")]  # the lazy startup check, reported once


# --------------------------------------------------------------------------- #
# (a5) /health never serves a cached ready answer across a low_disk flip
# --------------------------------------------------------------------------- #


def test_health_never_serves_a_cached_ready_answer_across_a_low_disk_refusal(make_rig: Callable[..., Rig]) -> None:
    """The end state of the race: a contended check stored ``(True, "ready")`` just after a fetch on
    the lock was refused by the floor and dropped the cache."""
    rig = make_rig()
    assert rig.fetch() == fx.PW_AMEX
    assert rig.adapter.check_health() == (True, "ready")
    rig.calls_path.unlink()
    rig.set_free(1)
    with pytest.raises(VaultLowDiskError):
        rig.fetch()
    assert rig.adapter._last_health_state == "low_disk"
    rig.adapter._health_cached_result = (True, "ready")  # the racer's answer, within the result cache's TTL
    rig.adapter._health_cached_at = rig.clock.monotonic()

    assert rig.adapter.check_health() == (False, "low_disk")  # not the stale cached ready
    assert rig.adapter._health_cached_result == (False, "low_disk")
    assert rig.calls() == []


def test_a_ready_answer_a_contended_check_computed_before_a_low_disk_refusal_is_not_served_again(
    make_rig: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The race itself: ``check_health()`` cannot get ``_op_lock`` because a fetch holds it, reads a
    fresh sync, and the fetch is refused by the floor before the check stores its ready answer."""
    rig = make_rig()
    assert rig.fetch() == fx.PW_AMEX
    rig.clock.advance(10.0)  # past the result cache: the next check computes its own answer
    rig.calls_path.unlink()
    rig.set_free(1)
    real_lock = rig.adapter._op_lock

    class LockHeldByTheFetch:
        """``_op_lock`` as the contended check finds it: never acquired."""

        def acquire(self, *_args: Any, **_kwargs: Any) -> bool:
            return False

    real_fresh = rig.adapter._sync_fresh_for_health

    def fresh_then_refused(now: float) -> bool:
        fresh = real_fresh(now)  # the contended check's answer, from the recent sync ...
        monkeypatch.setattr(rig.adapter, "_op_lock", real_lock)  # ... then the fetch holding the lock runs into the floor
        try:
            with pytest.raises(VaultLowDiskError):
                rig.fetch()
        finally:
            monkeypatch.setattr(rig.adapter, "_op_lock", LockHeldByTheFetch())
        return fresh

    monkeypatch.setattr(rig.adapter, "_op_lock", LockHeldByTheFetch())
    monkeypatch.setattr(rig.adapter, "_sync_fresh_for_health", fresh_then_refused)
    assert rig.adapter.check_health() == (True, "ready")  # the racer's own answer
    monkeypatch.setattr(rig.adapter, "_op_lock", real_lock)
    monkeypatch.setattr(rig.adapter, "_sync_fresh_for_health", real_fresh)
    assert rig.adapter._last_health_state == "low_disk"
    assert rig.adapter._health_cached_result == (True, "ready")  # stored after the refusal had dropped the cache

    assert rig.adapter.check_health() == (False, "low_disk")  # and never served from the cache
    assert rig.calls() == []


# --------------------------------------------------------------------------- #
# (b) At or above the floor: sync proceeds
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("layout", ["legacy", "modern"])
@pytest.mark.parametrize("free_gib", [10, 10.5, 500])
def test_sync_proceeds_at_or_above_the_floor(make_rig: Callable[..., Rig], free_gib: float, layout: str) -> None:
    rig = make_rig(layout=layout)
    rig.set_free(free_gib)
    rig.attach_service()

    assert rig.fetch() == fx.PW_AMEX

    assert rig.argv() == [STATUS, UNLOCK, SYNC, ["list", "items", "--nointeraction"], ["get", "item", fx.ID_AMEX, "--nointeraction"]]
    # Only the first-ever backup is marked; the floor held, so there is nothing else to report.
    assert [(row["result"], row["reason"], row["command"]) for row in rig.audit_rows("bw_profile")] == [
        ("ok", "lkg_saved", "startup")
    ]
    assert rig.adapter.check_health() == (True, "ready")


def test_floor_comes_from_the_configuration(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig(min_free_disk_bytes=2 * GIB)
    rig.set_free(2)
    assert rig.fetch() == fx.PW_AMEX
    rig.set_free(1.9)
    rig.clock.advance(120.0)
    with pytest.raises(VaultLowDiskError):
        rig.fetch()
    assert rig.argv()[-1] == ["get", "item", fx.ID_AMEX, "--nointeraction"]


# --------------------------------------------------------------------------- #
# (c) A valid profile is backed up atomically, 0600, before the first write
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("layout", ["legacy", "modern"])
def test_backup_exists_before_every_profile_write_and_is_0600(make_rig: Callable[..., Rig], layout: str) -> None:
    rig = make_rig(layout=layout)
    assert not rig.lkg_path.exists()

    assert rig.fetch() == fx.PW_AMEX

    calls = rig.calls()
    assert [call["argv"] for call in calls][:3] == [STATUS, UNLOCK, SYNC]
    # status initialises/migrates, unlock and sync rewrite: each saw the backup already in place.
    assert all(call["lkg"] is True for call in calls), calls
    assert mode_of(rig.lkg_path) == 0o600
    assert mode_of(rig.data_path) == 0o600
    # The backup follows the sync that just ran, so it holds the newest authenticated profile.
    assert rig.lkg_path.read_bytes() == rig.data_path.read_bytes()
    assert rig.sync_count() == 1
    assert rig.session_key() == SESSION_KEY
    assert sorted(p.name for p in rig.profile_dir.iterdir()) == [PROFILE_FILE_NAME, LKG_FILE_NAME]
    assert rig.adapter.metrics()["profile_backup_saves"] == 3  # before the first command, after unlock, after sync
    assert rig.adapter.metrics()["profile_backup_age_seconds"] is not None


def test_backup_is_created_on_startup_before_any_bw_command(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.attach_service()
    assert not rig.lkg_path.exists()

    rig.adapter.recover_profile_on_startup()

    assert rig.lkg_path.read_bytes() == rig.data_path.read_bytes()
    assert mode_of(rig.lkg_path) == 0o600
    assert rig.calls() == []
    assert rig.audit_rows("bw_profile")[0]["reason"] == "lkg_saved"
    assert rig.audit_rows("bw_profile")[0]["command"] == "startup"


def test_backup_is_never_left_half_written(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.attach_service()
    for _ in range(2):
        assert rig.fetch() == fx.PW_AMEX
    assert rig.fetch("apple.com", match_username=fx.USERNAME_ALICE) == fx.PW_APPLE_ALICE
    rig.adapter.rename_item(name="apple.com", new_name="apple.com (bob)", match_username=fx.USERNAME_BOB, timeout_seconds=20.0)
    rig.adapter.lock_on_shutdown()

    assert sorted(p.name for p in rig.profile_dir.iterdir()) == [PROFILE_FILE_NAME, LKG_FILE_NAME]
    assert mode_of(rig.lkg_path) == 0o600
    assert rig.lkg_path.read_bytes() == rig.data_path.read_bytes()  # current after the final lock


# --------------------------------------------------------------------------- #
# (d) An invalid or blank profile never replaces the backup
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("layout", ["legacy", "modern"])
@pytest.mark.parametrize("payload", ["blank", "truncated", "garbage", "wrong_server"])
def test_invalid_profile_never_overwrites_the_backup(make_rig: Callable[..., Rig], payload: str, layout: str) -> None:
    rig = make_rig(layout=layout)
    assert rig.fetch() == fx.PW_AMEX
    backup = rig.lkg_path.read_bytes()
    assert rig.sync_count(backup) == 1
    if payload == "blank":
        rig.write_profile(rig.blank_profile())
    elif payload == "truncated":
        rig.write_profile(backup[: len(backup) // 3])
    elif payload == "garbage":
        rig.write_profile(b"\x00\x01\x02")
    else:
        rig.write_profile(rig.good_profile(server="https://127.0.0.1:9999"))

    rig.adapter._profile.before_bw("sync")

    assert rig.lkg_path.read_bytes() == backup  # the last known good survived
    assert rig.data_path.read_bytes() == backup  # and is back in place


@pytest.mark.parametrize("layout", ["legacy", "modern"])
def test_blank_default_on_disk_self_heals_on_the_next_fetch(make_rig: Callable[..., Rig], layout: str) -> None:
    rig = make_rig(layout=layout)
    rig.attach_service()
    assert rig.fetch() == fx.PW_AMEX
    rig.write_profile(rig.blank_profile())  # what the CLI leaves after reinitialising a corrupt profile
    rig.calls_path.unlink()

    assert rig.fetch() == fx.PW_AMEX  # not a 503 unauthenticated

    # The session is warm, so the next command is the sync; it ran against the repaired profile.
    assert rig.argv() == [SYNC, ["list", "items", "--nointeraction"], ["get", "item", fx.ID_AMEX, "--nointeraction"]]
    assert rig.calls()[0]["data"] == "valid"
    assert rig.sync_count() == 2
    rows = [row for row in rig.audit_rows("bw_profile") if row["reason"] == "lkg_restored"]
    assert [(row["reason"], row["command"], row.get("profile_state")) for row in rows] == [
        ("lkg_restored", "sync", "unauthenticated")
    ]


def test_blank_profile_without_a_backup_is_reported_once_and_not_backed_up(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.write_profile(rig.blank_profile())
    rig.attach_service()
    with pytest.raises(VaultUnauthenticatedError):
        rig.fetch()
    assert not rig.lkg_path.exists()
    rows = rig.audit_rows("bw_profile")
    assert [(row["result"], row["reason"], row.get("profile_state"), row.get("backup_state")) for row in rows] == [
        ("error", "lkg_restore_failed", "unauthenticated", "missing")
    ]


# --------------------------------------------------------------------------- #
# (e) bw truncates / wipes data.json: automatic atomic restore, audited
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("layout", ["legacy", "modern"])
@pytest.mark.parametrize(
    ("flag", "profile_state"),
    [("enospc", "invalid_json"), ("blank", "unauthenticated"), ("garbage", "invalid_json")],
)
def test_damaged_sync_is_restored_from_the_backup_and_the_fetch_recovers(
    make_rig: Callable[..., Rig], flag: str, profile_state: str, layout: str
) -> None:
    rig = make_rig(layout=layout)
    service = rig.attach_service()
    token = service.admin_create_key(agent_id="v123-damage", agent_name="Damage", scopes=["*"], peer_uid=os.geteuid())["token"]
    assert rig.fetch() == fx.PW_AMEX
    backup = rig.lkg_path.read_bytes()
    rig.calls_path.unlink()
    rig.set_flag(flag)

    rig.arrive()
    response = service.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {token}",
        content_type="application/json",
        raw_body=json.dumps({"name": "Amex UK"}).encode(),
    )

    assert (response.status, response.body["value"]) == (200, fx.PW_AMEX)
    argv = rig.argv()
    calls = rig.calls()
    # The failed sync, then one recovery against the repaired profile, then the retry.
    assert argv[0] == SYNC and calls[0]["data"] == "valid"  # the backup was current when the write began
    assert argv[1] == STATUS and calls[1]["data"] == "valid"  # restored before bw ran again
    assert argv[2:5] == [UNLOCK, SYNC, ["list", "items", "--nointeraction"]]
    assert argv[5:] == [["get", "item", fx.ID_AMEX, "--nointeraction"]]
    assert rig.data_path.read_bytes() != backup  # the retried sync advanced the profile ...
    assert rig.lkg_path.read_bytes() == rig.data_path.read_bytes()  # ... and the backup followed
    assert rig.sync_count() == 2
    assert mode_of(rig.data_path) == 0o600
    rows = rig.audit_rows("bw_profile")
    restored = [row for row in rows if row["reason"] == "lkg_restored"]
    assert len(restored) == 1
    assert restored[0]["result"] == "ok"
    assert restored[0]["command"] == "sync"
    assert restored[0]["profile_state"] == profile_state
    assert restored[0]["size_bytes"] == len(backup)
    assert [row["http_status"] for row in rig.audit_rows("fetch")] == [200]
    assert rig.adapter.metrics()["profile_restores"] == 1


@pytest.mark.parametrize("layout", ["legacy", "modern"])
def test_status_reinitialising_the_profile_is_undone_before_it_can_strand_the_daemon(make_rig: Callable[..., Rig], layout: str) -> None:
    rig = make_rig(layout=layout)
    """The 2026-12-13 sequence: a sync loses the session, the CLI finds a corrupt profile on
    its next start and rewrites it to a blank default, and the broker stays unauthenticated."""
    rig.attach_service()
    assert rig.fetch() == fx.PW_AMEX
    backup = rig.lkg_path.read_bytes()
    state = json.loads(rig.state_path.read_text())
    state["invalidate_sync_once"] = True
    rig.state_path.write_text(json.dumps(state))
    rig.set_flag("reinit")
    rig.calls_path.unlink()

    with pytest.raises(VaultLockedError):  # the single recovery is spent on the repair
        rig.fetch()

    argv = rig.argv()
    calls = rig.calls()
    assert [call["argv"] for call in calls] == [SYNC, STATUS]
    assert calls[0]["data"] == "valid"  # the backup was current when the failing sync began
    assert calls[1]["data"] == "valid"  # the repair came before the CLI looked again
    assert rig.sync_count() == 1  # the backup, not the blank default
    assert rig.data_path.read_bytes() == backup
    rows = [row for row in rig.audit_rows("bw_profile") if row["reason"] == "lkg_restored"]
    assert [(row["reason"], row["command"], row.get("profile_state")) for row in rows] == [("lkg_restored", "status", "unauthenticated")]

    rig.calls_path.unlink()
    rig.clock.advance(60.0)  # past the recovery backoff
    assert rig.fetch() == fx.PW_AMEX
    assert rig.argv()[:3] == [STATUS, UNLOCK, SYNC]
    assert rig.adapter.check_health() == (True, "ready")


def test_unlock_that_runs_out_of_space_is_restored_and_reported(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.attach_service()
    rig.set_flag("enospc")

    with pytest.raises(VaultLockedError):
        rig.fetch()

    assert rig.argv()[0] == STATUS
    assert rig.profile_doc() == rig.initial_profile  # the truncated unlock write was undone
    rows = rig.audit_rows("bw_profile")
    assert ("lkg_restored", "unlock", "invalid_json") in [
        (row["reason"], row["command"], row.get("profile_state")) for row in rows
    ]
    rig.set_free(50)
    assert rig.fetch() == fx.PW_AMEX


def test_deleting_the_backup_while_the_profile_is_valid_is_repaired_before_the_next_write(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    rig.attach_service()
    assert rig.fetch() == fx.PW_AMEX
    rig.lkg_path.unlink()
    rig.set_flag("blank")  # the next sync wipes the profile
    rig.calls_path.unlink()

    assert rig.fetch() == fx.PW_AMEX  # the backup had been re-created first, so the wipe was undone

    assert rig.calls()[0]["lkg"] is True  # re-created before the sync ran
    assert rig.adapter.metrics()["profile_restores"] == 1
    # Startup save, the undo, then the first save of the stretch that follows a restore.
    assert [row["reason"] for row in rig.audit_rows("bw_profile")] == ["lkg_saved", "lkg_restored", "lkg_saved"]


def test_wipe_with_an_unusable_backup_fails_closed_and_says_so(make_rig: Callable[..., Rig]) -> None:
    """Without a usable backup a wipe cannot be undone; the broker must not trust the
    session bw reported, and the operator must see why in the audit log."""
    rig = make_rig()
    rig.attach_service()
    assert rig.fetch() == fx.PW_AMEX
    rig.lkg_path.unlink()
    os.symlink(rig.root / "elsewhere", rig.lkg_path)  # a symlink is never written through or restored from
    rig.set_flag("blank")
    rig.calls_path.unlink()

    with pytest.raises(VaultUnauthenticatedError):
        rig.fetch()

    assert [call["argv"] for call in rig.calls()] == [SYNC, STATUS]
    assert rig.calls()[1]["data"] == "blank"
    failures = [
        (row["reason"], row["command"], row.get("backup_state"))
        for row in rig.audit_rows("bw_profile")
        if row["result"] == "error"
    ]
    assert failures == [
        ("lkg_save_failed", "sync", None),
        ("lkg_restore_failed", "sync", "unsafe"),
    ]
    assert rig.profile_is_blank()


# --------------------------------------------------------------------------- #
# (f) Startup: a profile damaged while the daemon was down is restored
# --------------------------------------------------------------------------- #


def _damage_while_down(rig: Rig) -> bytes:
    assert rig.fetch() == fx.PW_AMEX
    backup = rig.lkg_path.read_bytes()
    rig.write_profile(backup[: len(backup) // 2], age=600.0)
    return backup


@pytest.mark.parametrize("layout", ["legacy", "modern"])
def test_startup_recovery_restores_a_profile_damaged_while_down(make_rig: Callable[..., Rig], layout: str) -> None:
    rig = make_rig(layout=layout)
    backup = _damage_while_down(rig)
    rig.attach_service()
    rig.restart()
    rig.calls_path.unlink()

    rig.adapter.recover_profile_on_startup()

    assert rig.data_path.read_bytes() == backup
    assert mode_of(rig.data_path) == 0o600
    assert rig.calls() == []
    rows = rig.audit_rows("bw_profile")
    assert [(row["result"], row["reason"], row["command"], row.get("profile_state")) for row in rows] == [
        ("ok", "lkg_restored", "startup", "invalid_json")
    ]
    assert rig.fetch() == fx.PW_AMEX
    assert rig.calls()[0]["data"] == "valid"


def test_first_bw_command_performs_the_startup_repair_lazily(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    backup = _damage_while_down(rig)
    rig.attach_service()
    rig.restart()
    rig.calls_path.unlink()

    assert rig.fetch() == fx.PW_AMEX

    assert rig.calls()[0]["argv"] == STATUS and rig.calls()[0]["data"] == "valid"
    assert rig.data_path.read_bytes() != backup  # the fetch's own sync advanced the repaired profile
    rows = rig.audit_rows("bw_profile")
    assert [(row["reason"], row["command"]) for row in rows] == [("lkg_restored", "startup"), ("lkg_saved", "sync")]


def test_daemon_start_repairs_the_profile_before_the_listeners_go_live(make_rig: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig()
    backup = _damage_while_down(rig)
    order: list[str] = []
    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _SyntheticHTTPServer)
    monkeypatch.setattr(garak_server, "AdminSocketServer", _SyntheticAdminSocket)
    monkeypatch.setattr(rig.adapter, "recover_profile_on_startup", lambda: (order.append("recover"), None)[1])
    daemon = GarakDaemon(rig.config, vault=rig.adapter, clock=rig.clock)
    service = daemon.service
    monkeypatch.setattr(service, "start_health_monitor", lambda: order.append("monitor"))
    monkeypatch.setattr(service, "record_broker_start", lambda: (order.append("record"), True)[1])

    daemon.start()
    try:
        assert order == ["recover", "record", "monitor"]
    finally:
        daemon.stop()


def test_daemon_startup_without_a_backup_still_starts_fail_closed(make_rig: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig()
    rig.write_profile(rig.blank_profile())  # damaged before the daemon ever ran: no backup exists
    assert not rig.lkg_path.exists()
    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _SyntheticHTTPServer)
    monkeypatch.setattr(garak_server, "AdminSocketServer", _SyntheticAdminSocket)

    daemon = GarakDaemon(rig.config, vault=rig.adapter, clock=rig.clock)
    daemon.start()
    try:
        status_code, state = daemon.service.poll_health_once()
        assert (status_code, state) == (503, "unauthenticated")
    finally:
        daemon.stop()


def test_daemon_startup_survives_a_guard_fault(make_rig: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig()
    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _SyntheticHTTPServer)
    monkeypatch.setattr(garak_server, "AdminSocketServer", _SyntheticAdminSocket)

    def boom() -> None:
        raise RuntimeError("fixture guard fault")

    monkeypatch.setattr(rig.adapter, "recover_profile_on_startup", boom)
    daemon = GarakDaemon(rig.config, vault=rig.adapter, clock=rig.clock)
    daemon.start()
    try:
        assert daemon.service.poll_health_once() == (200, "ready")
    finally:
        daemon.stop()


# --------------------------------------------------------------------------- #
# Alerts, reports, status, and leak hygiene
# --------------------------------------------------------------------------- #


def test_low_disk_is_a_health_state_that_alerts_and_reports_by_name(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    service = rig.attach_service()
    rig.set_free(1)

    assert service.poll_health_once() == (503, "low_disk")
    rig.clock.advance(300.0)
    assert service.poll_health_once() == (503, "low_disk")

    alerts = rig.alerts.list_alerts()
    not_ready = [event for event in alerts if event["rule"] == "health_not_ready"]
    assert len(not_ready) == 1
    assert not_ready[0]["health_state"] == "low_disk"
    assert not_ready[0]["severity"] == "critical"
    transitions = [row for row in rig.audit_rows("health") if row.get("kind") == "health_transition"]
    assert [(row["result"], row["reason"], row["state"]) for row in transitions] == [("error", "low_disk", "low_disk")]

    rig.set_free(50)
    rig.clock.advance(10.0)  # past the health result cache
    assert service.poll_health_once() == (200, "ready")  # recovery starts; the incident stays open
    assert [event for event in rig.alerts.list_alerts() if event["rule"] == "health_recovered"] == []
    rig.clock.advance(300.0)
    assert service.poll_health_once() == (200, "ready")  # ready held for a full threshold
    recovered = [event for event in rig.alerts.list_alerts() if event["rule"] == "health_recovered"]
    assert len(recovered) == 1 and recovered[0]["health_state"] == "ready"

    report = build_report(
        rig.config.audit_dir,
        alerts_dir=rig.config.alerts_dir,
        root=rig.home,
        from_utc=rig.clock.utc_now() - timedelta(hours=1),
        to_utc=rig.clock.utc_now() + timedelta(seconds=1),
    )
    assert report["lifecycle"]["by_kind"]["health_transition"] == 2
    lifecycle = [event for event in report["lifecycle"]["events"] if event["kind"] == "health_transition"]
    assert [(event.get("previous_state"), event.get("state")) for event in lifecycle] == [  # newest first
        ("low_disk", "ready"),
        (None, "low_disk"),
    ]


def test_admin_status_reports_the_floor_backup_and_counters(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    service = rig.attach_service()
    assert rig.fetch() == fx.PW_AMEX
    rig.write_profile(rig.blank_profile())
    assert rig.fetch() == fx.PW_AMEX  # one restore
    rig.set_free(0)
    rig.clock.advance(120.0)
    with pytest.raises(VaultLowDiskError):
        rig.fetch()

    metrics = service.admin_status(peer_uid=os.geteuid())["metrics"]

    assert metrics["min_free_disk_bytes"] == 10 * GIB
    assert metrics["disk_free_bytes"] is not None  # real host value, unrelated to the floor probe
    assert metrics["profile_restores"] == 1
    assert metrics["low_disk_refusals"] == 1
    assert metrics["profile_backup_age_seconds"] is not None


def test_profile_events_and_audit_never_carry_profile_or_vault_contents(make_rig: Callable[..., Rig]) -> None:
    rig = make_rig()
    service = rig.attach_service()
    token = service.admin_create_key(agent_id="v123-leak", agent_name="Leak", scopes=["*"], peer_uid=os.geteuid())["token"]
    assert rig.fetch() == fx.PW_AMEX
    rig.set_flag("blank")
    assert rig.fetch() == fx.PW_AMEX
    rig.write_profile(rig.blank_profile())
    assert rig.fetch("apple.com", match_username=fx.USERNAME_ALICE) == fx.PW_APPLE_ALICE
    rig.set_free(0)
    rig.clock.advance(120.0)
    service.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {token}",
        content_type="application/json",
        raw_body=json.dumps({"name": "Amex UK"}).encode(),
    )

    text = rig.audit_text()
    assert [row["reason"] for row in rig.audit_rows("bw_profile") if row["reason"] == "lkg_restored"] == ["lkg_restored", "lkg_restored"]
    for sentinel in PROFILE_SENTINELS:
        assert sentinel not in text, sentinel[:24]
    assert ACCOUNT not in text
    assert "fixture-session-2" not in text
    events_text = json.dumps(rig.adapter._profile.metrics())
    assert all(sentinel not in events_text for sentinel in PROFILE_SENTINELS)


@pytest.mark.parametrize("layout", ["legacy", "modern"])
def test_first_run_without_a_profile_initialises_blank_and_backs_nothing_up(make_rig: Callable[..., Rig], layout: str) -> None:
    """Before the operator logs in there is nothing to protect: no backup is made from a blank
    profile, and the broker reports unauthenticated exactly as before."""
    rig = make_rig(layout=layout)
    rig.data_path.unlink()
    rig.attach_service()

    with pytest.raises(VaultUnauthenticatedError):
        rig.fetch()

    assert rig.argv() == [STATUS]
    assert rig.profile_is_blank()  # `bw status` created it
    assert not rig.lkg_path.exists()
    rows = rig.audit_rows("bw_profile")
    assert [(row["result"], row["reason"], row.get("profile_state"), row.get("backup_state")) for row in rows] == [
        ("error", "lkg_restore_failed", "unauthenticated", "missing")
    ]


def test_logged_out_profile_left_by_bw_logout_is_unauthenticated_and_never_backed_up(make_rig: Callable[..., Rig]) -> None:
    """What the real CLI leaves after ``bw logout`` in its stateVersion 74 layout: the account
    entry survives with an empty email and a lingering refresh token."""
    rig = make_rig(layout="modern")
    rig.write_profile(bw_logged_out(USER_ID, server=SERVER_URL))
    rig.attach_service()

    with pytest.raises(VaultUnauthenticatedError):
        rig.fetch()

    assert rig.argv() == [STATUS]
    assert not rig.lkg_path.exists()  # never mistaken for an authenticated profile
    assert [(row["result"], row["reason"], row.get("profile_state"), row.get("backup_state")) for row in rig.audit_rows("bw_profile")] == [
        ("error", "lkg_restore_failed", "unauthenticated", "missing")  # reported once, like a blank default
    ]
    assert rig.adapter.check_health() == (False, "unauthenticated")


def test_blank_file_the_installed_cli_writes_is_unauthenticated_and_never_backed_up(make_rig: Callable[..., Rig]) -> None:
    """The 8 KB stateVersion 74 default ``bw status`` writes for a new profile (captured from bw 2026.1.0)."""
    rig = make_rig(layout="modern")
    rig.write_profile(bw_blank_default())
    rig.attach_service()

    with pytest.raises(VaultUnauthenticatedError):
        rig.fetch()

    assert rig.argv() == [STATUS]
    assert not rig.lkg_path.exists()
    rows = rig.audit_rows("bw_profile")
    assert [(row["result"], row["reason"], row.get("profile_state"), row.get("backup_state")) for row in rows] == [
        ("error", "lkg_restore_failed", "unauthenticated", "missing")
    ]


def test_startup_recovery_never_waits_for_a_busy_profile_lock(make_rig: Callable[..., Rig]) -> None:
    """Doctor or an operator's bw may hold the profile lock when garakd starts."""
    import fcntl

    rig = make_rig()
    backup = _damage_while_down(rig)
    rig.attach_service()
    holder = os.open(rig.config.bw_lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        started = time.monotonic()
        rig.restart().recover_profile_on_startup()
        assert time.monotonic() - started < 2.0
        assert rig.data_path.read_bytes() != backup  # left to the first bw call
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)

    rig.restart().recover_profile_on_startup()
    assert rig.data_path.read_bytes() == backup
    assert rig.audit_rows("bw_profile")[-1]["reason"] == "lkg_restored"
