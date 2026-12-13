"""v1.2.3 Bitwarden profile guard: validator, atomic 0600 writes, disk floor, LKG backup/restore.

Every scenario runs on a throwaway home with synthetic profile documents.
Sentinels standing in for tokens and keys must never reach an event.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from garak import bw_profile
from garak.bw_profile import (
    LKG_FILE_NAME,
    MAX_PROFILE_BYTES,
    PROFILE_FILE_NAME,
    ProfileGuard,
    ProfileVerdict,
    atomic_write_0600,
    validate_profile_bytes,
    validate_profile_document,
    validate_profile_file,
)
from garak.config import GarakConfig, ListenerAddress
from garak.errors import ConfigError, SecurityPathError, VaultLowDiskError
from garak.security import AtomicWritePostReplaceError

USER_ID = "11111111-2222-3333-4444-555555555555"
OTHER_ID = "99999999-8888-7777-6666-555555555555"
SERVER_URL = "https://127.0.0.1:8443"
ACCOUNT = "fixture@example.invalid"
ACCESS_TOKEN = "fixture-access-token-sentinel-7a1"
REFRESH_TOKEN = "fixture-refresh-token-sentinel-7a2"
PRIVATE_KEY = "fixture-private-key-sentinel-7a3"
USER_KEY = "fixture-user-key-sentinel-7a4"
SENTINELS = (ACCESS_TOKEN, REFRESH_TOKEN, PRIVATE_KEY, USER_KEY)
GIB = 1024**3


def authenticated_profile(
    *,
    sync_count: int = 0,
    server: str = SERVER_URL,
    email: str = ACCOUNT,
    layout: str = "current",
) -> dict[str, Any]:
    """A synthetic Bitwarden CLI data.json for one logged-in account."""
    profile = {
        "userId": USER_ID,
        "email": email,
        "name": None,
        "emailVerified": True,
        "hasMasterPassword": True,
        "userEncryptionKey": USER_KEY,
        "privateKey": PRIVATE_KEY,
    }
    record: dict[str, Any] = {
        "tokens": {"accessToken": ACCESS_TOKEN, "refreshToken": REFRESH_TOKEN},
        "data": {
            "ciphers": {"encrypted": {}, "data": {}},
            "folders": {"encrypted": {}, "data": {}},
            "sync": {"count": sync_count},
        },
        "keys": {"encrypted": {"masterKey_userKey_" + USER_ID: "fixture-session-wrapped"}},
    }
    if layout == "current":
        record["data"]["profile"] = profile
    elif layout == "legacy":
        record["profile"] = profile
    elif layout == "nested":
        record["data"]["account"] = {"profile": profile}
    else:  # pragma: no cover - fixture misuse
        raise ValueError(layout)
    return {
        "global": {
            "environment": {
                "region": "Self-hosted",
                "selfHosted": {
                    "base": server,
                    "api": server + "/api",
                    "identity": server + "/identity",
                    "icons": server + "/icons",
                    "notifications": server + "/notifications",
                    "webVault": server,
                },
            },
            "installedVersion": "2025.12.1",
        },
        "authenticatedAccounts": [USER_ID],
        USER_ID: record,
    }


def blank_default() -> dict[str, Any]:
    """The ~8 KiB file the CLI writes for a new, logged-out, or reinitialised profile.

    Modelled on the CLI's default global state: every region's cloud URLs and
    a long list of feature flags, but no authenticated account.  The incident's
    reinitialised file was 8,082 bytes; the shape, not any secret, is what
    matters here.
    """
    urls = (
        "identity",
        "base",
        "icons",
        "notifications",
        "sso",
        "webVault",
        "api",
        "scim",
        "push",
        "auditLogs",
    )
    cloud: dict[str, Any] = {}
    for prefix, host in (("us_", "bitwarden.com"), ("eu_", "bitwarden.eu")):
        for key in urls:
            cloud[prefix + key] = f"https://{key}.{host}"
    flags = (
        ["enableDuckDuckGoBrowserIntegration", "enableFirefoxExtension", "enableChromeExtension",
         "enableEdgeExtension", "enableSafariExtension", "enableVivaldiExtension",
         "enableTorBrowserExtension", "enableBrowserIntegration", "enableBiometrics",
         "enableAutofill", "enableAutoTotpCopy", "enableContextMenuItem", "enableShare",
         "enableUsernameGeneration", "enableCipherCollisionWarning", "enableDontProtect",
         "disableAutoBiometricsPrompt", "disableAutoTotpCopy", "disableAddLoginNotification",
         "disableChangedPasswordNotification", "disableContextMenuItem", "disableGa",
         "disableFaviconFetch", "enableDesktopCloseToTray", "enableTray", "openAtLogin",
         "alwaysShowDock", "showOnLocked", "approveDesktopAccess", "enableFullDisk",
         "neverLock", "vaultTimeoutAction", "defaultUriMatch", "matchDetection"]
        + [f"defaultFeature{i:03d}" for i in range(70)]
    )
    return {
        "global": {
            "environment": {"cloud": cloud, "region": "US", "urls": {}},
            "installedVersion": "2025.12.1",
            **{flag: False for flag in flags},
            "lastVersionCheck": None,
            "activeUserId": None,
            "authenticatedAccounts": [],
            "accountArchive": None,
        },
        "authenticatedAccounts": [],
    }


class Rig:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **overrides: Any) -> None:
        self.home = tmp_path / ".garak"
        self.profile_dir = self.home / "bw-profile"
        for directory in (self.home, self.profile_dir):
            directory.mkdir(mode=0o700)
            os.chmod(directory, 0o700)
        self.data_path = self.profile_dir / PROFILE_FILE_NAME
        self.lkg_path = self.profile_dir / LKG_FILE_NAME
        self.config = GarakConfig(
            home_dir=self.home,
            listeners=(ListenerAddress("127.0.0.1", 18110),),
            allowed_peers=frozenset({"127.0.0.1"}),
            vault_url=SERVER_URL,
            vault_account=ACCOUNT,
            master_source="file",
            master_file=tmp_path / "master",
            **overrides,
        )
        self.config.validate()
        self.events: list[dict[str, Any]] = []
        self.guard = ProfileGuard(self.config)
        self.guard.set_event_sink(self.events.append)
        self.guard.settle_seconds = 0.0
        self.free = 1 << 40
        monkeypatch.setattr(bw_profile, "free_disk_bytes", lambda path: self.free)

    def set_free(self, value: int) -> None:
        self.free = value

    def write_data(self, payload: bytes | dict[str, Any], *, mode: int = 0o600, age: float = 30.0) -> None:
        write_private(self.data_path, payload, mode=mode, age=age)

    def write_lkg(self, payload: bytes | dict[str, Any], *, mode: int = 0o600, age: float = 30.0) -> None:
        write_private(self.lkg_path, payload, mode=mode, age=age)

    def reasons(self) -> list[str]:
        return [event["reason"] for event in self.events]

    def leftovers(self) -> list[str]:
        return sorted(p.name for p in self.profile_dir.iterdir() if p.name not in (PROFILE_FILE_NAME, LKG_FILE_NAME))


def encode(payload: bytes | dict[str, Any]) -> bytes:
    return payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")


def write_private(path: Path, payload: bytes | dict[str, Any], *, mode: int = 0o600, age: float = 30.0) -> None:
    raw = encode(payload)
    path.write_bytes(raw)
    os.chmod(path, mode)
    stamp = time.time() - age
    os.utime(path, (stamp, stamp))


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(tmp_path, monkeypatch)


# --------------------------------------------------------------------------- #
# Validator
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("layout", ["current", "legacy", "nested"])
def test_validator_accepts_authenticated_profile_layouts(layout: str) -> None:
    document = authenticated_profile(layout=layout)

    assert validate_profile_document(document, expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"


def test_blank_default_is_about_eight_kib_and_never_valid() -> None:
    raw = encode(blank_default())

    assert 4000 < len(raw) < 12000  # multi-KiB like the incident's 8,082-byte reinitialised file
    assert validate_profile_bytes(raw, expected_server_url=SERVER_URL) == "unauthenticated"
    assert validate_profile_bytes(raw) == "unauthenticated"


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (b"", "invalid_json"),
        (b"{", "invalid_json"),
        (b"[]", "invalid_json"),
        (b"null", "invalid_json"),
        (b"\x00{}", "invalid_json"),
        (b"\xff\xfe{\x00", "invalid_json"),
        (b'{"a":1,"a":2}', "invalid_json"),
        (b'{"a":NaN}', "invalid_json"),
        (json.dumps({"authenticatedAccounts": "x"}).encode(), "unauthenticated"),
        (json.dumps({"authenticatedAccounts": []}).encode(), "unauthenticated"),
        (json.dumps({"authenticatedAccounts": [3]}).encode(), "unauthenticated"),
        (json.dumps({"authenticatedAccounts": [""]} ).encode(), "unauthenticated"),
        (json.dumps({"authenticatedAccounts": [USER_ID]}).encode(), "account_invalid"),
        (json.dumps({"authenticatedAccounts": [USER_ID], USER_ID: "text"}).encode(), "account_invalid"),
        (json.dumps({"authenticatedAccounts": [USER_ID], USER_ID: {"profile": {"userId": USER_ID}}}).encode(), "account_invalid"),
        (json.dumps({"authenticatedAccounts": [USER_ID], USER_ID: {"profile": {"email": "  "}}}).encode(), "account_invalid"),
        (json.dumps({"authenticatedAccounts": [USER_ID], USER_ID: {"profile": {"email": "a@b.c", "userId": OTHER_ID}}}).encode(), "account_invalid"),
    ],
)
def test_validator_rejects_damaged_and_unauthenticated_documents(payload: bytes, reason: str) -> None:
    assert validate_profile_bytes(payload, expected_server_url=SERVER_URL, expected_account=ACCOUNT) == reason


def test_truncated_authenticated_profile_is_invalid_json() -> None:
    raw = encode(authenticated_profile())

    for cut in (1, len(raw) // 3, len(raw) - 1):
        assert validate_profile_bytes(raw[:cut]) == "invalid_json"


def test_validator_rejects_wrong_server_and_wrong_account_only_when_configured() -> None:
    elsewhere = encode(authenticated_profile(server="https://127.0.0.1:9999"))
    someone_else = encode(authenticated_profile(email="other@example.invalid"))
    cloud = authenticated_profile()
    cloud["global"]["environment"] = blank_default()["global"]["environment"]

    assert validate_profile_bytes(elsewhere, expected_server_url=SERVER_URL) == "wrong_server"
    assert validate_profile_bytes(encode(cloud), expected_server_url=SERVER_URL) == "wrong_server"
    assert validate_profile_bytes(someone_else, expected_account=ACCOUNT) == "wrong_account"
    assert validate_profile_bytes(elsewhere) == "ok"
    assert validate_profile_bytes(someone_else) == "ok"


def test_validator_compares_server_origins_not_exact_strings() -> None:
    document = authenticated_profile()
    # Only path-suffixed URLs are stored; the configured origin still matches.
    del document["global"]["environment"]["selfHosted"]["base"]
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL + "/") == "ok"

    # A different port is a different server.
    document["global"]["environment"]["selfHosted"]["api"] = "https://127.0.0.1:8444/api"
    del document["global"]["environment"]["selfHosted"]["identity"]
    del document["global"]["environment"]["selfHosted"]["icons"]
    del document["global"]["environment"]["selfHosted"]["notifications"]
    del document["global"]["environment"]["selfHosted"]["webVault"]
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "wrong_server"


def test_validator_keeps_working_without_an_environment_block() -> None:
    document = authenticated_profile()
    del document["global"]["environment"]

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "ok"


def test_validate_profile_file_reports_value_free_file_states(rig: Rig) -> None:
    assert validate_profile_file(rig.data_path, expected_server_url=SERVER_URL) == ProfileVerdict("missing")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(bw_profile, "MAX_PROFILE_BYTES", 1024)
        rig.write_data(encode(authenticated_profile()) + b" " * 2000)
        assert validate_profile_file(rig.data_path).reason == "too_large"

    rig.write_data(authenticated_profile())
    assert validate_profile_file(rig.data_path, expected_server_url=SERVER_URL, expected_account=ACCOUNT) == ProfileVerdict("ok", rig.data_path.stat().st_size)

    rig.data_path.unlink()
    os.symlink(tmp_target(rig), rig.data_path)
    assert validate_profile_file(rig.data_path).reason == "unsafe"

    assert MAX_PROFILE_BYTES == 64 * 1024 * 1024


def tmp_target(rig: Rig) -> str:
    target = rig.home / "elsewhere.json"
    write_private(target, authenticated_profile())
    return str(target)


# --------------------------------------------------------------------------- #
# Atomic write
# --------------------------------------------------------------------------- #


def test_atomic_write_replaces_with_a_fresh_0600_file_and_no_leftovers(rig: Rig) -> None:
    rig.write_data(authenticated_profile(), mode=0o644)
    before = rig.data_path.stat().st_ino
    payload = encode(authenticated_profile(sync_count=9))

    atomic_write_0600(rig.data_path, payload, root=rig.home)

    assert rig.data_path.read_bytes() == payload
    assert mode_of(rig.data_path) == 0o600  # a permissive destination mode is repaired
    assert rig.data_path.stat().st_ino != before  # renamed into place, never truncated in place
    assert rig.leftovers() == []


def test_atomic_write_failure_leaves_destination_and_directory_untouched(rig: Rig) -> None:
    original = encode(authenticated_profile())
    rig.write_data(original)
    rig.write_lkg(original)

    def fail_fsync(_fd: int) -> None:
        raise OSError("fixture disk failure")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(os, "fsync", fail_fsync)
        with pytest.raises(OSError):
            atomic_write_0600(rig.data_path, encode(authenticated_profile(sync_count=1)), root=rig.home)

    assert rig.data_path.read_bytes() == original
    assert rig.leftovers() == []


def test_atomic_write_reports_a_directory_sync_failure_after_the_rename(rig: Rig) -> None:
    rig.write_data(authenticated_profile())
    payload = encode(authenticated_profile(sync_count=2))
    real_fsync = os.fsync
    calls: list[int] = []

    def fail_on_directory(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("fixture directory sync failure")
        real_fsync(fd)
        calls.append(fd)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(os, "fsync", fail_on_directory)
        with pytest.raises(AtomicWritePostReplaceError):
            atomic_write_0600(rig.data_path, payload, root=rig.home)

    assert rig.data_path.read_bytes() == payload  # the rename itself completed
    assert len(calls) == 1 and calls[0] >= 0
    assert rig.leftovers() == []


def test_atomic_write_refuses_unsafe_destination_and_directory(rig: Rig) -> None:
    os.symlink(tmp_target(rig), rig.data_path)
    with pytest.raises(SecurityPathError):
        atomic_write_0600(rig.data_path, b"{}", root=rig.home)
    assert os.readlink(rig.data_path) == tmp_target(rig)

    rig.data_path.unlink()
    rig.write_data(authenticated_profile())
    os.chmod(rig.profile_dir, 0o755)
    with pytest.raises(SecurityPathError):
        atomic_write_0600(rig.lkg_path, b"{}", root=rig.home)
    assert not rig.lkg_path.exists()


# --------------------------------------------------------------------------- #
# Guard: backup
# --------------------------------------------------------------------------- #


def test_guard_saves_a_0600_backup_before_the_first_write_and_keeps_it_current(rig: Rig) -> None:
    first = encode(authenticated_profile(sync_count=1))
    rig.write_data(first)

    rig.guard.before_bw("sync")

    assert rig.lkg_path.read_bytes() == first
    assert mode_of(rig.lkg_path) == 0o600
    assert rig.reasons() == ["lkg_saved"]
    # The first command runs the startup check, which labels its events.
    assert rig.events[0] == {"result": "ok", "reason": "lkg_saved", "command": "startup", "size_bytes": len(first)}

    # bw sync rewrote the profile: the backup follows, without another marker.
    second = encode(authenticated_profile(sync_count=2))
    rig.write_data(second, age=0.0)
    assert rig.guard.after_bw("sync") is False
    assert rig.lkg_path.read_bytes() == second
    assert rig.reasons() == ["lkg_saved"]

    # An unchanged file is neither re-read nor re-written.
    saves = rig.guard.lkg_save_count
    for command in ("status", "sync", "list", "get", "encode"):
        rig.guard.before_bw(command)
        rig.guard.after_bw(command)
    assert rig.guard.lkg_save_count == saves
    assert rig.lkg_path.read_bytes() == second
    assert rig.leftovers() == []


def test_guard_validates_an_unchanged_file_only_once(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.write_data(authenticated_profile())
    rig.write_lkg(authenticated_profile())
    calls: list[bytes] = []
    real = bw_profile.validate_profile_bytes

    def counting(raw: bytes, **kwargs: Any) -> str:
        calls.append(raw)
        return real(raw, **kwargs)

    monkeypatch.setattr(bw_profile, "validate_profile_bytes", counting)
    rig.guard.before_bw("status")
    assert len(calls) == 2  # data.json and the first-look backup check
    calls.clear()
    for _ in range(3):
        rig.guard.before_bw("sync")
        rig.guard.after_bw("sync")
    assert calls == []
    rig.write_data(authenticated_profile(sync_count=3), age=0.0)
    rig.guard.after_bw("sync")
    assert len(calls) == 1
    assert rig.guard.lkg_save_count == 1


def test_guard_does_not_rewrite_an_already_current_backup_after_restart(rig: Rig) -> None:
    current = encode(authenticated_profile(sync_count=4))
    rig.write_data(current)
    write_private(rig.lkg_path, current, age=120.0)
    inode = rig.lkg_path.stat().st_ino

    rig.guard.startup()

    assert rig.lkg_path.stat().st_ino == inode
    assert rig.reasons() == []
    assert rig.guard.lkg_save_count == 0


def test_guard_rewrites_a_backup_that_no_longer_matches(rig: Rig) -> None:
    rig.write_data(authenticated_profile(sync_count=5))
    rig.write_lkg(authenticated_profile(sync_count=4))

    rig.guard.before_bw("sync")

    assert rig.lkg_path.read_bytes() == rig.data_path.read_bytes()
    assert rig.reasons() == ["lkg_saved"]


def test_guard_rewrites_a_backup_that_vanished_or_lost_its_mode(rig: Rig) -> None:
    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")
    assert rig.lkg_path.exists()

    rig.lkg_path.unlink()
    rig.guard.before_bw("sync")
    assert rig.lkg_path.read_bytes() == rig.data_path.read_bytes()
    assert rig.guard.lkg_save_count == 2

    os.chmod(rig.lkg_path, 0o644)
    rig.guard.before_bw("sync")
    assert mode_of(rig.lkg_path) == 0o600
    assert rig.guard.lkg_save_count == 3
    assert rig.reasons() == ["lkg_saved"]  # freshness is a metric, not one audit row per save


@pytest.mark.parametrize("payload", ["blank", "truncated", "garbage", "wrong_server", "wrong_account"])
def test_guard_never_overwrites_the_backup_with_an_invalid_profile(rig: Rig, payload: str) -> None:
    good = encode(authenticated_profile(sync_count=6))
    rig.write_data(good)
    rig.guard.before_bw("sync")
    backup = rig.lkg_path.read_bytes()
    assert backup == good
    rig.events.clear()

    if payload == "blank":
        bad = encode(blank_default())
    elif payload == "truncated":
        bad = good[: len(good) // 2]
    elif payload == "garbage":
        bad = b"\x00\x01 not json"
    elif payload == "wrong_server":
        bad = encode(authenticated_profile(server="https://127.0.0.1:9999"))
    else:
        bad = encode(authenticated_profile(email="other@example.invalid"))
    rig.write_data(bad)

    rig.guard.before_bw("sync")

    assert rig.lkg_path.read_bytes() == good
    assert rig.data_path.read_bytes() == good  # the damaged file was replaced by the backup
    assert "lkg_restored" in rig.reasons()
    assert rig.guard.lkg_restore_count == 1


def test_guard_without_a_backup_creates_none_from_an_invalid_profile(rig: Rig) -> None:
    rig.write_data(encode(blank_default()))

    rig.guard.before_bw("status")
    rig.guard.after_bw("status")

    assert not rig.lkg_path.exists()
    assert rig.reasons() == ["lkg_restore_failed"]
    assert rig.events[0]["backup_state"] == "missing"
    assert rig.events[0]["profile_state"] == "unauthenticated"
    assert rig.data_path.read_bytes() == encode(blank_default())  # nothing to restore from


def test_guard_reports_a_failed_backup_write_and_retries(rig: Rig) -> None:
    rig.write_data(authenticated_profile())
    real = bw_profile.atomic_write_0600
    attempts: list[int] = []

    def failing(path: Path, data: bytes, *, root: Path) -> None:
        attempts.append(1)
        if len(attempts) == 1:
            raise OSError("fixture ENOSPC")
        real(path, data, root=root)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(bw_profile, "atomic_write_0600", failing)
        rig.guard.before_bw("sync")
        assert rig.reasons() == ["lkg_save_failed"]
        assert not rig.lkg_path.exists()

        # The next profile write retries the backup instead of assuming it exists.
        rig.guard.before_bw("sync")
        assert rig.reasons() == ["lkg_save_failed", "lkg_saved"]
    assert rig.lkg_path.read_bytes() == rig.data_path.read_bytes()
    assert rig.reasons() == ["lkg_save_failed", "lkg_saved"]


# --------------------------------------------------------------------------- #
# Guard: restore
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("damage", "state"),
    [("truncated", "invalid_json"), ("garbage", "invalid_json"), ("empty", "invalid_json"), ("blank", "unauthenticated")],
)
def test_guard_restores_a_damaged_profile_atomically_from_the_backup(rig: Rig, damage: str, state: str) -> None:
    good = encode(authenticated_profile(sync_count=7))
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.events.clear()

    if damage == "truncated":
        rig.write_data(good[: len(good) // 3], mode=0o644)
    elif damage == "garbage":
        rig.write_data(b'{"global": {"environment": ', mode=0o644)
    elif damage == "empty":
        rig.write_data(b"", mode=0o644)
    else:
        rig.write_data(blank_default(), mode=0o644)
    damaged_inode = rig.data_path.stat().st_ino

    assert rig.guard.after_bw("sync") is True

    assert rig.data_path.read_bytes() == good
    assert mode_of(rig.data_path) == 0o600
    assert rig.data_path.stat().st_ino != damaged_inode
    assert rig.leftovers() == []
    assert rig.reasons() == ["lkg_restored"]
    assert rig.events[0] == {
        "result": "ok",
        "reason": "lkg_restored",
        "command": "sync",
        "profile_state": state,
        "size_bytes": len(good),
    }
    assert rig.guard.lkg_restore_count == 1
    # The restored file is known good: the next command needs no re-read.
    assert rig.guard.after_bw("sync") is False
    assert rig.reasons() == ["lkg_restored"]


def test_guard_restores_a_missing_profile(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.data_path.unlink()
    rig.events.clear()

    assert rig.guard.after_bw("sync") is True
    assert rig.data_path.read_bytes() == good
    assert rig.events[0]["profile_state"] == "missing"


def test_guard_does_not_restore_from_an_untrusted_backup(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.write_lkg(good)
    rig.write_data(good[:40])

    # A permissive backup is not consulted ...
    os.chmod(rig.lkg_path, 0o644)
    assert rig.guard.after_bw("sync") is False
    assert rig.data_path.read_bytes() == good[:40]
    assert rig.reasons() == ["lkg_restore_failed"]
    assert rig.events[0]["backup_state"] == "unsafe"
    rig.events.clear()

    # ... nor one holding a blank default, a damaged file, or another server's profile.
    for bad in (encode(blank_default()), good[:50], encode(authenticated_profile(server="https://127.0.0.1:9999"))):
        os.chmod(rig.lkg_path, 0o600)
        rig.write_lkg(bad)
        rig.guard._no_backup_reported = False
        assert rig.guard.after_bw("sync") is False
        assert rig.data_path.read_bytes() == good[:40]
    assert rig.reasons() == ["lkg_restore_failed", "lkg_restore_failed", "lkg_restore_failed"]
    assert [event["backup_state"] for event in rig.events] == ["unauthenticated", "invalid_json", "wrong_server"]

    # A symlinked backup is refused as well.
    rig.lkg_path.unlink()
    os.symlink(tmp_target(rig), rig.lkg_path)
    rig.guard._no_backup_reported = False
    rig.events.clear()
    assert rig.guard.after_bw("sync") is False
    assert rig.events[0]["backup_state"] == "unsafe"


def test_guard_reports_a_missing_backup_once_until_a_save_re_arms_it(rig: Rig) -> None:
    rig.write_data(encode(blank_default()))
    for command in ("status", "sync", "status"):
        rig.guard.before_bw(command)
        rig.guard.after_bw(command)
    assert rig.reasons() == ["lkg_restore_failed"]

    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")
    rig.write_data(encode(blank_default()))
    rig.lkg_path.unlink()
    rig.guard.before_bw("sync")
    assert rig.reasons() == ["lkg_restore_failed", "lkg_saved", "lkg_restore_failed"]


def test_guard_reports_a_failed_restore_and_leaves_the_file_alone(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.write_data(good[:30])
    rig.events.clear()

    def failing(path: Path, data: bytes, *, root: Path) -> None:
        raise OSError("fixture ENOSPC")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(bw_profile, "atomic_write_0600", failing)
        # The profile was valid before the command and is not now: the command is
        # not to be trusted even though nothing could be restored.
        assert rig.guard.after_bw("sync") is True
    assert rig.data_path.read_bytes() == good[:30]
    assert rig.reasons() == ["lkg_restore_failed"]
    assert rig.events[0]["backup_state"] == "ok"
    assert rig.leftovers() == []

    assert rig.guard.after_bw("sync") is True  # retried on the next command
    assert rig.data_path.read_bytes() == good


def test_guard_never_writes_through_a_symlinked_or_foreign_profile(rig: Rig) -> None:
    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")
    rig.events.clear()
    target = tmp_target(rig)
    rig.data_path.unlink()
    os.symlink(target, rig.data_path)

    assert rig.guard.after_bw("sync") is True  # bw damaged it; the command is not to be trusted
    assert os.readlink(rig.data_path) == target
    assert rig.reasons() == ["lkg_restore_failed"]
    assert rig.events[0] == {
        "result": "error",
        "reason": "lkg_restore_failed",
        "command": "sync",
        "profile_state": "unsafe",
        "backup_state": "not_consulted",
    }
    rig.guard.after_bw("sync")
    assert rig.reasons() == ["lkg_restore_failed"]  # reported once


def test_guard_settles_a_freshly_modified_file_before_treating_it_as_damaged(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.events.clear()
    rig.guard.settle_seconds = 0.05
    # An operator's manual bw is mid-write: a half-written file with a fresh mtime.
    rig.write_data(good[:60], age=0.0)
    fixed = encode(authenticated_profile(sync_count=1))

    def finish_write() -> None:
        time.sleep(0.02)
        write_private(rig.data_path, fixed, age=0.0)

    threading.Thread(target=finish_write).start()
    started = time.monotonic()

    assert rig.guard.after_bw("sync") is False
    assert time.monotonic() - started >= 0.02
    assert rig.data_path.read_bytes() == fixed
    assert rig.reasons() == []  # never restored, and the backup already followed the new content
    assert rig.lkg_path.read_bytes() == fixed


def test_guard_still_restores_a_freshly_damaged_file_that_stays_damaged(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.events.clear()
    rig.guard.settle_seconds = 0.01
    rig.write_data(good[:60], age=0.0)  # what a failed bw sync leaves behind

    assert rig.guard.after_bw("sync") is True
    assert rig.data_path.read_bytes() == good
    assert rig.reasons() == ["lkg_restored"]


def test_startup_recovers_a_damaged_profile_once(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.events.clear()
    rig.write_data(good[: len(good) // 2])

    rig.guard.startup()
    rig.guard.startup()
    rig.guard.before_bw("status")

    assert rig.data_path.read_bytes() == good
    assert rig.reasons() == ["lkg_restored"]
    assert rig.events[0]["command"] == "startup"
    assert rig.guard.lkg_restore_count == 1


def test_first_command_performs_the_startup_check_lazily(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    write_private(rig.lkg_path, good, age=600.0)
    rig.write_data(encode(blank_default()))

    rig.guard.before_bw("status")

    assert rig.data_path.read_bytes() == good
    assert rig.reasons() == ["lkg_restored"]
    assert rig.events[0]["command"] == "startup"  # the startup check ran before that first command


# --------------------------------------------------------------------------- #
# Guard: disk floor
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("command", ["status", "unlock", "lock", "sync", "create", "edit", "login", "unknown"])
def test_disk_floor_refuses_every_profile_write_command(rig: Rig, command: str) -> None:
    rig.set_free(10 * GIB - 1)

    with pytest.raises(VaultLowDiskError) as caught:
        rig.guard.before_bw(command)

    assert caught.value.health_state == "low_disk"
    assert caught.value.reason == "low_disk"
    assert rig.reasons() == ["low_disk"]
    assert rig.events[0] == {
        "result": "error",
        "reason": "low_disk",
        "command": command,
        "free_bytes": 10 * GIB - 1,
        "min_free_bytes": 10 * GIB,
    }
    assert rig.guard.low_disk_refusals == 1


@pytest.mark.parametrize("command", ["list", "get", "encode"])
def test_disk_floor_lets_read_only_commands_through(rig: Rig, command: str) -> None:
    rig.write_data(authenticated_profile())
    rig.set_free(0)

    rig.guard.before_bw(command)  # no exception

    assert rig.reasons() == ["lkg_saved"]  # the backup is still allowed to follow a valid profile


def test_disk_floor_is_inclusive_at_the_threshold_and_configurable(rig: Rig) -> None:
    rig.write_data(authenticated_profile())
    rig.guard._min_free_bytes = 2 * GIB
    rig.set_free(2 * GIB)

    rig.guard.before_bw("sync")

    assert rig.reasons() == ["lkg_saved"]
    assert rig.guard.min_free_bytes == 2 * GIB


def test_disk_floor_can_be_disabled(rig: Rig) -> None:
    disabled = GarakConfig(
        home_dir=rig.home,
        listeners=(ListenerAddress("127.0.0.1", 18110),),
        vault_url=SERVER_URL,
        vault_account=ACCOUNT,
        master_source="file",
        master_file=rig.home / "master",
        min_free_disk_bytes=0,
    )
    disabled.validate()
    rig.set_free(0)
    guard = ProfileGuard(disabled)
    guard.set_event_sink(rig.events.append)

    guard.before_bw("sync")

    assert rig.reasons() == []


def test_disk_floor_fails_closed_when_free_space_cannot_be_measured(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(path: Path) -> int:
        raise OSError("fixture statvfs failure")

    monkeypatch.setattr(bw_profile, "free_disk_bytes", unavailable)

    with pytest.raises(VaultLowDiskError) as caught:
        rig.guard.before_bw("sync")

    assert caught.value.reason == "disk_unavailable"
    assert rig.events[0] == {
        "result": "error",
        "reason": "disk_unavailable",
        "command": "sync",
        "free_bytes": None,
        "min_free_bytes": 10 * GIB,
    }


# --------------------------------------------------------------------------- #
# Hygiene
# --------------------------------------------------------------------------- #


def test_events_and_metrics_never_carry_profile_contents(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.write_data(good[:50])
    rig.guard.after_bw("sync")
    rig.set_free(1)
    with pytest.raises(VaultLowDiskError):
        rig.guard.before_bw("sync")
    rig.set_free(1 << 40)
    rig.lkg_path.unlink()
    rig.write_data(encode(blank_default()))
    rig.guard.before_bw("sync")
    rig.guard.after_bw("sync")

    rendered = json.dumps(rig.events)
    for sentinel in SENTINELS:
        assert sentinel not in rendered
    assert ACCOUNT not in rendered
    assert rig.reasons() == ["lkg_saved", "lkg_restored", "low_disk", "lkg_restore_failed"]
    assert rig.guard.metrics() == {
        "profile_backup_age_seconds": None,
        "profile_backup_saves": 1,
        "profile_restores": 1,
        "low_disk_refusals": 1,
    }


def test_backup_age_is_reported_from_the_backup_file(rig: Rig) -> None:
    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")
    os.utime(rig.lkg_path, (time.time() - 90.0, time.time() - 90.0))

    age = rig.guard.metrics()["profile_backup_age_seconds"]

    assert age is not None and 85.0 <= age <= 95.0


def test_min_free_disk_bytes_configuration_contract() -> None:
    base = {
        "home_dir": "/tmp/garak-fixture-home",
        "listeners": [{"host": "127.0.0.1", "port": 18110}],
        "vault_url": SERVER_URL,
        "vault_account": ACCOUNT,
    }

    assert GarakConfig.from_dict(base).min_free_disk_bytes == 10 * GIB
    assert GarakConfig.from_dict({**base, "min_free_disk_bytes": 0}).min_free_disk_bytes == 0
    assert GarakConfig.from_dict({**base, "min_free_disk_bytes": 5 * GIB}).min_free_disk_bytes == 5 * GIB

    for value, reason in ((-1, "out_of_range"), (1 << 63, "out_of_range"), (1.5, "invalid_integer"), ("10", "invalid_integer"), (True, "invalid_integer"), (None, "invalid_integer")):
        with pytest.raises(ConfigError) as caught:
            GarakConfig.from_dict({**base, "min_free_disk_bytes": value})
        assert (caught.value.field, caught.value.reason_code) == ("min_free_disk_bytes", reason)

    with pytest.raises(ConfigError) as caught:
        GarakConfig.from_dict({**base, "min_free_disk_gib": 10})
    assert (caught.value.field, caught.value.reason_code) == ("configuration", "unknown_key")


def test_default_floor_reads_the_environment_and_falls_back_on_garbage() -> None:
    probe = (
        "import garak; from garak.config import GarakConfig; "
        "print(garak.DEFAULT_MIN_FREE_DISK_BYTES, GarakConfig().min_free_disk_bytes)"
    )
    env = {key: value for key, value in os.environ.items() if not key.startswith("GARAK_")}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    for raw, expected in (
        (None, 10 * GIB),
        ("0", 0),
        (str(3 * GIB), 3 * GIB),
        ("abc", 10 * GIB),
        ("-5", 10 * GIB),
        (str(1 << 63), 10 * GIB),
    ):
        child = dict(env)
        child.pop("GARAK_MIN_FREE_DISK_BYTES", None)
        if raw is not None:
            child["GARAK_MIN_FREE_DISK_BYTES"] = raw
        result = subprocess.run(
            [sys.executable, "-c", probe],
            env=child,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.split() == [str(expected), str(expected)], raw
