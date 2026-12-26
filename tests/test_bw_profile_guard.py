"""v1.2.3 Bitwarden profile guard: validator, atomic 0600 writes, disk floor, LKG backup/restore.

Every scenario runs on a throwaway home with synthetic profile documents.
Sentinels standing in for tokens and keys must never reach an event.
"""

from __future__ import annotations

import errno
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
from tests.bw_state_fixtures import (
    BW_STATE_VERSION,
    bw_authenticated,
    bw_blank_default,
    bw_config_server,
    bw_logged_out,
    bw_known_account_without_tokens,
)

# The real probe, captured at import time: the autouse ``ample_free_disk``
# fixture replaces it for every test, and the tests of the probe itself
# restore it from here.
REAL_FREE_DISK_BYTES = bw_profile.free_disk_bytes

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
        monkeypatch.setattr(bw_profile, "free_disk_bytes", lambda path, **_kwargs: self.free)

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


def test_validator_fails_closed_without_an_environment_block_once_a_server_is_configured() -> None:
    document = authenticated_profile()
    del document["global"]["environment"]

    # A profile that names no server cannot be shown to be the configured one.
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "wrong_server"
    assert validate_profile_bytes(encode(document)) == "ok"  # nothing configured, nothing to compare


# --------------------------------------------------------------------------- #
# Validator: the stateVersion >= 60 flat-key layout every current CLI writes
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("version", [60, 61, 68, 73, BW_STATE_VERSION, 75])
def test_validator_accepts_the_flat_key_layout_of_every_state_version_from_60(version: int) -> None:
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["stateVersion"] = version
    assert "authenticatedAccounts" not in document  # migration 60 removed it

    assert validate_profile_document(document, expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"


def test_bw_generated_blank_and_config_only_files_are_never_valid() -> None:
    blank = encode(bw_blank_default())
    assert 4000 < len(blank)  # the multi-KiB file the CLI writes, not a stub
    assert json.loads(blank)["stateVersion"] == BW_STATE_VERSION
    assert validate_profile_bytes(blank, expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "unauthenticated"
    assert validate_profile_bytes(blank) == "unauthenticated"

    # `bw config server <url>` adds the environment and nothing else: still logged out.
    configured = encode(bw_config_server(bw_blank_default(), SERVER_URL))
    assert validate_profile_bytes(configured, expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "unauthenticated"


def test_account_left_behind_by_logout_is_unauthenticated_despite_its_lingering_refresh_token() -> None:
    document = bw_logged_out(USER_ID, server=SERVER_URL)
    assert document["global_account_accounts"][USER_ID]["email"] == ""  # AccountService.clean()
    assert document[f"user_{USER_ID}_token_refreshToken"]  # the CLI leaves it in place

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "unauthenticated"
    assert validate_profile_bytes(encode(document)) == "unauthenticated"


def test_known_account_without_tokens_is_unauthenticated() -> None:
    document = bw_known_account_without_tokens(USER_ID, ACCOUNT, server=SERVER_URL)

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "unauthenticated"


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        # AuthService.authStatusFor$: only the access token proves the account.
        (lambda d: d.__setitem__(f"user_{USER_ID}_token_accessToken", None), "unauthenticated"),
        (lambda d: d.__setitem__(f"user_{USER_ID}_token_accessToken", ""), "unauthenticated"),
        # AccountService.activeAccount$: without an active id nobody is logged in,
        # whatever intact account records and tokens remain beside it.
        (lambda d: d.__setitem__("global_account_activeAccountId", None), "unauthenticated"),
        (lambda d: d.__setitem__("global_account_activeAccountId", ""), "unauthenticated"),
        (lambda d: d.__setitem__("global_account_activeAccountId", "  "), "unauthenticated"),
        (lambda d: d.pop("global_account_activeAccountId"), "unauthenticated"),
    ],
)
def test_validator_mirrors_the_clis_own_authentication_rules(mutate, reason: str) -> None:
    """What ``bw status --nointeraction`` reports for these states is ``unauthenticated`` (bw 2026.1.0)."""
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    assert document[f"user_{USER_ID}_token_refreshToken"]  # lingers in every case below
    mutate(document)

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == reason
    assert validate_profile_bytes(encode(document)) == reason


def test_only_the_access_token_proves_the_account_a_refresh_token_alone_does_not() -> None:
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    del document[f"user_{USER_ID}_token_refreshToken"]
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"

    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document[f"user_{USER_ID}_token_accessToken"] = None
    assert document[f"user_{USER_ID}_token_refreshToken"]
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "unauthenticated"


def test_no_active_account_means_unauthenticated_however_intact_the_records_are() -> None:
    # The active id is gone but the account record, its email, and its token are intact.
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["global_account_activeAccountId"] = None

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "unauthenticated"


def test_an_inactive_accounts_token_or_email_never_stands_in_for_the_active_one() -> None:
    """The CLI acts on ``global_account_activeAccountId`` alone."""
    # The active account holds no token; the inactive one does.
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["global_account_activeAccountId"] = OTHER_ID
    document["global_account_accounts"][OTHER_ID] = {"email": "other@example.invalid", "emailVerified": True}
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "unauthenticated"

    # The active account is logged in for another server and email; the inactive
    # one names the configured server and account and holds a token too.
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["global_account_activeAccountId"] = OTHER_ID
    document["global_account_accounts"][OTHER_ID] = {"email": "other@example.invalid", "emailVerified": True}
    document[f"user_{OTHER_ID}_token_accessToken"] = "fixture-active-access-token"
    document[f"user_{OTHER_ID}_environment_environment"] = {"region": "Self-hosted", "urls": {"base": "https://127.0.0.1:9999"}}
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "wrong_server"
    assert validate_profile_bytes(encode(document), expected_account=ACCOUNT) == "wrong_account"
    assert validate_profile_bytes(encode(document), expected_server_url="https://127.0.0.1:9999", expected_account="other@example.invalid") == "ok"

    # The active account is fine; a logged-out record beside it is not consulted
    # for the email or the server.
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["global_account_accounts"][OTHER_ID] = {"email": "", "emailVerified": False}
    document[f"user_{OTHER_ID}_environment_environment"] = {"region": "EU", "urls": None}
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"


def _clear_tokens(document: dict[str, Any], user_id: str = USER_ID) -> None:
    for key in ("accessToken", "refreshToken"):
        document[f"user_{user_id}_token_{key}"] = None


def _blank_tokens(document: dict[str, Any], user_id: str = USER_ID) -> None:
    for key in ("accessToken", "refreshToken"):
        document[f"user_{user_id}_token_{key}"] = " \t"


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda d: d.__setitem__("global_account_accounts", "text"), "account_invalid"),
        (lambda d: d.__setitem__("global_account_activeAccountId", 3), "account_invalid"),
        (lambda d: _clear_tokens(d), "unauthenticated"),
        (_blank_tokens, "unauthenticated"),  # whitespace is not a token
        (lambda d: d["global_account_accounts"].__setitem__(USER_ID, {"email": ""}), "unauthenticated"),  # AccountService.clean()
        (lambda d: d["global_account_accounts"].pop(USER_ID), "account_invalid"),
        (lambda d: d["global_account_accounts"][USER_ID].__setitem__("email", None), "account_invalid"),
        (lambda d: d["global_account_accounts"][USER_ID].__setitem__("email", "other@example.invalid"), "wrong_account"),
        (lambda d: d.__setitem__(f"user_{USER_ID}_environment_environment", {"region": "EU", "urls": None}), "wrong_server"),
    ],
)
def test_validator_rejects_damaged_flat_key_profiles(mutate, reason: str) -> None:
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    mutate(document)

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == reason


def test_state_version_decides_the_layout_and_the_flat_keys_then_decide_alone() -> None:
    # A stateVersion >= 60 file that still carries legacy records: the CLI
    # ignores them, and so does the validator.
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["global_account_activeAccountId"] = None
    document[f"user_{USER_ID}_token_accessToken"] = None
    document["authenticatedAccounts"] = [USER_ID]
    document[USER_ID] = authenticated_profile()[USER_ID]
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "unauthenticated"

    # An older file (or one without a version) with stray flat keys is read by
    # the legacy layout, as a CLI of that version would read it.
    document = authenticated_profile()
    document["stateVersion"] = 59
    document["global_account_activeAccountId"] = USER_ID
    document[f"user_{USER_ID}_token_accessToken"] = ACCESS_TOKEN
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"
    del document["authenticatedAccounts"]
    assert validate_profile_bytes(encode(document)) == "unauthenticated"


def test_logged_out_account_beside_a_logged_in_one_does_not_hide_the_logged_in_one() -> None:
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["global_account_accounts"][OTHER_ID] = {"email": "", "emailVerified": False}
    document["global_account_activeAccountId"] = USER_ID

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL, expected_account=ACCOUNT) == "ok"


# --------------------------------------------------------------------------- #
# Validator: the server check fails closed and reads every layout the CLI used
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("region", "urls"),
    [
        ("US", None),
        ("US", {}),
        ("US", {"base": None, "api": None}),
        ("EU", None),
        ("EU", {"base": None}),
        # Stale self-hosted or cross-region URLs beside a cloud region: the region decides.
        ("US", {"base": "https://vault.bitwarden.eu"}),
        ("EU", {"base": "https://bitwarden.com"}),
    ],
)
@pytest.mark.parametrize(
    ("expected", "ok_regions"),
    [
        ("https://bitwarden.com", ("US",)),
        ("https://vault.bitwarden.com", ("US",)),
        ("https://api.bitwarden.com", ("US",)),
        ("https://bitwarden.com/", ("US",)),
        ("https://bitwarden.eu", ("EU",)),
        ("https://vault.bitwarden.eu", ("EU",)),
        ("https://api.bitwarden.eu", ("EU",)),
    ],
)
def test_a_cloud_region_accepts_the_hosts_the_cli_uses_for_it(
    region: str, urls: dict[str, Any] | None, expected: str, ok_regions: tuple[str, ...]
) -> None:
    """``bw config server https://bitwarden.com`` records ``{"region": "US", "urls": null}`` (bw 2026.1.0).

    The bare domain, the web vault, and the API host of the region all name
    that region; another region's hosts do not.
    """
    document = bw_authenticated(
        user_id=USER_ID, email=ACCOUNT, server=None, region=region, cloud_urls=urls
    )

    reason = "ok" if region in ok_regions else "wrong_server"
    assert validate_profile_bytes(encode(document), expected_server_url=expected) == reason
    assert validate_profile_bytes(encode(document), expected_server_url=expected, expected_account=ACCOUNT) == reason


@pytest.mark.parametrize(
    ("environment", "reason"),
    [
        # The base URL is the server: an auxiliary URL cannot vouch for it.
        ({"base": "https://127.0.0.1:9999", "icons": SERVER_URL + "/icons"}, "wrong_server"),
        ({"base": "https://127.0.0.1:9999", "api": SERVER_URL + "/api", "identity": SERVER_URL + "/identity"}, "wrong_server"),
        ({"base": SERVER_URL, "icons": "https://127.0.0.1:9999/icons"}, "ok"),
        ({"base": SERVER_URL + "/", "notifications": None, "icons": None}, "ok"),
        # Without a base URL the remaining stored URLs decide.
        ({"base": None, "api": SERVER_URL + "/api"}, "ok"),
        ({"base": " ", "icons": SERVER_URL + "/icons"}, "ok"),
        ({"base": None, "icons": "https://127.0.0.1:9999/icons"}, "wrong_server"),
        ({"base": None, "api": None}, "wrong_server"),
    ],
)
def test_the_base_url_decides_the_server_before_any_auxiliary_url(environment: dict[str, Any], reason: str) -> None:
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=None, region="Self-hosted", cloud_urls=environment)

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == reason


@pytest.mark.parametrize(
    "malformed",
    ["not-a-url", "127.0.0.1:8443", "ftp://127.0.0.1", "https://", "https://127.0.0.1:9999/a b", "https://127.0.0.1:99999999"],
)
def test_a_stored_base_url_that_is_not_a_usable_url_is_wrong_server_outright(malformed: str) -> None:
    """A base URL that is stored but does not parse is a server that cannot be the configured one:
    an auxiliary URL naming the configured server must not vouch for it, in any record."""
    # urls.base beside auxiliary URLs of the configured server (the flat-key layout).
    flat = bw_authenticated(
        user_id=USER_ID, email=ACCOUNT, server=None, region="Self-hosted",
        cloud_urls={"base": malformed, "api": SERVER_URL + "/api", "identity": SERVER_URL + "/identity", "icons": SERVER_URL + "/icons"},
    )
    assert validate_profile_bytes(encode(flat), expected_server_url=SERVER_URL) == "wrong_server"

    # base directly on the legacy global.environment block.
    legacy_direct = authenticated_profile()
    del legacy_direct["global"]["environment"]
    legacy_direct["global"]["environment"] = {"base": malformed, "api": SERVER_URL + "/api", "identity": SERVER_URL + "/identity"}
    assert validate_profile_bytes(encode(legacy_direct), expected_server_url=SERVER_URL) == "wrong_server"

    # The legacy selfHosted record under global.environment, its other URLs naming the configured server.
    legacy_self_hosted = authenticated_profile()
    legacy_self_hosted["global"]["environment"]["selfHosted"]["base"] = malformed
    assert validate_profile_bytes(encode(legacy_self_hosted), expected_server_url=SERVER_URL) == "wrong_server"

    # The legacy sibling global.environmentUrls record.
    legacy_sibling = authenticated_profile()
    del legacy_sibling["global"]["environment"]
    legacy_sibling["global"]["environment"] = {"region": "Self-hosted"}
    legacy_sibling["global"]["environmentUrls"] = {"base": malformed, "webVault": SERVER_URL, "api": SERVER_URL + "/api"}
    assert validate_profile_bytes(encode(legacy_sibling), expected_server_url=SERVER_URL) == "wrong_server"


@pytest.mark.parametrize(
    ("where", "urls", "reason"),
    [
        # Older CLIs kept the URLs directly on global.environment ...
        ("environment", {"base": SERVER_URL, "api": SERVER_URL + "/api"}, "ok"),
        ("environment", {"base": SERVER_URL}, "ok"),
        ("environment", {"base": "https://127.0.0.1:9999", "icons": SERVER_URL + "/icons"}, "wrong_server"),
        ("environment", {"base": "https://127.0.0.1:9999"}, "wrong_server"),
        ("environment", {"api": SERVER_URL + "/api"}, "ok"),
        # ... or in a sibling global.environmentUrls record.
        ("environmentUrls", {"base": SERVER_URL, "webVault": SERVER_URL}, "ok"),
        ("environmentUrls", {"base": "https://127.0.0.1:9999", "notifications": SERVER_URL + "/notifications"}, "wrong_server"),
        ("environmentUrls", {"base": "https://127.0.0.1:9999"}, "wrong_server"),
        ("environmentUrls", {"identity": SERVER_URL + "/identity"}, "ok"),
        ("environmentUrls", {"base": None, "api": None}, "wrong_server"),
        ("environmentUrls", {}, "wrong_server"),
        ("environmentUrls", "text", "wrong_server"),
    ],
)
def test_legacy_direct_and_sibling_environment_urls_are_read(where: str, urls: Any, reason: str) -> None:
    document = authenticated_profile()
    del document["global"]["environment"]
    document["global"][where] = urls

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == reason


@pytest.mark.parametrize("expected", ["not a url", "127.0.0.1:8443", "ftp://127.0.0.1", "https://", "://x", "https://[::1"])
def test_a_configured_server_url_that_is_not_a_usable_origin_fails_closed(expected: str) -> None:
    for payload in (encode(authenticated_profile()), encode(bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL))):
        assert validate_profile_bytes(payload, expected_server_url=expected) == "wrong_server"


def test_an_empty_configured_server_url_configures_nothing() -> None:
    payload = encode(authenticated_profile())

    assert validate_profile_bytes(payload, expected_server_url=None) == "ok"
    assert validate_profile_bytes(payload, expected_server_url="") == "ok"
    assert validate_profile_bytes(payload, expected_server_url="   ") == "ok"
    assert validate_profile_bytes(payload, expected_server_url=SERVER_URL) == "ok"


# --------------------------------------------------------------------------- #
# Validator: the active environment decides the server
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("region", "urls", "expected", "reason"),
    [
        ("US", None, "https://api.bitwarden.com", "ok"),
        ("US", {}, "https://api.bitwarden.com", "ok"),
        ("US", {"base": None, "api": None}, "https://api.bitwarden.com", "ok"),
        ("EU", None, "https://api.bitwarden.eu", "ok"),
        ("EU", {"base": None}, "https://api.bitwarden.eu/", "ok"),
        ("US", None, SERVER_URL, "wrong_server"),
        ("US", {}, SERVER_URL, "wrong_server"),
        ("EU", {"base": None, "api": None}, SERVER_URL, "wrong_server"),
        ("US", None, "https://api.bitwarden.eu", "wrong_server"),
        ("EU", None, "https://api.bitwarden.com", "wrong_server"),
        # Stale self-hosted URLs beside a cloud region: the region decides.
        ("US", {"base": SERVER_URL, "api": SERVER_URL + "/api"}, SERVER_URL, "wrong_server"),
        ("EU", {"base": SERVER_URL}, SERVER_URL, "wrong_server"),
    ],
)
def test_cloud_region_resolves_to_its_api_host_whatever_the_stored_urls_say(
    region: str, urls: dict[str, Any] | None, expected: str, reason: str
) -> None:
    document = bw_authenticated(
        user_id=USER_ID, email=ACCOUNT, server=None, region=region, cloud_urls=urls
    )

    assert validate_profile_bytes(encode(document), expected_server_url=expected) == reason


@pytest.mark.parametrize(
    ("region", "urls", "reason"),
    [
        ("Self-hosted", {"base": SERVER_URL, "api": None}, "ok"),
        ("Self-hosted", {"base": SERVER_URL + "/", "api": SERVER_URL + "/api"}, "ok"),
        ("Self-hosted", {"base": "https://127.0.0.1:9999"}, "wrong_server"),
        ("Self-hosted", {}, "wrong_server"),  # no URL at all: not a match
        ("Self-hosted", {"base": None, "api": None}, "wrong_server"),
        ("Self-hosted", None, "wrong_server"),
        (None, {"base": SERVER_URL}, "ok"),  # no region: the explicit URL decides
        (None, {}, "wrong_server"),
    ],
)
def test_self_hosted_region_must_name_the_configured_origin(region: str | None, urls: dict[str, Any] | None, reason: str) -> None:
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=None, region=region or "Self-hosted", cloud_urls=urls)
    if region is None:
        for key in ("global_environment_environment", f"user_{USER_ID}_environment_environment"):
            document[key] = {"urls": urls}

    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == reason


def test_the_state_version_alone_decides_where_the_environment_is_read() -> None:
    """``bw`` 2026.1.0 reads the active account's ``user_<id>_environment_environment`` and nothing else;
    an older CLI reads ``global.environment`` and nothing else.  Neither ever falls back across."""
    # Flat layout: the account's own block decides and the global one is never consulted ...
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document[f"user_{USER_ID}_environment_environment"] = {"region": "EU", "urls": None}
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "wrong_server"
    assert validate_profile_bytes(encode(document), expected_server_url="https://api.bitwarden.eu") == "ok"
    document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    document["global_environment_environment"] = {"region": "US", "urls": None}
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "ok"
    assert validate_profile_bytes(encode(document), expected_server_url="https://api.bitwarden.com") == "wrong_server"
    del document["global_environment_environment"]
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "ok"

    # ... not even when it is missing or empty while a global block beside it still names the
    # configured server (probed against the real CLI in scripts/verify-bw-schema.py): the CLI of
    # that version consults no other record, reports a null serverUrl, and the broker and doctor
    # refuse the profile.  So it is wrong_server, never allowed to replace the backup.
    for own in (None, {}, {"region": None, "urls": None}):
        document = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
        if own is None:
            del document[f"user_{USER_ID}_environment_environment"]
        else:
            document[f"user_{USER_ID}_environment_environment"] = own
        assert document["global_environment_environment"]["urls"]["base"] == SERVER_URL  # the leftover the CLI ignores
        assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "wrong_server"
        assert validate_profile_bytes(encode(document), expected_server_url="https://api.bitwarden.com") == "wrong_server"

    # Legacy layout: global.environment decides (with its sibling environmentUrls); stray flat keys
    # are ignored, as a CLI of that version ignores them.
    document = authenticated_profile()
    document["stateVersion"] = 59
    document["user_" + USER_ID + "_environment_environment"] = {"region": "EU", "urls": None}
    document["global_environment_environment"] = {"region": "EU", "urls": None}
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "ok"
    assert validate_profile_bytes(encode(document), expected_server_url="https://api.bitwarden.eu") == "wrong_server"
    del document["global"]["environment"]
    document["global"]["environmentUrls"] = {"base": SERVER_URL}
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "ok"


def test_legacy_global_environment_is_read_when_no_flat_key_block_exists() -> None:
    document = authenticated_profile()
    assert "global_environment_environment" not in document
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "ok"
    document["global"]["environment"]["selfHosted"]["base"] = "https://127.0.0.1:9999"
    for key in ("api", "identity", "icons", "notifications", "webVault"):
        del document["global"]["environment"]["selfHosted"][key]
    assert validate_profile_bytes(encode(document), expected_server_url=SERVER_URL) == "wrong_server"


def test_nested_profile_search_requires_the_account_id_but_direct_locations_do_not() -> None:
    # The direct locations are keyed by the account already, so ``userId`` may be omitted there.
    direct = {"authenticatedAccounts": [USER_ID], USER_ID: {"profile": {"email": "a@b.c"}}}
    assert validate_profile_document(direct) == "ok"
    nested = {"authenticatedAccounts": [USER_ID], USER_ID: {"data": {"account": {"profile": {"email": "a@b.c"}}}}}
    assert validate_profile_document(nested) == "account_invalid"  # a nested profile must name the account
    nested[USER_ID]["data"]["account"]["profile"]["userId"] = USER_ID
    assert validate_profile_document(nested) == "ok"
    nested[USER_ID]["data"]["account"]["profile"]["userId"] = OTHER_ID
    assert validate_profile_document(nested) == "account_invalid"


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


def _track_temp_files(monkeypatch: pytest.MonkeyPatch) -> set[int]:
    """Record the fds of the temp files atomic_write_0600 creates during the patch."""
    real_open = os.open
    temp_fds: set[int] = set()

    def tracking_open(path: Any, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, *args, **kwargs)
        if ".tmp." in os.fspath(path):
            temp_fds.add(fd)
        return fd

    monkeypatch.setattr(os, "open", tracking_open)
    return temp_fds


def test_atomic_write_unlinks_the_temp_file_when_close_fails(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    original = encode(authenticated_profile())
    rig.write_data(original)
    temp_fds = _track_temp_files(monkeypatch)
    real_close = os.close

    def failing_close(fd: int) -> None:
        if fd in temp_fds:
            raise OSError("fixture close failure")
        real_close(fd)

    monkeypatch.setattr(os, "close", failing_close)
    with pytest.raises(OSError):
        atomic_write_0600(rig.data_path, b"{}", root=rig.home)
    for fd in temp_fds:
        real_close(fd)  # the fixture broke the close; do not leak the fd from the test itself

    assert rig.data_path.read_bytes() == original
    assert rig.leftovers() == []


def test_atomic_write_unlinks_the_temp_file_when_replace_fails(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    original = encode(authenticated_profile())
    rig.write_data(original)

    def failing_replace(src: Any, dst: Any) -> None:
        raise OSError("fixture rename failure")

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError):
        atomic_write_0600(rig.data_path, b"{}", root=rig.home)

    assert rig.data_path.read_bytes() == original
    assert rig.leftovers() == []


def test_atomic_write_failure_reports_the_original_error_and_leaves_nothing_behind_when_close_fails_too(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = encode(authenticated_profile())
    rig.write_data(original)
    temp_fds = _track_temp_files(monkeypatch)
    real_close = os.close

    def fail_fsync(_fd: int) -> None:
        raise OSError("fixture disk failure")

    def failing_close(fd: int) -> None:
        if fd in temp_fds:
            raise OSError("fixture close failure")
        real_close(fd)

    monkeypatch.setattr(os, "fsync", fail_fsync)
    monkeypatch.setattr(os, "close", failing_close)
    with pytest.raises(OSError, match="fixture disk failure"):
        atomic_write_0600(rig.data_path, b"{}", root=rig.home)
    for fd in temp_fds:
        real_close(fd)

    assert rig.data_path.read_bytes() == original
    assert rig.leftovers() == []


def test_atomic_write_fails_closed_on_a_zero_byte_write(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    original = encode(authenticated_profile())
    rig.write_data(original)
    temp_fds = _track_temp_files(monkeypatch)
    real_write = os.write

    def stalled_write(fd: int, data: Any) -> int:
        if fd in temp_fds:
            return 0  # a write that claims progress without making any
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", stalled_write)
    with pytest.raises(OSError):
        atomic_write_0600(rig.data_path, b"{}", root=rig.home)

    assert rig.data_path.read_bytes() == original
    assert rig.leftovers() == []


@pytest.mark.parametrize("obstacle", ["fifo", "directory"])
def test_atomic_write_refuses_a_non_regular_destination(rig: Rig, obstacle: str) -> None:
    if obstacle == "fifo":
        os.mkfifo(rig.lkg_path)
    else:
        rig.lkg_path.mkdir(mode=0o700)
    before = os.lstat(rig.lkg_path)

    with pytest.raises(SecurityPathError) as caught:
        atomic_write_0600(rig.lkg_path, b"{}", root=rig.home)

    assert caught.value.reason_code == "not_regular"
    assert os.lstat(rig.lkg_path) == before  # untouched
    assert rig.leftovers() == []


def test_atomic_write_refuses_a_destination_owned_by_someone_else(rig: Rig) -> None:
    rig.write_lkg(authenticated_profile())
    mine = os.lstat(rig.lkg_path)
    assert bw_profile._replacement_refusal(None) is None  # a missing destination may be created
    assert bw_profile._replacement_refusal(mine) is None

    def foreign(st: os.stat_result) -> os.stat_result:
        return os.stat_result(
            (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.geteuid() + 1, st.st_gid,
             st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
        )

    assert bw_profile._replacement_refusal(foreign(mine)) == "wrong_owner"
    directory = os.lstat(rig.profile_dir)
    assert bw_profile._replacement_refusal(directory) == "not_regular"
    assert bw_profile._replacement_refusal(foreign(directory)) == "not_regular"

    # lstat is what decides: when it reports a foreign owner the write is refused before a temp file exists.
    real_lstat = os.lstat

    def foreign_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(path, *args, **kwargs)
        if os.fspath(path) == str(rig.lkg_path):
            return os.stat_result(
                (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.geteuid() + 1, st.st_gid,
                 st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
            )
        return st

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(os, "lstat", foreign_lstat)
        with pytest.raises(SecurityPathError) as caught:
            atomic_write_0600(rig.lkg_path, b"{}", root=rig.home)
    assert caught.value.reason_code == "wrong_owner"
    assert mode_of(rig.lkg_path) == 0o600 and rig.lkg_path.read_bytes() == encode(authenticated_profile())
    assert rig.leftovers() == []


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


def test_signature_carries_mode_and_owner() -> None:
    """A chmod or chown is then noticed even within the same timestamp tick, at no extra syscall."""
    tick = {"st_atime_ns": 1_700_000_000_000_000_000, "st_mtime_ns": 1_700_000_000_000_000_000, "st_ctime_ns": 1_700_000_000_000_000_000}
    base = (0o100600, 7, 3, 1, 501, 20, 1234, 1_700_000_000, 1_700_000_000, 1_700_000_000)
    plain = os.stat_result(base, tick)
    assert bw_profile._signature(plain) == (3, 7, 0o100600, 501, 1234, 1_700_000_000_000_000_000, 1_700_000_000_000_000_000)

    chmodded = os.stat_result((0o100644, *base[1:]), tick)
    chowned = os.stat_result((*base[:4], 502, *base[5:]), tick)
    assert bw_profile._signature(chmodded) != bw_profile._signature(plain)
    assert bw_profile._signature(chowned) != bw_profile._signature(plain)


def test_a_same_tick_chmod_of_data_json_is_noticed_by_the_cache(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.write_data(encode(authenticated_profile()))
    rig.guard.before_bw("sync")
    cached = rig.guard._cache
    assert cached is not None
    os.chmod(rig.data_path, 0o644)
    st = os.lstat(rig.data_path)
    # What a coarser-grained filesystem would show of that chmod: the new timestamps, the old mode.
    rig.guard._cache = bw_profile._CacheEntry(
        (st.st_dev, st.st_ino, 0o100600, st.st_uid, st.st_size, st.st_mtime_ns, st.st_ctime_ns),
        cached.verdict,
        cached.digest,
    )
    reads: list[str] = []
    real_read = bw_profile._read_private_regular_file

    def counting(path: Path, **kwargs: Any) -> Any:
        reads.append(os.fspath(path))
        return real_read(path, **kwargs)

    monkeypatch.setattr(bw_profile, "_read_private_regular_file", counting)

    snapshot = rig.guard._inspect_data()

    assert reads == [str(rig.data_path)]  # re-read: the mode changed though no timestamp shows it
    assert snapshot.verdict.valid
    assert rig.guard._cache.signature == bw_profile._signature(st)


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


@pytest.mark.parametrize("damage", ["truncate", "blank", "same_size_same_mtime"])
def test_guard_detects_an_in_place_corruption_of_the_backup_and_heals_it(rig: Rig, damage: str) -> None:
    good = encode(authenticated_profile(sync_count=8))
    rig.write_data(good)
    rig.guard.before_bw("sync")
    before = os.lstat(rig.lkg_path)
    assert rig.guard._lkg_present() is True
    rig.events.clear()

    # Rewritten in place: owner, mode, and inode all survive, so only the
    # (dev, ino, size, mtime, ctime) signature can tell.
    with open(rig.lkg_path, "r+b") as fh:
        if damage == "truncate":
            fh.truncate(len(good) // 3)
        elif damage == "blank":
            fh.write(encode(blank_default()))
            fh.truncate()
        else:
            fh.write(b" " * 64)
            fh.flush()
            os.utime(rig.lkg_path, ns=(before.st_atime_ns, before.st_mtime_ns))
    os.chmod(rig.lkg_path, 0o600)
    after = os.lstat(rig.lkg_path)
    assert (after.st_ino, after.st_uid, mode_of(rig.lkg_path)) == (before.st_ino, before.st_uid, 0o600)
    assert rig.guard._lkg_present() is False
    assert rig.guard._lkg_is_current(rig.guard._lkg_digest) is False

    rig.guard.before_bw("sync")

    assert rig.lkg_path.read_bytes() == good  # rewritten from the valid profile
    assert rig.guard._lkg_present() is True
    assert rig.guard.lkg_save_count == 2
    assert rig.reasons() == []  # freshness is a metric; no restore was needed
    assert rig.leftovers() == []


def test_guard_never_restores_from_a_backup_corrupted_in_place(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    with open(rig.lkg_path, "r+b") as fh:
        fh.truncate(40)
    rig.events.clear()
    rig.write_data(good[:50])
    rig.guard._valid_before = True

    assert rig.guard.after_bw("sync") is True  # bw damaged the profile and nothing usable remains
    assert rig.data_path.read_bytes() == good[:50]
    assert rig.reasons() == ["lkg_restore_failed"]
    assert rig.events[0]["backup_state"] == "invalid_json"


def test_guard_rejects_a_backup_whose_owner_or_mode_changed(rig: Rig) -> None:
    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")
    assert rig.guard._lkg_present() is True
    os.chmod(rig.lkg_path, 0o644)
    assert rig.guard._lkg_present() is False
    os.chmod(rig.lkg_path, 0o600)
    assert rig.guard._lkg_present() is False  # the chmods changed ctime: re-validate before trusting it again
    rig.guard.before_bw("sync")
    assert rig.guard._lkg_present() is True
    assert rig.guard.lkg_save_count == 1  # re-validated as current, not rewritten
    someone_else = os.geteuid() + 1
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(os, "geteuid", lambda: someone_else)
        assert rig.guard._lkg_present() is False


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
    # An operator's manual bw is mid-write when garakd is about to run: a
    # half-written file with a fresh mtime.
    rig.write_data(good[:60], age=0.0)
    fixed = encode(authenticated_profile(sync_count=1))

    def finish_write() -> None:
        time.sleep(0.02)
        write_private(rig.data_path, fixed, age=0.0)

    threading.Thread(target=finish_write).start()
    started = time.monotonic()

    assert rig.guard.before_bw("sync") is None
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
    rig.write_data(good[:60], age=0.0)  # what a failed manual bw left behind moments ago

    rig.guard.before_bw("sync")

    assert rig.data_path.read_bytes() == good
    assert rig.reasons() == ["lkg_restored"]


def test_after_bw_repairs_our_own_childs_damage_at_once(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.guard.settle_seconds = 5.0
    rig.events.clear()
    # The writer that just exited is garakd's own bw child: nothing else can
    # be mid-write under the profile lock, so the settle window is skipped.
    monkeypatch.setattr(bw_profile.time, "sleep", lambda seconds: pytest.fail("settle sleep in after_bw"))
    rig.write_data(good[:60], age=0.0)

    assert rig.guard.after_bw("sync") is True
    assert rig.data_path.read_bytes() == good
    assert rig.reasons() == ["lkg_restored"]


def test_a_future_mtime_is_not_mistaken_for_a_write_in_progress(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.events.clear()
    rig.guard.settle_seconds = 0.3
    rig.write_data(good[:60], age=-30.0)  # stamped 30 s ahead: clock skew, not a mid-write
    assert rig.guard._freshly_modified() is False

    started = time.monotonic()
    rig.guard.before_bw("sync")

    assert time.monotonic() - started < 0.3
    assert rig.data_path.read_bytes() == good
    assert rig.reasons() == ["lkg_restored"]


def test_guard_never_replaces_a_file_swapped_for_a_symlink_during_the_settle_window(rig: Rig) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.events.clear()
    rig.guard.settle_seconds = 0.05
    rig.write_data(good[:60], age=0.0)
    target = tmp_target(rig)

    def swap() -> None:
        time.sleep(0.02)
        rig.data_path.unlink()
        os.symlink(target, rig.data_path)

    threading.Thread(target=swap).start()

    with pytest.raises(SecurityPathError) as caught:
        rig.guard.before_bw("sync")

    assert caught.value.reason_code == "unsafe"  # and bw is not started against it
    assert os.readlink(rig.data_path) == target  # whatever an operator put there stays
    assert rig.reasons() == ["lkg_restore_failed"]
    assert rig.events[0] == {
        "result": "error",
        "reason": "lkg_restore_failed",
        "command": "sync",
        "profile_state": "unsafe",
        "backup_state": "not_consulted",
    }


# --------------------------------------------------------------------------- #
# Guard: an unsafe data.json is refused before bw, not merely left alone
# --------------------------------------------------------------------------- #


def plant_unsafe_data(rig: Rig, obstacle: str) -> Path | None:
    """Replace data.json with something bw must never be started against; a symlink's target is returned."""
    rig.data_path.unlink()
    if obstacle == "symlink":
        target = tmp_target(rig)
        os.symlink(target, rig.data_path)
        return target
    if obstacle == "fifo":
        os.mkfifo(rig.data_path, 0o600)
    else:
        rig.data_path.mkdir(mode=0o700)
    return None


def remove_unsafe_data(rig: Rig, obstacle: str) -> None:
    if obstacle == "directory":
        os.rmdir(rig.data_path)
    else:
        os.unlink(rig.data_path)


def assert_obstacle_untouched(rig: Rig, obstacle: str, target: str | None) -> None:
    """Whatever an operator put in place of data.json is still exactly that: never written through."""
    st = os.lstat(rig.data_path)
    if obstacle == "symlink":
        assert stat.S_ISLNK(st.st_mode) and os.readlink(rig.data_path) == target
        assert Path(target).read_bytes() == encode(authenticated_profile())
    elif obstacle == "fifo":
        assert stat.S_ISFIFO(st.st_mode)
    else:
        assert stat.S_ISDIR(st.st_mode) and os.listdir(rig.data_path) == []


@pytest.mark.parametrize("obstacle", ["symlink", "fifo", "directory"])
@pytest.mark.parametrize("command", ["status", "sync", "list", "get"])
def test_before_bw_refuses_to_start_bw_against_an_unsafe_data_json(rig: Rig, obstacle: str, command: str) -> None:
    """The blocker of the third review: the backup was never written over such a file, but bw was
    still started against it, and Node would have followed the symlink or blocked on the FIFO."""
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")  # the backup and the cache are in place
    rig.events.clear()
    rig.set_free(1)  # below the floor: for a write too, the file itself must be the refusal
    target = plant_unsafe_data(rig, obstacle)

    with pytest.raises(SecurityPathError) as caught:
        rig.guard.before_bw(command)

    assert (caught.value.field, caught.value.reason_code) == ("path", "unsafe")
    assert rig.reasons() == ["lkg_restore_failed"]  # audited, neither filed as "missing" nor restored over
    assert rig.events[0] == {
        "result": "error",
        "reason": "lkg_restore_failed",
        "command": command,
        "profile_state": "unsafe",
        "backup_state": "not_consulted",
    }
    assert rig.lkg_path.read_bytes() == good  # the backup was neither consulted nor touched
    assert_obstacle_untouched(rig, obstacle, target)
    assert rig.guard.low_disk_refusals == 0  # the floor was never reached: the file is the refusal
    # after_bw still never writes over it, and never raises for the file's state.
    assert rig.guard.after_bw(command) is False
    assert_obstacle_untouched(rig, obstacle, target)
    assert rig.reasons() == ["lkg_restore_failed"]  # reported once

    # Put right by an operator: the next command runs, against the file they put back.
    remove_unsafe_data(rig, obstacle)
    rig.set_free(1 << 40)
    rig.write_data(good)

    rig.guard.before_bw(command)

    assert rig.reasons() == ["lkg_restore_failed"]


@pytest.mark.parametrize("obstacle", ["symlink", "fifo", "directory"])
def test_startup_refuses_an_unsafe_data_json_and_the_first_command_repeats_the_check(rig: Rig, obstacle: str) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    write_private(rig.lkg_path, good)
    target = plant_unsafe_data(rig, obstacle)

    with pytest.raises(SecurityPathError) as caught:
        rig.guard.startup()

    assert caught.value.reason_code == "unsafe"
    assert rig.guard._startup_done is False  # a pass that raised is repeated by the first command
    assert rig.events[0]["command"] == "startup"
    with pytest.raises(SecurityPathError):
        rig.guard.before_bw("list")  # lazily: still the startup check, still refused
    assert rig.reasons() == ["lkg_restore_failed"]  # once
    assert rig.events[0]["command"] == "startup"
    assert_obstacle_untouched(rig, obstacle, target)
    assert rig.lkg_path.read_bytes() == good


@pytest.mark.parametrize(
    "error",
    [PermissionError(errno.EACCES, "permission denied"), OSError(errno.ELOOP, "too many levels of symbolic links")],
    ids=["EACCES", "ELOOP"],
)
def test_before_bw_refuses_a_data_json_that_cannot_be_inspected(rig: Rig, monkeypatch: pytest.MonkeyPatch, error: OSError) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    rig.events.clear()
    real_lstat = os.lstat

    def failing(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fspath(path) == str(rig.data_path):
            raise error
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", failing)

    with pytest.raises(SecurityPathError) as caught:
        rig.guard.before_bw("list")

    assert caught.value.reason_code == "unsafe"
    assert rig.reasons() == ["lkg_restore_failed"]
    assert rig.events[0]["profile_state"] == "unsafe"
    assert rig.data_path.read_bytes() == good


def test_startup_pass_that_raises_is_repeated_by_the_first_command(rig: Rig) -> None:
    rig.write_data(encode(blank_default()))
    write_private(rig.lkg_path, authenticated_profile())

    def boom(command: str, **_kwargs: Any) -> None:
        raise RuntimeError("fixture guard fault")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(rig.guard, "_protect", boom)
        with pytest.raises(RuntimeError):
            rig.guard.startup()
    assert rig.guard._startup_done is False  # only a completed pass counts

    rig.guard.before_bw("status")

    assert rig.data_path.read_bytes() == rig.lkg_path.read_bytes()
    assert rig.events[0]["command"] == "startup"  # the repair ran, labelled as the startup check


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
    def unavailable(path: Path, **_kwargs: Any) -> int:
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


# The autouse fixture replaces the probe for every test; these restore the real
# one to prove the walk-up and the exact path the floor probes.


def test_real_free_disk_bytes_measures_the_nearest_existing_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bw_profile, "free_disk_bytes", REAL_FREE_DISK_BYTES)
    missing = tmp_path / "home" / "bw-profile" / "data.json"
    assert not missing.parent.exists()

    free = bw_profile.free_disk_bytes(missing)

    assert isinstance(free, int) and free > 0
    assert abs(free - REAL_FREE_DISK_BYTES(tmp_path)) <= 4 << 20  # the same filesystem, moments apart

    # Deterministic filesystem-probe assertion: verify missing path and tmp_path
    # resolve to the exact same directory inode and return identical byte counts.
    probed_inodes: list[tuple[int, int]] = []
    expected_bavail = 123456
    expected_frsize = 4096

    class FakeStatVFS:
        f_bavail = expected_bavail
        f_frsize = expected_frsize

    def fake_fstatvfs(fd: int):
        st = os.fstat(fd)
        probed_inodes.append((st.st_dev, st.st_ino))
        return FakeStatVFS()

    monkeypatch.setattr(bw_profile.os, "fstatvfs", fake_fstatvfs)
    assert bw_profile.free_disk_bytes(missing) == expected_bavail * expected_frsize
    assert bw_profile.free_disk_bytes(tmp_path) == expected_bavail * expected_frsize
    home_stat = os.stat(tmp_path / "home")
    tmp_stat = os.stat(tmp_path)
    assert probed_inodes == [
        (home_stat.st_dev, home_stat.st_ino),
        (tmp_stat.st_dev, tmp_stat.st_ino),
    ]


@pytest.mark.parametrize("obstacle", ["file", "symlink"])
def test_real_free_disk_bytes_fails_closed_on_an_unsafe_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, obstacle: str
) -> None:
    monkeypatch.setattr(bw_profile, "free_disk_bytes", REAL_FREE_DISK_BYTES)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    unsafe = tmp_path / "bw-profile"
    if obstacle == "file":
        unsafe.write_text("not a directory")
    else:
        unsafe.symlink_to(elsewhere, target_is_directory=True)

    with pytest.raises(OSError):
        bw_profile.free_disk_bytes(unsafe / "data.json")


def test_disk_floor_probes_the_profile_directory_itself_before_it_exists(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    probes: list[Path] = []

    def recording(path: Path, **kwargs: Any) -> int:
        probes.append(path)
        assert kwargs == {"root": rig.home}  # the home is checked for swapped-in symlinks too
        return REAL_FREE_DISK_BYTES(path, **kwargs)

    rig.data_path.unlink(missing_ok=True)
    rig.profile_dir.rmdir()  # a fresh install: no bw-profile/ yet
    monkeypatch.setattr(bw_profile, "free_disk_bytes", recording)

    rig.guard.before_bw("sync")  # the real probe walks up to the home: not refused

    assert probes == [rig.guard._profile_dir]
    assert rig.reasons() == []  # nothing to protect, nothing refused
    assert rig.guard.low_disk_refusals == 0


def test_a_profile_directory_that_is_a_symlink_is_refused_before_the_floor_and_by_the_floor(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.data_path.unlink(missing_ok=True)
    rig.profile_dir.rmdir()
    elsewhere = rig.home / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    rig.profile_dir.symlink_to(elsewhere, target_is_directory=True)
    monkeypatch.setattr(bw_profile, "free_disk_bytes", REAL_FREE_DISK_BYTES)

    # The guard refuses to read through it at all ...
    with pytest.raises(SecurityPathError) as caught:
        rig.guard.before_bw("sync")
    assert caught.value.reason_code == "symlink"
    assert rig.reasons() == []

    # ... and the floor itself, asked directly, measures nothing through it.
    with pytest.raises(VaultLowDiskError) as floor:
        rig.guard._enforce_disk_floor("sync")
    assert floor.value.reason == "disk_unavailable"
    assert rig.events[0]["reason"] == "disk_unavailable"
    assert rig.events[0]["free_bytes"] is None


@pytest.mark.parametrize("obstacle", ["symlink", "file"])
def test_real_free_disk_bytes_with_root_refuses_a_component_swapped_in_below_the_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, obstacle: str
) -> None:
    """``lstat`` and ``O_NOFOLLOW`` look only at the last component of a path.

    A ``bw-profile/`` reached through a swapped-in symlinked home is still a
    directory to them; with ``root`` every component from the home down is
    checked, the same stretch ``validate_private_dir`` inspects.
    """
    monkeypatch.setattr(bw_profile, "free_disk_bytes", REAL_FREE_DISK_BYTES)
    home = tmp_path / "home"
    (home / "bw-profile").mkdir(parents=True)
    target = home / "bw-profile" / "data.json"  # the path the floor measures
    healthy = REAL_FREE_DISK_BYTES(target, root=home)
    assert abs(healthy - REAL_FREE_DISK_BYTES(home)) <= 1 << 20  # the same filesystem, moments apart

    moved = tmp_path / "moved"
    home.rename(moved)
    if obstacle == "symlink":
        home.symlink_to(moved, target_is_directory=True)
        # Without ``root`` the probe follows the symlinked home unknowingly ...
        assert abs(REAL_FREE_DISK_BYTES(target) - REAL_FREE_DISK_BYTES(moved)) <= 1 << 20
    else:
        home.write_text("not a directory")
        with pytest.raises(OSError):
            REAL_FREE_DISK_BYTES(target)  # ENOTDIR is not "missing": no walk-up past it
    with pytest.raises(OSError):
        REAL_FREE_DISK_BYTES(target, root=home)

    # ``bw-profile`` itself, swapped for a symlink, is refused with or without ``root``.
    (moved / "bw-profile").rename(tmp_path / "profile-moved")
    os.symlink(tmp_path / "profile-moved", moved / "bw-profile", target_is_directory=True)
    with pytest.raises(OSError):
        REAL_FREE_DISK_BYTES(moved / "bw-profile" / "data.json")
    with pytest.raises(OSError):
        REAL_FREE_DISK_BYTES(moved / "bw-profile" / "data.json", root=moved)


def test_real_free_disk_bytes_measures_the_directory_it_inspected_through_its_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bw_profile, "free_disk_bytes", REAL_FREE_DISK_BYTES)
    real_fstatvfs = os.fstatvfs
    measured: list[tuple[os.stat_result, os.statvfs_result]] = []

    def recording(fd: int) -> os.statvfs_result:
        st = os.fstat(fd)
        assert stat.S_ISDIR(st.st_mode)
        measured.append((st, real_fstatvfs(fd)))
        return measured[-1][1]

    monkeypatch.setattr(os, "fstatvfs", recording)
    monkeypatch.setattr(os, "statvfs", lambda *_args, **_kwargs: pytest.fail("measured by name"))

    free = REAL_FREE_DISK_BYTES(tmp_path / "bw-profile" / "data.json")

    assert len(measured) == 1  # one descriptor, the nearest existing ancestor, closed afterwards
    inspected = os.lstat(tmp_path)
    assert (measured[0][0].st_dev, measured[0][0].st_ino) == (inspected.st_dev, inspected.st_ino)
    assert free == measured[0][1].f_bavail * measured[0][1].f_frsize


def test_real_free_disk_bytes_fails_closed_when_the_inspected_directory_is_swapped_before_the_measurement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bw_profile, "free_disk_bytes", REAL_FREE_DISK_BYTES)
    real_lstat = os.lstat

    def swapped(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(path, *args, **kwargs)
        if os.fspath(path) == str(tmp_path):
            # Another directory sits there by the time it is opened.
            return os.stat_result(
                (st.st_mode, st.st_ino + 1, st.st_dev, st.st_nlink, st.st_uid, st.st_gid,
                 st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
            )
        return st

    monkeypatch.setattr(os, "lstat", swapped)

    with pytest.raises(OSError):
        REAL_FREE_DISK_BYTES(tmp_path / "bw-profile" / "data.json")


# --------------------------------------------------------------------------- #
# Guard: the profile directory is validated on every path
# --------------------------------------------------------------------------- #


def swap_profile_dir_for_symlink(rig: Rig) -> Path:
    """Move bw-profile/ aside and leave a symlink to it where the guard expects the directory."""
    moved = rig.home / "moved"
    rig.profile_dir.rename(moved)
    rig.profile_dir.symlink_to(moved, target_is_directory=True)
    return moved


@pytest.mark.parametrize("command", ["list", "get", "encode", "status", "sync"])
def test_guard_refuses_to_touch_a_profile_directory_swapped_for_a_symlink(rig: Rig, command: str) -> None:
    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")  # the backup and the cache are in place
    swap_profile_dir_for_symlink(rig)

    with pytest.raises(SecurityPathError) as caught:
        rig.guard.before_bw(command)

    assert caught.value.reason_code == "symlink"
    with pytest.raises(SecurityPathError):
        rig.guard.after_bw(command)
    with pytest.raises(SecurityPathError):
        rig.guard.startup()
    with pytest.raises(SecurityPathError):
        rig.guard._inspect_lkg()
    assert rig.reasons() == ["lkg_saved"]  # nothing restored, backed up, or reported: bw never ran


def test_guard_reads_nothing_through_a_swapped_directory_with_the_floor_disabled(rig: Rig) -> None:
    """``min_free_disk_bytes = 0`` leaves the read-only commands no way around the check."""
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
    rig.write_data(authenticated_profile())
    guard = ProfileGuard(disabled)
    guard.settle_seconds = 0.0
    guard.startup()
    swap_profile_dir_for_symlink(rig)

    with pytest.raises(SecurityPathError):
        guard.before_bw("list")


def test_guard_refuses_a_profile_directory_that_is_not_a_directory(rig: Rig) -> None:
    rig.profile_dir.rmdir()
    rig.profile_dir.write_text("not a directory")

    with pytest.raises(SecurityPathError) as caught:
        rig.guard.before_bw("list")

    assert caught.value.reason_code == "not_directory"


def swap_home_for_symlink(rig: Rig, *, leading_to: str) -> Path:
    """Move the Garak home aside and leave a symlink where the guard expects the directory."""
    moved = rig.home.parent / "moved-home"
    rig.home.rename(moved)
    if leading_to == "empty_directory":
        elsewhere = rig.home.parent / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        rig.home.symlink_to(elsewhere, target_is_directory=True)
    else:
        rig.home.symlink_to(rig.home.parent / "nowhere", target_is_directory=True)  # dangling
    return moved


@pytest.mark.parametrize("leading_to", ["empty_directory", "nowhere"])
def test_a_home_swapped_for_a_symlink_is_refused_even_where_no_profile_directory_exists_behind_it(
    rig: Rig, leading_to: str
) -> None:
    """The swallow of the third review: ``validate_private_dir`` refused the symlinked home, but the
    guard took the missing ``bw-profile/`` behind it for a fresh install and let bw run through it."""
    swap_home_for_symlink(rig, leading_to=leading_to)
    assert not (rig.home / "bw-profile").exists()

    with pytest.raises(SecurityPathError) as caught:
        rig.guard.before_bw("list")  # read-only: the floor, which checks the home itself, never runs
    assert caught.value.reason_code == "symlink"

    with pytest.raises(SecurityPathError):
        rig.guard.startup()
    assert rig.reasons() == []  # nothing was read, restored, or reported through the symlink
    assert not (rig.home / "bw-profile").exists()  # and nothing was created behind it either

    # The same home as a real directory without a profile is a fresh install, not a refusal.
    os.unlink(rig.home)
    rig.home.mkdir(mode=0o700)
    os.chmod(rig.home, 0o700)

    rig.guard.before_bw("list")

    assert rig.reasons() == []


@pytest.mark.parametrize(
    "error",
    [
        PermissionError(errno.EACCES, "permission denied"),
        NotADirectoryError(errno.ENOTDIR, "not a directory"),
        OSError(errno.ELOOP, "too many levels of symbolic links"),
        OSError(errno.EIO, "input/output error"),
    ],
    ids=["EACCES", "ENOTDIR", "ELOOP", "EIO"],
)
def test_inspect_data_calls_a_stat_failure_unsafe_not_missing_and_drops_the_cache(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, error: OSError
) -> None:
    good = encode(authenticated_profile())
    rig.write_data(good)
    rig.guard.before_bw("sync")
    assert rig.guard._cache is not None and rig.guard._cache.verdict.valid
    rig.events.clear()
    real_lstat = os.lstat

    def failing(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fspath(path) == str(rig.data_path):
            raise error
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", failing)

    assert rig.guard._inspect_data().verdict.reason == "unsafe"
    assert rig.guard._cache is None  # the earlier "ok" verdict does not outlive the file it described
    assert rig.guard.after_bw("sync") is True  # valid before the command, unusable now: not to be trusted
    assert rig.data_path.read_bytes() == good  # never written over
    assert rig.reasons() == ["lkg_restore_failed"]  # the refusal is audited, not filed as "missing"
    assert rig.events[0] == {
        "result": "error",
        "reason": "lkg_restore_failed",
        "command": "sync",
        "profile_state": "unsafe",
        "backup_state": "not_consulted",
    }

    monkeypatch.setattr(os, "lstat", real_lstat)
    rig.data_path.unlink()
    assert rig.guard._inspect_data().verdict.reason == "missing"  # only a truly absent file is "missing"
    assert rig.guard._cache is None


@pytest.mark.parametrize("reason", ["unsafe", "too_large", "unreadable"])
def test_inspect_data_drops_the_cache_whenever_the_file_cannot_be_read(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")
    assert rig.guard._cache is not None and rig.guard._cache.verdict.valid
    monkeypatch.setattr(bw_profile, "_read_private_regular_file", lambda path, **_kwargs: reason)
    rig.write_data(authenticated_profile(sync_count=1), age=0.0)  # a new signature: read again

    snapshot = rig.guard._inspect_data()

    assert snapshot.verdict.reason == reason
    assert rig.guard._cache is None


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


@pytest.mark.parametrize("damage", ["symlink", "directory", "permissive", "foreign", "permissive_directory", "symlinked_directory"])
def test_backup_age_is_reported_only_for_a_trusted_backup_in_a_private_directory(rig: Rig, damage: str) -> None:
    rig.write_data(authenticated_profile())
    rig.guard.before_bw("sync")
    assert rig.guard.backup_age_seconds() is not None

    if damage == "symlink":
        rig.lkg_path.unlink()
        os.symlink(tmp_target(rig), rig.lkg_path)
    elif damage == "directory":
        rig.lkg_path.unlink()
        rig.lkg_path.mkdir(mode=0o700)
    elif damage == "permissive":
        os.chmod(rig.lkg_path, 0o644)
    elif damage == "foreign":
        real = os.geteuid()
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(os, "geteuid", lambda: real + 1)
            assert rig.guard.backup_age_seconds() is None
            assert rig.guard.metrics()["profile_backup_age_seconds"] is None
        return
    elif damage == "permissive_directory":
        os.chmod(rig.profile_dir, 0o755)
    else:
        swap_profile_dir_for_symlink(rig)

    assert rig.guard.backup_age_seconds() is None
    assert rig.guard.metrics()["profile_backup_age_seconds"] is None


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
