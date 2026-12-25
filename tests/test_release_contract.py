"""Release documentation and fixture smoke-contract regressions."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from tests.conftest import TestHarness


README = Path(__file__).resolve().parents[1] / "README.md"


def _readme_compact() -> str:
    return " ".join(README.read_text(encoding="utf-8").split())


def test_release_docs_require_at_least_once_delivery_and_event_id_deduplication():
    docs = _readme_compact()

    assert "Delivery uses at-least-once semantics within the retry limits." in docs
    assert re.search(r"receivers should deduplicate by `event_id`\.", docs)


def test_release_docs_describe_v100_implicit_port_and_account_migration():
    docs = _readme_compact()

    assert (
        "When upgrading from 1.0.0, the implicit loopback vault port moves "
        "from `18223` to `8443`."
    ) in docs
    assert re.search(
        r"formerly empty vault and Keychain account defaults now use the "
        r"placeholder `[^`]+`\.",
        docs,
    )
    assert "Set `vault_url` and `vault_account` explicitly" in docs
    assert "set `keychain_account` when using Keychain" in docs
    assert all(
        name in docs
        for name in (
            "GARAK_VAULT_URL",
            "GARAK_VAULT_ACCOUNT",
            "GARAK_KEYCHAIN_ACCOUNT",
        )
    )
    assert "Configure only trusted status and helper executables." in docs
    assert (
        "These child processes run with the operator's permissions and control "
        "their own filesystem and network activity."
    ) in docs


def test_release_docs_describe_v123_profile_protection() -> None:
    docs = _readme_compact()

    assert "## Version 1.2.3" in docs
    for phrase in (
        "`min_free_disk_bytes` (default 10 GiB, `10737418240`; `GARAK_MIN_FREE_DISK_BYTES`; `0` disables the floor)",
        "Below it garakd starts no `bw` command that can rewrite the profile",
        "`bw-profile/data.json.lkg`: write to a temp file, `fsync`, `chmod 0600`, `rename`, directory `fsync`",
        "is never written from a profile that is not valid",
        "restored atomically (same sequence, 0600)",
        "The blank default the CLI writes for a new or logged-out profile (about 8 KB of feature flags, no account)",
        "Nothing from the file is logged or audited: events carry reason codes and byte counts only",
        "Doctor never repairs anything itself",
        # Both state-file layouts, judged the way the CLI's own AuthService judges them.
        "Every CLI with `stateVersion` 60 or later (2025.12+, including `bw` 2026.1.0) keeps known accounts under `global_account_accounts` and `global_account_activeAccountId`",
        "and acts on the account named by `global_account_activeAccountId` alone",
        "`user_<id>_token_accessToken` is non-empty (a lingering `user_<id>_token_refreshToken` alone proves nothing, exactly as in `bw status`)",
        "no other account's record, token, or email is ever consulted",
        "(no active id, the account entry with an empty email, no access token) prove no account and are never valid",
        # The active environment decides the server, failing closed, and the layout alone says where it is read.
        "The layout alone decides where that environment is read, as it decides the account",
        "`user_<id>_environment_environment` alone (when that key is missing or empty the CLI consults nothing else and reports a null `serverUrl`, so the profile is `wrong_server`",
        "A cloud region decides by itself (`US` is `bitwarden.com`, `vault.bitwarden.com`, or `api.bitwarden.com`; `EU` is their `.eu` counterparts; whatever stale URLs are stored beside it)",
        "a self-hosted region is decided by its `base` URL",
        "nor for a `base` that is not a usable URL at all (`wrong_server` outright)",
        "A profile with no environment at all is `wrong_server`, and so is a configured `vault_url` that is not a usable origin: the check fails closed",
        # The directory, the file, and the probe.
        "`bw-profile/` itself is validated before every profile read and write",
        "fails the command as `profile_guard_failed` (`/health` answers `vault_unavailable` at once, whatever a recent sync says) instead of letting `bw` read through it",
        "only a `bw-profile/` that does not exist yet passes, never a home that is itself a symlink",
        "A `data.json` that is not a regular file owned by the running user (a symlink, FIFO or device, a directory, a foreign-owned file) or that cannot be inspected (`EACCES`, `ENOTDIR`, `ELOOP`) is `unsafe`, never mistaken for a missing one",
        "it is never written over, the refusal is audited once as `lkg_restore_failed` (`profile_state` `unsafe`), and no `bw` command is started against it either",
        "the measurement is taken through a descriptor of the very directory that was inspected",
        "`/health` names `low_disk` at once",
        "reports `metrics.disk_free_bytes` on `bw-profile/`'s own filesystem",
        "for an uninitialized, invalid, or logged-out profile with a valid backup says that garakd restores it at its next start",
        # The floor, the temp-file hygiene, and the backup signature.
        "The floor is measured on `bw-profile/` itself, or on its nearest existing ancestor when that directory does not exist yet",
        "a background sync refused by the floor counts as a failure and reports `low_disk` but does not discard that recent sync",
        "A failure at any step (even closing or renaming the temp file) removes the temp file, so no secret-bearing `.tmp` file is left behind",
        "a backup truncated or overwritten in place is detected and rewritten from the next valid profile, never restored from",
        "after garakd's own `bw` child exits the repair is immediate",
        "`scripts/verify-bw-schema.py` runs the installed `bw` in a throwaway profile directory and checks that this validator agrees with `bw status`",
    ):
        assert phrase in docs, phrase
    assert "GARAK_MIN_FREE_DISK_BYTES" in docs
    assert "`vault_unavailable`, `low_disk`, or `shutting_down`" in docs


def test_fixture_sample_credential_fetches_through_harness(
    harness: TestHarness,
):
    key = harness.service.admin_create_key(
        agent_id="fixture-sample-agent",
        agent_name="Fixture Sample Agent",
        scopes=["*"],
        peer_uid=os.geteuid(),
    )["token"]
    status, _headers, body = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
    )

    assert status == 200
    assert body["value"] == harness.smoke_value


def test_incident_id_is_broker_shaped_and_unregistered_marker_is_safe(
    harness: TestHarness,
):
    broker_id = harness.alerts.new_incident_id()
    unregistered = harness.alerts._sanitize_event(
        {
            "event_id": "historical-marker",
            "agent_id": "unregistered-agent",
            "key_id": "gk_" + ("0" * 16),
        }
    )

    assert re.fullmatch(r"inc_[0-9a-f]{16}", broker_id)
    assert re.fullmatch(r"legacy:[0-9a-f]{16}", unregistered["event_id"])
    assert unregistered["event_id"] != broker_id
    assert unregistered["agent_id"] == "unknown"
    assert unregistered["key_id"] == "unknown"

    emitted: list[dict] = []
    for index in range(5):
        emitted = harness.alerts.record_auth_or_scope_denial(
            peer_ip="192.0.2.44",
            request_id=f"fixture-unknown-{index}",
            verified_agent_id="unregistered-agent",
            verified_key_id="gk_" + ("0" * 16),
        )
    assert emitted
    assert "unknown" in json.dumps(emitted, sort_keys=True)
