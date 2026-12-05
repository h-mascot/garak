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
