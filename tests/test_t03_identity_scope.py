"""T03: Identity, authentication precedence, uniform 401/404, and scopes."""

from __future__ import annotations

import json
import os

from tests.conftest import TestHarness, gen_disposable


def _post_fetch(harness: TestHarness, *, token: str | None, name: str):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = token
    return harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": name}).encode("utf-8"),
        headers=headers,
    )


def test_t03_uniform_401_matrix_across_known_and_invented_names(harness: TestHarness):
    uid = os.geteuid()
    k_valid = harness.service.admin_create_key(
        agent_id="agent-a", agent_name="Agent A", scopes=["*"], peer_uid=uid
    )
    k_rev = harness.service.admin_create_key(
        agent_id="agent-r", agent_name="Agent R", scopes=["*"], peer_uid=uid
    )
    harness.service.admin_revoke_key(key_id=k_rev["key"]["key_id"], peer_uid=uid)

    # Craft wrong secret using valid key's public ID (impersonation test!).
    wrong_for_valid_id = f"{k_valid['key']['key_id']}.{'A' * 43}"
    unknown_id_token = f"gk_deadbeefcafebabe.{'B' * 43}"

    bad_auth_headers = [
        None,
        "",
        "Basic dXNlcjpwYXNz",
        "Bearer ",
        "Bearer malformed-not-a-key",
        f"Bearer {unknown_id_token}",
        f"Bearer {wrong_for_valid_id}",
        f"Bearer {k_rev['token']}",
    ]

    for auth in bad_auth_headers:
        for item_name in ("sample/credential", "invented/does-not-exist"):
            status, headers, body = _post_fetch(harness, token=auth, name=item_name)
            assert status == 401
            assert set(body.keys()) == {"error", "request_id"}
            assert body["error"] == {"code": "unauthorized"}
            assert headers.get("cache-control") == "no-store"

    # Verify impersonation attempt using agent-a's public ID NEVER attributed agent-a in audit or alerts!
    records = harness.read_all_audit_records()
    impersonation_recs = [
        r
        for r in records
        if r["reason"] == "invalid_credentials" and r["agent_id"] == "agent-a"
    ]
    assert impersonation_recs == []
    # And revoked key WAS cryptographically verified, so internal audit result is "revoked".
    revoked_recs = [r for r in records if r["result"] == "revoked"]
    assert len(revoked_recs) == 2
    assert all(r["key_id"] == k_rev["key"]["key_id"] for r in revoked_recs)


def test_t03_scope_denial_and_absent_item_return_identical_404_and_skip_vault(
    harness: TestHarness,
):
    uid = os.geteuid()
    other_secret = gen_disposable("other")
    harness.vault.add_login_item("uuid-other", "other/secret", other_secret)

    # Key with exact scope grant for only "sample/credential".
    k_exact = harness.service.admin_create_key(
        agent_id="agent-exact",
        agent_name="Agent Exact",
        scopes=["sample/credential"],
        peer_uid=uid,
    )
    # Key with empty scope list permits nothing.
    k_empty = harness.service.admin_create_key(
        agent_id="agent-empty",
        agent_name="Agent Empty",
        scopes=[],
        peer_uid=uid,
    )
    # Key with wildcard "*" permits all names.
    k_wild = harness.service.admin_create_key(
        agent_id="agent-wild",
        agent_name="Agent Wild",
        scopes=["*"],
        peer_uid=uid,
    )

    # Exact grant can read permitted item.
    st, _, body = _post_fetch(
        harness, token=f"Bearer {k_exact['token']}", name="sample/credential"
    )
    assert st == 200
    assert body["value"] == harness.smoke_value

    # Wildcard grant can read any item.
    st, _, body = _post_fetch(
        harness, token=f"Bearer {k_wild['token']}", name="other/secret"
    )
    assert st == 200
    assert body["value"] == other_secret

    # Scope denial vs absent item must produce IDENTICAL HTTP status, headers, and body schema,
    # AND scope denial must NOT hit the vault (sync_count unchanged)!
    syncs_before = harness.vault.sync_count
    st_denied, hdr_denied, body_denied = _post_fetch(
        harness, token=f"Bearer {k_exact['token']}", name="other/secret"
    )
    assert harness.vault.sync_count == syncs_before  # Vault lookup skipped!

    st_absent, hdr_absent, body_absent = _post_fetch(
        harness, token=f"Bearer {k_wild['token']}", name="truly/absent"
    )

    assert st_denied == 404
    assert st_absent == 404
    assert body_denied["error"] == body_absent["error"] == {"code": "not_found"}
    assert set(body_denied.keys()) == set(body_absent.keys()) == {"error", "request_id"}
    assert hdr_denied["content-type"] == hdr_absent["content-type"]
    assert hdr_denied["cache-control"] == hdr_absent["cache-control"] == "no-store"

    # Empty scope key denies even smoke-token with 404 and never hits vault.
    syncs_before_empty = harness.vault.sync_count
    st_empty, _, body_empty = _post_fetch(
        harness, token=f"Bearer {k_empty['token']}", name="sample/credential"
    )
    assert st_empty == 404
    assert body_empty["error"] == {"code": "not_found"}
    assert harness.vault.sync_count == syncs_before_empty

    # Key store persists only verifier & public metadata (never raw key).
    raw_db_bytes = harness.config.db_path.read_bytes()
    assert k_exact["token"].encode("utf-8") not in raw_db_bytes
    assert k_wild["token"].encode("utf-8") not in raw_db_bytes
