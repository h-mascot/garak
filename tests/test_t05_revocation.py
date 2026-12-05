"""T05: Revocation race, idempotency, restart persistence, pending admin audit recovery, and schema guard."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

import pytest

from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.errors import AuditUnavailableError
from garak.keystore import KeyStore
from garak.master import FakeMasterProvider
from garak.service import GarakService
from garak.vault import FakeVaultAdapter
from tests.conftest import TestHarness, gen_disposable


def _post_fetch(harness: TestHarness, token: str, name: str = "sample/credential"):
    return harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": name}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )


def test_t05_pause_before_release_revoke_resume_returns_401_and_control_key_works(
    harness: TestHarness,
):
    uid = os.geteuid()
    key_a = harness.service.admin_create_key(
        agent_id="agent-a", agent_name="Agent A", scopes=["*"], peer_uid=uid
    )
    key_b = harness.service.admin_create_key(
        agent_id="agent-b", agent_name="Agent B", scopes=["*"], peer_uid=uid
    )

    # Both keys work initially.
    st_a, _, body_a = _post_fetch(harness, key_a["token"])
    st_b, _, body_b = _post_fetch(harness, key_b["token"])
    assert st_a == 200 and body_a["value"] == harness.smoke_value
    assert st_b == 200 and body_b["value"] == harness.smoke_value

    # Pause A immediately before final release lock, revoke A, then resume!
    reached_hook = threading.Event()
    resume_hook = threading.Event()

    def pause_a(_req_id: str, kid: str, _name: str) -> None:
        if kid == key_a["key"]["key_id"]:
            reached_hook.set()
            assert resume_hook.wait(timeout=5.0)

    harness.service.pre_release_hook = pause_a
    result_holder: list[tuple[int, dict, dict]] = []

    def run_a() -> None:
        result_holder.append(_post_fetch(harness, key_a["token"]))

    t = threading.Thread(target=run_a)
    t.start()
    assert reached_hook.wait(timeout=5.0)

    # Revoke A while A's read is paused before release.
    receipt = harness.service.admin_revoke_key(
        key_id=key_a["key"]["key_id"], peer_uid=uid
    )
    assert receipt["already_revoked"] is False
    assert receipt["revoked_at"] is not None

    resume_hook.set()
    t.join(timeout=5.0)
    harness.service.pre_release_hook = None

    assert len(result_holder) == 1
    st_race, _, body_race = result_holder[0]
    assert st_race == 401
    assert body_race["error"] == {"code": "unauthorized"}
    assert "value" not in body_race

    # Replay revoke is idempotent.
    receipt2 = harness.service.admin_revoke_key(
        key_id=key_a["key"]["key_id"], peer_uid=uid
    )
    assert receipt2["already_revoked"] is True
    assert receipt2["revoked_at"] == receipt["revoked_at"]

    # Control key B continues working!
    st_b2, _, body_b2 = _post_fetch(harness, key_b["token"])
    assert st_b2 == 200 and body_b2["value"] == harness.smoke_value


def test_t05_revocation_persists_across_restart_and_admin_audit_failure_recovery(
    short_home: Path,
):
    uid = os.geteuid()
    clock = FakeClock()
    master = gen_disposable("master")
    secret = gen_disposable("secret")

    def build_service() -> tuple[GarakService, KeyStore, AuditWriter]:
        cfg = GarakConfig(
            home_dir=short_home,
            listeners=(ListenerAddress("127.0.0.1", 0),),
            allowed_peers=frozenset({"127.0.0.1"}),
            vault_url="https://127.0.0.1:18444",
            vault_account="fixture@example.invalid",
            vault_ca_cert=None,
            bw_binary="bw-fixture",
            keychain_service="fixture-master",
            keychain_account="fixture-account",
            keychain_helper=None,
            allow_ephemeral_ports=True,
        )
        vault = FakeVaultAdapter(
            master_provider=FakeMasterProvider(master),
            expected_master=master,
            clock=clock,
        )
        vault.add_login_item("u-1", "sample/credential", secret)
        ks = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
        aud = AuditWriter(cfg.audit_dir, cfg.state_dir, root=cfg.home_dir, clock=clock)
        al = AlertManager(cfg.alerts_dir, root=cfg.home_dir, clock=clock)
        svc = GarakService(cfg, vault=vault, keystore=ks, audit=aud, alerts=al, clock=clock)
        return svc, ks, aud

    svc1, ks1, aud1 = build_service()
    key_a = svc1.admin_create_key(
        agent_id="agent-a", agent_name="A", scopes=["*"], peer_uid=uid
    )
    key_b = svc1.admin_create_key(
        agent_id="agent-b", agent_name="B", scopes=["*"], peer_uid=uid
    )

    # Inject admin-audit failure AFTER tombstone commit during revoke of A!
    def fail_revoke_audit(rec: dict) -> None:
        if rec.get("operation") == "admin_key_revoke":
            raise OSError("ENOSPC simulated")

    aud1.fault_hook = fail_revoke_audit
    with pytest.raises(AuditUnavailableError):
        svc1.admin_revoke_key(key_id=key_a["key"]["key_id"], peer_uid=uid)

    # Key A MUST ALREADY BE REVOKED even though audit failed!
    assert ks1.get_key(key_a["key"]["key_id"]).is_revoked is True
    assert len(ks1.list_pending_admin_events()) == 1

    # Restore audit storage and retry revoke -> completes pending record cleanly.
    aud1.fault_hook = None
    retry_receipt = svc1.admin_revoke_key(key_id=key_a["key"]["key_id"], peer_uid=uid)
    assert retry_receipt["already_revoked"] is True
    assert ks1.list_pending_admin_events() == []
    svc1.shutdown()

    # Restart completely fresh service instance from the same ~/.garak state:
    # A MUST still get 401 and B MUST still get 200!
    svc2, _ks2, _aud2 = build_service()
    resp_a = svc2.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {key_a['token']}",
        content_type="application/json",
        raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
    )
    assert resp_a.status == 401

    resp_b = svc2.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {key_b['token']}",
        content_type="application/json",
        raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
    )
    assert resp_b.status == 200 and resp_b.body["value"] == secret
    svc2.shutdown()


def test_t05_missing_verifier_key_corrupt_db_and_newer_schema_fail_closed(
    short_home: Path,
):
    cfg = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 0),),
        allowed_peers=frozenset({"127.0.0.1"}),
        vault_url="https://127.0.0.1:18444",
        vault_account="fixture@example.invalid",
        vault_ca_cert=None,
        bw_binary="bw-fixture",
        keychain_service="fixture-master",
        keychain_account="fixture-account",
        keychain_helper=None,
        allow_ephemeral_ports=True,
    )
    ks = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    _, _token = ks.create_key(
        agent_id="a", agent_name="A", scopes=["*"], created_at_iso="2026-11-23T00:00:00Z"
    )
    ks.close()

    # 1. Missing verifier key with existing DB -> state_unavailable, never recreated!
    backup_key = cfg.verifier_key_path.read_bytes()
    cfg.verifier_key_path.unlink()
    ks_missing = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    assert ks_missing.is_healthy is False
    assert not cfg.verifier_key_path.exists()

    # Restore verifier key, bump user_version to 99 (simulating code rollback against newer DB).
    cfg.verifier_key_path.write_bytes(backup_key)
    os.chmod(cfg.verifier_key_path, 0o600)
    conn = sqlite3.connect(str(cfg.db_path))
    conn.execute("PRAGMA user_version = 99")
    conn.close()

    ks_future = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    assert ks_future.is_healthy is False
    assert "unsupported_schema_version" in (ks_future.error_reason or "")
