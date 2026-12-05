"""T07: Anomaly detectors (boundary, expiry, coalescing, restart rebuild, retry/ack) and 60/60s rate limit."""

from __future__ import annotations

import json
import os
from pathlib import Path

from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.keystore import KeyStore
from garak.master import FakeMasterProvider
from garak.service import GarakService
from garak.vault import FakeVaultAdapter
from tests.conftest import TestHarness, gen_disposable


def _fetch(harness: TestHarness, token: str, name: str, *, check: bool = False):
    payload: dict = {"name": name}
    if check:
        payload["check"] = True
    return harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )


def test_t07_rapid_distinct_reads_boundary_multi_key_and_exact_60s_expiry(
    harness: TestHarness,
):
    uid = os.geteuid()
    # Two keys belonging to the SAME agent_id count together!
    k1 = harness.service.admin_create_key(
        agent_id="agent-burst", agent_name="Burst", scopes=["*"], peer_uid=uid
    )["token"]
    k2 = harness.service.admin_create_key(
        agent_id="agent-burst", agent_name="Burst", scopes=["*"], peer_uid=uid
    )["token"]

    for i in range(12):
        harness.vault.add_login_item(f"u-b-{i}", f"item/{i}", gen_disposable(f"b{i}"))

    # Repeated reads of item/0 count ONCE.
    for _ in range(5):
        st, _, _ = _fetch(harness, k1, "item/0")
        assert st == 200
    assert harness.alerts.list_alerts() == []

    # 8 more distinct items across both k1 and k2 -> total 9 distinct -> STILL NO alert!
    for i in range(1, 5):
        st, _, _ = _fetch(harness, k1, f"item/{i}")
        assert st == 200
    for i in range(5, 9):
        st, _, _ = _fetch(harness, k2, f"item/{i}", check=True)
        assert st == 200
    assert harness.alerts.list_alerts() == []

    # 10th distinct item triggers WARNING rapid_distinct_reads!
    st, _, _ = _fetch(harness, k2, "item/9")
    assert st == 200
    alerts = harness.alerts.list_alerts()
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "rapid_distinct_reads"
    assert alerts[0]["severity"] == "warning"
    assert alerts[0]["agent_id"] == "agent-burst"
    assert alerts[0]["count"] == 10

    # 11th distinct item within 60s coalesces (no duplicate alert event, count updated!).
    st, _, _ = _fetch(harness, k1, "item/10")
    assert st == 200
    alerts = harness.alerts.list_alerts()
    assert len(alerts) == 1
    assert alerts[0]["count"] == 11
    assert alerts[0]["coalesced_hits"] == 1

    # Advance EXACTLY 60.0 seconds: all prior events expire!
    harness.clock.advance(60.0)
    st, _, _ = _fetch(harness, k1, "item/11")
    assert st == 200
    assert len(harness.alerts.list_alerts()) == 1  # No new alert (only 1 distinct in new window).


def test_t07_repeated_denials_boundary_missing_item_excluded_and_unverified_isolation(
    harness: TestHarness,
):
    uid = os.geteuid()
    k_scoped = harness.service.admin_create_key(
        agent_id="agent-den", agent_name="Den", scopes=["only/allowed"], peer_uid=uid
    )

    # Missing items (404 not_found on permitted wildcard key) must NOT count as denials!
    k_wild = harness.service.admin_create_key(
        agent_id="agent-wild", agent_name="Wild", scopes=["*"], peer_uid=uid
    )["token"]
    for i in range(10):
        st, _, _ = _fetch(harness, k_wild, f"missing/{i}")
        assert st == 404
    assert harness.alerts.list_alerts() == []

    # 4 scope denials -> no alert yet!
    for i in range(4):
        st, _, _ = _fetch(harness, k_scoped["token"], f"forbidden/{i}")
        assert st == 404
    assert harness.alerts.list_alerts() == []

    # 5th scope denial -> critical repeated_denials alerts for peer AND verified key!
    st, _, _ = _fetch(harness, k_scoped["token"], "forbidden/4")
    assert st == 404
    alerts = harness.alerts.list_alerts()
    denial_alerts = [a for a in alerts if a["rule"] == "repeated_denials"]
    assert len(denial_alerts) == 2
    assert all(a["severity"] == "critical" for a in denial_alerts)
    assert all(a["key_id"] == k_scoped["key"]["key_id"] for a in denial_alerts)
    # Superseded: peer_ip is now an explicitly typed alert field for peer rules.
    assert all(a["peer_ip"] == "127.0.0.1" and "correlation_id" not in a and "subject" not in a for a in denial_alerts)

    # Advance 60.0s to clear window, then send 5 bogus requests bearing agent-den's key_id
    # with a WRONG secret -> must alert peer:127.0.0.1 ONLY and NEVER implicate key_id or agent!
    harness.clock.advance(60.0)
    bad_tok = f"{k_scoped['key']['key_id']}.{'Z' * 43}"
    for _ in range(5):
        st, _, _ = _fetch(harness, bad_tok, "sample/credential")
        assert st == 401
    new_alerts = harness.alerts.list_alerts()[len(alerts) :]
    assert len(new_alerts) == 1
    assert new_alerts[0]["rule"] == "repeated_denials"
    # Superseded: peer_ip is now an explicitly typed alert field for peer rules.
    assert new_alerts[0]["peer_ip"] == "127.0.0.1"
    assert "correlation_id" not in new_alerts[0]
    assert "subject" not in new_alerts[0]
    assert new_alerts[0]["agent_id"] is None
    assert new_alerts[0]["key_id"] is None


def test_t07_detector_restart_rebuild_and_failed_notification_retry_and_ack(
    short_home: Path,
):
    uid = os.geteuid()
    clock = FakeClock()
    master = gen_disposable("master")

    def make_service(notifier=None):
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
            master_provider=FakeMasterProvider(master), expected_master=master, clock=clock
        )
        for i in range(12):
            vault.add_login_item(f"u-{i}", f"r/{i}", gen_disposable(f"r{i}"))
        ks = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
        aud = AuditWriter(cfg.audit_dir, cfg.state_dir, root=cfg.home_dir, clock=clock)
        al = AlertManager(cfg.alerts_dir, root=cfg.home_dir, clock=clock, notifier=notifier)
        svc = GarakService(cfg, vault=vault, keystore=ks, audit=aud, alerts=al, clock=clock)
        return svc, al

    svc1, _ = make_service()
    key = svc1.admin_create_key(
        agent_id="agent-restart", agent_name="R", scopes=["*"], peer_uid=uid
    )["token"]

    # Perform 9 distinct reads before restart (no alert yet).
    for i in range(9):
        resp = svc1.handle_fetch(
            peer_ip="127.0.0.1",
            auth_header=f"Bearer {key}",
            content_type="application/json",
            raw_body=json.dumps({"name": f"r/{i}"}).encode("utf-8"),
        )
        assert resp.status == 200
    svc1.shutdown()

    # Restart 10 seconds later with a failing notifier -> rebuilds 9 reads from audit,
    # so the 1st new distinct read (10th total) immediately alerts!
    clock.advance(10.0)
    delivered: list[dict] = []
    fail_flag = {"fail": True}

    def flaky_notifier(ev: dict) -> None:
        if fail_flag["fail"]:
            raise RuntimeError("receiver_down")
        delivered.append(ev)

    svc2, al2 = make_service(notifier=flaky_notifier)
    resp10 = svc2.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {key}",
        content_type="application/json",
        raw_body=json.dumps({"name": "r/9"}).encode("utf-8"),
    )
    assert resp10.status == 200

    # Delivery is queued on a worker; wait on its deterministic completion
    # signal before asserting the persisted attempt metadata.
    al2.wait_for_delivery(timeout=5.0)
    pending = al2.list_alerts(pending_only=True)
    assert len(pending) == 1
    ev_id = pending[0]["event_id"]
    assert pending[0]["delivery_status"] == "pending"
    assert pending[0]["attempts"] == 1
    # Superseded: receiver-raised failures now use the typed receiver_failed code.
    assert pending[0]["last_error"] == "receiver_failed"

    # Recover notifier and retry -> delivered!
    fail_flag["fail"] = False
    retry_res = svc2.admin_retry_alerts(peer_uid=uid)
    assert retry_res["delivered"] == 1
    assert len(delivered) == 1
    assert al2.list_alerts(pending_only=True) == []

    # Acknowledge alert.
    acked = svc2.admin_ack_alert(event_id=ev_id, operator="fixture-operator", peer_uid=uid)["alert"]
    assert acked["delivery_status"] == "acknowledged"
    assert acked["acknowledged_by"] == "local-operator"
    svc2.shutdown()


def test_t07_rate_limit_60_allowed_61st_returns_429_with_integer_retry_after(
    harness: TestHarness,
):
    uid = os.geteuid()
    key = harness.service.admin_create_key(
        agent_id="agent-rl", agent_name="RL", scopes=["*"], peer_uid=uid
    )["token"]

    for _ in range(60):
        st, _, _ = _fetch(harness, key, "sample/credential", check=True)
        assert st == 200

    # 61st call within rolling 60s returns 429 with integer Retry-After!
    st, headers, body = _fetch(harness, key, "sample/credential", check=True)
    assert st == 429
    assert body["error"]["code"] == "rate_limited"
    assert "retry-after" in headers
    retry_after = int(headers["retry-after"])
    assert 1 <= retry_after <= 60

    # Advance 60.0 seconds -> window clears and next request succeeds.
    harness.clock.advance(60.0)
    st_after, _, _ = _fetch(harness, key, "sample/credential", check=True)
    assert st_after == 200
