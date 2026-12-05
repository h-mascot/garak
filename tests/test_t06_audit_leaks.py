"""T06: Audit correlation, rotation, torn-tail recovery, fail-closed disk outage, cancellation, and leak scan."""

from __future__ import annotations

import json
import os
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path

from garak.audit import AuditWriter
from garak.clock import FakeClock
from tests.conftest import LeakScanner, TestHarness


def test_t06_audit_correlates_all_routes_and_passes_full_leak_scan(
    harness: TestHarness,
):
    uid = os.geteuid()
    key_a = harness.service.admin_create_key(
        agent_id="agent-audit", agent_name="Agent Audit", scopes=["*"], peer_uid=uid
    )
    token_a = key_a["token"]
    key_b = harness.service.admin_create_key(
        agent_id="agent-other", agent_name="Agent Other", scopes=["only/one"], peer_uid=uid
    )
    token_b = key_b["token"]

    # 1. Health 200
    st, _, b_h = harness.http_request("GET", "/health")
    assert st == 200
    # 2. Fetch 200
    st, _, b_ok = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token_a}", "Content-Type": "application/json"},
    )
    assert st == 200 and b_ok["value"] == harness.smoke_value
    # 3. Value-free check 200
    st, _, b_chk = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": "sample/credential", "check": True}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token_a}", "Content-Type": "application/json"},
    )
    assert st == 200 and b_chk["ok"] is True and "value" not in b_chk
    # 4. Scope denial 404
    st, _, b_scope = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token_b}", "Content-Type": "application/json"},
    )
    assert st == 404
    # 5. Auth failure 401
    st, _, b_401 = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        headers={"Authorization": "Bearer wrong", "Content-Type": "application/json"},
    )
    assert st == 401
    # 6. Source denial 403
    r_403 = harness.service.handle_fetch(
        peer_ip="198.51.100.99",
        auth_header=f"Bearer {token_a}",
        content_type="application/json",
        raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
    )
    assert r_403.status == 403

    records = harness.read_all_audit_records()
    by_req = {r["request_id"]: r for r in records if r.get("request_id")}

    assert by_req[b_h["request_id"]]["operation"] == "health"
    assert by_req[b_ok["request_id"]]["operation"] == "fetch"
    assert by_req[b_ok["request_id"]]["result"] == "ok"
    assert by_req[b_ok["request_id"]]["item_name"] == "sample/credential"
    assert by_req[b_ok["request_id"]]["agent_id"] == "agent-audit"
    assert by_req[b_chk["request_id"]]["operation"] == "check"
    assert by_req[b_chk["request_id"]]["result"] == "ok"
    assert by_req[b_scope["request_id"]]["reason"] == "scope_denied"
    assert by_req[b_scope["request_id"]]["item_name"] is None  # not echoed verbatim
    assert by_req[b_401["request_id"]]["http_status"] == 401
    assert by_req[r_403.body["request_id"]]["reason"] == "source_denied"

    # Check 0600 permissions on all audit files and 0700 on audit dir.
    assert stat.S_IMODE(harness.config.audit_dir.stat().st_mode) == 0o700
    for seg in harness.config.audit_dir.glob("audit-*.jsonl"):
        assert stat.S_IMODE(seg.stat().st_mode) == 0o600

    # Scan every generated file under the disposable state root.
    scanner = LeakScanner(
        sentinels=[
            harness.master_value,
            harness.smoke_value,
            token_a,
            token_a.split(".")[1],
            token_b,
            token_b.split(".")[1],
            "fake-session-1",
        ]
    )
    scanned_files = scanner.scan_tree(harness.home_dir)
    assert len(scanned_files) >= 4


def test_t06_audit_rotation_by_size_and_utc_day_and_torn_tail_recovery(short_home: Path):
    clock = FakeClock(utc_start=datetime(2026, 11, 23, 23, 59, 50, tzinfo=UTC))
    audit_dir = short_home / "audit"
    state_dir = short_home / "state"

    # Small max_bytes to force size rotation cleanly.
    writer = AuditWriter(audit_dir, state_dir, root=short_home, max_bytes=350, clock=clock)
    for i in range(5):
        writer.write({"operation": "fetch", "result": "ok", "seq": i})

    segs_day1 = sorted(audit_dir.glob("audit-2026-11-23-*.jsonl"))
    assert len(segs_day1) >= 2
    first_seg_snapshot = segs_day1[0].read_bytes()

    # Roll past UTC midnight -> rotates to 2026-11-24 without modifying closed day-1 segments!
    clock.advance(20.0)
    writer.write({"operation": "fetch", "result": "ok", "seq": 99})
    segs_day2 = sorted(audit_dir.glob("audit-2026-11-24-*.jsonl"))
    assert len(segs_day2) == 1
    assert segs_day1[0].read_bytes() == first_seg_snapshot
    writer.close()

    # Append a torn (unterminated partial JSON) tail to the latest segment and restart writer.
    torn_seg = segs_day2[0]
    with open(torn_seg, "ab") as fh:
        fh.write(b'{"operation":"fetch","partial_crash":true')
    torn_before = torn_seg.read_bytes()

    writer2 = AuditWriter(audit_dir, state_dir, root=short_home, max_bytes=350, clock=clock)
    # Closed torn segment must NEVER be truncated or rewritten!
    assert torn_seg.read_bytes() == torn_before
    segs_day2_after = sorted(audit_dir.glob("audit-2026-11-24-*.jsonl"))
    assert len(segs_day2_after) == 2
    recovery_lines = [
        json.loads(line)
        for line in segs_day2_after[1].read_text(encoding="utf-8").splitlines()
    ]
    assert any(
        r["operation"] == "audit_recovery"
        and r["reason"] == "torn_tail_detected"
        and r["previous_segment"] == torn_seg.name
        for r in recovery_lines
    )
    writer2.close()


def test_t06_audit_disk_full_fails_closed_no_value_released_and_marks_gap_on_recovery(
    harness: TestHarness,
):
    uid = os.geteuid()
    key = harness.service.admin_create_key(
        agent_id="agent-disk", agent_name="Disk", scopes=["*"], peer_uid=uid
    )["token"]

    # Inject write failure (disk full) right on audit write!
    def fail_all(_rec: dict) -> None:
        raise OSError("ENOSPC")

    harness.audit.fault_hook = fail_all
    st, _, body = harness.http_request(
        "POST",
        "/v1/secrets/fetch",
        body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    # MUST withhold value and return 503 unavailable!
    assert st == 503
    assert body["error"]["code"] == "unavailable"
    assert "value" not in body
    assert harness.smoke_value not in json.dumps(body)

    # /health reports 503 audit_unavailable.
    st_h, _, body_h = harness.http_request("GET", "/health")
    assert st_h == 503
    assert body_h["state"] == "audit_unavailable"

    # Local status signal reflects audit_unavailable without any secret.
    sig = json.loads((harness.config.state_dir / "audit_status.json").read_text("utf-8"))
    assert sig["state"] == "audit_unavailable"

    # Restore storage -> next health probe recovers and writes an audit_outage_gap record!
    harness.audit.fault_hook = None
    st_h2, _, body_h2 = harness.http_request("GET", "/health")
    assert st_h2 == 200
    assert body_h2["state"] == "ready"

    recs = harness.read_all_audit_records()
    gap_recs = [r for r in recs if r.get("reason") == "audit_outage_gap"]
    assert len(gap_recs) == 1
    assert gap_recs[0]["outage_started_at"] is not None
    assert gap_recs[0]["recovered_at"] is not None


def test_t06_pre_release_cancellation_withholds_value_and_no_ok_audit(
    harness: TestHarness,
):
    uid = os.geteuid()
    key = harness.service.admin_create_key(
        agent_id="agent-cancel", agent_name="Cancel", scopes=["*"], peer_uid=uid
    )["token"]
    cancel_ev = threading.Event()

    def cancel_before_release(_req_id: str, _kid: str, _name: str) -> None:
        cancel_ev.set()

    harness.service.pre_release_hook = cancel_before_release
    resp = harness.service.handle_fetch(
        peer_ip="127.0.0.1",
        auth_header=f"Bearer {key}",
        content_type="application/json",
        raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        cancel_event=cancel_ev,
    )
    harness.service.pre_release_hook = None
    assert resp.status == 503
    assert "value" not in resp.body

    recs = harness.read_all_audit_records()
    rec = next(r for r in recs if r.get("request_id") == resp.body["request_id"])
    assert rec["result"] == "error"
    assert rec["reason"] == "cancelled_before_release"
