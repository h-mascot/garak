"""Bounded, sanitized audit/alert reports over synthetic private state."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import garak.report as report_module
import pytest

from garak.cli import main
from garak.clock import FakeClock
from garak.doctor import _supervisor_hint
from garak.errors import ConfigError
from garak.keystore import KeyStore
from garak.report import (
    ReportError,
    build_report,
    build_report_from_config,
    parse_report_datetime,
    render_human,
)
from garak.service import GarakService


UTC = timezone.utc
FORBIDDEN = (
    "fixture-report-token-never-report",
    "fixture-report-value-never-report",
    "fixture-report-scope-never-report",
)


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    os.chmod(path, 0o700)
    return path


def _private_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows),
        encoding="utf-8",
    )
    os.chmod(path, 0o600)


def _audit_row(
    ts: datetime,
    *,
    operation: str = "fetch",
    agent_id: str = "agent-alpha",
    result: str = "ok",
    reason: str = "ok",
    digest: str = "0123456789abcdef0123456789abcdef",
    **extra: Any,
) -> dict[str, Any]:
    """Build a deliberately overcomplete record to prove report redaction."""
    return {
        "ts": ts.isoformat().replace("+00:00", "Z"),
        "request_id": "req_report_synthetic",
        "operation": operation,
        "agent_id": agent_id,
        "agent_id_provenance": "validated_record",
        "agent_name": "Synthetic Report Agent",
        "key_id": "gk_0123456789abcdef",
        "item_name": "fixture/private-item-name",
        "item_name_digest": digest,
        "peer_ip": "127.0.0.1",
        "result": result,
        "reason": reason,
        "http_status": 200 if result == "ok" else 401,
        # These fields must never be copied into either report rendering.
        "token": FORBIDDEN[0],
        "value": FORBIDDEN[1],
        "scopes": [FORBIDDEN[2]],
        **extra,
    }


def _write_fixture_state(
    home: Path, *, now: datetime | None = None
) -> tuple[Path, Path, datetime]:
    now = now or datetime.now(UTC).replace(microsecond=0)
    _private_dir(home)
    audit_dir = _private_dir(home / "audit")
    alerts_dir = _private_dir(home / "alerts")
    rows = [
        _audit_row(now - timedelta(hours=1), agent_id="agent-alpha"),
        _audit_row(
            now - timedelta(hours=2),
            operation="check",
            agent_id="agent-alpha",
            result="denied",
            reason="scope_denied",
            digest="11111111111111111111111111111111",
        ),
        _audit_row(
            now - timedelta(hours=3),
            agent_id="agent-beta",
            result="revoked",
            reason="key_revoked",
            digest="22222222222222222222222222222222",
        ),
        _audit_row(
            now - timedelta(hours=4),
            agent_id="agent-alpha",
            result="error",
            reason="rate_limited",
            digest="33333333333333333333333333333333",
        ),
        {
            **_audit_row(now - timedelta(minutes=30), agent_id="agent-alpha"),
            "kind": "broker_start",
            "operation": "lifecycle",
            "reason": "broker_started",
        },
        {
            **_audit_row(now - timedelta(minutes=20), agent_id="agent-alpha"),
            "kind": "health_transition",
            "operation": "health",
            "reason": "ready",
        },
        {
            **_audit_row(now - timedelta(minutes=10), agent_id="agent-alpha"),
            "kind": "unknown_future_kind",
            "operation": "lifecycle",
        },
    ]
    # Two rotated segments must be read in lexical order.
    _private_jsonl(audit_dir / "audit-2026-12-03-0001.jsonl", rows[:4])
    _private_jsonl(audit_dir / "audit-2026-12-04-0001.jsonl", rows[4:])
    alerts = {
        "events": [
            {
                "event_id": "alrt_report_1",
                "ts": (now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
                "rule": "unknown_source",
                "severity": "critical",
                "delivery_status": "pending",
            },
            {
                "event_id": "alrt_report_2",
                "ts": (now - timedelta(minutes=6)).isoformat().replace("+00:00", "Z"),
                "rule": "rapid_distinct_reads",
                "severity": "warning",
                "delivery_status": "delivered",
            },
            {
                "event_id": "alrt_report_3",
                "ts": (now - timedelta(minutes=7)).isoformat().replace("+00:00", "Z"),
                "rule": "future_rule",
                "severity": "future_severity",
                "delivery_status": "pending",
            },
        ]
    }
    (alerts_dir / "state.json").write_text(json.dumps(alerts) + "\n", encoding="utf-8")
    os.chmod(alerts_dir / "state.json", 0o600)
    return audit_dir, alerts_dir, now


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def test_report_counts_by_agent_and_result_and_redacts_human_and_json(
    short_home: Path, capsys: pytest.CaptureFixture[str]
):
    audit_dir, alerts_dir, now = _write_fixture_state(short_home)
    report = build_report(
        audit_dir,
        alerts_dir=alerts_dir,
        root=short_home,
        from_utc=now - timedelta(days=1),
        to_utc=now + timedelta(seconds=1),
    )

    assert report["totals"]["requests"] == 4
    assert report["totals"]["fetches"] == 3
    assert report["totals"]["checks"] == 1
    assert report["totals"]["by_result"] == {
        "ok": 1,
        "denied": 1,
        "not_found": 0,
        "revoked": 1,
        "error": 1,
        "unknown": 0,
    }
    agents = {row["agent_id"]: row for row in report["agents"]}
    assert agents["agent-alpha"]["total"] == 3
    assert agents["agent-beta"]["counts"]["revoked"] == 1
    assert report["lifecycle"]["by_kind"]["broker_start"] == 1
    assert report["lifecycle"]["by_kind"]["health_transition"] == 1
    assert report["scan"]["unknown_kinds"] == 1

    human = render_human(report)
    assert "Results:" in human
    assert "Agents:" in human
    assert "Lifecycle:" in human
    assert "Alerts:" in human
    assert all(secret not in human for secret in FORBIDDEN)
    assert all(secret not in _dump(report) for secret in FORBIDDEN)

    config_path = short_home / "report-config.json"
    config_path.write_text(json.dumps({"home_dir": str(short_home)}) + "\n", encoding="utf-8")
    os.chmod(config_path, 0o600)
    assert main(
        [
            "report",
            "--config",
            str(config_path),
            "--from",
            (now - timedelta(days=1)).isoformat(),
            "--to",
            (now + timedelta(seconds=1)).isoformat(),
            "--json",
        ]
    ) == 0
    output = capsys.readouterr().out
    parsed = json.loads(output)
    assert parsed["totals"]["by_result"]["denied"] == 1
    assert parsed["totals"]["requests"] == 4
    assert all(secret not in output for secret in FORBIDDEN)


def test_report_date_agent_result_and_limit_filters_are_exact(short_home: Path):
    audit_dir, alerts_dir, now = _write_fixture_state(short_home)
    report = build_report(
        audit_dir,
        alerts_dir=alerts_dir,
        root=short_home,
        from_utc=now - timedelta(hours=2, minutes=30),
        to_utc=now - timedelta(minutes=90),
        agent="agent-alpha",
        result="scope_denied",
        limit=1,
    )
    assert report["filters"]["limit"] == 1
    assert report["totals"]["records"] == 1
    assert report["totals"]["by_result"]["denied"] == 1
    assert report["totals"]["by_result"]["ok"] == 0
    assert len(report["items"]) == 1
    assert len(report["lifecycle"]["events"]) == 0
    assert parse_report_datetime("2026-12-04").isoformat() == "2026-12-04T00:00:00+00:00"
    assert parse_report_datetime("2026-12-04", end_of_date=True).isoformat() == (
        "2026-12-05T00:00:00+00:00"
    )


def test_report_limit_caps_agent_rows_but_not_aggregate_counts(short_home: Path):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime.now(UTC).replace(microsecond=0)
    _private_jsonl(
        audit_dir / f"audit-{now:%Y-%m-%d}-0001.jsonl",
        [_audit_row(now, agent_id=f"agent-{name}") for name in ("a", "b", "c")],
    )

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
        limit=1,
    )
    assert report["totals"]["requests"] == 3
    assert len(report["agents"]) == 1
    assert report["agents"][0]["agent_id"] == "agent-a"


def test_report_total_audit_budget_spans_multiple_segments(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime.now(UTC).replace(microsecond=0)
    _private_jsonl(
        audit_dir / f"audit-{now:%Y-%m-%d}-0001.jsonl",
        [_audit_row(now, agent_id=f"first-{index}") for index in range(4)],
    )
    next_day = now + timedelta(days=1)
    _private_jsonl(
        audit_dir / f"audit-{next_day:%Y-%m-%d}-0001.jsonl",
        [_audit_row(now, agent_id=f"second-{index}") for index in range(4)],
    )
    monkeypatch.setattr(report_module, "MAX_AUDIT_SEGMENT_BYTES", 1024)
    monkeypatch.setattr(report_module, "MAX_AUDIT_SCAN_BYTES", 1300)

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )
    assert report["scan"]["files_scanned"] == 2
    assert report["scan"]["bytes_scanned"] == 1300
    assert report["scan"]["truncated"] is True
    assert report["truncated"] is True


def test_report_omits_oversized_alert_snapshot_and_marks_truncated(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    alerts_dir = _private_dir(short_home / "alerts")
    now = datetime.now(UTC).replace(microsecond=0)
    _private_jsonl(
        audit_dir / f"audit-{now:%Y-%m-%d}-0001.jsonl",
        [_audit_row(now)],
    )
    snapshot = {
        "events": [
            {
                "event_id": f"alert-{index}",
                "ts": now.isoformat().replace("+00:00", "Z"),
                "rule": "unknown_source",
                "severity": "warning",
                "delivery_status": "pending",
            }
            for index in range(8)
        ]
    }
    (alerts_dir / "state.json").write_text(json.dumps(snapshot) + "\n", encoding="utf-8")
    os.chmod(alerts_dir / "state.json", 0o600)
    monkeypatch.setattr(report_module, "MAX_ALERT_SNAPSHOT_BYTES", 64)

    report = build_report(
        audit_dir,
        alerts_dir=alerts_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )
    assert report["alerts"]["total"] == 0
    assert report["scan"]["alert_snapshot_truncated"] is True
    assert report["truncated"] is True
    assert "report input was truncated" in render_human(report)


def test_report_rejects_oversized_config_before_parsing(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    _private_dir(short_home)
    config_path = short_home / "report-config.json"
    config_path.write_text(json.dumps({"home_dir": str(short_home)}) + "\n", encoding="utf-8")
    os.chmod(config_path, 0o600)
    monkeypatch.setattr(report_module, "MAX_REPORT_CONFIG_BYTES", 8)

    # Supersedes the legacy report-only diagnostic: config failures use the
    # shared typed CLI contract.
    with pytest.raises(ConfigError) as exc_info:
        build_report_from_config(config_path)
    assert (exc_info.value.field, exc_info.value.reason_code) == (
        "configuration",
        "too_large",
    )


def test_report_config_validation_preserves_typed_config_error(short_home: Path):
    _private_dir(short_home)
    config_path = short_home / "report-config.json"
    config_path.write_text(
        json.dumps(
            {"vault_url": "https://127.0.0.1:18444/?token=synthetic-config-value"}
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(config_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        build_report_from_config(config_path)

    assert (exc_info.value.field, exc_info.value.reason_code) == (
        "vault_url",
        "origin_required",
    )
    assert "synthetic-config-value" not in str(exc_info.value)


def test_report_cli_uses_shared_typed_config_error_renderer(
    short_home: Path, capsys: pytest.CaptureFixture[str]
):
    _private_dir(short_home)
    config_path = short_home / "report-config.json"
    config_path.write_text(
        json.dumps(
            {"vault_url": "https://127.0.0.1:18444/?token=synthetic-cli-value"}
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(config_path, 0o600)

    assert main(["report", "--config", str(config_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "garak: config error: vault_url: origin_required\n"
        "hint: Check the configuration and try again.\n"
    )
    assert "synthetic-cli-value" not in captured.err


def test_report_missing_explicit_config_is_typed_config_error(short_home: Path):
    _private_dir(short_home)

    with pytest.raises(ConfigError) as exc_info:
        build_report_from_config(short_home / "missing-report-config.json")

    assert (exc_info.value.field, exc_info.value.reason_code) == (
        "configuration",
        "not_found",
    )


def test_report_invalid_json_config_is_typed_config_error(short_home: Path):
    _private_dir(short_home)
    config_path = short_home / "report-config.json"
    config_path.write_text("{invalid-json}\n", encoding="utf-8")
    os.chmod(config_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        build_report_from_config(config_path)

    assert (exc_info.value.field, exc_info.value.reason_code) == (
        "configuration",
        "invalid_json",
    )


def test_report_duplicate_config_key_is_typed_config_error(short_home: Path):
    _private_dir(short_home)
    config_path = short_home / "report-config.json"
    config_path.write_text(
        '{"home_dir":"/tmp/one","home_dir":"/tmp/two"}\n', encoding="utf-8"
    )
    os.chmod(config_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        build_report_from_config(config_path)

    assert (exc_info.value.field, exc_info.value.reason_code) == (
        "configuration",
        "duplicate_key",
    )


def test_report_non_object_config_is_typed_config_error(short_home: Path):
    _private_dir(short_home)
    config_path = short_home / "report-config.json"
    config_path.write_text("[]\n", encoding="utf-8")
    os.chmod(config_path, 0o600)

    with pytest.raises(ConfigError) as exc_info:
        build_report_from_config(config_path)

    assert (exc_info.value.field, exc_info.value.reason_code) == (
        "configuration",
        "invalid_object",
    )


def test_report_accepts_readable_regular_config(short_home: Path):
    _private_dir(short_home)
    config_path = short_home / "report-config.json"
    config_path.write_text(json.dumps({"home_dir": str(short_home)}) + "\n", encoding="utf-8")
    os.chmod(config_path, 0o644)

    report = build_report_from_config(config_path)

    assert report["totals"]["records"] == 0


def test_report_default_window_and_empty_or_missing_audit_dirs(short_home: Path):
    now = datetime.now(UTC).replace(microsecond=0)
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    alerts_dir = _private_dir(short_home / "alerts")
    _private_jsonl(
        audit_dir / "audit-2026-12-04-0001.jsonl",
        [
            _audit_row(now - timedelta(hours=23)),
            _audit_row(now - timedelta(hours=25), agent_id="agent-old"),
        ],
    )
    report = build_report(audit_dir, alerts_dir=alerts_dir, root=short_home)
    assert report["totals"]["records"] == 1
    assert report["agents"][0]["agent_id"] == "agent-alpha"

    empty = _private_dir(short_home / "empty-audit")
    assert build_report(empty, root=short_home)["totals"]["records"] == 0
    missing = short_home / "missing-audit"
    missing_report = build_report(missing, root=short_home)
    assert missing_report["totals"]["records"] == 0
    assert missing_report["scan"]["files_scanned"] == 0


def test_report_skips_malformed_torn_and_invalid_utf8_records(short_home: Path):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime.now(UTC).replace(microsecond=0)
    valid = json.dumps(_audit_row(now), separators=(",", ":")).encode("utf-8") + b"\n"
    malformed = b'{"ts":"not-json"\n'
    oversized_integer = b'{"n":' + (b"9" * 5000) + b'}\n'
    torn = json.dumps(_audit_row(now, agent_id="agent-torn"), separators=(",", ":")).encode()
    invalid_utf8 = b"\xff\xfe\n"
    valid_after_parse_error = (
        json.dumps(_audit_row(now, agent_id="agent-after-parse-error"), separators=(",", ":")).encode()
        + b"\n"
    )
    path = audit_dir / "audit-2026-12-04-0001.jsonl"
    # Keep the torn tail last; otherwise the following invalid bytes become
    # part of the same physical line and are counted as one malformed record.
    path.write_bytes(valid + malformed + oversized_integer + invalid_utf8 + valid_after_parse_error + torn)
    os.chmod(path, 0o600)

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )
    assert report["totals"]["records"] == 2
    assert report["scan"]["records_seen"] == 6
    assert report["scan"]["malformed_records"] == 4
    assert report["scan"]["torn_tails"] == 1


def test_report_sanitizes_bearer_shaped_agent_id_without_reflection(short_home: Path):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime.now(UTC).replace(microsecond=0)
    bearer_shaped_id = "gk_0123456789abcdef." + ("x" * 24)
    rows = [
        {
            "ts": now.isoformat().replace("+00:00", "Z"),
            "operation": "fetch",
            "agent_id": "agent-valid",
            # Synthetic row from the trusted audit writer; legacy rows below
            # intentionally omit provenance and must remain opaque.
            "agent_id_provenance": "validated_record",
            "key_id": "gk_0123456789abcdef",
            "result": "ok",
        },
        {
            "ts": now.isoformat().replace("+00:00", "Z"),
            "operation": "fetch",
            "agent_id": "Display Name",
            "result": "denied",
        },
        {
            "ts": now.isoformat().replace("+00:00", "Z"),
            "operation": "fetch",
            "agent_id": bearer_shaped_id,
            "result": "denied",
        },
        {
            "ts": now.isoformat().replace("+00:00", "Z"),
            "kind": "health_transition",
            "operation": "health",
            "agent_id": "Display Name",
            "key_id": "legacy-key",
            "replacement_key_id": "display-key",
            "reason": "ready",
        },
    ]
    _private_jsonl(audit_dir / "audit-2026-12-04-0001.jsonl", rows)
    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )
    # Supersedes free-form labels: legacy values use per-report opaque groups.
    agent_groups = {row["agent_id"] for row in report["agents"]}
    assert "agent-valid" in agent_groups
    opaque_groups = agent_groups - {"agent-valid"}
    assert len(opaque_groups) == 2
    assert all(group.startswith("opaque:") for group in opaque_groups)
    assert sum(row["counts"]["denied"] for row in report["agents"]) == 2
    assert all("agent_id" not in event for event in report["lifecycle"]["events"])
    assert all("key_id" not in event for event in report["lifecycle"]["events"])
    output = _dump(report) + render_human(report)
    assert "Display Name" not in output
    assert bearer_shaped_id not in output
    with pytest.raises(ValueError, match="invalid report agent"):
        build_report(
            audit_dir,
            root=short_home,
            from_utc=now - timedelta(minutes=1),
            to_utc=now + timedelta(minutes=1),
            agent="Display Name",
        )


def test_report_opaque_groups_unproven_syntax_valid_agent_ids(short_home: Path):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime.now(UTC).replace(microsecond=0)
    rows = [
        _audit_row(now, agent_id="legacy-history", agent_id_provenance=None),
        _audit_row(now, agent_id="legacy-history", agent_id_provenance=None),
        _audit_row(now, agent_id="legacy-other", agent_id_provenance=None),
    ]
    _private_jsonl(audit_dir / "audit-2026-12-04-0001.jsonl", rows)

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )

    groups = [row["agent_id"] for row in report["agents"]]
    assert len(groups) == 2
    assert all(group.startswith("opaque:") for group in groups)
    assert groups[0] != groups[1]
    assert "legacy-history" not in _dump(report)
    assert "legacy-other" not in _dump(report)


def test_base_audit_redacts_legacy_bearer_fields_before_persistence():
    marker = "gk_0123456789abcdef." + ("x" * 24)
    service = object.__new__(GarakService)
    service.clock = FakeClock()

    row = service._base_audit(
        request_id="req_synthetic",
        operation="fetch",
        result="denied",
        reason="invalid_credentials",
        http_status=401,
        agent_id=marker,
        agent_name=marker,
        key_id="gk_0123456789abcdef",
    )

    assert row["agent_id"] is None
    assert row["agent_name"] == "redacted"
    assert "agent_id_provenance" not in row
    assert marker not in json.dumps(row)


def test_doctor_config_hint_rejects_in_home_symlink_to_outside(
    short_home: Path,
):
    _private_dir(short_home)
    marker = "synthetic-outside-config-marker"
    outside_config = short_home.parent / f"{marker}.json"
    outside_config.write_text(marker, encoding="utf-8")
    config_alias = short_home / "config.json"
    config_alias.symlink_to(outside_config)

    hint = _supervisor_hint(config_alias, short_home)

    assert "--config <path> --home <home> --launch-agent" in hint
    assert marker not in hint


def test_key_public_projection_redacts_legacy_credential_id_without_aliasing(
    short_home: Path,
):
    store = KeyStore(
        short_home / "state" / "keys.db",
        short_home / "state" / "verifier.key",
        root=short_home,
    )
    record, _token = store.create_key(
        agent_id="agent-private",
        agent_name="Synthetic Agent",
        scopes=["*"],
        created_at_iso="2026-12-04T12:00:00Z",
    )
    legacy_id = "gk_0123456789abcdef." + ("x" * 24)
    assert store._conn is not None
    store._conn.execute(
        "UPDATE keys SET agent_id = ? WHERE key_id = ?", (legacy_id, record.key_id)
    )
    stored = store.get_key(record.key_id)
    assert stored is not None
    assert stored.agent_id == legacy_id
    assert stored.to_public_dict()["agent_id"] == "unknown"
    assert legacy_id not in json.dumps(stored.to_public_dict())
    store.close()


def test_key_ingress_rejects_bearer_shaped_agent_id(short_home: Path):
    store = KeyStore(
        short_home / "state" / "keys.db",
        short_home / "state" / "verifier.key",
        root=short_home,
    )
    marker = "gk_0123456789abcdef." + ("x" * 24)
    with pytest.raises(ValueError, match="agent_id_invalid"):
        store.create_key(
            agent_id=marker,
            agent_name="Synthetic Agent",
            scopes=["*"],
            created_at_iso="2026-12-04T12:00:00Z",
        )
    store.close()


def test_report_skips_unhashable_lifecycle_kind_without_aborting(short_home: Path):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    row = _audit_row(now, agent_id="agent-safe")
    row["kind"] = ["future-kind"]
    _private_jsonl(audit_dir / "audit-2026-12-04-0001.jsonl", [row])

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )

    assert report["totals"]["records"] == 0
    assert report["scan"]["unknown_kinds"] == 1


def test_report_discloses_bounded_segment_enumeration(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    _private_jsonl(
        audit_dir / "audit-2026-12-04-0001.jsonl", [_audit_row(now)]
    )
    _private_jsonl(
        audit_dir / "audit-2026-12-04-0002.jsonl", [_audit_row(now, agent_id="agent-two")]
    )
    monkeypatch.setattr(report_module, "MAX_AUDIT_SEGMENTS", 1)

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )

    assert report["scan"]["segments_truncated"] is True
    assert report["scan"]["coverage"]["complete"] is False
    assert "complete=False" in render_human(report)


def test_report_prioritizes_recent_segments_and_tail_rows_with_bounded_scan(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)

    def row(ts: datetime, agent_id: str) -> dict[str, Any]:
        return {
            "ts": ts.isoformat().replace("+00:00", "Z"),
            "operation": "fetch",
            "agent_id": agent_id,
            "agent_id_provenance": "validated_record",
            "key_id": "gk_0123456789abcdef",
            "result": "ok",
        }

    old_rows = [
        row(now - timedelta(days=10, minutes=index), "agent-old")
        for index in range(24)
    ]
    _private_jsonl(audit_dir / "audit-2026-11-24-0001.jsonl", old_rows)
    _private_jsonl(
        audit_dir / "audit-2026-12-04-0001.jsonl",
        [row(now - timedelta(days=1), "agent-stale") for _ in range(3)]
        + [row(now, "agent-recent")],
    )
    monkeypatch.setattr(report_module, "MAX_AUDIT_SEGMENT_BYTES", 200)
    monkeypatch.setattr(report_module, "MAX_AUDIT_SCAN_BYTES", 400)

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )

    assert report["totals"]["requests"] == 1
    assert report["agents"][0]["agent_id"] == "agent-recent"
    assert report["scan"]["files_scanned"] == 2
    assert report["scan"]["bytes_scanned"] == 400
    assert report["scan"]["truncated"] is True
    assert report["scan"]["coverage"]["complete"] is False
    assert "Coverage:" in render_human(report)


def test_report_visits_newest_rotation_sequence_first(short_home: Path, monkeypatch):
    _private_dir(short_home)
    audit_dir = _private_dir(short_home / "audit")
    now = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)

    def row(agent_id: str) -> dict[str, Any]:
        return {
            "ts": now.isoformat().replace("+00:00", "Z"),
            "operation": "fetch",
            "agent_id": agent_id,
            "agent_id_provenance": "validated_record",
            "key_id": "gk_0123456789abcdef",
            "result": "ok",
        }

    _private_jsonl(
        audit_dir / "audit-2026-12-04-0001.jsonl",
        [row("agent-stale") for _ in range(20)],
    )
    _private_jsonl(audit_dir / "audit-2026-12-04-0002.jsonl", [row("agent-recent")])
    monkeypatch.setattr(report_module, "MAX_AUDIT_SEGMENT_BYTES", 200)
    monkeypatch.setattr(report_module, "MAX_AUDIT_SCAN_BYTES", 200)

    report = build_report(
        audit_dir,
        root=short_home,
        from_utc=now - timedelta(minutes=1),
        to_utc=now + timedelta(minutes=1),
    )

    assert report["totals"]["requests"] == 1
    assert report["agents"][0]["agent_id"] == "agent-recent"
    assert report["scan"]["files_scanned"] == 2


def test_report_alert_pending_counts_and_fixed_labels_from_snapshot(short_home: Path):
    audit_dir, alerts_dir, now = _write_fixture_state(short_home)
    report = build_report(
        audit_dir,
        alerts_dir=alerts_dir,
        root=short_home,
        from_utc=now - timedelta(hours=1),
        to_utc=now + timedelta(seconds=1),
    )
    alerts = report["alerts"]
    assert alerts["total"] == 3
    assert alerts["pending"] == 2
    assert alerts["by_rule"]["unknown_source"] == 1
    assert alerts["by_rule"]["rapid_distinct_reads"] == 1
    assert alerts["by_rule"]["unknown"] == 1
    assert alerts["by_severity"]["critical"] == 1
    assert alerts["by_severity"]["warning"] == 1
    assert alerts["by_severity"]["unknown"] == 1
    assert alerts["pending_by_rule"]["unknown_source"] == 1
    assert alerts["pending_by_rule"]["unknown"] == 1
    assert alerts["pending_by_severity"]["critical"] == 1
    assert alerts["pending_by_severity"]["unknown"] == 1


def test_report_unreadable_audit_has_fixed_error_text_and_nonzero_exit(
    short_home: Path, capsys: pytest.CaptureFixture[str]
):
    audit_dir = _private_dir(short_home / "audit")
    path = audit_dir / "audit-2026-12-04-0001.jsonl"
    _private_jsonl(path, [])
    os.chmod(path, 0o644)
    config_path = short_home / "report-config.json"
    config_path.write_text(json.dumps({"home_dir": str(short_home)}) + "\n", encoding="utf-8")
    os.chmod(config_path, 0o600)

    rc = main(["report", "--config", str(config_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert captured.err.strip() == "error: report_audit_unreadable"
    assert all(secret not in captured.err for secret in FORBIDDEN)


def test_report_counts_fetch_outcome_alerts_under_their_own_rules(short_home: Path):
    audit_dir, alerts_dir, now = _write_fixture_state(short_home)
    state_path = alerts_dir / "state.json"
    payload = json.loads(state_path.read_text(encoding="utf-8"))
    for index, (rule, severity) in enumerate(
        (("fetch_failing", "critical"), ("fetch_recovered", "warning")), start=10
    ):
        payload["events"].append(
            {
                "event_id": f"alrt_report_{index}",
                "ts": (now - timedelta(minutes=8)).isoformat().replace("+00:00", "Z"),
                "rule": rule,
                "severity": severity,
                "delivery_status": "pending",
                "failed_requests": 99,
                "outage_seconds": 1005,
            }
        )
    state_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    os.chmod(state_path, 0o600)

    report = build_report(
        audit_dir,
        alerts_dir=alerts_dir,
        root=short_home,
        from_utc=now - timedelta(days=1),
        to_utc=now + timedelta(seconds=1),
    )

    by_rule = report["alerts"]["by_rule"]
    assert by_rule["fetch_failing"] == 1
    assert by_rule["fetch_recovered"] == 1
    # The fixture's future rule stays the only unknown one: the outcome rules
    # are known, so they are no longer folded into "unknown".
    assert by_rule["unknown"] == 1
    assert report["alerts"]["by_severity"]["critical"] == 2
    assert report["alerts"]["pending_by_rule"]["fetch_failing"] == 1
    assert "fetch_failing" in render_human(report)
