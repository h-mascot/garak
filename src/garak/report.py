"""Read-only operational reports over Garak's private audit and alert state."""

from __future__ import annotations

import json
import hashlib
import os
import re
import secrets
import stat
from collections import defaultdict
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO

from garak.config import CONFIG_MAX_BYTES, GarakConfig, default_home_dir, parse_config_bytes
from garak.errors import ConfigError, SecurityPathError
from garak.labels import sanitize_label, valid_agent_id
from garak.security import validate_private_dir

AUDIT_SEGMENT_RE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})-(\d{4})\.jsonl$")
KEY_ID_RE = re.compile(r"^gk_[0-9a-f]{16}$")
ITEM_DIGEST_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_REPORT_CONFIG_BYTES = CONFIG_MAX_BYTES
MAX_AUDIT_SEGMENT_BYTES = 1_048_576
MAX_AUDIT_SCAN_BYTES = 8_388_608
MAX_ALERT_SNAPSHOT_BYTES = 1_048_576
MAX_AUDIT_SEGMENTS = 512
MAX_AUDIT_DIRECTORY_ENTRIES = 4096

RESULT_LABELS = ("ok", "denied", "not_found", "revoked", "error", "unknown")
STABLE_RESULTS = frozenset(RESULT_LABELS[:-1])
STABLE_REASONS = frozenset(
    {
        "already_revoked",
        "ambiguous",
        "ambiguous_item",
        "item_name_mismatch",
        "role_denied",
        "target_name_exists",
        "username_not_found",
        "audit_outage_gap",
        "audit_unavailable",
        "bad_request",
        "broker_started",
        "busy",
        "cancelled_before_lookup",
        "cancelled",
        "cancelled_before_release",
        "cancelled_in_queue",
        "health_not_ready",
        "health_recovered",
        "invalid_credentials",
        "item_not_found",
        "key_issued",
        "key_created",
        "key_revoked",
        "key_revoked_pre_release",
        "locked",
        "low_disk",
        "malformed_credentials",
        "master_unavailable",
        "method_not_allowed",
        "missing_credentials",
        "not_found",
        "orderly_shutdown",
        "queue_full",
        "queue_timeout",
        "rate_limited",
        "read_timeout",
        "recovered_pending_admin_event",
        "scope_denied",
        "shutting_down",
        "source_denied",
        "state_unavailable",
        "torn_tail_detected",
        "unauthenticated",
        "unknown_route",
        "unsupported_value",
        "vault_unavailable",
        "wrong_server",
    }
)

LIFECYCLE_KINDS = (
    "broker_start",
    "broker_stop",
    "health_transition",
    "key_issued",
    "key_revoked",
    "key_rotated",
)
ALERT_RULES = (
    "rapid_distinct_reads",
    "secret_create",
    "secret_rename",
    "unknown_source",
    "repeated_denials",
    "health_not_ready",
    "health_recovered",
    "fetch_failing",
    "fetch_recovered",
    "unknown",
)
ALERT_SEVERITIES = ("info", "warning", "critical", "unknown")
SAFE_LIFECYCLE_VALUES = frozenset(
    set(STABLE_REASONS)
    | set(RESULT_LABELS)
    | {
        "ready",
        "ready_stale_sync",
        "starting",
        "stopped",
        "unhealthy",
    }
)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_datetime(value: str, *, label: str) -> datetime:
    """Parse an ISO date or datetime, interpreting a missing offset as UTC."""
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"invalid {label}") from exc
    try:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"invalid {label}") from exc


def parse_report_datetime(value: str, *, end_of_date: bool = False) -> datetime:
    """Argparse-friendly ISO date/datetime parser for report bounds."""
    try:
        if len(value) == 10 and value[4] == "-" and value[7] == "-":
            parsed_date = date.fromisoformat(value)
            parsed = datetime.combine(parsed_date, datetime.min.time(), tzinfo=UTC)
            return parsed + timedelta(days=1) if end_of_date else parsed
        return _parse_datetime(value, label="date")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(str(exc)) from exc


def default_report_range(now: datetime | None = None) -> tuple[datetime, datetime]:
    end = (now or datetime.now(UTC)).astimezone(UTC)
    return end - timedelta(hours=24), end


class ReportError(Exception):
    """A fixed, non-sensitive report failure diagnostic."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _sanitize_agent(value: Any) -> str:
    return sanitize_label(value).replace(" ", "_")


def _safe_agent_id(value: Any) -> str | None:
    """Return only the stable agent identifier, never a legacy display label."""
    return value if valid_agent_id(value) else None


def _trusted_agent_id(
    value: Any, *, key_id: Any, provenance: Any
) -> str | None:
    """Return an agent ID only when the audit row carries writer provenance."""
    if _safe_agent_id(value) is None:
        return None
    if provenance != "validated_record" or _safe_key_id(key_id) is None:
        return None
    return value


def _opaque_agent_group(value: Any, *, salt: bytes) -> str:
    """Group one unproven historical value only within this report."""
    if not isinstance(value, str):
        return "unknown"
    digest = hashlib.blake2b(
        value.encode("utf-8", "replace"), key=salt, digest_size=8
    ).hexdigest()
    return f"opaque:{digest}"


def _report_agent_group(record: dict[str, Any], *, salt: bytes) -> str:
    """Project one audit row's agent identity without trusting legacy syntax."""
    trusted = _trusted_agent_id(
        record.get("agent_id"),
        key_id=record.get("key_id"),
        provenance=record.get("agent_id_provenance"),
    )
    if trusted is not None:
        return trusted
    raw = record.get("agent_id")
    if valid_agent_id(raw):
        return _opaque_agent_group(raw, salt=salt)
    if isinstance(raw, str) and raw:
        # Historical strings, including credential-shaped values, remain
        # linkable only inside this report and never echo the source text.
        return _opaque_agent_group(raw, salt=salt)
    return "unknown"


def _safe_key_id(value: Any) -> str | None:
    if isinstance(value, str) and KEY_ID_RE.fullmatch(value):
        return value
    return None


def _safe_digest(value: Any) -> str | None:
    if isinstance(value, str) and ITEM_DIGEST_RE.fullmatch(value):
        return value
    return None


def _safe_lifecycle_value(value: Any) -> str | None:
    if isinstance(value, str) and value in SAFE_LIFECYCLE_VALUES:
        return value
    return None


def _record_result(value: Any) -> str:
    return value if isinstance(value, str) and value in STABLE_RESULTS else "unknown"


def _matches_filter(record: dict[str, Any], *, agent: str | None, result: str | None) -> bool:
    if agent is not None and record.get("agent_id") != agent:
        return False
    if result is not None:
        values = (record.get("result"), record.get("reason"))
        if result not in values and not any(
            isinstance(value, str) and value.startswith(result + ":") for value in values
        ):
            return False
    return True


def _raise_path_error(code: str) -> None:
    raise ReportError(code)


def _private_dir_exists(path: Path, *, root: Path | None, error_code: str) -> bool:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        _raise_path_error(error_code)
    try:
        validate_private_dir(path, root=root)
    except SecurityPathError:
        _raise_path_error(error_code)
    return True


def _open_regular_read(
    path: Path,
    *,
    root: Path | None,
    error_code: str,
    private: bool,
) -> BinaryIO:
    del root
    try:
        os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError:
        _raise_path_error(error_code)
    # The directory has already been validated. O_NOFOLLOW protects the final
    # component against a replacement race; fstat below checks the opened
    # object rather than trusting the directory entry.
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        raise
    except OSError:
        _raise_path_error(error_code)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (
            private and (st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077)
        ):
            raise ReportError(error_code)
        return os.fdopen(fd, "rb")
    except ReportError:
        os.close(fd)
        raise
    except (OSError, ValueError):
        os.close(fd)
        _raise_path_error(error_code)


def _open_private_read(path: Path, *, root: Path | None, error_code: str) -> BinaryIO:
    return _open_regular_read(path, root=root, error_code=error_code, private=True)


def _read_bounded_config(path: Path) -> GarakConfig:
    try:
        stream = _open_regular_read(
            path,
            root=None,
            error_code="report_config_unreadable",
            private=False,
        )
    except ReportError as exc:
        raise ConfigError("configuration", "unreadable") from exc
    except FileNotFoundError:
        raise
    try:
        try:
            raw = stream.read(MAX_REPORT_CONFIG_BYTES + 1)
        except OSError as exc:
            raise ConfigError("configuration", "unreadable") from exc
    finally:
        stream.close()
    if len(raw) > MAX_REPORT_CONFIG_BYTES:
        raise ConfigError("configuration", "too_large")
    try:
        payload = parse_config_bytes(raw, strict=True)
    except ConfigError:
        # Keep the typed field/reason contract for the shared CLI renderer.
        raise
    return GarakConfig.from_dict(payload, strict=True)


def _list_segments(
    audit_dir: Path, *, root: Path | None
) -> tuple[list[Path], bool]:
    """List a bounded set of audit segments and disclose enumeration loss.

    Audit rotation is append-only, but the directory can contain arbitrarily
    many historical entries. Stop before an unbounded directory walk turns a
    read-only report into an availability problem. The caller exposes the
    resulting coverage flag so a bounded report is never mistaken for a full
    history report.
    """
    del root
    try:
        iterator = os.scandir(audit_dir)
    except OSError:
        _raise_path_error("report_audit_unreadable")
    paths: list[Path] = []
    truncated = False
    entries_seen = 0
    try:
        for entry in iterator:
            entries_seen += 1
            if entries_seen > MAX_AUDIT_DIRECTORY_ENTRIES:
                truncated = True
                break
            if AUDIT_SEGMENT_RE.fullmatch(entry.name) is None:
                continue
            if len(paths) >= MAX_AUDIT_SEGMENTS:
                truncated = True
                break
            path = audit_dir / entry.name
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                # Rotation can replace a segment after directory enumeration.
                continue
            except OSError:
                _raise_path_error("report_audit_unreadable")
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
                _raise_path_error("report_audit_unreadable")
            paths.append(path)
    except ReportError:
        raise
    except OSError:
        _raise_path_error("report_audit_unreadable")
    finally:
        iterator.close()
    paths.sort(key=lambda item: item.name)
    return paths, truncated


def _segment_is_in_window(path: Path, *, from_utc: datetime, to_utc: datetime) -> bool:
    match = AUDIT_SEGMENT_RE.fullmatch(path.name)
    if match is None or to_utc <= from_utc:
        return False
    try:
        segment_date = date.fromisoformat(match.group(1))
    except ValueError:
        return False
    last_inclusive_date = (to_utc - timedelta(microseconds=1)).date()
    return from_utc.date() <= segment_date <= last_inclusive_date


def _prioritize_segments(
    segments: list[Path], *, from_utc: datetime, to_utc: datetime
) -> list[Path]:
    """Prefer dated segments intersecting the requested UTC window.

    The report is bounded, so consuming the byte budget on old segments before
    opening the current segment can hide the records the operator requested.
    Within each group, newest segments are visited first.
    """

    def sort_key(path: Path) -> tuple[int, int, int, str]:
        match = AUDIT_SEGMENT_RE.fullmatch(path.name)
        try:
            segment_date = date.fromisoformat(match.group(1)) if match else date.min
        except ValueError:
            segment_date = date.min
        try:
            sequence = int(match.group(2)) if match else -1
        except (TypeError, ValueError):
            sequence = -1
        in_window = _segment_is_in_window(path, from_utc=from_utc, to_utc=to_utc)
        return (
            0 if in_window else 1,
            -segment_date.toordinal(),
            -sequence,
            path.name,
        )

    return sorted(segments, key=sort_key)


def _read_audit_records(
    audit_dir: Path,
    *,
    root: Path | None,
    from_utc: datetime,
    to_utc: datetime,
) -> tuple[Iterator[dict[str, Any]], dict[str, Any]]:
    listed_segments, segments_truncated = _list_segments(audit_dir, root=root)
    segments = _prioritize_segments(
        listed_segments, from_utc=from_utc, to_utc=to_utc
    )
    scan = {
        "files_scanned": 0,
        "records_seen": 0,
        "malformed_records": 0,
        "torn_tails": 0,
        "unknown_kinds": 0,
        "bytes_scanned": 0,
        "truncated": segments_truncated,
        "segments_truncated": segments_truncated,
        "coverage_from": None,
        "coverage_to": None,
    }

    def note_coverage(record: dict[str, Any]) -> None:
        """Track the actual timestamp range read, including out-of-window rows."""
        value = record.get("ts")
        if not isinstance(value, str):
            return
        try:
            timestamp = _parse_datetime(value, label="audit timestamp")
        except ValueError:
            return
        current_from = scan.get("coverage_from")
        current_to = scan.get("coverage_to")
        if current_from is None or timestamp < current_from:
            scan["coverage_from"] = timestamp
        if current_to is None or timestamp > current_to:
            scan["coverage_to"] = timestamp

    def decode_line(raw_line: bytes, *, torn: bool) -> dict[str, Any] | None:
        if not raw_line.strip():
            return None
        scan["records_seen"] += 1
        try:
            record = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            scan["malformed_records"] += 1
            if torn:
                scan["torn_tails"] += 1
            return None
        if torn:
            # A complete JSON value without the writer's newline is still an incomplete tail.
            scan["malformed_records"] += 1
            scan["torn_tails"] += 1
            return None
        if not isinstance(record, dict):
            scan["malformed_records"] += 1
            return None
        note_coverage(record)
        return record

    def iterator() -> Iterator[dict[str, Any]]:
        for index, path in enumerate(segments):
            remaining_total = MAX_AUDIT_SCAN_BYTES - scan["bytes_scanned"]
            if remaining_total <= 0:
                scan["truncated"] = True
                return
            segment_limit = min(MAX_AUDIT_SEGMENT_BYTES, remaining_total)
            try:
                stream = _open_private_read(path, root=root, error_code="report_audit_unreadable")
            except FileNotFoundError:
                continue
            scan["files_scanned"] += 1
            try:
                try:
                    segment_size = os.fstat(stream.fileno()).st_size
                except OSError:
                    segment_size = None
                segment_bytes = 0
                seek_offset = 0
                previous_byte = b""
                if segment_size is not None and segment_size > segment_limit:
                    seek_offset = segment_size - segment_limit
                    stream.seek(seek_offset - 1)
                    previous_byte = stream.read(1)
                    stream.seek(seek_offset)
                first_tail_fragment = seek_offset > 0 and previous_byte != b"\n"
                while segment_bytes < segment_limit:
                    remaining = segment_limit - segment_bytes
                    raw_line = stream.readline(remaining)
                    if not raw_line:
                        break
                    segment_bytes += len(raw_line)
                    scan["bytes_scanned"] += len(raw_line)
                    has_newline = raw_line.endswith(b"\n")
                    if first_tail_fragment:
                        first_tail_fragment = False
                        if not has_newline:
                            scan["truncated"] = True
                            break
                        # The first line starts before the bounded tail and is
                        # intentionally discarded rather than reported as malformed.
                        continue
                    if (
                        not has_newline
                        and segment_bytes >= segment_limit
                        and segment_size is not None
                        and segment_size > segment_bytes
                    ):
                        scan["truncated"] = True
                        break
                    record = decode_line(raw_line, torn=not has_newline)
                    if record is not None:
                        yield record
                if segment_size is not None and segment_size > segment_bytes:
                    scan["truncated"] = True
                if index + 1 < len(segments) and scan["bytes_scanned"] >= MAX_AUDIT_SCAN_BYTES:
                    scan["truncated"] = True
                    return
            except OSError:
                _raise_path_error("report_audit_unreadable")
            finally:
                stream.close()

    return iterator(), scan


def _read_alert_events(
    alerts_dir: Path, *, root: Path | None
) -> tuple[list[dict[str, Any]], int, int, bool]:
    if not _private_dir_exists(alerts_dir, root=root, error_code="report_alerts_unreadable"):
        return [], 0, 0, False
    state_path = alerts_dir / "state.json"
    try:
        stream = _open_private_read(state_path, root=root, error_code="report_alerts_unreadable")
    except FileNotFoundError:
        return [], 0, 0, False
    try:
        try:
            raw = stream.read(MAX_ALERT_SNAPSHOT_BYTES + 1)
        except (UnicodeDecodeError, ValueError, RecursionError, OSError):
            return [], 1, 0, False
    finally:
        stream.close()
    if len(raw) > MAX_ALERT_SNAPSHOT_BYTES:
        return [], 0, len(raw), True
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return [], 1, len(raw), False
    if not isinstance(payload, dict) or not isinstance(payload.get("events"), list):
        return [], 1, len(raw), False
    events = [event for event in payload["events"] if isinstance(event, dict)]
    return events, len(payload["events"]) - len(events), len(raw), False


def _empty_counts() -> dict[str, int]:
    return {label: 0 for label in RESULT_LABELS}


def _empty_alert_counts(labels: tuple[str, ...]) -> dict[str, int]:
    return {label: 0 for label in labels}


def _validate_bounds(from_utc: datetime, to_utc: datetime) -> tuple[datetime, datetime]:
    start = from_utc.astimezone(UTC)
    end = to_utc.astimezone(UTC)
    if end < start:
        raise ValueError("report date range is reversed")
    return start, end


def _valid_result_filter(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in STABLE_RESULTS and value not in STABLE_REASONS:
        raise ValueError("invalid report result")
    return value


def build_report(
    audit_dir: Path,
    *,
    alerts_dir: Path | None = None,
    root: Path | None = None,
    from_utc: datetime | None = None,
    to_utc: datetime | None = None,
    agent: str | None = None,
    result: str | None = None,
    limit: int = 25,
) -> dict[str, Any]:
    """Build a bounded, sanitized report without writing or starting broker components."""
    default_start, default_end = default_report_range()
    if to_utc is not None and from_utc is None:
        from_utc = to_utc - timedelta(hours=24)
    start, end = _validate_bounds(from_utc or default_start, to_utc or default_end)
    result = _valid_result_filter(result)
    if agent is not None and _safe_agent_id(agent) is None:
        raise ValueError("invalid report agent")
    if limit < 0 or limit > 10_000:
        raise ValueError("invalid report limit")
    report_agent_salt = secrets.token_bytes(32)

    security_root = root
    if security_root is not None:
        try:
            os.lstat(security_root)
        except FileNotFoundError:
            pass
        except OSError:
            _raise_path_error("report_audit_unreadable")
        else:
            try:
                validate_private_dir(security_root)
            except SecurityPathError:
                _raise_path_error("report_audit_unreadable")
    if not _private_dir_exists(audit_dir, root=security_root, error_code="report_audit_unreadable"):
        raw_records: list[dict[str, Any]] = []
        scan = {
            "files_scanned": 0,
            "records_seen": 0,
            "malformed_records": 0,
            "torn_tails": 0,
            "unknown_kinds": 0,
            "bytes_scanned": 0,
            "truncated": False,
            "segments_truncated": False,
            "coverage_from": None,
            "coverage_to": None,
            "alert_snapshot_bytes": 0,
            "alert_snapshot_truncated": False,
        }
    else:
        raw_records, scan = _read_audit_records(
            audit_dir,
            root=security_root,
            from_utc=start,
            to_utc=end,
        )

    by_result = _empty_counts()
    agent_counts: dict[str, dict[str, int]] = {}
    item_counts: dict[str, int] = defaultdict(int)
    lifecycle_counts = {kind: 0 for kind in LIFECYCLE_KINDS}
    lifecycle_events: list[dict[str, Any]] = []
    oldest: datetime | None = None
    newest: datetime | None = None
    matched_records = 0
    fetches = 0
    checks = 0
    unknown_kind_count = 0

    for record in raw_records:
        ts_value = record.get("ts")
        if not isinstance(ts_value, str):
            scan["malformed_records"] += 1
            continue
        try:
            timestamp = _parse_datetime(ts_value, label="audit timestamp")
        except ValueError:
            scan["malformed_records"] += 1
            continue
        kind = record.get("kind")
        if kind is not None and (
            not isinstance(kind, str) or kind not in LIFECYCLE_KINDS
        ):
            unknown_kind_count += 1
            continue
        if not (start <= timestamp < end) or not _matches_filter(record, agent=agent, result=result):
            continue
        matched_records += 1
        oldest = timestamp if oldest is None or timestamp < oldest else oldest
        newest = timestamp if newest is None or timestamp > newest else newest

        if kind in LIFECYCLE_KINDS:
            lifecycle_counts[kind] += 1
            event = {"kind": kind, "ts": _iso(timestamp)}
            safe_agent = _trusted_agent_id(
                record.get("agent_id"),
                key_id=record.get("key_id"),
                provenance=record.get("agent_id_provenance"),
            )
            if safe_agent is not None:
                event["agent_id"] = safe_agent
            safe_key = _safe_key_id(record.get("key_id"))
            if safe_key is not None:
                event["key_id"] = safe_key
            for field_name in ("reason", "health_state", "previous_state", "state", "status"):
                safe_value = _safe_lifecycle_value(record.get(field_name))
                if safe_value is not None:
                    event[field_name] = safe_value
            replacement_key = _safe_key_id(record.get("replacement_key_id"))
            if replacement_key is not None:
                event["replacement_key_id"] = replacement_key
            lifecycle_events.append(event)
            continue

        operation = record.get("operation")
        if operation not in ("fetch", "check"):
            continue
        if operation == "fetch":
            fetches += 1
        else:
            checks += 1
        bucket = _record_result(record.get("result"))
        by_result[bucket] += 1
        safe_agent = _report_agent_group(record, salt=report_agent_salt)
        counts = agent_counts.setdefault(safe_agent, _empty_counts())
        counts[bucket] += 1
        digest = _safe_digest(record.get("item_name_digest"))
        if digest is not None:
            item_counts[digest] += 1

    scan["unknown_kinds"] += unknown_kind_count
    # Convert internal datetime markers to a stable, JSON-safe disclosure of
    # what the bounded reader actually inspected.  ``complete`` is false for
    # either a byte/segment cap or an omitted middle of an oversized segment.
    coverage_from = scan.pop("coverage_from", None)
    coverage_to = scan.pop("coverage_to", None)
    scan["coverage"] = {
        "from": _iso(coverage_from) if isinstance(coverage_from, datetime) else None,
        "to": _iso(coverage_to) if isinstance(coverage_to, datetime) else None,
        "complete": not bool(scan.get("truncated")),
    }
    item_rows = [
        {"digest": digest, "count": count}
        for digest, count in sorted(item_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:limit]
    ]
    agent_rows = [
        {
            "agent_id": agent_id,
            "total": sum(counts.values()),
            "counts": counts,
        }
        for agent_id, counts in sorted(agent_counts.items())[:limit]
    ]
    lifecycle_events.sort(key=lambda event: (event["ts"], event["kind"]), reverse=True)
    lifecycle_events = lifecycle_events[:limit]

    (
        alert_events,
        alert_malformed,
        alert_snapshot_bytes,
        alert_snapshot_truncated,
    ) = _read_alert_events(alerts_dir or (audit_dir.parent / "alerts"), root=security_root)
    scan["alert_snapshot_bytes"] = alert_snapshot_bytes
    scan["alert_snapshot_truncated"] = alert_snapshot_truncated
    if alert_snapshot_truncated:
        scan["truncated"] = True
    alert_by_rule = _empty_alert_counts(ALERT_RULES)
    alert_by_severity = _empty_alert_counts(ALERT_SEVERITIES)
    pending_by_rule = _empty_alert_counts(ALERT_RULES)
    pending_by_severity = _empty_alert_counts(ALERT_SEVERITIES)
    alerts_total = 0
    alerts_pending = 0
    for event in alert_events:
        ts_value = event.get("ts")
        if not isinstance(ts_value, str):
            continue
        try:
            event_ts = _parse_datetime(ts_value, label="alert timestamp")
        except ValueError:
            continue
        if not (start <= event_ts < end):
            continue
        rule = event.get("rule") if event.get("rule") in ALERT_RULES[:-1] else "unknown"
        severity = event.get("severity") if event.get("severity") in ALERT_SEVERITIES[:-1] else "unknown"
        alert_by_rule[rule] += 1
        alert_by_severity[severity] += 1
        alerts_total += 1
        pending = event.get("delivery_status") == "pending"
        if pending:
            alerts_pending += 1
            pending_by_rule[rule] += 1
            pending_by_severity[severity] += 1

    report_truncated = bool(scan["truncated"])
    return {
        "truncated": report_truncated,
        "range": {"from": _iso(start), "to": _iso(end), "inclusive_start": True, "exclusive_end": True},
        "filters": {
            "agent": agent,
            "result": result,
            "limit": limit,
        },
        "scan": scan,
        "totals": {
            "records": matched_records,
            "requests": fetches + checks,
            "fetches": fetches,
            "checks": checks,
            "by_result": by_result,
            "oldest": _iso(oldest) if oldest is not None else None,
            "newest": _iso(newest) if newest is not None else None,
        },
        "agents": agent_rows,
        "items": item_rows,
        "lifecycle": {
            "total": sum(lifecycle_counts.values()),
            "by_kind": lifecycle_counts,
            "events": lifecycle_events,
        },
        "alerts": {
            "total": alerts_total,
            "pending": alerts_pending,
            "by_rule": alert_by_rule,
            "by_severity": alert_by_severity,
            "pending_by_rule": pending_by_rule,
            "pending_by_severity": pending_by_severity,
            "malformed_snapshot_records": alert_malformed,
        },
    }


def build_report_from_config(
    config_path: Path | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Resolve report paths like ``garakd --config`` without mutating config/state."""
    config: GarakConfig
    if config_path is None:
        default_path = default_home_dir() / "config.json"
        try:
            os.lstat(default_path)
        except FileNotFoundError:
            config = GarakConfig()
        except OSError as exc:
            raise ConfigError("configuration", "unreadable") from exc
        else:
            try:
                config = _read_bounded_config(default_path)
            except FileNotFoundError:
                raise ConfigError("configuration", "not_found")
            except ReportError:
                raise
    elif config_path is not None:
        try:
            config = _read_bounded_config(config_path)
        except FileNotFoundError:
            raise ConfigError("configuration", "not_found")
        except ReportError:
            raise
    return build_report(
        config.audit_dir,
        alerts_dir=config.alerts_dir,
        root=config.home_dir,
        **kwargs,
    )


def admin_socket_from_config(config_path: Path) -> Path:
    """Resolve the admin socket of the runtime a config file describes."""
    try:
        config = _read_bounded_config(config_path)
    except FileNotFoundError:
        raise ConfigError("configuration", "not_found")
    except ReportError:
        raise
    return config.admin_socket_path


def render_inventory(inventory: dict[str, Any]) -> str:
    """Render the admin inventory as a concise, value-free operator summary."""
    summary = inventory.get("summary") if isinstance(inventory.get("summary"), dict) else {}
    lines = [
        "Inventory: "
        + ", ".join(
            f"{key}={value if value is not None else 'none'}" for key, value in summary.items()
        )
    ]
    groups = inventory.get("duplicate_name_groups")
    groups = groups if isinstance(groups, list) else []
    lines.append(f"Duplicate name groups: {len(groups)}")
    for group in groups:
        if not isinstance(group, dict):
            continue
        count = group.get("count")
        lines.append(f"  {group.get('name')!s} x{count if isinstance(count, int) else '?'}")
        members = group.get("items") if isinstance(group.get("items"), list) else []
        for member in members:
            if isinstance(member, dict):
                lines.append(
                    f"    item_id={member.get('item_id')} item_type={member.get('item_type')}"
                )
    if inventory.get("truncated") is True:
        lines.append("Note: duplicate groups were truncated at the inventory cap.")
    return "\n".join(lines) + "\n"


def render_human(report: dict[str, Any]) -> str:
    """Render the JSON report as a concise, secret-free operator summary."""
    lines = [
        f"Report window: {report['range']['from']} .. {report['range']['to']} (UTC, end exclusive)",
        (
            f"Audit: {report['totals']['records']} records, "
            f"{report['totals']['requests']} fetch/check requests; "
            f"files={report['scan']['files_scanned']}, "
            f"malformed={report['scan']['malformed_records']}, "
            f"torn_tails={report['scan']['torn_tails']}, "
            f"unknown_kinds={report['scan']['unknown_kinds']}, "
            f"bytes={report['scan']['bytes_scanned']}, "
            f"truncated={report['scan']['truncated']}"
        ),
        (
            "Coverage: "
            f"{report['scan']['coverage']['from'] or 'none'} .. "
            f"{report['scan']['coverage']['to'] or 'none'}; "
            f"complete={report['scan']['coverage']['complete']}"
        ),
        f"Oldest: {report['totals']['oldest'] or 'none'}",
        f"Newest: {report['totals']['newest'] or 'none'}",
        "Results: " + ", ".join(f"{name}={count}" for name, count in report["totals"]["by_result"].items()),
        "Agents:",
    ]
    if report["agents"]:
        for agent in report["agents"]:
            counts = ", ".join(f"{name}={count}" for name, count in agent["counts"].items())
            lines.append(f"  {agent['agent_id']}: total={agent['total']} ({counts})")
    else:
        lines.append("  none")
    if report.get("truncated"):
        lines.append("Note: report input was truncated at a configured byte budget.")
    lines.append("Item digests:")
    if report["items"]:
        lines.extend(f"  {row['digest']}: count={row['count']}" for row in report["items"])
    else:
        lines.append("  none")
    lines.append("Lifecycle: " + ", ".join(
        f"{name}={count}" for name, count in report["lifecycle"]["by_kind"].items()
    ))
    for event in report["lifecycle"]["events"]:
        details = ", ".join(
            f"{key}={value}" for key, value in event.items() if key not in ("kind", "ts")
        )
        lines.append(f"  {event['ts']} {event['kind']}" + (f" ({details})" if details else ""))
    lines.append(
        "Alerts: total={total}, pending={pending}; rules={rules}; severities={severities}; "
        "pending_rules={pending_rules}; pending_severities={pending_severities}".format(
            total=report["alerts"]["total"],
            pending=report["alerts"]["pending"],
            rules=", ".join(f"{k}={v}" for k, v in report["alerts"]["by_rule"].items()),
            severities=", ".join(f"{k}={v}" for k, v in report["alerts"]["by_severity"].items()),
            pending_rules=", ".join(
                f"{k}={v}" for k, v in report["alerts"]["pending_by_rule"].items()
            ),
            pending_severities=", ".join(
                f"{k}={v}" for k, v in report["alerts"]["pending_by_severity"].items()
            ),
        )
    )
    return "\n".join(lines) + "\n"
