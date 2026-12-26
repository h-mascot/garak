"""Core GarakService orchestrating fetch pipeline, release lock, revocation, health, and metrics."""

from __future__ import annotations

import json
import hashlib
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from garak import __version__
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.bw_profile import free_disk_bytes
from garak.clock import Clock, SystemClock
from garak.config import GarakConfig
from garak.errors import (
    AmbiguousMatchError,
    AuditUnavailableError,
    ItemNotFoundError,
    KeyNotFoundError,
    RequestCancelledError,
    StateUnavailableError,
    TargetNameExistsError,
    UnsupportedValueError,
    VaultError,
    VaultUnavailableError,
)
from garak.inventory import (
    LIST_FILTERS,
    ambiguous_item_body,
    duplicate_name_groups,
    inventory_summary,
    item_list_dict,
    item_search_dict,
    sort_items,
)
from garak.keystore import KeyRecord, KeyStore, scope_permits
from garak.labels import sanitize_label, valid_agent_id
from garak.ratelimit import SlidingWindowRateLimiter
from garak.inventory import duplicate_names
from garak.vault import (
    FieldSelector,
    VaultAdapter,
    VaultCatalog,
    _is_strict_uuid,
    item_has_tag,
    item_is_readable,
)


def _utc_iso(clock: Clock) -> str:
    return clock.utc_now().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _new_request_id() -> str:
    return f"req_{secrets.token_hex(12)}"


_LIFECYCLE_KINDS = frozenset(
    {
        "broker_start",
        "broker_stop",
        "health_transition",
        "key_issued",
        "key_revoked",
        "key_rotated",
    }
)

ADMIN_KEY_PAGE_MAX_ROWS = 256
ADMIN_KEY_LIST_FETCH_BATCH = 16
ADMIN_KEY_LIST_MAX_BYTES = 1_048_576
# Minimum failed fetches in an outcome incident before it is reportable.  An
# isolated failure is normal broker noise; this floor keeps a single bad request
# from paging.
_FETCH_FAILURES_MIN = 5
_HANDOFF_ID_RE = re.compile(r"create:op_[0-9a-f]{32}\Z")
_KEY_ID_RE = re.compile(r"^gk_[0-9a-f]{16}$")


def _admin_key_list_empty_envelope_size(
    data: dict[str, Any],
    *,
    cursor_offset: int | None = None,
    cursor_count: int = 0,
) -> int:
    """Return the encoded size with the keys array empty but fully framed."""
    candidate = dict(data)
    candidate["keys"] = []
    if cursor_offset is not None:
        candidate["truncated"] = True
        candidate["next_offset"] = cursor_offset + cursor_count
    return len(
        (
            json.dumps(
                {"ok": True, "data": candidate},
                separators=(",", ":"),
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
    )


class _ReadRejected(Exception):
    """Internal: a catalog read was refused before touching the vault."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class AdminRequestAbort(RuntimeError):
    """A local admin request could not reach its durable commit point."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class AdminRequestTimeout(AdminRequestAbort):
    def __init__(self) -> None:
        super().__init__("request_timeout")


class AdminPeerError(AdminRequestAbort):
    def __init__(self) -> None:
        super().__init__("peer_error")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate_json_key")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid_json_constant_{token}")


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
MAX_MATCH_USERNAME_CHARS = 256
SEARCH_LIMIT_DEFAULT = 50
SEARCH_LIMIT_MAX = 200
LIST_LIMIT_DEFAULT = 200
LIST_LIMIT_MAX = 1000
MAX_LIST_OFFSET = 1_000_000


@dataclass(frozen=True)
class FetchRequest:
    name: str
    selector: FieldSelector
    is_check: bool
    match_username: str | None = None
    item_id: str | None = None


@dataclass(frozen=True)
class RenameRequest:
    name: str
    new_name: str
    match_username: str | None
    item_id: str | None


def _parse_json_object(
    content_type: str | None, raw_body: bytes, *, max_body_bytes: int
) -> dict[str, Any]:
    if not content_type:
        raise ValueError("missing_content_type")
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise ValueError("invalid_content_type")

    if len(raw_body) == 0 or len(raw_body) > max_body_bytes:
        raise ValueError("invalid_body_size")

    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid_utf8") from exc

    try:
        payload = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_json_constant,
        )
    except Exception as exc:
        raise ValueError("invalid_json") from exc

    if not isinstance(payload, dict):
        raise ValueError("body_must_be_object")
    return payload


def _validate_item_name(value: Any, *, max_item_name_bytes: int) -> str:
    if not isinstance(value, str) or len(value) == 0:
        raise ValueError("invalid_name")
    if _has_control_chars(value):
        raise ValueError("control_chars_in_name")
    if len(value.encode("utf-8")) > max_item_name_bytes:
        raise ValueError("name_too_long")
    return value


def _validate_optional_text(
    value: Any, *, max_chars: int, label: str
) -> str:
    """An optional bounded string selector: absent/null allowed, else trimmed and printable."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"invalid_{label}")
    if _has_control_chars(value):
        raise ValueError(f"control_chars_in_{label}")
    trimmed = value.strip()
    if not trimmed:
        raise ValueError(f"invalid_{label}")
    try:
        trimmed.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid_{label}") from exc
    if len(trimmed) > max_chars:
        raise ValueError(f"{label}_too_long")
    return trimmed


def _validate_item_selector(
    payload: dict[str, Any], *, max_match_username_chars: int
) -> tuple[str | None, str | None]:
    """Validate the optional, mutually exclusive ``match_username``/``item_id`` pair."""
    match_username = payload.get("match_username")
    item_id = payload.get("item_id")
    if match_username is not None and item_id is not None:
        raise ValueError("conflicting_item_selector")
    if match_username is not None:
        match_username = _validate_optional_text(
            match_username,
            max_chars=max_match_username_chars,
            label="match_username",
        )
    if item_id is not None:
        if not isinstance(item_id, str) or _UUID_RE.fullmatch(item_id.strip()) is None:
            raise ValueError("invalid_item_id")
        item_id = item_id.strip().lower()
    return match_username, item_id


def _validate_limit(value: Any, *, default: int, maximum: int, label: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ValueError(f"invalid_{label}")
    return value


def parse_fetch_request(
    content_type: str | None,
    raw_body: bytes,
    *,
    max_body_bytes: int,
    max_item_name_bytes: int,
    max_field_name_bytes: int,
    max_match_username_chars: int = MAX_MATCH_USERNAME_CHARS,
) -> FetchRequest:
    """Strictly validate POST /v1/secrets/fetch input, including item selectors."""
    payload = _parse_json_object(content_type, raw_body, max_body_bytes=max_body_bytes)

    allowed_top = {"name", "selector", "check", "match_username", "item_id"}
    if not set(payload.keys()).issubset(allowed_top):
        raise ValueError("extra_properties")

    if "name" not in payload:
        raise ValueError("missing_name")
    name = _validate_item_name(payload["name"], max_item_name_bytes=max_item_name_bytes)

    is_check = False
    if "check" in payload:
        if not isinstance(payload["check"], bool):
            raise ValueError("invalid_check_flag")
        is_check = payload["check"]

    selector = FieldSelector(kind="password", name=None)
    if "selector" in payload:
        sel = payload["selector"]
        if not isinstance(sel, dict):
            raise ValueError("invalid_selector")
        kind = sel.get("kind")
        if kind == "password":
            if set(sel.keys()) != {"kind"}:
                raise ValueError("extra_selector_properties")
            selector = FieldSelector(kind="password", name=None)
        elif kind == "username":
            if set(sel.keys()) != {"kind"}:
                raise ValueError("extra_selector_properties")
            selector = FieldSelector(kind="username", name=None)
        elif kind == "custom":
            if set(sel.keys()) != {"kind", "name"}:
                raise ValueError("invalid_custom_selector")
            fname = sel["name"]
            if not isinstance(fname, str) or len(fname) == 0:
                raise ValueError("invalid_field_name")
            if _has_control_chars(fname):
                raise ValueError("control_chars_in_field_name")
            if len(fname.encode("utf-8")) > max_field_name_bytes:
                raise ValueError("field_name_too_long")
            selector = FieldSelector(kind="custom", name=fname)
        else:
            raise ValueError("unsupported_selector_kind")

    match_username, item_id = _validate_item_selector(
        payload, max_match_username_chars=max_match_username_chars
    )
    return FetchRequest(
        name=name,
        selector=selector,
        is_check=is_check,
        match_username=match_username,
        item_id=item_id,
    )


def parse_and_validate_fetch_body(
    content_type: str | None,
    raw_body: bytes,
    *,
    max_body_bytes: int,
    max_item_name_bytes: int,
    max_field_name_bytes: int,
) -> tuple[str, FieldSelector, bool]:
    """Validate a fetch body and return the historical ``(name, selector, check)`` triple."""
    request = parse_fetch_request(
        content_type,
        raw_body,
        max_body_bytes=max_body_bytes,
        max_item_name_bytes=max_item_name_bytes,
        max_field_name_bytes=max_field_name_bytes,
    )
    return request.name, request.selector, request.is_check


def parse_and_validate_rename_body(
    content_type: str | None,
    raw_body: bytes,
    *,
    max_body_bytes: int,
    max_item_name_bytes: int,
    max_match_username_chars: int = MAX_MATCH_USERNAME_CHARS,
) -> RenameRequest:
    """Strictly validate POST /v1/secrets/rename input."""
    payload = _parse_json_object(content_type, raw_body, max_body_bytes=max_body_bytes)
    if not set(payload.keys()).issubset({"name", "new_name", "match_username", "item_id"}):
        raise ValueError("extra_properties")
    if "name" not in payload:
        raise ValueError("missing_name")
    if "new_name" not in payload:
        raise ValueError("missing_new_name")
    name = _validate_item_name(payload["name"], max_item_name_bytes=max_item_name_bytes)
    new_name = _validate_item_name(
        payload["new_name"], max_item_name_bytes=max_item_name_bytes
    )
    if not new_name.strip():
        raise ValueError("invalid_new_name")
    match_username, item_id = _validate_item_selector(
        payload, max_match_username_chars=max_match_username_chars
    )
    return RenameRequest(name=name, new_name=new_name, match_username=match_username, item_id=item_id)


def parse_and_validate_search_body(
    content_type: str | None,
    raw_body: bytes,
    *,
    max_body_bytes: int,
    max_text_bytes: int,
) -> tuple[str | None, str | None, int]:
    """Strictly validate POST /v1/secrets/search input; at least one filter is required."""
    payload = _parse_json_object(content_type, raw_body, max_body_bytes=max_body_bytes)
    if not set(payload.keys()).issubset({"query", "tag", "limit"}):
        raise ValueError("extra_properties")

    def optional_text(key: str) -> str | None:
        value = payload.get(key)
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError(f"invalid_{key}")
        if _has_control_chars(value):
            raise ValueError(f"control_chars_in_{key}")
        trimmed = value.strip()
        if not trimmed:
            raise ValueError(f"invalid_{key}")
        if len(trimmed.encode("utf-8")) > max_text_bytes:
            raise ValueError(f"{key}_too_long")
        return trimmed

    query = optional_text("query")
    tag = optional_text("tag")
    if query is None and tag is None:
        raise ValueError("missing_search_filter")
    limit = _validate_limit(
        payload.get("limit"), default=SEARCH_LIMIT_DEFAULT, maximum=SEARCH_LIMIT_MAX, label="limit"
    )
    return query, tag, limit


def parse_and_validate_list_body(
    content_type: str | None,
    raw_body: bytes,
    *,
    max_body_bytes: int,
) -> tuple[str, int, int]:
    """Strictly validate POST /v1/secrets/list input."""
    payload = _parse_json_object(content_type, raw_body, max_body_bytes=max_body_bytes)
    if not set(payload.keys()).issubset({"filter", "limit", "offset"}):
        raise ValueError("extra_properties")
    item_filter = payload.get("filter", "all")
    if item_filter is None:
        item_filter = "all"
    if not isinstance(item_filter, str) or item_filter not in LIST_FILTERS:
        raise ValueError("invalid_filter")
    limit = _validate_limit(
        payload.get("limit"), default=LIST_LIMIT_DEFAULT, maximum=LIST_LIMIT_MAX, label="limit"
    )
    offset = payload.get("offset", 0)
    if offset is None:
        offset = 0
    if (
        isinstance(offset, bool)
        or not isinstance(offset, int)
        or not 0 <= offset <= MAX_LIST_OFFSET
    ):
        raise ValueError("invalid_offset")
    return item_filter, limit, offset


def extract_bearer_token(auth_header: str | None) -> tuple[str, str | None]:
    """Return (status, token). status is 'present', 'missing', or 'malformed'."""
    if auth_header is None or auth_header == "":
        return "missing", None
    if not auth_header.startswith("Bearer "):
        return "malformed", None
    token = auth_header[7:]
    if not token or any(c.isspace() for c in token):
        return "malformed", None
    return "present", token


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)


class GarakService:
    """Thread-safe broker core shared by HTTP listeners and Unix admin socket."""

    def __init__(
        self,
        config: GarakConfig,
        *,
        vault: VaultAdapter,
        keystore: KeyStore,
        audit: AuditWriter,
        alerts: AlertManager,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        clock: Clock | None = None,
        pre_release_hook: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.config = config
        self.vault = vault
        self.keystore = keystore
        self.audit = audit
        self.alerts = alerts
        set_registration_checker = getattr(self.alerts, "set_registration_checker", None)
        if callable(set_registration_checker):
            set_registration_checker(self.keystore.resolve_alert_identity)
        # Profile protection (disk floor, last-known-good backup, restore) runs
        # inside the vault adapter under its own locks; its events are audited
        # here as value-free ``bw_profile`` rows.
        set_audit_sink = getattr(vault, "set_audit_sink", None)
        if callable(set_audit_sink):
            set_audit_sink(self._audit_bw_profile)
        self.clock = clock or SystemClock()
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(
            max_requests=config.rate_limit_max_requests,
            window_seconds=config.rate_limit_window_seconds,
            clock=self.clock,
        )
        self.pre_release_hook = pre_release_hook

        # Release lock serializes final key check + durable audit + response handoff against revocation.
        self._release_lock = threading.Lock()
        # Single CLI worker lock + bounded queue accounting (max 8 queued reads).
        self._worker_lock = threading.Lock()
        self._queue_cond = threading.Condition()
        self._worker_busy = False
        self._queued_reads = 0
        self._accepting = True

        # Low-cardinality operational metrics.
        self._metrics_lock = threading.Lock()
        self._status_reason_counts: Counter[tuple[int, str]] = Counter()
        self._fetch_latencies_ms: list[float] = []
        self._bound_listeners: list[str] = []

        # Autonomous health incident monitor. The daemon starts it after its
        # listeners are live; direct service users can call start_health_monitor.
        self._health_monitor_stop = threading.Event()
        self._health_monitor_thread: threading.Thread | None = None
        self._health_incident_lock = threading.Lock()
        self._health_incident_started: float | None = None
        self._health_incident_id: str | None = None
        self._health_incident_alerted = False
        self._health_incident_restored = False
        # A return to ready starts a candidate recovery at this monotonic time.
        # It closes the incident only after it has held for one threshold; a
        # not-ready poll before then continues the same incident.
        self._health_ok_since: float | None = None
        # Monotonic time of the busy poll that paused the recovery clock. The
        # clock resumes at the first ready poll after it: everything between
        # that busy poll and the ready poll is unproven and earns no credit.
        self._health_ok_paused_at: float | None = None
        # Monotonic time of the last not-ready observation of the open incident.
        # Recovery reports span first to last not-ready observation, so short
        # ready gaps count but the recovery grace window does not.
        self._health_incident_last_not_ready: float | None = None
        # The same observation as wall-clock text. It is written to the open
        # incident when a return to ready starts the recovery grace, so a
        # restart inside the grace reports the outage to the last not-ready
        # poll instead of to the restart.
        self._health_incident_last_not_ready_wall: str | None = None
        # True while the open incident record carries that observation. A
        # not-ready poll removes it again, so a restart during a continuing
        # outage still reports the outage up to the restart.
        self._health_incident_last_not_ready_stored = False
        # Monotonic time the current busy (fetch-in-progress) spell began.  A
        # busy poll is a serving state, not a readiness gap: the health incident
        # machine treats it as ready unless one busy spell has stretched past the
        # not-ready threshold (a real hang that needs an incident).
        self._busy_since: float | None = None
        # Outcome-based incident.  ``busy`` serves requests, so a broker that
        # keeps answering health polls while every fetch 5xx/cancels is caught
        # here rather than by ``health_not_ready``.
        self._fetch_outcome_lock = threading.Lock()
        self._fetch_window_started: float | None = None
        self._fetch_failures = 0
        self._fetch_incident_alerted = False
        self._fetch_incident_id: str | None = None
        # A fetch recovery whose alert could not be recorded keeps the totals
        # of the first success here until the record succeeds.
        self._fetch_recovery_pending: dict[str, Any] | None = None
        # One page per outage. Each detector publishes two facts about itself
        # (open, paged) and reads the other's under this lock at the moment it
        # decides to page, so a health incident and a fetch failure window that
        # are open together produce exactly one critical page, whichever
        # detector qualifies first. Memory only, like both detectors.
        self._outage_lock = threading.Lock()
        self._outage_health_open = False
        self._outage_health_paged = False
        self._outage_fetch_open = False
        self._outage_fetch_paged = False
        # Lifecycle records are separate from the alert incident state.  The
        # observed state is advanced only after the transition audit is durable,
        # so a temporary audit outage cannot silently lose a transition.
        self._health_observed_state: str | None = None
        # Last completed health observation for bounded admin/status workers.
        # Reading this snapshot never starts a vault probe or flushes storage.
        self._health_snapshot_lock = threading.Lock()
        self._health_snapshot: tuple[int, str] = (503, "starting")
        self._lifecycle_lock = threading.Lock()
        self._broker_started = False
        self._broker_stop_recorded = False

        # Startup: flush any pending admin audit events and rebuild 60s alert windows.
        self._startup_recover()

    def _startup_recover(self) -> None:
        incident = self.alerts.get_open_incident()
        if incident is not None:
            incident_id = incident.get("incident_id")
            first_seen = incident.get("first_seen_at")
            now_utc = self.clock.utc_now()
            try:
                parsed = datetime.fromisoformat(str(first_seen).replace("Z", "+00:00"))
                age = max(0.0, (now_utc - parsed).total_seconds())
            except (TypeError, ValueError, OverflowError):
                age = 0.0
            if isinstance(incident_id, str) and incident_id:
                self._health_incident_id = incident_id
                self._health_incident_started = self.clock.monotonic() - age
                self._health_incident_alerted = bool(incident.get("alerted", False))
                # The incident was still open when the previous process
                # stopped, so the restart is the latest not-ready observation
                # this process can claim. A first poll that is already
                # healthy then reports the outage up to here instead of zero
                # downtime. When ready had already returned, the stored last
                # not-ready observation is earlier and wins, so time that was
                # ready is not reported as downtime.
                self._health_incident_last_not_ready = self.clock.monotonic()
                last_not_ready = incident.get("last_not_ready_at")
                if isinstance(last_not_ready, str):
                    try:
                        parsed_last = datetime.fromisoformat(
                            last_not_ready.replace("Z", "+00:00")
                        )
                        since_last = max(0.0, (now_utc - parsed_last).total_seconds())
                    except (TypeError, ValueError, OverflowError):
                        pass
                    else:
                        self._health_incident_last_not_ready = max(
                            self._health_incident_started,
                            self.clock.monotonic() - since_last,
                        )
                        self._health_incident_last_not_ready_stored = True
                # An unalerted persisted incident is only a grace-window
                # marker. Health that stays ready after the restart closes it
                # through the grace window without a recovery alert, which
                # would have no outage parent.
                self._health_incident_restored = bool(incident.get("alerted", False))
                with self._outage_lock:
                    self._outage_health_open = True
                    self._outage_health_paged = self._health_incident_alerted
        if self.audit.is_healthy:
            if self.keystore.is_healthy:
                try:
                    self.flush_pending_admin_events()
                except AuditUnavailableError:
                    pass
            try:
                since = self.clock.utc_now() - timedelta(
                    seconds=self.config.alert_window_seconds
                )
                recent = self.audit.read_recent_records(since)
                self.alerts.rebuild_from_audit(recent)
            except Exception:
                pass

    def set_bound_listeners(self, listeners: list[tuple[str, int]]) -> None:
        self._bound_listeners = [f"{h}:{p}" for h, p in listeners]

    def stop_admissions(self) -> None:
        # Coordinate with health transition writes so an in-flight probe cannot
        # append lifecycle evidence after orderly shutdown has begun.
        with self._health_incident_lock:
            self._accepting = False
        with self._queue_cond:
            self._accepting = False

    def shutdown(self) -> None:
        """Orderly shutdown: stop admissions, wait for active worker, lock vault, close stores."""
        self.stop_admissions()
        self.stop_health_monitor(
            timeout=max(2.0, float(self.config.health_check_timeout_seconds) + 1.0)
        )
        with self._worker_lock:
            self.vault.lock_on_shutdown()
        # The profile is locked before the orderly stop event is appended, and
        # the audit handle remains open until that attempt completes.
        self.record_broker_stop()
        self.alerts.shutdown()
        self.audit.close()
        self.keystore.close()

    def _acquire_lock_until(
        self,
        lock: threading.Lock,
        deadline: float,
        *,
        cancel_event: threading.Event | None = None,
    ) -> None:
        """Acquire a request-path lock without extending its deadline."""
        if cancel_event is not None and cancel_event.is_set():
            raise RequestCancelledError("cancelled_before_write")
        remaining = deadline - self.clock.monotonic()
        if remaining <= 0:
            raise VaultUnavailableError("read_timeout")
        wall_deadline = time.monotonic() + remaining
        while not lock.acquire(blocking=False):
            if cancel_event is not None and cancel_event.is_set():
                raise RequestCancelledError("cancelled_before_write")
            if self.clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                raise VaultUnavailableError("read_timeout")
            time.sleep(
                min(
                    0.01,
                    max(0.0, wall_deadline - time.monotonic()),
                    max(0.0, deadline - self.clock.monotonic()),
                )
            )
        if cancel_event is not None and cancel_event.is_set():
            lock.release()
            raise RequestCancelledError("cancelled_before_write")
        if self.clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
            lock.release()
            raise VaultUnavailableError("read_timeout")

    @contextmanager
    def _lock_until(
        self,
        lock: threading.Lock,
        deadline: float,
        *,
        cancel_event: threading.Event | None = None,
    ):
        self._acquire_lock_until(lock, deadline, cancel_event=cancel_event)
        try:
            yield
        finally:
            lock.release()

    @staticmethod
    @contextmanager
    def _held_lock(lock: threading.Lock):
        try:
            yield
        finally:
            lock.release()

    def _health_poll_interval(self) -> float:
        # Keep the idle probe bounded without adding another public tuning knob.
        # Ten observations across the grace window gives prompt transitions;
        # the 30s cap avoids needless upstream work for the default 5-minute grace.
        return max(0.1, min(30.0, self.config.health_not_ready_seconds / 10.0))

    def _new_health_incident_id(self) -> str:
        """Generate the canonical incident identifier at the health source."""
        generator = getattr(self.alerts, "new_incident_id", None)
        if callable(generator):
            value = generator()
            if isinstance(value, str) and value.startswith("inc_"):
                return value
        return f"inc_{secrets.token_hex(8)}"

    def get_health_snapshot(self) -> tuple[int, str]:
        """Return the last completed health result without doing I/O.

        The admin worker uses this bounded cache while an autonomous monitor
        performs the actual health poll.  A tuple keeps the interface small and
        preserves the same status/state pair used by ``poll_health_once``.
        """
        with self._health_snapshot_lock:
            return self._health_snapshot

    def _set_health_snapshot(self, status_code: int, state: str) -> None:
        with self._health_snapshot_lock:
            self._health_snapshot = (status_code, state)

    def _record_unexpected_health_fault(self) -> None:
        """Persist a stable monitor fault after an unexpected poll exception."""
        status_code, state = 503, "health_monitor_fault"
        self._set_health_snapshot(status_code, state)
        try:
            self._record_health_transition(status_code, state)
        except Exception:
            # The next monitor iteration retries the durable transition after
            # an audit outage; never let the monitor thread die on this path.
            pass

    def start_health_monitor(self) -> None:
        with self._health_incident_lock:
            if self._health_monitor_thread is not None and self._health_monitor_thread.is_alive():
                return
            self._health_monitor_stop.clear()
            self._health_monitor_thread = threading.Thread(
                target=self._health_monitor_loop,
                name="garak-health-monitor",
                daemon=True,
            )
            self._health_monitor_thread.start()

    def stop_health_monitor(self, *, timeout: float = 2.0) -> None:
        self._health_monitor_stop.set()
        thread = self._health_monitor_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, timeout))
        self._health_monitor_thread = None

    def _health_monitor_loop(self) -> None:
        # Immediate first poll is important when the daemon is idle after a
        # restart; subsequent waits are bounded and interruptible on shutdown.
        while True:
            try:
                self.poll_health_once()
            except Exception:
                # Monitoring must remain alive if an unexpected dependency or
                # storage failure escapes one poll. Preserve a fixed, durable
                # not-ready state instead of silently losing repeated faults.
                self._record_unexpected_health_fault()
            if self._health_monitor_stop.wait(self._health_poll_interval()):
                return

    def poll_health_once(self) -> tuple[int, str]:
        """Run one health probe and advance the monotonic incident state."""
        try:
            status_code, state = self.evaluate_health_state()
        except Exception:
            # Vault adapters normally convert dependency failures to a stable
            # state. Keep the service contract fail-closed if an unexpected
            # implementation/storage fault escapes that boundary.
            status_code, state = 503, "health_monitor_fault"
        now = self.clock.monotonic()
        if state == "shutting_down":
            self._set_health_snapshot(status_code, state)
            return status_code, state

        with self._health_incident_lock:
            if not self._accepting:
                self._set_health_snapshot(503, "shutting_down")
                return 503, "shutting_down"

        # Health lifecycle evidence is immediate and independent of the alert
        # grace window.  If the write itself fails, report the broker as
        # audit-unavailable rather than presenting a readiness result without
        # its required durable transition record.
        if not self._record_health_transition(status_code, state):
            # This observation itself cannot be persisted while the audit store
            # is unavailable. Keep it in memory so the first durable recovery
            # transition truthfully identifies audit_unavailable as its prior
            # state rather than pretending the last healthy state persisted.
            with self._health_incident_lock:
                self._health_observed_state = "audit_unavailable"
            status_code, state = 503, "audit_unavailable"

        with self._health_incident_lock:
            if not self._accepting:
                return 503, "shutting_down"
            # ``busy`` is a serving state (the daemon is actively fielding a
            # fetch), so for the health incident machine a busy poll is not a
            # readiness gap.  It only becomes not-ready once a single busy spell
            # has stretched past the alert threshold -- a real hang.  Before that
            # the poll is classified as serving so short busy spells cannot open
            # or continue a health incident.
            incident_status = status_code
            serving_busy = False
            if state == "busy":
                if self._busy_since is None:
                    self._busy_since = now
                if now - self._busy_since < self.config.health_not_ready_seconds:
                    incident_status = 200
                    serving_busy = True
            else:
                # Any non-busy observation (ready or a hard not-ready state)
                # settles the current busy spell marker.
                self._busy_since = None
            if incident_status == 200:
                if self._health_incident_started is not None:
                    if serving_busy:
                        # A busy poll inside an open incident proves nothing
                        # either way: the fetch in flight may be a hang, so it is
                        # not a healthy observation.  It neither recovers the
                        # incident nor spends recovery time -- the recovery clock
                        # pauses for this poll, so closing an incident still takes
                        # one full threshold of observed-ready polls.
                        if self._health_ok_since is not None and self._health_ok_paused_at is None:
                            self._health_ok_paused_at = now
                        self._set_health_snapshot(status_code, state)
                        return status_code, state
                    # One healthy poll is not a recovery.  An outage whose state
                    # flaps back to ready for less than the alert threshold is one
                    # incident, and its clock keeps running from the first
                    # not-ready observation.  The incident closes only after ready
                    # has held for one full threshold.
                    if self._health_ok_since is None:
                        self._health_ok_since = now
                        if (
                            self._health_incident_last_not_ready_wall is not None
                            and not self._health_incident_last_not_ready_stored
                        ):
                            # Stored once per return to ready, and again at the
                            # next return to ready when the write fails. A
                            # restart inside the grace then reports the outage
                            # to the last not-ready poll, not to the restart.
                            self._health_incident_last_not_ready_stored = (
                                self._store_last_not_ready(
                                    self._health_incident_last_not_ready_wall
                                )
                            )
                    elif self._health_ok_paused_at is not None:
                        # First ready poll after a busy poll: the whole span
                        # since that busy poll is unproven, so the recovery
                        # clock resumes here instead of being credited for it.
                        self._health_ok_since += max(0.0, now - self._health_ok_paused_at)
                        self._health_ok_paused_at = None
                    if now - self._health_ok_since < self.config.health_not_ready_seconds:
                        self._set_health_snapshot(status_code, state)
                        return status_code, state
                    last_not_ready = self._health_incident_last_not_ready
                    duration = (
                        max(0.0, last_not_ready - self._health_incident_started)
                        if last_not_ready is not None
                        else max(0.0, now - self._health_incident_started)
                    )
                    incident_id = self._health_incident_id or self._new_health_incident_id()
                    should_emit_recovery = self._health_incident_alerted
                    if should_emit_recovery:
                        if not self._safe_alert(
                            self.alerts.record_health_recovered,
                            health_state=state,
                            downtime_seconds=duration,
                            incident_id=incident_id,
                        ):
                            self._set_health_snapshot(status_code, state)
                            return status_code, state
                    if not should_emit_recovery and not self._safe_alert(
                        self.alerts.clear_open_incident
                    ):
                        self._set_health_snapshot(status_code, state)
                        return status_code, state
                    self._health_incident_started = None
                    self._health_incident_id = None
                    self._health_incident_alerted = False
                    self._health_incident_restored = False
                    self._health_ok_since = None
                    self._health_ok_paused_at = None
                    self._health_incident_last_not_ready = None
                    self._health_incident_last_not_ready_wall = None
                    self._health_incident_last_not_ready_stored = False
                    self._busy_since = None
                    with self._outage_lock:
                        self._outage_health_open = False
                        self._outage_health_paged = False
                self._set_health_snapshot(status_code, state)
                return status_code, state

            # A not-ready poll ends any candidate recovery and keeps the open
            # incident, or starts a new one.
            self._health_ok_since = None
            self._health_ok_paused_at = None
            self._health_incident_last_not_ready = now
            self._health_incident_last_not_ready_wall = _utc_iso(self.clock)
            if self._health_incident_last_not_ready_stored:
                # The outage is on again, so the stored observation is no
                # longer its end. Remove it: from here a restart reports the
                # outage up to the restart. A failed write is retried on the
                # next not-ready poll.
                self._health_incident_last_not_ready_stored = not self._store_last_not_ready(
                    None
                )
            if self._health_incident_started is None:
                # A real hang surfaces as a busy spell that stretched past the
                # threshold.  Start the incident clock from the spell's first
                # poll so the reported downtime reflects the whole hang, not just
                # the poll that crossed the threshold.
                started = now
                if state == "busy" and self._busy_since is not None:
                    started = self._busy_since
                self._health_incident_started = started
                self._health_incident_id = self._new_health_incident_id()
                self._health_incident_alerted = False
                self._health_incident_restored = False
                with self._outage_lock:
                    self._outage_health_open = True
                    self._outage_health_paged = False
                self._safe_alert(
                    self.alerts.persist_open_incident,
                    incident_id=self._health_incident_id,
                    first_seen_at=self._incident_first_seen_iso(started),
                    alerted=False,
                )
            duration = max(0.0, now - self._health_incident_started)
            if (
                not self._health_incident_alerted
                and duration >= self.config.health_not_ready_seconds
            ):
                if self.alerts.get_open_incident() is None and not self._safe_alert(
                    self.alerts.persist_open_incident,
                    incident_id=self._health_incident_id or self._new_health_incident_id(),
                    first_seen_at=self._incident_first_seen_iso(self._health_incident_started),
                    alerted=False,
                ):
                    emitted = False
                else:
                    with self._outage_lock:
                        # One page per outage: failed fetches while a health
                        # incident is open are that outage, and the reverse
                        # holds too. If the fetch rule has already paged for
                        # the outage it is covering, this incident closes
                        # without its own page or recovery alert. The check and
                        # the page are one step under this lock, so the fetch
                        # rule cannot page in between and page twice.
                        if self._outage_fetch_open and self._outage_fetch_paged:
                            emitted = False
                        else:
                            emitted = self._safe_alert(
                                self.alerts.record_health_not_ready,
                                health_state=state,
                                downtime_seconds=duration,
                                incident_id=self._health_incident_id or self._new_health_incident_id(),
                            )
                            if emitted:
                                self._outage_health_paged = True
                self._health_incident_alerted = emitted
        self._set_health_snapshot(status_code, state)
        return status_code, state

    def _incident_first_seen_iso(self, started: float) -> str:
        """Wall-clock text for a monotonic incident start.

        A busy-hang incident starts at the first poll of its busy spell, not
        at the poll that crossed the threshold. A restart derives the
        incident's age from this text, so it has to name that first poll or
        the reported downtime shrinks by the threshold.
        """
        age = max(0.0, self.clock.monotonic() - started)
        moment = self.clock.utc_now() - timedelta(seconds=age)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _record_metric(self, http_status: int, reason: str, latency_ms: float | None = None) -> None:
        with self._metrics_lock:
            self._status_reason_counts[(http_status, reason)] += 1
            if latency_ms is not None:
                self._fetch_latencies_ms.append(round(latency_ms, 2))
                if len(self._fetch_latencies_ms) > 1000:
                    self._fetch_latencies_ms = self._fetch_latencies_ms[-500:]

    def _record_fetch_result(
        self, http_status: int, reason: str, latency_ms: float | None = None
    ) -> None:
        """Record a fetch-path response and advance the outcome-based incident."""
        self._record_metric(http_status, reason, latency_ms=latency_ms)
        self._advance_fetch_outcome(http_status)

    def _advance_fetch_outcome(self, http_status: int) -> None:
        """Advance the outcome-based incident from one fetch response.

        A fetch that returns 5xx or is cancelled (499) is a failure; a 200 is a
        success.  Other statuses (consumer-side denials, not-found) are neutral
        and neither extend nor close the failure window.  The rule fires a
        ``fetch_failing`` alert only after the failure window has both accumulated
        at least ``_FETCH_FAILURES_MIN`` failures and stretched past the not-ready
        threshold, so it never pages on an isolated failure and never on a busy
        spell that still serves requests.  A single success closes the incident.
        """
        failed = http_status >= 500 or http_status == 499
        succeeded = http_status == 200
        now = self.clock.monotonic()
        with self._fetch_outcome_lock:
            if succeeded:
                self._retry_pending_fetch_recovery_locked()
                if (
                    self._fetch_incident_alerted
                    and self._fetch_incident_id is not None
                    and self._fetch_window_started is not None
                ):
                    if self._fetch_page_exists(self._fetch_incident_id):
                        recovery = {
                            "failed_requests": self._fetch_failures,
                            "outage_seconds": max(0.0, now - self._fetch_window_started),
                            "incident_id": self._fetch_incident_id,
                        }
                        # The totals and incident id of the first success are the
                        # recovery. If its record fails, they are kept and retried
                        # on the next success instead of being lost.
                        if not self._safe_alert(
                            self.alerts.record_fetch_recovered, **recovery
                        ):
                            self._fetch_recovery_pending = recovery
                    # No page record left (alert state was reset): nothing to
                    # pair a recovery with, so the window just closes.
                self._fetch_window_started = None
                self._fetch_failures = 0
                self._fetch_incident_alerted = False
                self._fetch_incident_id = None
                with self._outage_lock:
                    self._outage_fetch_open = False
                    self._outage_fetch_paged = False
                return
            if not failed:
                return
            if self._fetch_window_started is None:
                self._fetch_window_started = now
                self._fetch_incident_id = self._new_health_incident_id()
                self._fetch_incident_alerted = False
                with self._outage_lock:
                    self._outage_fetch_open = True
                    self._outage_fetch_paged = False
            self._fetch_failures += 1
            duration = max(0.0, now - self._fetch_window_started)
            if (
                not self._fetch_incident_alerted
                and self._fetch_failures >= _FETCH_FAILURES_MIN
                and duration >= self.config.health_not_ready_seconds
            ):
                with self._outage_lock:
                    # One page per outage: while a health incident that has
                    # already paged is open, failed fetches are that outage,
                    # so this rule stays quiet. The window still accrues, and
                    # if fetches keep failing once the health incident has
                    # closed the next failure reports the whole span. The check
                    # and the page are one step under this lock, so the health
                    # poll cannot page in between and page twice.
                    if self._outage_health_open and self._outage_health_paged:
                        return
                    emitted = self._safe_alert(
                        self.alerts.record_fetch_failing,
                        failed_requests=self._fetch_failures,
                        outage_seconds=duration,
                        incident_id=self._fetch_incident_id or self._new_health_incident_id(),
                    )
                    if emitted:
                        self._outage_fetch_paged = True
                self._fetch_incident_alerted = emitted

    def _fetch_page_exists(self, incident_id: str) -> bool:
        """Whether the alert store still holds the fetch page for this incident.

        An unreadable store answers True so the recovery is attempted (and
        kept for retry on failure) rather than dropped on a probe fault.
        """
        try:
            return bool(self.alerts.has_fetch_page(incident_id))
        except Exception:
            return True

    def _retry_pending_fetch_recovery_locked(self) -> None:
        """Record a fetch recovery that failed earlier, from the fetch lock."""
        pending = self._fetch_recovery_pending
        if pending is None:
            return
        if self._safe_alert(self.alerts.record_fetch_recovered, **pending):
            self._fetch_recovery_pending = None
            return
        try:
            page_exists = self.alerts.has_fetch_page(pending["incident_id"])
        except Exception:
            # Unknown: keep the totals for the next success.
            return
        if not page_exists:
            # The page record is gone (alert state was reset), so there is
            # nothing left to pair the recovery with.
            self._fetch_recovery_pending = None

    def _safe_audit(self, record: dict[str, Any]) -> bool:
        """Best-effort audit for non-release events (returns False if audit unavailable)."""
        try:
            self.audit.write(record)
            return True
        except AuditUnavailableError:
            return False

    def _audit_bw_profile(self, event: dict[str, Any]) -> None:
        """Project one profile-protection event into a ``bw_profile`` audit row.

        The adapter supplies ``result`` and ``reason`` plus byte counts and
        reason codes only; nothing derived from file contents ever reaches the
        audit log through this path.
        """
        extra = dict(event)
        result = extra.pop("result", "ok")
        reason = extra.pop("reason", "unknown")
        if result not in ("ok", "error"):
            result = "error"
        self._safe_audit(
            self._base_audit(
                request_id=None,
                operation="bw_profile",
                result=result,
                reason=reason,
                http_status=None,
                extra=extra,
            )
        )

    def _write_lifecycle_event(
        self,
        *,
        kind: str,
        operation: str,
        reason: str,
        result: str = "ok",
        http_status: int | None = None,
        request_id: str | None = None,
        peer_ip: str | None = None,
        peer_uid: int | None = None,
        agent_id: str | None = None,
        agent_name: str | None = None,
        key_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """Write a lifecycle record through the same durable audit writer.

        Existing audit operation/reason fields remain unchanged.  Lifecycle
        consumers select these records by the additive ``kind`` field.
        """
        if kind not in _LIFECYCLE_KINDS:
            raise ValueError(f"unsupported_lifecycle_kind:{kind}")
        event_extra = {"kind": kind}
        if extra:
            event_extra.update(extra)
        self.audit.write(
            self._base_audit(
                request_id=request_id,
                operation=operation,
                result=result,
                reason=reason,
                http_status=http_status,
                peer_ip=peer_ip,
                peer_uid=peer_uid,
                agent_id=agent_id,
                agent_name=agent_name,
                key_id=key_id,
                extra=event_extra,
            )
        )

    def record_broker_start(self) -> bool:
        """Best-effort record a start after all required listeners are live."""
        with self._lifecycle_lock:
            if self._broker_started:
                return False
            # The HTTP/admin listeners are already live when this is called.
            # Preserve degraded-start behavior if the audit store is in an
            # outage; the audit recovery gap remains the durable evidence.
            self._broker_started = True
            self._broker_stop_recorded = False
            if not self.audit.probe_and_recover():
                return False
            try:
                self._write_lifecycle_event(
                    kind="broker_start",
                    operation="lifecycle",
                    reason="broker_started",
                )
            except AuditUnavailableError:
                return False
            return True

    def record_broker_stop(self) -> bool:
        """Durably record an orderly stop while the audit handle is still open."""
        with self._lifecycle_lock:
            if not self._broker_started or self._broker_stop_recorded:
                return False
            try:
                self._write_lifecycle_event(
                    kind="broker_stop",
                    operation="lifecycle",
                    reason="orderly_shutdown",
                )
            except AuditUnavailableError:
                # Shutdown must still close the profile and stores; the missing
                # record is represented by the audit outage/recovery machinery.
                return False
            self._broker_stop_recorded = True
            return True

    def _record_health_transition(self, status_code: int, state: str) -> bool:
        """Record initial and changed observed health states exactly once each."""
        with self._health_incident_lock:
            if not self._accepting:
                return True
            previous = self._health_observed_state
            if previous == state:
                return True
            try:
                self._write_lifecycle_event(
                    kind="health_transition",
                    operation="health",
                    result="ok" if status_code == 200 else "error",
                    reason=state,
                    http_status=status_code,
                    extra={"previous_state": previous, "state": state},
                )
            except AuditUnavailableError:
                return False
            self._health_observed_state = state
            return True

    def _safe_alert(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> bool:
        """Isolate alert storage I/O failures so HTTP JSON contracts never break."""
        try:
            return fn(*args, **kwargs) is not None
        except Exception:
            return False

    def _store_last_not_ready(self, value: str | None) -> bool:
        """Write the optional last not-ready observation; True only once it is on disk.

        Unlike _safe_alert this keeps a False result, so a failed write is retried.
        """
        try:
            return (
                self.alerts.set_open_incident_last_not_ready(last_not_ready_at=value)
                is True
            )
        except Exception:
            return False

    def _base_audit(
        self,
        *,
        request_id: str | None,
        operation: str,
        result: str,
        reason: str,
        http_status: int | None,
        peer_ip: str | None = None,
        peer_uid: int | None = None,
        agent_id: str | None = None,
        agent_name: str | None = None,
        key_id: str | None = None,
        item_name: str | None = None,
        item_name_digest: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Audit rows are a public projection of private key state. Keep exact
        # identity comparison in the keystore, but never copy a malformed or
        # credential-shaped legacy label into durable audit history. The fixed
        # marker is written only at this validated-record boundary; reports use
        # it as provenance instead of trusting syntax from old rows.
        safe_agent_id = agent_id if valid_agent_id(agent_id) else None
        safe_agent_name = sanitize_label(agent_name) if isinstance(agent_name, str) else None
        rec: dict[str, Any] = {
            "ts": _utc_iso(self.clock),
            "request_id": request_id,
            "operation": operation,
            "agent_id": safe_agent_id,
            "agent_name": safe_agent_name,
            "key_id": key_id,
            "item_name": item_name,
            "item_name_digest": item_name_digest,
            "peer_ip": peer_ip,
            "peer_uid": peer_uid,
            "result": result,
            "reason": reason,
            "http_status": http_status,
        }
        if safe_agent_id is not None and isinstance(key_id, str) and _KEY_ID_RE.fullmatch(key_id):
            rec["agent_id_provenance"] = "validated_record"
        if extra:
            rec.update(extra)
        return rec

    def _error_response(
        self,
        status: int,
        code: str,
        request_id: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        headers = {"Cache-Control": "no-store"}
        if extra_headers:
            headers.update(extra_headers)
        return HttpResponse(
            status=status,
            body={"error": {"code": code}, "request_id": request_id},
            headers=headers,
        )

    def check_peer_allowed(self, peer_ip: str, request_id: str) -> HttpResponse | None:
        if peer_ip in self.config.allowed_peers:
            return None
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="source_check",
                result="denied",
                reason="source_denied",
                http_status=403,
                peer_ip=peer_ip,
            )
        )
        self._safe_alert(
            self.alerts.record_unknown_source, peer_ip=peer_ip, request_id=request_id
        )
        self._record_metric(403, "source_denied")
        return self._error_response(403, "source_denied", request_id)

    def handle_unknown_route(self, peer_ip: str, *, method_not_allowed: bool = False) -> HttpResponse:
        request_id = _new_request_id()
        denied = self.check_peer_allowed(peer_ip, request_id)
        if denied is not None:
            return denied
        if method_not_allowed:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="http_other",
                    result="denied",
                    reason="method_not_allowed",
                    http_status=405,
                    peer_ip=peer_ip,
                )
            )
            self._record_metric(405, "method_not_allowed")
            return self._error_response(405, "method_not_allowed", request_id)

        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="http_other",
                result="not_found",
                reason="unknown_route",
                http_status=404,
                peer_ip=peer_ip,
            )
        )
        self._record_metric(404, "unknown_route")
        return self._error_response(404, "not_found", request_id)

    def evaluate_health_state(self) -> tuple[int, str]:
        """Compute current health status code and state name."""
        if not self._accepting:
            return 503, "shutting_down"
        if not self.keystore.is_healthy:
            return 503, "state_unavailable"
        if not self.audit.probe_and_recover():
            return 503, "audit_unavailable"
        try:
            self.flush_pending_admin_events()
        except AuditUnavailableError:
            return 503, "audit_unavailable"

        try:
            vault_ok, vault_state = self.vault.check_health()
        except OSError:
            # A profile-lock/open failure is a dependency outage, not a
            # monitor-thread failure. Keep the daemon alive and fail closed.
            vault_ok, vault_state = False, "vault_unavailable"
        if not vault_ok:
            return 503, vault_state
        if vault_state == "ready_stale_sync":
            return 200, "ready_stale_sync"
        return 200, "ready"

    def _health_body(self, state: str, request_id: str) -> dict:
        body: dict = {"state": state, "request_id": request_id}
        if state == "ready_stale_sync":
            age_fn = getattr(self.vault, "last_sync_age_seconds", None)
            age = age_fn() if callable(age_fn) else None
            if age is not None:
                body["last_sync_age_seconds"] = int(age)
        return body

    def handle_health(self, peer_ip: str) -> HttpResponse:
        request_id = _new_request_id()
        denied = self.check_peer_allowed(peer_ip, request_id)
        if denied is not None:
            return denied

        status_code, state = self.poll_health_once()
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="health",
                result="ok" if status_code == 200 else "error",
                reason=state,
                http_status=status_code,
                peer_ip=peer_ip,
            )
        )
        self._record_metric(status_code, state)
        return HttpResponse(
            status=status_code,
            body=self._health_body(state, request_id),
            headers={"Cache-Control": "no-store"},
        )

    def handle_create(self, *, peer_ip: str, auth_header: str | None, content_type: str | None, raw_body: bytes, cancel_event: threading.Event | None = None) -> HttpResponse:
        request_id = _new_request_id()
        arrival = self.clock.monotonic()
        deadline = arrival + self.config.read_timeout_seconds
        rec = None
        role = None
        name = None
        item_type = None
        def finish(
            status: int,
            reason: str,
            *,
            public_code: str | None = None,
            extra_fields: dict[str, Any] | None = None,
        ) -> HttpResponse:
            outcome = (
                "created"
                if status == 201
                else "denied"
                if status < 500 and status != 499
                else "error"
            )
            extra: dict[str, Any] = {
                "item_type": item_type,
                "outcome": outcome,
                "role": role,
            }
            if extra_fields:
                extra.update(extra_fields)
            record = self._base_audit(request_id=request_id, operation="secret_create", result=outcome,
                reason=reason, http_status=status, peer_ip=peer_ip,
                agent_id=rec.agent_id if rec else None, agent_name=rec.agent_name if rec else None,
                key_id=rec.key_id if rec else None, item_name=name, extra=extra)
            audited = self._safe_audit(record)
            self._safe_alert(self.alerts.record_write, peer_ip=peer_ip, request_id=request_id,
                agent_id=rec.agent_id if rec else None, key_id=rec.key_id if rec else None, outcome=outcome)
            if not audited:
                metric_reason = (
                    "audit_unavailable_after_commit"
                    if status == 201
                    else "audit_unavailable"
                )
                status, reason, public_code = 503, metric_reason, "unavailable"
            self._record_metric(status, reason)
            if status == 201:
                return HttpResponse(status=201, body={"request_id": request_id}, headers={"Cache-Control": "no-store"})
            if status in (499, 503):
                status = 503
                public_code = "unavailable"
            return self._error_response(status, public_code or reason, request_id)
        if peer_ip not in self.config.allowed_peers:
            return finish(403, "source_denied")
        if not self.keystore.is_healthy:
            return finish(503, "unavailable")
        _, token = extract_bearer_token(auth_header)
        try:
            auth = self.keystore.authenticate_token(token)
        except StateUnavailableError:
            return finish(503, "unavailable")
        if auth.status != "valid" or auth.record is None:
            return finish(401, "unauthorized")
        rec = auth.record
        try:
            role = self.keystore.get_agent_role(rec.agent_id)
            authorized = self.keystore.authorize_action(rec, "secret_create")
        except StateUnavailableError:
            return finish(503, "unavailable")
        if not authorized:
            return finish(403, "forbidden")
        try:
            if not content_type or content_type.split(";", 1)[0].strip().lower() != "application/json" or not raw_body or len(raw_body) > self.config.max_body_bytes:
                raise ValueError()
            data = json.loads(raw_body.decode("utf-8"), object_pairs_hook=_no_duplicate_keys_hook, parse_constant=_reject_json_constant)
            if not isinstance(data, dict) or set(data) - {"name", "type", "username", "password", "uri", "notes"}:
                raise ValueError()
            for field_val in data.values():
                if not isinstance(field_val, str):
                    raise ValueError()
                field_val.encode("utf-8")
            candidate = data.get("name")
            kind = data.get("type")
            if not isinstance(candidate, str) or not candidate.strip() or _has_control_chars(candidate) or len(candidate.encode("utf-8")) > self.config.max_item_name_bytes:
                raise ValueError()
            if kind == "login":
                if set(data) - {"name", "type", "username", "password", "uri"} or not isinstance(data.get("password"), str) or not data["password"] or any(not isinstance(data[k], str) for k in ("username", "uri") if k in data):
                    raise ValueError()
                item = {"name": candidate, "type": 1, "login": {k: data[k] for k in ("username", "password") if k in data}}
                if "uri" in data:
                    item["login"]["uris"] = [{"uri": data["uri"]}]
            elif kind == "secure_note":
                if set(data) != {"name", "type", "notes"} or not isinstance(data["notes"], str) or not data["notes"]:
                    raise ValueError()
                item = {"name": candidate, "type": 2, "secureNote": {"type": 0}, "notes": data["notes"]}
            else:
                raise ValueError()
            name, item_type = candidate, kind
        except (ValueError, UnicodeError, TypeError):
            return finish(400, "bad_request")
        if not self._accepting:
            return finish(503, "shutting_down")
        if cancel_event is not None and cancel_event.is_set():
            return finish(499, "cancelled_before_write")
        if not self.audit.probe_and_recover():
            return finish(503, "audit_unavailable")
        try:
            self.audit.write(self._base_audit(
                request_id=request_id, operation="secret_create", result="pending",
                reason="write_started", http_status=None, peer_ip=peer_ip,
                agent_id=rec.agent_id, agent_name=rec.agent_name, key_id=rec.key_id,
                item_name=name, extra={"item_type": item_type, "outcome": "pending", "role": role},
            ))
        except AuditUnavailableError:
            return finish(503, "audit_unavailable")
        try:
            self._acquire_lock_until(
                self._release_lock, deadline, cancel_event=cancel_event
            )
        except RequestCancelledError:
            return finish(499, "cancelled_before_write")
        except VaultUnavailableError:
            return finish(503, "read_timeout")
        try:
            with self._held_lock(self._release_lock):
                current = self.keystore.get_key(rec.key_id)
                role = self.keystore.get_agent_role(rec.agent_id)
                if current is None or current.is_revoked or not self.keystore.authorize_action(current, "secret_create"):
                    return finish(403, "forbidden")
                if cancel_event is not None and cancel_event.is_set():
                    return finish(499, "cancelled_before_write")
                with self._lock_until(
                    self._worker_lock, deadline, cancel_event=cancel_event
                ):
                    if cancel_event is not None and cancel_event.is_set():
                        return finish(499, "cancelled_before_write")
                    remaining = deadline - self.clock.monotonic()
                    if remaining <= 0:
                        raise VaultUnavailableError("read_timeout")
                    vault_clock = getattr(self.vault, "_clock", None)
                    vault_deadline = (
                        deadline
                        if vault_clock is None or vault_clock is self.clock
                        else None
                    )
                    create_kw: dict[str, Any] = {
                        "timeout_seconds": remaining,
                        "deadline": vault_deadline,
                        "cancel_event": cancel_event,
                    }
                    if getattr(self.vault, "_accepts_request_id", False):
                        create_kw["request_id"] = request_id
                    self.vault.create_item(item, **create_kw)
        except RequestCancelledError as exc:
            cancel_reason = (
                exc.reason
                if exc.reason
                in ("cancelled_before_write", "cancelled_after_folder_create")
                else "cancelled_before_write"
            )
            extra_cancel = (
                {"mutation_phase": cancel_reason}
                if cancel_reason == "cancelled_after_folder_create"
                else None
            )
            return finish(499, cancel_reason, extra_fields=extra_cancel)
        except FileExistsError:
            return finish(409, "conflict")
        except VaultError as exc:
            preserved_reasons = (
                "read_timeout",
                "bw_timeout",
                "profile_guard_failed",
                "create_malformed_response",
                "pending_mutation_unreconciled",
                "pending_mutation_ledger_failed",
                "pending_mutation_ledger_full",
            )
            reason = exc.reason if exc.reason in preserved_reasons else exc.health_state
            extra_err: dict[str, Any] = {}
            if exc.reason != reason:
                extra_err["vault_reason"] = exc.reason
            mutation_phase = getattr(exc, "mutation_phase", None)
            if isinstance(mutation_phase, str) and mutation_phase:
                extra_err["mutation_phase"] = mutation_phase
            return finish(503, reason, extra_fields=extra_err or None)
        except StateUnavailableError:
            return finish(503, "state_unavailable")
        return finish(201, "created")

    def handle_fetch(
        self,
        *,
        peer_ip: str,
        auth_header: str | None,
        content_type: str | None,
        raw_body: bytes,
        cancel_event: threading.Event | None = None,
    ) -> HttpResponse:
        request_id = _new_request_id()
        arrival = self.clock.monotonic()
        deadline = arrival + self.config.read_timeout_seconds

        # 1. Peer policy check (before credentials or input parsing).
        denied = self.check_peer_allowed(peer_ip, request_id)
        if denied is not None:
            return denied

        # 2. Keystore availability check (fail closed if verifier key missing or DB corrupt).
        if not self.keystore.is_healthy:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="fetch",
                    result="error",
                    reason="state_unavailable",
                    http_status=503,
                    peer_ip=peer_ip,
                )
            )
            self._record_fetch_result(503, "state_unavailable")
            return self._error_response(503, "unavailable", request_id)

        # 3. Credential authentication (uniform 401 before input/scope/vault lookup).
        hdr_status, token = extract_bearer_token(auth_header)
        if hdr_status != "present":
            reason = (
                "missing_credentials"
                if hdr_status == "missing"
                else "malformed_credentials"
            )
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="fetch",
                    result="denied",
                    reason=reason,
                    http_status=401,
                    peer_ip=peer_ip,
                )
            )
            self._safe_alert(
                self.alerts.record_auth_or_scope_denial,
                peer_ip=peer_ip,
                request_id=request_id,
            )
            self._record_fetch_result(401, reason)
            return self._error_response(401, "unauthorized", request_id)

        try:
            auth = self.keystore.authenticate_token(token)
        except StateUnavailableError:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="fetch",
                    result="error",
                    reason="state_unavailable",
                    http_status=503,
                    peer_ip=peer_ip,
                )
            )
            self._record_fetch_result(503, "state_unavailable")
            return self._error_response(503, "unavailable", request_id)

        if auth.status != "valid" or auth.record is None:
            if auth.status == "revoked" and auth.record is not None:
                rec = auth.record
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation="fetch",
                        result="revoked",
                        reason="key_revoked",
                        http_status=401,
                        peer_ip=peer_ip,
                        agent_id=rec.agent_id,
                        agent_name=rec.agent_name,
                        key_id=rec.key_id,
                    )
                )
                self._safe_alert(
                    self.alerts.record_auth_or_scope_denial,
                    peer_ip=peer_ip,
                    request_id=request_id,
                    verified_agent_id=rec.agent_id,
                    verified_key_id=rec.key_id,
                )
                self._record_fetch_result(401, "key_revoked")
            else:
                reason = (
                    "malformed_credentials"
                    if auth.status == "malformed"
                    else "invalid_credentials"
                )
                # Unverified key IDs are NEVER copied into audit or implicated in alerts.
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation="fetch",
                        result="denied",
                        reason=reason,
                        http_status=401,
                        peer_ip=peer_ip,
                    )
                )
                self._safe_alert(
                    self.alerts.record_auth_or_scope_denial,
                    peer_ip=peer_ip,
                    request_id=request_id,
                )
                self._record_fetch_result(401, reason)
            return self._error_response(401, "unauthorized", request_id)

        rec = auth.record

        # 4. Input validation (400 bad_request).
        try:
            request = parse_fetch_request(
                content_type,
                raw_body,
                max_body_bytes=self.config.max_body_bytes,
                max_item_name_bytes=self.config.max_item_name_bytes,
                max_field_name_bytes=self.config.max_field_name_bytes,
            )
        except ValueError as exc:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="fetch",
                    result="error",
                    reason=f"bad_request:{exc}",
                    http_status=400,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                )
            )
            self._record_fetch_result(400, "bad_request")
            return self._error_response(400, "bad_request", request_id)

        item_name = request.name
        selector = request.selector
        is_check = request.is_check
        match_username = request.match_username
        item_id = request.item_id

        operation = "check" if is_check else "fetch"
        name_digest = self.keystore.name_digest(item_name)

        # 5. Scope check (404 not_found identical to absent item; skips vault lookup!).
        if not rec.permits(item_name):
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="denied",
                    reason="scope_denied",
                    http_status=404,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name=None,
                    item_name_digest=name_digest,
                )
            )
            self._safe_alert(
                self.alerts.record_auth_or_scope_denial,
                peer_ip=peer_ip,
                request_id=request_id,
                verified_agent_id=rec.agent_id,
                verified_key_id=rec.key_id,
            )
            self._record_fetch_result(404, "scope_denied")
            return self._error_response(404, "not_found", request_id)

        # 6. Rate limit check (60 admitted fetch/check requests per rolling 60s).
        allowed, retry_after = self.rate_limiter.check_and_record(rec.key_id)
        if not allowed:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="denied",
                    reason="rate_limited",
                    http_status=429,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name=None,
                    item_name_digest=name_digest,
                )
            )
            self._record_fetch_result(429, "rate_limited")
            return self._error_response(
                429,
                "rate_limited",
                request_id,
                extra_headers={"Retry-After": str(retry_after)},
            )

        # 7. Dependency & bounded queue checks.
        if not self._accepting:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="error",
                    reason="shutting_down",
                    http_status=503,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name_digest=name_digest,
                )
            )
            self._record_fetch_result(503, "shutting_down")
            return self._error_response(503, "unavailable", request_id)

        if not self.audit.is_healthy and not self.audit.probe_and_recover():
            self._record_fetch_result(503, "audit_unavailable")
            return self._error_response(503, "unavailable", request_id)

        # Bounded queue admission (max 8 queued reads waiting for 1 serialized CLI worker).
        with self._queue_cond:
            if not self._accepting:
                self._record_fetch_result(503, "shutting_down")
                return self._error_response(503, "unavailable", request_id)
            if self._worker_busy and self._queued_reads >= self.config.max_queued_reads:
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="error",
                        reason="queue_full",
                        http_status=503,
                        peer_ip=peer_ip,
                        agent_id=rec.agent_id,
                        agent_name=rec.agent_name,
                        key_id=rec.key_id,
                        item_name_digest=name_digest,
                    )
                )
                self._record_fetch_result(503, "queue_full")
                return self._error_response(503, "unavailable", request_id)

            self._queued_reads += 1
            try:
                while self._worker_busy:
                    if cancel_event is not None and cancel_event.is_set():
                        self._safe_audit(
                            self._base_audit(
                                request_id=request_id,
                                operation=operation,
                                result="error",
                                reason="cancelled_in_queue",
                                http_status=499,
                                peer_ip=peer_ip,
                                agent_id=rec.agent_id,
                                agent_name=rec.agent_name,
                                key_id=rec.key_id,
                                item_name_digest=name_digest,
                            )
                        )
                        self._record_fetch_result(499, "cancelled")
                        return self._error_response(503, "unavailable", request_id)
                    rem = deadline - self.clock.monotonic()
                    if rem <= 0:
                        self._safe_audit(
                            self._base_audit(
                                request_id=request_id,
                                operation=operation,
                                result="error",
                                reason="queue_timeout",
                                http_status=503,
                                peer_ip=peer_ip,
                                agent_id=rec.agent_id,
                                agent_name=rec.agent_name,
                                key_id=rec.key_id,
                                item_name_digest=name_digest,
                            )
                        )
                        self._record_fetch_result(503, "queue_timeout")
                        return self._error_response(503, "unavailable", request_id)
                    self._queue_cond.wait(timeout=min(rem, 0.05))
                self._worker_busy = True
            finally:
                self._queued_reads -= 1

        value: str | None = None
        try:
            if cancel_event is not None and cancel_event.is_set():
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="error",
                        reason="cancelled_before_lookup",
                        http_status=499,
                        peer_ip=peer_ip,
                        agent_id=rec.agent_id,
                        agent_name=rec.agent_name,
                        key_id=rec.key_id,
                        item_name_digest=name_digest,
                    )
                )
                self._record_fetch_result(499, "cancelled")
                return self._error_response(503, "unavailable", request_id)

            rem = (arrival + self.config.read_timeout_seconds) - self.clock.monotonic()
            if rem <= 0:
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="error",
                        reason="read_timeout",
                        http_status=503,
                        peer_ip=peer_ip,
                        agent_id=rec.agent_id,
                        agent_name=rec.agent_name,
                        key_id=rec.key_id,
                        item_name_digest=name_digest,
                    )
                )
                self._record_fetch_result(503, "read_timeout")
                return self._error_response(503, "unavailable", request_id)

            with self._lock_until(self._worker_lock, deadline):
                value = self.vault.fetch_field(
                    item_name,
                    selector,
                    arrival_monotonic=arrival,
                    # Vault adapters derive the absolute deadline from the
                    # original arrival timestamp; passing the full request
                    # budget avoids shortening it by queue wait time.
                    timeout_seconds=self.config.read_timeout_seconds,
                    max_value_bytes=self.config.max_value_bytes,
                    match_username=match_username,
                    item_id=item_id,
                )
        except ItemNotFoundError as exc:
            # Missing item/field is NOT an auth/scope denial; returns identical 404 shape.
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="not_found",
                    reason=exc.reason,
                    http_status=404,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name=None,
                    item_name_digest=name_digest,
                )
            )
            self._record_fetch_result(404, exc.reason)
            return self._error_response(404, "not_found", request_id)
        except AmbiguousMatchError as exc:
            candidate_count = None
            response: HttpResponse | None = None
            if exc.reason == "ambiguous_item":
                # Structured 409: id/username/type only, capped at 25, never
                # a value.  The scope check already passed for this name.
                body, candidate_count = ambiguous_item_body(request_id, exc.candidates)
                response = HttpResponse(
                    status=409, body=body, headers={"Cache-Control": "no-store"}
                )
            extra = {"candidate_count": candidate_count} if candidate_count is not None else None
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="error",
                    reason=exc.reason,
                    http_status=409,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name=None,
                    item_name_digest=name_digest,
                    extra=extra,
                )
            )
            self._record_fetch_result(409, exc.reason)
            if response is not None:
                return response
            return self._error_response(409, "ambiguous", request_id)
        except UnsupportedValueError as exc:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="error",
                    reason=exc.reason,
                    http_status=409,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name=None,
                    item_name_digest=name_digest,
                )
            )
            self._record_fetch_result(409, exc.reason)
            return self._error_response(409, "unsupported_value", request_id)
        except VaultError as exc:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="error",
                    reason=exc.health_state,
                    http_status=503,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name=None,
                    item_name_digest=name_digest,
                )
            )
            self._record_fetch_result(503, exc.health_state)
            return self._error_response(503, "unavailable", request_id)
        finally:
            with self._queue_cond:
                self._worker_busy = False
                self._queue_cond.notify()

        # 8. Optional test hook right before final release lock (T05 revocation race).
        if self.pre_release_hook is not None:
            self.pre_release_hook(request_id, rec.key_id, item_name)

        # Pre-release cancellation check: if cancelled before release commit, withhold value.
        if cancel_event is not None and cancel_event.is_set():
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="error",
                    reason="cancelled_before_release",
                    http_status=499,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name_digest=name_digest,
                )
            )
            self._record_fetch_result(499, "cancelled")
            return self._error_response(503, "unavailable", request_id)

        # 9. Final release check + durable audit-before-release serialized against revocation.
        try:
            self._acquire_lock_until(self._release_lock, deadline)
        except VaultUnavailableError:
            self._record_fetch_result(503, "read_timeout")
            return self._error_response(503, "unavailable", request_id)
        with self._held_lock(self._release_lock):
            try:
                latest_rec = self.keystore.get_key(rec.key_id)
            except StateUnavailableError:
                self._record_fetch_result(503, "state_unavailable")
                return self._error_response(503, "unavailable", request_id)

            if latest_rec is None or latest_rec.is_revoked:
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="revoked",
                        reason="key_revoked_pre_release",
                        http_status=401,
                        peer_ip=peer_ip,
                        agent_id=rec.agent_id,
                        agent_name=rec.agent_name,
                        key_id=rec.key_id,
                        item_name=None,
                        item_name_digest=name_digest,
                    )
                )
                self._safe_alert(
                    self.alerts.record_auth_or_scope_denial,
                    peer_ip=peer_ip,
                    request_id=request_id,
                    verified_agent_id=rec.agent_id,
                    verified_key_id=rec.key_id,
                )
                self._record_fetch_result(401, "key_revoked")
                return self._error_response(401, "unauthorized", request_id)

            if not latest_rec.permits(item_name):
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="denied",
                        reason="scope_denied",
                        http_status=404,
                        peer_ip=peer_ip,
                        agent_id=latest_rec.agent_id,
                        agent_name=latest_rec.agent_name,
                        key_id=latest_rec.key_id,
                        item_name=None,
                        item_name_digest=name_digest,
                    )
                )
                self._safe_alert(
                    self.alerts.record_auth_or_scope_denial,
                    peer_ip=peer_ip,
                    request_id=request_id,
                    verified_agent_id=latest_rec.agent_id,
                    verified_key_id=latest_rec.key_id,
                )
                self._record_fetch_result(404, "scope_denied")
                return self._error_response(404, "not_found", request_id)

            # Durable success audit MUST succeed before releasing the secret value!
            try:
                self.audit.write(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="ok",
                        reason="ok",
                        http_status=200,
                        peer_ip=peer_ip,
                        agent_id=latest_rec.agent_id,
                        agent_name=latest_rec.agent_name,
                        key_id=latest_rec.key_id,
                        item_name=item_name,
                        item_name_digest=name_digest,
                    )
                )
            except AuditUnavailableError:
                self._record_fetch_result(503, "audit_unavailable")
                return self._error_response(503, "unavailable", request_id)

            try:
                self.alerts.record_successful_read(
                    agent_id=latest_rec.agent_id,
                    key_id=latest_rec.key_id,
                    item_name=item_name,
                    peer_ip=peer_ip,
                    request_id=request_id,
                )
            except Exception:
                # Alert I/O failure after durable ok audit commit must not abort the
                # already-authorized 200 JSON response or emit an unhandled traceback.
                pass

            # Build response payload inside release lock, release lock BEFORE socket write.
            if is_check:
                body: dict[str, Any] = {"ok": True, "request_id": request_id}
            else:
                assert value is not None
                body = {"value": value, "request_id": request_id}

        latency_ms = (self.clock.monotonic() - arrival) * 1000.0
        self._record_fetch_result(200, "ok", latency_ms=latency_ms)
        return HttpResponse(
            status=200,
            body=body,
            headers={"Cache-Control": "no-store"},
        )

    # --- v1.2.2: rename, search, list, and admin inventory ---

    def _admit_request(
        self,
        *,
        peer_ip: str,
        auth_header: str | None,
        request_id: str,
        operation: str,
    ) -> tuple[KeyRecord | None, HttpResponse | None]:
        """Peer, keystore, and credential checks for the rename/search/list endpoints.

        Mirrors the fetch pipeline's precedence: peer policy, keystore health,
        then a uniform 401 before any input parsing or scope decision.
        """
        denied = self.check_peer_allowed(peer_ip, request_id)
        if denied is not None:
            return None, denied
        if not self.keystore.is_healthy:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="error",
                    reason="state_unavailable",
                    http_status=503,
                    peer_ip=peer_ip,
                )
            )
            self._record_metric(503, "state_unavailable")
            return None, self._error_response(503, "unavailable", request_id)
        _, token = extract_bearer_token(auth_header)
        try:
            auth = self.keystore.authenticate_token(token)
        except StateUnavailableError:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="error",
                    reason="state_unavailable",
                    http_status=503,
                    peer_ip=peer_ip,
                )
            )
            self._record_metric(503, "state_unavailable")
            return None, self._error_response(503, "unavailable", request_id)
        if auth.status != "valid" or auth.record is None:
            if auth.status == "revoked" and auth.record is not None:
                # Unverified key IDs are never copied into audit or alerts;
                # a revoked key is verified and may be named.
                revoked = auth.record
                reason = "key_revoked"
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="revoked",
                        reason=reason,
                        http_status=401,
                        peer_ip=peer_ip,
                        agent_id=revoked.agent_id,
                        agent_name=revoked.agent_name,
                        key_id=revoked.key_id,
                    )
                )
                self._safe_alert(
                    self.alerts.record_auth_or_scope_denial,
                    peer_ip=peer_ip,
                    request_id=request_id,
                    verified_agent_id=revoked.agent_id,
                    verified_key_id=revoked.key_id,
                )
            else:
                reason = (
                    "malformed_credentials"
                    if auth.status == "malformed"
                    else "invalid_credentials"
                )
                self._safe_audit(
                    self._base_audit(
                        request_id=request_id,
                        operation=operation,
                        result="denied",
                        reason=reason,
                        http_status=401,
                        peer_ip=peer_ip,
                    )
                )
                self._safe_alert(
                    self.alerts.record_auth_or_scope_denial,
                    peer_ip=peer_ip,
                    request_id=request_id,
                )
            self._record_metric(401, reason)
            return None, self._error_response(401, "unauthorized", request_id)
        return auth.record, None

    def _record_verified_denial(self, rec: KeyRecord, *, peer_ip: str, request_id: str) -> None:
        self._safe_alert(
            self.alerts.record_auth_or_scope_denial,
            peer_ip=peer_ip,
            request_id=request_id,
            verified_agent_id=rec.agent_id,
            verified_key_id=rec.key_id,
        )

    @contextmanager
    def _read_admission(
        self, *, deadline: float, cancel_event: threading.Event | None
    ):
        """Bounded queue admission plus the single CLI worker for catalog reads.

        Search, list, and the admin inventory share the fetch pipeline's
        bounded queue (max 8 queued reads behind one serialized worker) so a
        metadata read can never run ``bw`` concurrently with a fetch.
        """
        with self._queue_cond:
            if not self._accepting:
                raise _ReadRejected("shutting_down")
            if self._worker_busy and self._queued_reads >= self.config.max_queued_reads:
                raise _ReadRejected("queue_full")
            self._queued_reads += 1
            try:
                while self._worker_busy:
                    if cancel_event is not None and cancel_event.is_set():
                        raise _ReadRejected("cancelled_in_queue")
                    rem = deadline - self.clock.monotonic()
                    if rem <= 0:
                        raise _ReadRejected("queue_timeout")
                    self._queue_cond.wait(timeout=min(rem, 0.05))
                self._worker_busy = True
            finally:
                self._queued_reads -= 1
        try:
            if cancel_event is not None and cancel_event.is_set():
                raise _ReadRejected("cancelled_before_lookup")
            self._acquire_lock_until(self._worker_lock, deadline)
            try:
                yield
            finally:
                self._worker_lock.release()
        finally:
            with self._queue_cond:
                self._worker_busy = False
                self._queue_cond.notify()

    def _load_catalog(
        self,
        *,
        arrival: float,
        deadline: float,
        cancel_event: threading.Event | None,
        include_collections: bool,
    ) -> VaultCatalog:
        with self._read_admission(deadline=deadline, cancel_event=cancel_event):
            return self.vault.list_items(
                arrival_monotonic=arrival,
                timeout_seconds=self.config.read_timeout_seconds,
                include_collections=include_collections,
            )

    def handle_rename(
        self,
        *,
        peer_ip: str,
        auth_header: str | None,
        content_type: str | None,
        raw_body: bytes,
        cancel_event: threading.Event | None = None,
    ) -> HttpResponse:
        """POST /v1/secrets/rename: change only the name of exactly one in-scope item."""
        request_id = _new_request_id()
        arrival = self.clock.monotonic()
        deadline = arrival + self.config.read_timeout_seconds
        operation = "rename"
        rec: KeyRecord | None = None
        role: str | None = None
        name: str | None = None
        new_name: str | None = None
        name_digest: str | None = None
        new_name_digest: str | None = None
        renamed_item_id: str | None = None

        def finish(
            status: int,
            reason: str,
            *,
            public_code: str | None = None,
            candidates: list[dict[str, Any]] | None = None,
            retry_after: int | None = None,
            extra_fields: dict[str, Any] | None = None,
        ) -> HttpResponse:
            if status == 200:
                result, outcome = "ok", "renamed"
            elif status == 404:
                result, outcome = "not_found", "denied"
            elif status < 500 and status != 499:
                result, outcome = "denied", "denied"
            else:
                result, outcome = "error", "error"
            body: dict[str, Any] | None = None
            extra: dict[str, Any] = {"outcome": outcome, "role": role}
            if new_name_digest is not None:
                extra["new_name_digest"] = new_name_digest
            if status == 409 and reason == "ambiguous_item":
                # Structured 409: id/username/type only, capped at 25.  Audit
                # records the count, never a username.
                body, extra["candidate_count"] = ambiguous_item_body(request_id, candidates)
            if extra_fields:
                extra.update(extra_fields)
            audited = self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result=result,
                    reason=reason,
                    http_status=status,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id if rec else None,
                    agent_name=rec.agent_name if rec else None,
                    key_id=rec.key_id if rec else None,
                    item_name=new_name if status == 200 else None,
                    item_name_digest=name_digest,
                    extra={**extra, "old_name": name} if status == 200 else extra,
                )
            )
            self._safe_alert(
                self.alerts.record_write,
                rule="secret_rename",
                peer_ip=peer_ip,
                request_id=request_id,
                agent_id=rec.agent_id if rec else None,
                key_id=rec.key_id if rec else None,
                outcome=outcome,
            )
            if not audited:
                metric_reason = (
                    "audit_unavailable_after_commit"
                    if status == 200
                    else "audit_unavailable"
                )
                status, reason, body = 503, metric_reason, None
            self._record_metric(status, reason)
            if status == 409 and body is not None:
                return HttpResponse(
                    status=409, body=body, headers={"Cache-Control": "no-store"}
                )
            if status == 200:
                if not _is_strict_uuid(renamed_item_id):
                    return self._error_response(503, "unavailable", request_id)
                return HttpResponse(
                    status=200,
                    body={
                        "item_id": renamed_item_id,
                        "old_name": name,
                        "new_name": new_name,
                        "request_id": request_id,
                    },
                    headers={"Cache-Control": "no-store"},
                )
            if status in (499, 503):
                public_code = "unavailable"
                status = 503
            headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
            return self._error_response(status, public_code or reason, request_id, extra_headers=headers)

        rec, denied = self._admit_request(
            peer_ip=peer_ip,
            auth_header=auth_header,
            request_id=request_id,
            operation=operation,
        )
        if denied is not None:
            return denied
        assert rec is not None

        # RBAC precedes input parsing, like the create endpoint.
        try:
            role = self.keystore.get_agent_role(rec.agent_id)
            authorized = self.keystore.authorize_action(rec, "secret_rename")
        except StateUnavailableError:
            return finish(503, "state_unavailable")
        if not authorized:
            self._record_verified_denial(rec, peer_ip=peer_ip, request_id=request_id)
            return finish(403, "role_denied")

        try:
            request = parse_and_validate_rename_body(
                content_type,
                raw_body,
                max_body_bytes=self.config.max_body_bytes,
                max_item_name_bytes=self.config.max_item_name_bytes,
            )
        except ValueError as exc:
            return finish(400, f"bad_request:{exc}", public_code="bad_request")
        name = request.name
        new_name = request.new_name
        name_digest = self.keystore.name_digest(name)
        new_name_digest = self.keystore.name_digest(new_name)

        # Both names must be in scope before any vault lookup.  An out-of-scope
        # old or new name is a 403, not a probe of what exists.
        if not (scope_permits(rec.scopes, name) and scope_permits(rec.scopes, new_name)):
            self._record_verified_denial(rec, peer_ip=peer_ip, request_id=request_id)
            return finish(403, "scope_denied")

        allowed, retry_after = self.rate_limiter.check_and_record(rec.key_id)
        if not allowed:
            return finish(429, "rate_limited", retry_after=retry_after)
        if not self._accepting:
            return finish(503, "shutting_down")
        if cancel_event is not None and cancel_event.is_set():
            return finish(499, "cancelled_before_write")
        if not self.audit.is_healthy and not self.audit.probe_and_recover():
            return finish(503, "audit_unavailable")

        # Durable "write started" record before the vault is touched.
        try:
            self.audit.write(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result="pending",
                    reason="write_started",
                    http_status=None,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id,
                    agent_name=rec.agent_name,
                    key_id=rec.key_id,
                    item_name=None,
                    item_name_digest=name_digest,
                    extra={
                        "outcome": "pending",
                        "role": role,
                        "new_name_digest": new_name_digest,
                    },
                )
            )
        except AuditUnavailableError:
            return finish(503, "unavailable")

        try:
            self._acquire_lock_until(
                self._release_lock, deadline, cancel_event=cancel_event
            )
        except RequestCancelledError:
            return finish(499, "cancelled_before_write")
        except VaultUnavailableError:
            return finish(503, "read_timeout")
        with self._held_lock(self._release_lock):
            # Re-check revocation, role, and scope under the release lock so a
            # concurrent revoke/role change serializes with the write.
            try:
                current = self.keystore.get_key(rec.key_id)
                role = self.keystore.get_agent_role(rec.agent_id)
                authorized = (
                    current is not None
                    and not current.is_revoked
                    and self.keystore.authorize_action(current, "secret_rename")
                )
            except StateUnavailableError:
                return finish(503, "state_unavailable")
            if current is None or current.is_revoked:
                self._record_verified_denial(rec, peer_ip=peer_ip, request_id=request_id)
                return finish(401, "key_revoked", public_code="unauthorized")
            if not authorized:
                self._record_verified_denial(rec, peer_ip=peer_ip, request_id=request_id)
                return finish(403, "role_denied")
            if not (
                scope_permits(current.scopes, name)
                and scope_permits(current.scopes, new_name)
            ):
                self._record_verified_denial(rec, peer_ip=peer_ip, request_id=request_id)
                return finish(403, "scope_denied")
            if cancel_event is not None and cancel_event.is_set():
                return finish(499, "cancelled_before_write")
            try:
                with self._lock_until(
                    self._worker_lock, deadline, cancel_event=cancel_event
                ):
                    if cancel_event is not None and cancel_event.is_set():
                        return finish(499, "cancelled_before_write")
                    remaining = deadline - self.clock.monotonic()
                    if remaining <= 0:
                        return finish(503, "read_timeout")
                    vault_clock = getattr(self.vault, "_clock", None)
                    vault_deadline = (
                        deadline
                        if vault_clock is None or vault_clock is self.clock
                        else None
                    )
                    rename_kw: dict[str, Any] = {
                        "name": name,
                        "new_name": new_name,
                        "match_username": request.match_username,
                        "item_id": request.item_id,
                        "timeout_seconds": remaining,
                        "deadline": vault_deadline,
                        "cancel_event": cancel_event,
                    }
                    if getattr(self.vault, "_accepts_request_id", False):
                        rename_kw["request_id"] = request_id
                    result = self.vault.rename_item(**rename_kw)
            except RequestCancelledError:
                return finish(499, "cancelled_before_write")
            except ItemNotFoundError as exc:
                return finish(404, exc.reason, public_code="not_found")
            except AmbiguousMatchError as exc:
                if exc.reason == "ambiguous_item" and any(
                    not isinstance(cand, dict) or not _is_strict_uuid(cand.get("item_id"))
                    for cand in (exc.candidates or [])
                ):
                    return finish(503, "vault_unavailable")
                return finish(409, exc.reason, candidates=exc.candidates)
            except (TargetNameExistsError, FileExistsError):
                return finish(409, "target_name_exists")
            except VaultError as exc:
                mutation_phase = getattr(exc, "mutation_phase", None)
                if mutation_phase in (
                    "edit_committed_refresh_failed",
                    "edit_committed_ledger_failed",
                    "edit_committed",
                ):
                    return finish(
                        503,
                        mutation_phase,
                        extra_fields={
                            "mutation_phase": mutation_phase,
                            "vault_reason": exc.reason,
                        },
                    )
                rename_preserved_reasons = (
                    "read_timeout",
                    "pending_mutation_unreconciled",
                    "pending_mutation_ledger_failed",
                    "pending_mutation_ledger_full",
                )
                reason = (
                    exc.reason
                    if exc.reason in rename_preserved_reasons
                    else exc.health_state
                )
                extra_rename = (
                    {"mutation_phase": mutation_phase}
                    if isinstance(mutation_phase, str) and mutation_phase
                    else None
                )
                return finish(503, reason, extra_fields=extra_rename)
        if not isinstance(result, dict) or not _is_strict_uuid(result.get("item_id")):
            return finish(503, "vault_unavailable")
        renamed_item_id = result["item_id"]
        return finish(200, "ok")

    def handle_search(
        self,
        *,
        peer_ip: str,
        auth_header: str | None,
        content_type: str | None,
        raw_body: bytes,
        cancel_event: threading.Event | None = None,
    ) -> HttpResponse:
        """POST /v1/secrets/search: name substring and/or tag over in-scope items."""
        request_id = _new_request_id()
        arrival = self.clock.monotonic()
        deadline = arrival + self.config.read_timeout_seconds
        operation = "search"
        rec: KeyRecord | None = None

        def finish(
            status: int,
            reason: str,
            *,
            body: dict[str, Any] | None = None,
            extra: dict[str, Any] | None = None,
            retry_after: int | None = None,
        ) -> HttpResponse:
            result = "ok" if status == 200 else "denied" if status in (401, 403, 429) else "error"
            audited = self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result=result,
                    reason=reason,
                    http_status=status,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id if rec else None,
                    agent_name=rec.agent_name if rec else None,
                    key_id=rec.key_id if rec else None,
                    extra=extra,
                )
            )
            if not audited and status == 200:
                status, reason, body = 503, "unavailable", None
            self._record_metric(status, reason)
            if status == 200 and body is not None:
                return HttpResponse(
                    status=200, body=body, headers={"Cache-Control": "no-store"}
                )
            headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
            if status in (499, 503):
                return self._error_response(503, "unavailable", request_id, extra_headers=headers)
            return self._error_response(status, reason, request_id, extra_headers=headers)

        rec, denied = self._admit_request(
            peer_ip=peer_ip,
            auth_header=auth_header,
            request_id=request_id,
            operation=operation,
        )
        if denied is not None:
            return denied
        assert rec is not None

        try:
            query, tag, limit = parse_and_validate_search_body(
                content_type,
                raw_body,
                max_body_bytes=self.config.max_body_bytes,
                max_text_bytes=self.config.max_item_name_bytes,
            )
        except ValueError as exc:
            return finish(400, f"bad_request:{exc}", extra={"bad_request": True})

        allowed, retry_after = self.rate_limiter.check_and_record(rec.key_id)
        if not allowed:
            return finish(429, "rate_limited", retry_after=retry_after)
        if not self.audit.is_healthy and not self.audit.probe_and_recover():
            return finish(503, "audit_unavailable")

        try:
            catalog = self._load_catalog(
                arrival=arrival,
                deadline=deadline,
                cancel_event=cancel_event,
                include_collections=tag is not None,
            )
        except _ReadRejected as exc:
            cancelled = exc.reason.startswith("cancelled")
            return finish(499 if cancelled else 503, exc.reason)
        except VaultError as exc:
            return finish(503, exc.health_state)

        # Scope filtering happens before any counting: out-of-scope items are
        # never returned and never contribute to total_matched or duplicate flags.
        visible = [
            summary
            for summary in catalog.items
            if scope_permits(rec.scopes, summary.name)
        ]
        duplicates = duplicate_names(visible)
        needle = query.casefold() if query is not None else None
        matched = sort_items(
            [
                summary
                for summary in visible
                if (needle is None or needle in summary.name.casefold())
                and (tag is None or item_has_tag(summary, tag, catalog))
            ]
        )
        truncated = len(matched) > limit
        page = matched[:limit]
        body = {
            "matches": [
                item_search_dict(summary, catalog, duplicate=summary.name in duplicates)
                for summary in page
            ],
            "total_matched": len(matched),
            "truncated": truncated,
            "request_id": request_id,
        }
        return finish(
            200,
            "ok",
            body=body,
            extra={
                "matched": len(matched),
                "returned": len(page),
                "has_query": query is not None,
                "has_tag": tag is not None,
            },
        )

    def handle_list(
        self,
        *,
        peer_ip: str,
        auth_header: str | None,
        content_type: str | None,
        raw_body: bytes,
        cancel_event: threading.Event | None = None,
    ) -> HttpResponse:
        """POST /v1/secrets/list: scope-filtered inventory of visible items."""
        request_id = _new_request_id()
        arrival = self.clock.monotonic()
        deadline = arrival + self.config.read_timeout_seconds
        operation = "list"
        rec: KeyRecord | None = None

        def finish(
            status: int,
            reason: str,
            *,
            body: dict[str, Any] | None = None,
            extra: dict[str, Any] | None = None,
            retry_after: int | None = None,
        ) -> HttpResponse:
            result = "ok" if status == 200 else "denied" if status in (401, 403, 429) else "error"
            audited = self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation=operation,
                    result=result,
                    reason=reason,
                    http_status=status,
                    peer_ip=peer_ip,
                    agent_id=rec.agent_id if rec else None,
                    agent_name=rec.agent_name if rec else None,
                    key_id=rec.key_id if rec else None,
                    extra=extra,
                )
            )
            if not audited and status == 200:
                status, reason, body = 503, "unavailable", None
            self._record_metric(status, reason)
            if status == 200 and body is not None:
                return HttpResponse(
                    status=200, body=body, headers={"Cache-Control": "no-store"}
                )
            headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
            if status in (499, 503):
                return self._error_response(503, "unavailable", request_id, extra_headers=headers)
            return self._error_response(status, reason, request_id, extra_headers=headers)

        rec, denied = self._admit_request(
            peer_ip=peer_ip,
            auth_header=auth_header,
            request_id=request_id,
            operation=operation,
        )
        if denied is not None:
            return denied
        assert rec is not None

        try:
            item_filter, limit, offset = parse_and_validate_list_body(
                content_type, raw_body, max_body_bytes=self.config.max_body_bytes
            )
        except ValueError as exc:
            return finish(400, f"bad_request:{exc}")

        allowed, retry_after = self.rate_limiter.check_and_record(rec.key_id)
        if not allowed:
            return finish(429, "rate_limited", retry_after=retry_after)
        if not self.audit.is_healthy and not self.audit.probe_and_recover():
            return finish(503, "audit_unavailable")

        try:
            catalog = self._load_catalog(
                arrival=arrival,
                deadline=deadline,
                cancel_event=cancel_event,
                include_collections=False,
            )
        except _ReadRejected as exc:
            cancelled = exc.reason.startswith("cancelled")
            return finish(499 if cancelled else 503, exc.reason)
        except VaultError as exc:
            return finish(503, exc.health_state)

        visible = [
            summary
            for summary in catalog.items
            if scope_permits(rec.scopes, summary.name)
        ]
        duplicates = duplicate_names(visible)
        # The vault size is disclosed only to an unscoped key, for which it is
        # already implied by the visible set.
        unscoped = "*" in rec.scopes
        summary = inventory_summary(
            visible, vault_total=len(catalog.items) if unscoped else None
        )
        rows = sort_items(visible)
        if item_filter == "readable":
            rows = [row for row in rows if item_is_readable(row)]
        elif item_filter == "unreadable":
            rows = [row for row in rows if not item_is_readable(row)]
        elif item_filter == "duplicates":
            rows = [row for row in rows if row.name in duplicates]
        truncated = offset + limit < len(rows)
        page = rows[offset : offset + limit]
        body = {
            "summary": summary,
            "items": [
                item_list_dict(row, duplicate=row.name in duplicates) for row in page
            ],
            "truncated": truncated,
            "request_id": request_id,
        }
        return finish(
            200,
            "ok",
            body=body,
            extra={
                "filter": item_filter,
                "offset": offset,
                "returned": len(page),
                "visible_total": summary["visible_total"],
            },
        )

    def admin_inventory(self, *, peer_uid: int) -> dict[str, Any]:
        """Unscoped, value-free full-vault inventory for the local admin socket."""
        request_id = _new_request_id()
        arrival = self.clock.monotonic()
        deadline = arrival + self.config.read_timeout_seconds
        try:
            catalog = self._load_catalog(
                arrival=arrival,
                deadline=deadline,
                cancel_event=None,
                include_collections=False,
            )
        except _ReadRejected as exc:
            reason: str = exc.reason
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="admin_inventory",
                    result="error",
                    reason=reason,
                    http_status=None,
                    peer_uid=peer_uid,
                )
            )
            raise VaultUnavailableError(reason) from None
        except VaultError as exc:
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="admin_inventory",
                    result="error",
                    reason=exc.health_state,
                    http_status=None,
                    peer_uid=peer_uid,
                )
            )
            raise
        items = sort_items(list(catalog.items))
        groups, truncated = duplicate_name_groups(items)
        summary = inventory_summary(items, vault_total=len(items))
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="admin_inventory",
                result="ok",
                reason="ok",
                http_status=None,
                peer_uid=peer_uid,
                extra={
                    "visible_total": len(items),
                    "duplicate_name_groups": summary["duplicate_name_groups"],
                },
            )
        )
        return {
            "request_id": request_id,
            "summary": summary,
            "duplicate_name_groups": groups,
            "truncated": truncated,
        }

    # --- Local Unix Admin Operations ---

    @staticmethod
    def _admin_before_commit(request_context: Any | None) -> None:
        """Run the socket-owned deadline/liveness guard at the commit boundary."""
        if request_context is None:
            return
        guard = getattr(request_context, "before_commit", None)
        if not callable(guard):
            return
        result = guard()
        if result is False:
            raise AdminRequestTimeout()

    def _admin_revoke_undelivered_key_locked(
        self,
        *,
        key_id: str,
        peer_uid: int,
        request_id: str | None,
    ) -> bool:
        """Compensate a committed key whose one-time token could not be delivered.

        The tombstone and its pending audit row are committed before attempting
        the audit write.  If the audit store is unavailable, startup/health
        recovery replays the same fixed operation without exposing key material.
        The caller already owns ``_release_lock``; no request liveness guard is
        used for this compensation path.
        """
        current = self.keystore.get_key(key_id)
        if current is None or current.is_revoked:
            return current is not None
        pending_handoff = self.keystore.get_pending_key_handoff(key_id)
        now_iso = _utc_iso(self.clock)
        record, already_revoked, op_id, has_pending = self.keystore.commit_revocation(
            key_id,
            revoked_at_iso=now_iso,
            peer_uid=peer_uid,
            lifecycle_kind="key_undelivered_revoked",
        )
        if pending_handoff is not None:
            # The response was not delivered.  Mark the request terminal and
            # remove the issuance replay marker before attempting fallible
            # compensation auditing.
            self.keystore.clear_pending_admin_event(pending_handoff["op_id"])
            self.keystore.set_key_operation_status(
                pending_handoff["op_id"], "compensated", _utc_iso(self.clock)
            )
        extra = {
            "kind": "key_revoked",
            "op_id": op_id,
            "already_revoked": already_revoked,
            "undelivered": True,
        }
        self.audit.write(
            self._base_audit(
                request_id=request_id,
                operation="admin_key_undelivered_revoked",
                result="ok",
                reason="key_undelivered_revoked",
                http_status=None,
                peer_uid=peer_uid,
                agent_id=record.agent_id,
                agent_name=record.agent_name,
                key_id=record.key_id,
                extra=extra,
            )
        )
        if has_pending:
            self.keystore.clear_pending_admin_event(op_id)
        return True

    def compensate_undelivered_key(
        self, *, key_id: str, peer_uid: int, request_id: str | None = None
    ) -> bool:
        """Public socket handoff hook for rollback after a failed response write."""
        with self._release_lock:
            return self._admin_revoke_undelivered_key_locked(
                key_id=key_id,
                peer_uid=peer_uid,
                request_id=request_id,
            )

    def flush_pending_admin_events(self) -> int:
        """Complete any pending admin audit events durably after a prior audit outage."""
        with self._release_lock:
            if not self.keystore.is_healthy:
                return 0
            if not self.audit.probe_and_recover():
                return 0
            pending = self.keystore.list_pending_admin_events()
            flushed = 0
            for ev in pending:
                op_id = ev["op_id"]
                payload = ev["payload"]
                extra: dict[str, Any] = {"op_id": op_id}
                # Only new pending rows carry lifecycle_kind.  Older rows are
                # replayed with their historical admin operation and never gain a
                # newly inferred lifecycle assertion during recovery.
                if ev["event_type"] == "role_set":
                    extra.update(old_role=payload["old_role"], new_role=payload["new_role"])
                lifecycle_kind = payload.get("lifecycle_kind")
                retain_handoff = (
                    ev["event_type"] == "key_create"
                    and bool(payload.get("handoff_pending"))
                )
                if (
                    ev["event_type"] == "key_create"
                    and lifecycle_kind == "key_issued"
                    and not payload.get("handoff_pending")
                ):
                    extra["kind"] = lifecycle_kind
                elif (
                    ev["event_type"] == "key_create"
                    and payload.get("handoff_pending")
                    and payload.get("audit_committed")
                ):
                    # The issuance audit already committed; retain the row as
                    # the protected-FD handoff receipt until the client acks it.
                    continue
                elif ev["event_type"] == "key_revoke" and lifecycle_kind == "key_revoked":
                    extra["kind"] = lifecycle_kind
                elif (
                    ev["event_type"] == "key_revoke"
                    and lifecycle_kind == "key_undelivered_revoked"
                ):
                    extra.update({"kind": "key_revoked", "undelivered": True})
                replacement_key_id = payload.get("replacement_key_id")
                if lifecycle_kind == "key_rotated" and isinstance(
                    replacement_key_id, str
                ):
                    extra["old_key_id"] = payload.get("key_id")
                    extra["replacement_key_id"] = replacement_key_id
                    extra["kind"] = lifecycle_kind
                is_undelivered = lifecycle_kind == "key_undelivered_revoked"
                self.audit.write(
                    self._base_audit(
                        request_id=None,
                        operation=(
                            "admin_key_undelivered_revoked"
                            if is_undelivered
                            else f"admin_{ev['event_type']}"
                        ),
                        result="ok",
                        reason=(
                            "key_undelivered_revoked"
                            if is_undelivered
                            else "recovered_pending_admin_event"
                        ),
                        http_status=None,
                        peer_uid=payload.get("peer_uid"),
                        agent_id=payload.get("agent_id"),
                        agent_name=payload.get("agent_name"),
                        key_id=payload.get("key_id"),
                        extra=extra,
                    )
                )
                if retain_handoff:
                    replay_payload = dict(payload)
                    replay_payload["audit_committed"] = True
                    self.keystore.record_pending_admin_event(
                        op_id=op_id,
                        event_type="key_create",
                        payload=replay_payload,
                        created_at_iso=ev["created_at"],
                    )
                else:
                    self.keystore.clear_pending_admin_event(op_id)
                flushed += 1
            return flushed

    def admin_create_key(
        self,
        *,
        agent_id: str,
        agent_name: str,
        scopes: list[str],
        peer_uid: int,
        request_context: Any | None = None,
        operation_id: str | None = None,
        handoff_required: bool = False,
    ) -> dict[str, Any]:
        request_id = _new_request_id()
        now_iso = _utc_iso(self.clock)
        if operation_id is not None:
            if not isinstance(operation_id, str) or not operation_id:
                raise ValueError("invalid_operation_id")
            # Idempotency labels are caller input, but the durable operation
            # and handoff identifiers are always fixed opaque values.
            operation_id = "op_" + hashlib.sha256(
                operation_id.encode("utf-8")
            ).hexdigest()[:32]
        record = None
        op_id: str | None = None
        with self._release_lock:
            try:
                if operation_id is not None:
                    existing_op = f"create:{operation_id}"
                    existing_mapping = self.keystore.get_key_operation(existing_op)
                    if existing_mapping is not None:
                        existing_record = self.keystore.get_key(existing_mapping["key_id"])
                        if existing_record is not None:
                            return {
                                "request_id": request_id,
                                "key": existing_record.to_public_dict(),
                                "token": None,
                                "handoff_id": existing_op,
                                "handoff_pending": existing_mapping["status"] == "pending",
                                "idempotent_replay": True,
                            }
                if not self.audit.probe_and_recover():
                    raise AuditUnavailableError("audit_unavailable")
                # Socket-issued keys always have a stable request-to-key
                # mapping.  The key row, mapping, and handoff marker are
                # inserted in the same SQLite transaction below.
                if handoff_required and operation_id is None:
                    operation_id = "op_" + secrets.token_hex(16)
                op_id = f"create:{operation_id}" if operation_id is not None else None
                pending_event = (
                    {
                        "op_id": op_id,
                        "event_type": "key_create",
                        "payload": {
                            "op_id": op_id,
                            "key_id": None,
                            "agent_id": agent_id,
                            "agent_name": agent_name,
                            "peer_uid": peer_uid,
                            "lifecycle_kind": "key_issued",
                            "handoff_pending": handoff_required,
                        },
                        "created_at": now_iso,
                    }
                    if op_id is not None
                    else None
                )
                self._admin_before_commit(request_context)
                record, raw_token = self.keystore.create_key(
                    agent_id=agent_id,
                    agent_name=agent_name,
                    scopes=scopes,
                    created_at_iso=now_iso,
                    before_commit=lambda: self._admin_before_commit(request_context),
                    operation_id=op_id,
                    pending_event=pending_event,
                )
                public = record.to_public_dict()
                if op_id is None:
                    op_id = f"create:{record.key_id}"
                    self.keystore.record_pending_admin_event(
                        op_id=op_id,
                        event_type="key_create",
                        payload={
                            "op_id": op_id,
                            "key_id": record.key_id,
                            "agent_id": public["agent_id"],
                            "agent_name": public["agent_name"],
                            "peer_uid": peer_uid,
                            "scopes": public["scopes"],
                            "lifecycle_kind": "key_issued",
                            "handoff_pending": False,
                        },
                        created_at_iso=now_iso,
                    )
                self.audit.write(
                    self._base_audit(
                        request_id=request_id,
                        operation="admin_key_create",
                        result="ok",
                        reason="key_created",
                        http_status=None,
                        peer_uid=peer_uid,
                        agent_id=record.agent_id,
                        agent_name=record.agent_name,
                        key_id=record.key_id,
                        extra={
                            "kind": "key_issued",
                            "scopes_count": len(record.scopes),
                            "op_id": op_id,
                        },
                    )
                )
                if handoff_required:
                    self.keystore.record_pending_admin_event(
                        op_id=op_id,
                        event_type="key_create",
                        payload={
                            "op_id": op_id,
                            "key_id": record.key_id,
                            "agent_id": public["agent_id"],
                            "agent_name": public["agent_name"],
                            "peer_uid": peer_uid,
                            "scopes": public["scopes"],
                            "lifecycle_kind": "key_issued",
                            "handoff_pending": True,
                            "audit_committed": True,
                        },
                        created_at_iso=now_iso,
                        preserve_health=True,
                    )
                else:
                    self.keystore.clear_pending_admin_event(op_id)
                    if operation_id is not None:
                        self.keystore.set_key_operation_status(
                            op_id, "acknowledged", _utc_iso(self.clock)
                        )
                # A client may close while the durable audit is being written.
                # Compensate while still holding the release lock before the
                # socket worker can hand back a now-undeliverable token.
                self._admin_before_commit(request_context)
            except AdminRequestAbort:
                if record is not None:
                    if not handoff_required:
                        try:
                            if op_id is not None:
                                self.keystore.clear_pending_admin_event(op_id)
                        except StateUnavailableError:
                            pass
                    try:
                        self._admin_revoke_undelivered_key_locked(
                            key_id=record.key_id,
                            peer_uid=peer_uid,
                            request_id=request_id,
                        )
                    except (AuditUnavailableError, OSError, StateUnavailableError):
                        # The tombstone/pending event is the durable rollback
                        # even when the fixed audit write is temporarily down.
                        pass
                raise
            except Exception:
                # A socket request that fails after key commit can never return
                # the one-time token.  Direct service callers retain the old
                # pending-audit behavior; only socket-owned requests trigger
                # this compensating tombstone.
                if record is not None and request_context is not None:
                    if not handoff_required:
                        try:
                            if op_id is not None:
                                self.keystore.clear_pending_admin_event(op_id)
                        except StateUnavailableError:
                            pass
                    try:
                        self._admin_revoke_undelivered_key_locked(
                            key_id=record.key_id,
                            peer_uid=peer_uid,
                            request_id=request_id,
                        )
                    except (AuditUnavailableError, OSError, StateUnavailableError):
                        pass
                raise

        return {
            "request_id": request_id,
            "key": {**record.to_public_dict(), "role": self.keystore.get_agent_role(record.agent_id)},
            "token": raw_token,
            **(
                {"handoff_id": op_id, "handoff_pending": True}
                if handoff_required
                else {}
            ),
        }

    def admin_set_role(self, *, agent_id: str, role: str, peer_uid: int) -> dict[str, Any]:
        request_id = _new_request_id()
        if not self.audit.probe_and_recover():
            raise AuditUnavailableError("audit_unavailable")
        with self._release_lock:
            payload = self.keystore.set_agent_role(agent_id, role, peer_uid=peer_uid, request_id=request_id, created_at_iso=_utc_iso(self.clock))
            self.audit.write(self._base_audit(request_id=request_id, operation="admin_role_set", result="ok", reason="role_set", http_status=None, peer_uid=peer_uid, agent_id=payload["agent_id"], extra={"op_id": payload["op_id"], "old_role": payload["old_role"], "new_role": payload["new_role"]}))
            self.keystore.clear_pending_admin_event(payload["op_id"])
        return payload

    def admin_list_roles(self, *, peer_uid: int) -> dict[str, Any]:
        return {"request_id": _new_request_id(), "roles": self.keystore.list_roles()}

    def admin_ack_key_handoff(
        self,
        *,
        key_id: str,
        handoff_id: str,
        peer_uid: int,
        request_context: Any | None = None,
    ) -> dict[str, Any]:
        """Record the client receipt after protected key bytes were written."""
        if not isinstance(handoff_id, str) or _HANDOFF_ID_RE.fullmatch(handoff_id) is None:
            raise ValueError("invalid_handoff_id")
        request_id = _new_request_id()
        with self._release_lock:
            record, already_acknowledged = self.keystore.acknowledge_key_handoff(
                key_id=key_id,
                handoff_id=handoff_id,
                acknowledged_at_iso=_utc_iso(self.clock),
                before_commit=lambda: self._admin_before_commit(request_context),
            )
            self._safe_audit(
                self._base_audit(
                    request_id=request_id,
                    operation="admin_key_handoff",
                    result="ok",
                    reason=(
                        "handoff_already_acknowledged"
                        if already_acknowledged
                        else "handoff_acknowledged"
                    ),
                    http_status=None,
                    peer_uid=peer_uid,
                    agent_id=record.agent_id,
                    agent_name=record.agent_name,
                    key_id=record.key_id,
                    extra={"handoff_id": handoff_id},
                )
            )
        return {
            "request_id": request_id,
            "key_id": record.key_id,
            "handoff_id": handoff_id,
            "already_acknowledged": already_acknowledged,
        }

    def admin_list_keys(
        self,
        *,
        peer_uid: int,
        limit: int | None = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10000
        ):
            raise ValueError("invalid_limit")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("invalid_offset")
        request_id = _new_request_id()
        bare_data = {"request_id": request_id, "keys": []}
        page_data = {
            "request_id": request_id,
            "keys": [],
            "limit": limit,
            "offset": offset,
            "truncated": False,
        }

        get_roles_batch = getattr(self.keystore, "get_agent_roles_for_agents", None)

        def _batch_roles(public_rows: list[dict[str, Any]]) -> dict[str, str] | None:
            if not callable(get_roles_batch):
                return None
            return get_roles_batch([row["agent_id"] for row in public_rows])

        if limit is None:
            # Keep the legacy bare shape, but never ask SQLite to materialize
            # an unbounded table before the wire budget is known.  A row that
            # would cross the cap is not silently dropped; the socket turns
            # this private marker into its fixed response_too_large error.
            keys: list[dict[str, Any]] = []
            scan_offset = offset
            row_bytes = 0
            wire_over_budget = False
            bare_empty_size = _admin_key_list_empty_envelope_size(bare_data)
            while True:
                records = self.keystore.list_keys(
                    limit=ADMIN_KEY_LIST_FETCH_BATCH,
                    offset=scan_offset,
                )
                if not records:
                    break
                public_batch = [record.to_public_dict() for record in records]
                roles_map = _batch_roles(public_batch)
                for public in public_batch:
                    public["role"] = (
                        roles_map.get(public["agent_id"].strip().casefold(), "read-only")
                        if roles_map is not None
                        else self.keystore.get_agent_role(public["agent_id"])
                    )
                    encoded_row = json.dumps(
                        public, separators=(",", ":"), ensure_ascii=False
                    ).encode("utf-8")
                    candidate_size = (
                        bare_empty_size
                        + row_bytes
                        + len(encoded_row)
                        + len(keys)
                    )
                    if candidate_size > ADMIN_KEY_LIST_MAX_BYTES:
                        wire_over_budget = True
                        break
                    keys.append(public)
                    row_bytes += len(encoded_row)
                    scan_offset += 1
                if wire_over_budget or len(records) < ADMIN_KEY_LIST_FETCH_BATCH:
                    break
            response = {
                "request_id": request_id,
                "keys": keys,
                **({"_wire_over_budget": True} if wire_over_budget else {}),
            }
        else:
            page_limit = min(limit, ADMIN_KEY_PAGE_MAX_ROWS)
            keys = []
            scan_offset = offset
            row_bytes = 0
            truncated = False
            wire_over_budget = False
            page_empty_size = _admin_key_list_empty_envelope_size(page_data)
            while len(keys) <= page_limit:
                fetch_limit = min(
                    ADMIN_KEY_LIST_FETCH_BATCH,
                    page_limit + 1 - len(keys),
                )
                records = self.keystore.list_keys(
                    limit=fetch_limit,
                    offset=scan_offset,
                )
                if not records:
                    break
                public_batch = [record.to_public_dict() for record in records]
                roles_map = _batch_roles(public_batch)
                for index, public in enumerate(public_batch):
                    public["role"] = (
                        roles_map.get(public["agent_id"].strip().casefold(), "read-only")
                        if roles_map is not None
                        else self.keystore.get_agent_role(public["agent_id"])
                    )
                    encoded_row = json.dumps(
                        public, separators=(",", ":"), ensure_ascii=False
                    ).encode("utf-8")
                    candidate_size = (
                        _admin_key_list_empty_envelope_size(
                            page_data,
                            cursor_offset=offset,
                            cursor_count=len(keys) + 1,
                        )
                        + row_bytes
                        + len(encoded_row)
                        + len(keys)
                    )
                    # Include the cursor while fitting a candidate.  If this
                    # row is the extra row or the first byte-over-budget row,
                    # the prior fitted rows form the next page.
                    if candidate_size > ADMIN_KEY_LIST_MAX_BYTES:
                        final_row = index == len(records) - 1 and len(records) < fetch_limit
                        if final_row:
                            final_size = (
                                page_empty_size
                                + row_bytes
                                + len(encoded_row)
                                + len(keys)
                            )
                            if final_size <= ADMIN_KEY_LIST_MAX_BYTES:
                                keys.append(public)
                                row_bytes += len(encoded_row)
                                scan_offset += 1
                                break
                        if not keys:
                            # Preserve the established paged behavior when a
                            # later row is known to exist: advance one row so
                            # the caller can continue past the oversized key.
                            if len(records) > 1:
                                truncated = True
                            else:
                                wire_over_budget = True
                        else:
                            truncated = True
                        break
                    keys.append(public)
                    row_bytes += len(encoded_row)
                    scan_offset += 1
                    if len(keys) > page_limit:
                        truncated = True
                        keys = keys[:page_limit]
                        break
                if wire_over_budget or truncated or len(records) < fetch_limit:
                    break

            if wire_over_budget:
                response = {
                    "request_id": request_id,
                    "keys": keys,
                    "limit": limit,
                    "offset": offset,
                    "truncated": False,
                    "_wire_over_budget": True,
                }
            else:
                response = {
                    "request_id": request_id,
                    "keys": keys,
                    "limit": limit,
                    "offset": offset,
                    "truncated": truncated,
                    **(
                        {"next_offset": offset + max(1, len(keys))}
                        if truncated
                        else {}
                    ),
                }
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="admin_key_list",
                result="ok",
                reason="ok",
                http_status=None,
                peer_uid=peer_uid,
            )
        )
        return response

    def admin_revoke_key(
        self,
        *,
        key_id: str,
        peer_uid: int,
        replacement_key_id: str | None = None,
        request_context: Any | None = None,
    ) -> dict[str, Any]:
        """Serialize revoke/rotation against in-flight reads and audit it durably.

        ``replacement_key_id`` is accepted only for the explicit final step of a
        rotation.  The replacement must be a distinct, active key for the same
        agent at the moment the old tombstone is committed.  If the audit write
        fails, the pending row retains that correlation for an idempotent retry.
        """
        request_id = _new_request_id()
        now_iso = _utc_iso(self.clock)
        if replacement_key_id is not None:
            if not isinstance(replacement_key_id, str):
                raise ValueError("invalid_replacement_key_id")
            replacement_key_id = replacement_key_id.strip()
            if not replacement_key_id:
                raise ValueError("replacement_key_id_required")

        with self._release_lock:
            self._admin_before_commit(request_context)
            # Read the current record first so rotation validation and pending
            # metadata are decided under the same release serialization as the
            # tombstone commit.
            current = self.keystore.get_key(key_id)
            if current is None:
                raise KeyNotFoundError(key_id)
            op_id = f"revoke:{key_id}"
            pending = self.keystore.get_pending_admin_event(op_id)
            pending_payload = pending.get("payload", {}) if pending else {}
            persisted_kind = pending_payload.get("lifecycle_kind")
            persisted_replacement = pending_payload.get("replacement_key_id")

            effective_replacement = replacement_key_id
            lifecycle_kind: str | None = None
            if current.is_revoked:
                if pending is not None and persisted_kind == "key_rotated":
                    # A failed rotation audit may be retried without re-supplying
                    # the flag.  Use the original public ID, never infer a new
                    # rotation from an unrelated historical revoke.
                    if not isinstance(persisted_replacement, str):
                        raise StateUnavailableError("invalid_pending_rotation")
                    if (
                        effective_replacement is not None
                        and effective_replacement != persisted_replacement
                    ):
                        raise ValueError("replacement_key_mismatch")
                    effective_replacement = persisted_replacement
                    lifecycle_kind = "key_rotated"
                elif effective_replacement is not None:
                    if pending is not None:
                        raise ValueError("rotation_not_pending")
                    # A response may be lost after a successful rotation.  A
                    # later revoke remains idempotent and must not infer or
                    # re-attest replacement metadata once its pending row has
                    # been cleared.
                    effective_replacement = None
                elif pending is not None and persisted_kind in (
                    "key_revoked",
                    "key_rotated",
                ):
                    # A new pending plain revoke still needs its lifecycle kind
                    # on retry.  Legacy rows have no kind and remain untyped.
                    lifecycle_kind = persisted_kind
            elif effective_replacement is not None:
                if effective_replacement == key_id:
                    raise ValueError("replacement_key_must_differ")
                replacement = self.keystore.get_key(effective_replacement)
                if replacement is None:
                    raise KeyNotFoundError(effective_replacement)
                if replacement.is_revoked:
                    raise ValueError("replacement_key_revoked")
                if self.keystore.get_pending_key_handoff(effective_replacement) is not None:
                    raise ValueError("replacement_key_handoff_pending")
                if replacement.agent_id != current.agent_id:
                    raise ValueError("replacement_agent_mismatch")
                lifecycle_kind = "key_rotated"
            else:
                lifecycle_kind = "key_revoked"

            record, already_revoked, op_id, has_pending = self.keystore.commit_revocation(
                key_id,
                revoked_at_iso=now_iso,
                peer_uid=peer_uid,
                lifecycle_kind=lifecycle_kind,
                replacement_key_id=effective_replacement
                if lifecycle_kind == "key_rotated"
                else None,
                before_commit=lambda: self._admin_before_commit(request_context),
            )

            # If audit previously failed, try recovery before writing the pending
            # admin event.  A tombstone is already durable and remains revoked if
            # this probe/write fails again.
            if not self.audit.is_healthy:
                self.audit.probe_and_recover()

            reason = "already_revoked" if (already_revoked and not has_pending) else "key_revoked"
            extra: dict[str, Any] = {
                "op_id": op_id,
                "already_revoked": already_revoked,
            }
            # Repeated ordinary revocation retains the existing admin audit and
            # receipt contract but does not manufacture another lifecycle event.
            if lifecycle_kind in ("key_revoked", "key_rotated") and (
                not already_revoked or has_pending
            ):
                extra["kind"] = lifecycle_kind
            if lifecycle_kind == "key_rotated" and effective_replacement is not None:
                extra["old_key_id"] = record.key_id
                extra["replacement_key_id"] = effective_replacement

            # If audit write fails here, tombstone stays committed and the
            # metadata-bearing pending row remains for recovery.
            self.audit.write(
                self._base_audit(
                    request_id=request_id,
                    operation="admin_key_revoke",
                    result="ok",
                    reason=reason,
                    http_status=None,
                    peer_uid=peer_uid,
                    agent_id=record.agent_id,
                    agent_name=record.agent_name,
                    key_id=record.key_id,
                    extra=extra,
                )
            )
            if has_pending:
                self.keystore.clear_pending_admin_event(op_id)

            self._admin_before_commit(request_context)

        public = record.to_public_dict()
        response: dict[str, Any] = {
            "request_id": request_id,
            "op_id": op_id,
            "key_id": record.key_id,
            "agent_id": public["agent_id"],
            "agent_name": public["agent_name"],
            "revoked_at": record.revoked_at,
            "already_revoked": already_revoked,
            "scopes": public["scopes"],
        }
        if effective_replacement is not None:
            response["replacement_key_id"] = effective_replacement
        return response

    def admin_status(self, *, peer_uid: int) -> dict[str, Any]:
        request_id = _new_request_id()
        # Admin status is a wire-budget endpoint.  Read the service/vault
        # worker's non-blocking cached snapshot; never start a fresh probe here.
        status_code, state = self._admin_health_snapshot()
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="admin_status",
                result="ok" if status_code == 200 else "error",
                reason=state,
                http_status=None,
                peer_uid=peer_uid,
            )
        )
        with self._metrics_lock:
            counts = {
                f"{st}:{rsn}": cnt for (st, rsn), cnt in self._status_reason_counts.items()
            }
            latencies = list(self._fetch_latencies_ms)
        with self._queue_cond:
            queue_depth = self._queued_reads + (1 if self._worker_busy else 0)

        # Free space where the profile lives, the same filesystem the disk floor
        # measures; the Garak home may sit on another mount.
        try:
            disk_free_bytes = free_disk_bytes(self.config.bw_appdata_dir, root=self.config.home_dir)
        except OSError:
            disk_free_bytes = None

        pending_admin = None
        if self.keystore.is_healthy:
            try:
                pending_admin = self.keystore.count_pending_admin_events()
            except StateUnavailableError:
                pending_admin = None
        vault_metrics = self.vault.metrics()
        alert_metrics = self.alerts.metrics()

        avg_latency = (
            round(sum(latencies) / len(latencies), 2) if latencies else None
        )
        max_latency = max(latencies) if latencies else None
        sorted_latencies = sorted(latencies)
        sample_count = len(sorted_latencies)
        # Nearest-rank percentiles use 1-based ceil(p * N) ranks.
        p50_latency = (
            sorted_latencies[(sample_count + 1) // 2 - 1]
            if sample_count
            else None
        )
        p95_latency = (
            sorted_latencies[(95 * sample_count + 99) // 100 - 1]
            if sample_count
            else None
        )

        return {
            "request_id": request_id,
            "version": __version__,
            "state": state,
            "ready": status_code == 200,
            "listeners": list(self._bound_listeners),
            "allowed_peers": sorted(self.config.allowed_peers),
            "keystore_healthy": self.keystore.is_healthy,
            "audit_healthy": self.audit.is_healthy,
            "metrics": {
                "counts_by_status_reason": counts,
                "fetch_latency_avg_ms": avg_latency,
                "fetch_latency_max_ms": max_latency,
                "fetch_latency_p50_ms": p50_latency,
                "fetch_latency_p95_ms": p95_latency,
                "fetch_latency_samples": sample_count,
                "queue_depth": queue_depth,
                "last_sync_age_seconds": vault_metrics.get("last_sync_age_seconds"),
                "unlock_recovery_count": vault_metrics.get("unlock_recovery_count"),
                "audit_write_failures": self.audit.write_failure_count,
                "pending_admin_events": pending_admin,
                "disk_free_bytes": disk_free_bytes,
                "min_free_disk_bytes": self.config.min_free_disk_bytes,
                "profile_backup_age_seconds": vault_metrics.get("profile_backup_age_seconds"),
                "profile_restores": vault_metrics.get("profile_restores", 0),
                "low_disk_refusals": vault_metrics.get("low_disk_refusals", 0),
                "alert_backlog": alert_metrics["alert_backlog"],
                "alerts_dropped": alert_metrics["alerts_dropped"],
                "oldest_pending_alert_utc": alert_metrics["oldest_pending_alert_utc"],
                "oldest_pending_alert_age_seconds": alert_metrics[
                    "oldest_pending_alert_age_seconds"
                ],
                "alert_delivery_config_error": alert_metrics["delivery_config_error"],
                "alert_maintenance_failures": alert_metrics.get(
                    "maintenance_failures", alert_metrics.get("alert_maintenance_failures", 0)
                ),
                "alert_maintenance_error": alert_metrics.get(
                    "maintenance_error", alert_metrics.get("alert_maintenance_error")
                ),
                "alert_invalid_state_rows": alert_metrics.get("invalid_state_rows", 0),
                "alert_invalid_due_rows": alert_metrics.get("invalid_due_rows", 0),
                "alert_state_writes_blocked": alert_metrics.get("state_writes_blocked", False),
            },
        }

    def _admin_health_snapshot(self) -> tuple[int, str]:
        """Read cached/pending health without taking the fetch worker lock."""
        get_snapshot = getattr(self, "get_health_snapshot", None)
        if callable(get_snapshot):
            try:
                snapshot = get_snapshot()
            except Exception:
                snapshot = None
            if (
                isinstance(snapshot, tuple)
                and len(snapshot) == 2
                and isinstance(snapshot[0], int)
                and isinstance(snapshot[1], str)
                and snapshot[1] != "starting"
            ):
                return snapshot

        # Before the broker has completed its first observation, the vault
        # worker's bounded cache is useful as a pending readiness signal.  Once
        # the broker has an observation, never let a stale vault-ready value
        # mask audit/state failures recorded by the broker.
        vault_snapshot = getattr(self.vault, "get_health_snapshot", None)
        if callable(vault_snapshot):
            try:
                value = vault_snapshot()
            except Exception:
                value = None
            if (
                isinstance(value, tuple)
                and len(value) == 2
                and isinstance(value[1], str)
            ):
                if isinstance(value[0], bool):
                    return (200 if value[0] else 503), value[1]
                if isinstance(value[0], int):
                    return value[0], value[1]

        # Do not start a health probe from an admin request.  The monitor or
        # vault worker will publish the next observation asynchronously.
        if callable(get_snapshot):
            try:
                snapshot = get_snapshot()
                if isinstance(snapshot, tuple) and len(snapshot) == 2:
                    return snapshot
            except Exception:
                pass
        return 503, "vault_unavailable"

    def admin_list_alerts(self, *, peer_uid: int, pending_only: bool = False) -> dict[str, Any]:
        request_id = _new_request_id()
        alerts = self.alerts.list_alerts(pending_only=pending_only)
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="admin_alert_list",
                result="ok",
                reason="ok",
                http_status=None,
                peer_uid=peer_uid,
            )
        )
        return {"request_id": request_id, "alerts": alerts}

    def admin_ack_alert(
        self,
        *,
        event_id: str,
        operator: str,
        peer_uid: int,
        request_context: Any | None = None,
    ) -> dict[str, Any]:
        request_id = _new_request_id()
        if request_context is None:
            event = self.alerts.acknowledge(event_id, operator=operator)
        else:
            before_commit = lambda *_args: self._admin_before_commit(request_context)
            try:
                # AlertManager owns the state lock and invokes this immediately
                # before its durable snapshot commit.  Keep the callback in the
                # alert worker rather than checking outside its lock.
                event = self.alerts.acknowledge(
                    event_id,
                    operator=operator,
                    before_commit=before_commit,
                )
            except TypeError as exc:
                # Compatibility with an older in-process AlertManager while a
                # rolling upgrade is in progress; current workers accept the
                # callback explicitly.
                if "before_commit" not in str(exc):
                    raise
                self._admin_before_commit(request_context)
                event = self.alerts.acknowledge(event_id, operator=operator)
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="admin_alert_ack",
                result="ok",
                reason="acknowledged",
                http_status=None,
                peer_uid=peer_uid,
                extra={"event_id": event_id},
            )
        )
        return {"request_id": request_id, "alert": event}

    def admin_retry_alerts(self, *, peer_uid: int) -> dict[str, Any]:
        request_id = _new_request_id()
        summary = self.alerts.retry_pending()
        self._safe_audit(
            self._base_audit(
                request_id=request_id,
                operation="admin_alert_retry",
                result="ok",
                reason="ok",
                http_status=None,
                peer_uid=peer_uid,
                extra=summary,
            )
        )
        return {"request_id": request_id, **summary}
