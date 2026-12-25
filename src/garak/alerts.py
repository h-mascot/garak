"""Rolling-window anomaly detectors and private 0600 alert queue with pending/ack/retry."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import inspect
import errno
import json
import math
import os
import queue
import random
import re
import secrets
import socket
import stat
import subprocess
import threading
import time
import urllib.error
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from garak.clock import Clock, SystemClock
from garak.alert_delivery import (
    DeliveryAdapterError,
    ReceiverFailedError,
    ReceiverTimeoutError,
    ReceiverUnreachableError,
)
from garak.errors import SecurityPathError
from garak.labels import valid_agent_id
from garak.security import (
    AtomicWritePostReplaceError,
    atomic_write_private_file,
    ensure_private_dir,
    open_private_append,
    validate_private_file,
)

MAX_PENDING_EVENTS = 500
MAX_RETAINED_EVENTS = 1000
MAX_JOURNAL_BYTES = 4 * 1024 * 1024
MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_HEALTH_PREREQUISITES = MAX_PENDING_EVENTS
MAX_LEGACY_SALT_BYTES = 64
AUTONOMOUS_RETRY_DELAYS = (5.0, 15.0, 45.0, 120.0, 300.0)
MAX_AUTONOMOUS_ATTEMPTS = len(AUTONOMOUS_RETRY_DELAYS) + 1
RETRY_JITTER_LOW = 0.8
RETRY_JITTER_HIGH = 1.2
RESERVATION_RETRY_BACKOFF_SECONDS = 1.0
EXPLICIT_RETRY_WAIT_SECONDS = 4.0
_GENERATED_EVENT_ID_RE = re.compile(r"^alrt_[0-9a-f]{16}$")
_GENERATED_INCIDENT_ID_RE = re.compile(r"^inc_[0-9a-f]{16}$")
_LEGACY_ID_RE = re.compile(r"^legacy:[0-9a-f]{16}$")
_BROKER_REQUEST_ID_RE = re.compile(r"req_[0-9a-f]{24}\Z")
_PEER_ALERT_RULES = frozenset(
    {"unknown_source", "repeated_denials", "secret_create", "secret_rename"}
)
_WRITE_SEVERITY = {"created": "info", "renamed": "info"}

ALERT_RULES = frozenset(
    {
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
    }
)
ALERT_SEVERITIES = frozenset({"info", "warning", "critical", "unknown"})
DELIVERY_STATUSES = frozenset({"pending", "delivered", "acknowledged", "unknown"})
HEALTH_STATES = frozenset(
    {
        "ready",
        "ready_stale_sync",
        "wrong_server",
        "vault_unavailable",
        "locked",
        "audit_unavailable",
        "busy",
        "master_unavailable",
        "unauthenticated",
        "low_disk",
        "state_unavailable",
        "shutting_down",
        "unknown",
    }
)
DELIVERY_ERRORS = frozenset(
    {
        "receiver_failed",
        "receiver_unreachable",
        "receiver_timeout",
        "delivery_failed",
        "invalid_delivery_configuration",
        "state_unavailable",
        "unknown",
    }
)
_UTC_FIELDS = frozenset(
    {
        "ts",
        "last_seen_at",
        "delivered_at",
        "acknowledged_at",
        "next_attempt_at",
    }
)
_INTEGER_FIELDS = frozenset(
    {
        "count",
        "coalesced_hits",
        "attempts",
        "autonomous_attempts",
        "downtime_seconds",
        "failed_requests",
        "outage_seconds",
    }
)
UNKNOWN_ID = "unknown"
_INVALID_JSON_CONSTANT = object()


def _parse_json_constant(_value: str) -> Any:
    """Keep malformed numeric constants row-local instead of aborting the file."""
    return _INVALID_JSON_CONSTANT


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"invalid_json_constant:{value}")


class AlertManager:
    """Implements anomaly detectors and a private 0600 alert queue.

    Rules:
    1. rapid_distinct_reads (warning): >= 10 distinct canonical item names successfully
       fetched/checked by one agent_id in rolling 60s (across all keys of that agent).
    2. unknown_source (critical): 1st request from an unlisted peer IP.
    3. repeated_denials (critical): >= 5 auth or scope denials in rolling 60s for one
       peer_ip OR for one cryptographically verified key_id.
    """

    def __init__(
        self,
        alerts_dir: Path,
        *,
        root: Path | None = None,
        clock: Clock | None = None,
        window_seconds: float = 60.0,
        coalesce_seconds: float = 60.0,
        rapid_reads_threshold: int = 10,
        repeated_denials_threshold: int = 5,
        notifier: Callable[[dict[str, Any]], None] | None = None,
        delivery_config_error: str | None = None,
        delivery_queue_size: int = 64,
        registration_checker: Callable[..., bool] | None = None,
        ack_before_commit: Callable[[str, str], None] | None = None,
    ) -> None:
        self._alerts_dir = alerts_dir
        self._root = root
        self._clock = clock or SystemClock()
        self._window_seconds = window_seconds
        self._coalesce_seconds = coalesce_seconds
        self._rapid_reads_threshold = rapid_reads_threshold
        self._repeated_denials_threshold = repeated_denials_threshold
        self.notifier = notifier
        self._registration_checker = registration_checker
        self._ack_before_commit = ack_before_commit
        self._delivery_config_error = (
            "invalid_delivery_configuration" if delivery_config_error else None
        )

        self._lock = threading.Lock()
        self._alerts_log_path = self._alerts_dir / "alerts.jsonl"
        self._state_path = self._alerts_dir / "state.json"
        self._legacy_salt_path = self._alerts_dir / "legacy.salt"
        self._startup_lock_path = self._alerts_dir / "legacy.salt.lock"

        # Rolling windows using monotonic timestamps.
        self._agent_reads: dict[str, list[tuple[float, str]]] = {}
        self._peer_denials: dict[str, list[float]] = {}
        self._key_denials: dict[str, list[float]] = {}
        self._unknown_source_counts: dict[str, list[float]] = {}

        # Coalescing state: (rule, subject) -> (last_emitted_mono, last_event_id)
        self._coalesce: dict[tuple[str, str], tuple[float, str]] = {}

        # Persistent alert queue keyed by event_id (ordered insertion).
        self._events: dict[str, dict[str, Any]] = {}
        self._open_incident: dict[str, Any] | None = None
        self._alerts_dropped = 0
        self._invalid_state_rows = 0
        self._invalid_due_rows = 0
        self._maintenance_failures = 0
        self._maintenance_error: str | None = None
        self._incident_aliases: dict[str, str] = {}
        self._health_prerequisites: dict[str, dict[str, Any]] = {}
        # Fetch pages whose event may be evicted before the paired recovery
        # is recorded: incident id -> page event id. The recovery is refused
        # without a page to pair with, so the pairing outlives the event.
        self._fetch_page_receipts: dict[str, str] = {}
        # Rows already present in a legacy snapshot are history, not new queue
        # growth. Keep their identities protected across status transitions,
        # restarts, and later retention passes.
        self._preserved_event_ids: set[str] = set()
        self._pending_history_overflow = False
        self._salt_unavailable = False
        self._state_writes_blocked = False

        self._delivery_queue: queue.Queue[str] = queue.Queue(maxsize=max(1, delivery_queue_size))
        self._delivery_stop = threading.Event()
        self._delivery_thread: threading.Thread | None = None
        self._delivery_scheduled: set[str] = set()
        self._delivery_modes: dict[str, bool] = {}
        self._reservation_retry_backoff_until: dict[str, float] = {}
        self._delivery_done: dict[str, threading.Event] = {}

        ensure_private_dir(self._alerts_dir, root=self._root)
        # Salt publication and any migration decisions share the manager's
        # startup state lock.
        with self._startup_state_lock():
            with self._lock:
                self._legacy_salt = self._load_or_create_legacy_salt()
                self._load_state()
                self._migrate_legacy_journal()
        if self.notifier is not None:
            self._start_delivery_worker()

    def _note_maintenance_failure_locked(self, error: str) -> None:
        """Record only a fixed maintenance diagnostic; never persist exception text."""
        self._maintenance_failures += 1
        if self._state_writes_blocked and self._maintenance_error == "snapshot_too_large":
            return
        self._maintenance_error = error if error in DELIVERY_ERRORS else "unknown"

    @contextmanager
    def _startup_state_lock(self):
        """Serialize first-start salt publication and legacy migration processes."""
        import fcntl

        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self._startup_lock_path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                raise SecurityPathError("path", "unsafe_lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    @staticmethod
    def _valid_peer_ip(value: Any) -> str | None:
        """Return an address spelling only for plain, unscoped IP strings."""
        if not isinstance(value, str) or "%" in value:
            return None
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return None
        return value

    @staticmethod
    def _valid_request_id(value: Any) -> str | None:
        """Return only values matching the broker request-ID format."""
        if isinstance(value, str) and _BROKER_REQUEST_ID_RE.fullmatch(value):
            return value
        return None

    @staticmethod
    def _delivery_error_code(exc: BaseException) -> str:
        if isinstance(exc, ReceiverFailedError):
            return "receiver_failed"
        if isinstance(exc, ReceiverUnreachableError):
            return "receiver_unreachable"
        if isinstance(exc, ReceiverTimeoutError):
            return "receiver_timeout"
        if isinstance(exc, DeliveryAdapterError):
            return "delivery_failed"
        if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
            return "receiver_timeout"
        if isinstance(exc, subprocess.CalledProcessError):
            # Command notifiers expose their own receiver exit status.
            return "receiver_failed"
        if isinstance(
            exc,
            (
                ConnectionRefusedError,
                ConnectionResetError,
                BrokenPipeError,
                FileNotFoundError,
                socket.gaierror,
            ),
        ):
            return "receiver_unreachable"
        if isinstance(exc, OSError) and getattr(exc, "errno", None) in {
            errno.ECONNREFUSED,
            errno.ENETUNREACH,
            errno.EHOSTUNREACH,
            errno.ECONNRESET,
            errno.EPIPE,
        }:
            return "receiver_unreachable"
        if isinstance(exc, urllib.error.HTTPError):
            # 4xx, 5xx, and rejected redirects all mean the HTTP receiver
            # answered with a failure status.
            return "receiver_failed"
        if isinstance(exc, urllib.error.URLError):
            reason = getattr(exc, "reason", None)
            if (
                isinstance(reason, TimeoutError)
                or getattr(reason, "errno", None) == errno.ETIMEDOUT
            ):
                return "receiver_timeout"
            return "receiver_unreachable"
        if isinstance(exc, RuntimeError):
            return "receiver_failed"
        return "delivery_failed"

    def _load_or_create_legacy_salt(self) -> bytes:
        """Load/create the per-install salt used to group legacy free-form values."""
        def read_existing() -> bytes:
            validate_private_file(self._legacy_salt_path, root=self._root)
            with self._legacy_salt_path.open("rb") as stream:
                raw = stream.read(MAX_LEGACY_SALT_BYTES + 1)
            if len(raw) != 32:
                raise OSError("invalid_salt_length")
            return raw

        try:
            # Path.exists() suppresses some permission/filesystem errors and
            # could turn an unreadable existing salt into a fresh one.  lstat
            # distinguishes only a genuinely absent path from all other
            # existing-but-unusable states.
            try:
                os.lstat(self._legacy_salt_path)
            except FileNotFoundError:
                pass
            else:
                return read_existing()
            raw = secrets.token_bytes(32)
            # Publish the salt through the same fsynced temp-file + rename
            # primitive used for state.  The startup lock serializes this
            # publication across processes, and an interrupted write cannot
            # leave a zero/partial final salt behind.
            atomic_write_private_file(self._legacy_salt_path, raw, root=self._root)
            # Read the winner, including our own write, so all starts use one
            # code path and no caller relies on an in-memory candidate.
            return read_existing()
        except FileExistsError:
            try:
                return read_existing()
            except (OSError, SecurityPathError, ValueError):
                pass
        except (OSError, SecurityPathError, ValueError):
            pass
        self._salt_unavailable = True
        self._state_writes_blocked = True
        self._maintenance_failures = getattr(self, "_maintenance_failures", 0) + 1
        self._maintenance_error = "state_unavailable"
        return b""

    def _legacy_digest(self, value: Any) -> str:
        if self._salt_unavailable:
            # A fixed in-memory redaction is safe to display, but never gets
            # persisted because writes are fail-closed until the salt exists.
            return "legacy:0000000000000000"
        raw = value if isinstance(value, str) else str(value)
        digest = hmac.new(
            self._legacy_salt, raw.encode("utf-8", "replace"), hashlib.sha256
        ).hexdigest()[:16]
        return f"legacy:{digest}"

    def _legacy_groups_proof(self, event_id: str, groups: list[str]) -> str | None:
        if self._salt_unavailable:
            return None
        material = b"garak-legacy-groups-v1\x00" + event_id.encode("utf-8")
        material += b"\x00" + b"\n".join(group.encode("ascii") for group in sorted(set(groups)))
        return hmac.new(self._legacy_salt, material, hashlib.sha256).hexdigest()

    @staticmethod
    def _valid_legacy_proof(value: Any) -> bool:
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    def _call_registration_checker(
        self, agent_id: str | None, key_id: str | None, event_ts: str | None
    ) -> bool:
        if not isinstance(agent_id, str) and not isinstance(key_id, str):
            return False
        checker = self._registration_checker
        if checker is None:
            return False
        try:
            try:
                parameters = inspect.signature(checker).parameters
                accepts_ts = len(parameters) >= 3 or any(
                    parameter.kind == inspect.Parameter.VAR_POSITIONAL
                    for parameter in parameters.values()
                )
            except (TypeError, ValueError):
                accepts_ts = False
            if accepts_ts:
                return bool(checker(agent_id, key_id, event_ts))
            return bool(checker(agent_id, key_id))
        except Exception:
            return False

    def _registered_ids(
        self, agent_id: str | None, key_id: str | None, event_ts: str | None = None
    ) -> tuple[str | None, str | None]:
        # Registration proves ownership of a key, but it must not turn a
        # credential-shaped or historical free-form label into delivered alert
        # metadata. Preserve only the current ID grammar before consulting the
        # checker; unknown legacy rows are projected to ``unknown`` by the
        # caller and remain linkable only through opaque legacy groups.
        if agent_id is not None and not valid_agent_id(agent_id):
            return None, None
        if self._call_registration_checker(agent_id, key_id, event_ts):
            return (
                agent_id if isinstance(agent_id, str) else None,
                key_id if isinstance(key_id, str) else None,
            )
        return None, None

    def new_incident_id(self) -> str:
        """Return a broker-generated incident identifier for a health outage."""
        return f"inc_{secrets.token_hex(8)}"

    def set_registration_checker(self, checker: Callable[..., bool] | None) -> None:
        """Install the keystore-backed identity proof for direct service callers."""
        with self._lock:
            self._registration_checker = checker

    def _canonical_incident_id_locked(self, incident_id: Any) -> str:
        if isinstance(incident_id, str) and _GENERATED_INCIDENT_ID_RE.fullmatch(incident_id):
            return incident_id
        alias = str(incident_id) if isinstance(incident_id, str) else "unknown"
        existing = self._incident_aliases.get(alias)
        if existing is not None:
            return existing
        generated = self.new_incident_id()
        self._incident_aliases[alias] = generated
        return generated

    @staticmethod
    def _invoke_ack_callback(
        callback: Callable[..., None], event_id: str, timestamp: str
    ) -> None:
        try:
            parameters = inspect.signature(callback).parameters
            accepts_args = len(parameters) >= 2 or any(
                parameter.kind == inspect.Parameter.VAR_POSITIONAL
                for parameter in parameters.values()
            )
        except (TypeError, ValueError):
            accepts_args = True
        if accepts_args:
            callback(event_id, timestamp)
        else:
            callback()

    def _start_delivery_worker(self) -> None:
        with self._lock:
            for event_id, event in self._events.items():
                if event.get("delivery_status") == "pending":
                    self._delivery_done.setdefault(event_id, threading.Event())
        self._delivery_thread = threading.Thread(
            target=self._delivery_loop,
            name="garak-alert-delivery",
            daemon=True,
        )
        self._delivery_thread.start()

    def _delivery_loop(self) -> None:
        while not self._delivery_stop.is_set():
            with self._lock:
                self._schedule_due_retries_locked()
            try:
                event_id = self._delivery_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if self._delivery_stop.is_set():
                # Shutdown leaves queued, unattempted events pending; only an
                # attempt already inside the notifier is allowed to finish.
                with self._lock:
                    self._delivery_scheduled.discard(event_id)
                    self._delivery_modes.pop(event_id, None)
                    done = self._delivery_done.pop(event_id, None)
                    if done is not None:
                        done.set()
                self._delivery_queue.task_done()
                continue
            try:
                self._perform_delivery(event_id)
            except Exception:
                # A storage or notifier bug in one attempt must not terminate
                # the worker and strand every later pending alert.
                with self._lock:
                    self._note_maintenance_failure_locked("state_unavailable")
                    self._delivery_scheduled.discard(event_id)
                    self._delivery_modes.pop(event_id, None)
                    done = self._delivery_done.pop(event_id, None)
                    if done is not None:
                        done.set()
            finally:
                self._delivery_queue.task_done()

    def _perform_delivery(self, event_id: str) -> None:
        with self._lock:
            event = self._events.get(event_id)
            if event is None or event.get("delivery_status") != "pending":
                self._delivery_scheduled.discard(event_id)
                self._delivery_modes.pop(event_id, None)
                done = self._delivery_done.pop(event_id, None)
                if done is not None:
                    done.set()
                return
            if event_id not in self._delivery_scheduled:
                return
            autonomous = self._delivery_modes.get(event_id, True)

            dependency = self._recovery_dependency_locked(event)
            if event.get("rule") == "health_recovered" and dependency is None:
                # A legacy/orphan recovery has no verified prerequisite. Keep
                # it pending and inert rather than delivering it speculatively.
                self._delivery_scheduled.discard(event_id)
                self._delivery_modes.pop(event_id, None)
                done = self._delivery_done.pop(event_id, None)
                if done is not None:
                    done.set()
                return
            if (
                dependency is not None
                and self._attempt_count(dependency) < 1
            ):
                dependency_id = str(dependency["event_id"])
                self._delivery_scheduled.discard(event_id)
                self._delivery_modes.pop(event_id, None)
                if (
                    dependency_id not in self._delivery_scheduled
                ):
                    self._schedule_event_locked(dependency_id, autonomous=True)
                done = self._delivery_done.pop(event_id, None)
                if done is not None:
                    done.set()
                return

            previous_attempts = self._attempt_count(event)
            previous_autonomous_attempts = self._attempt_count(event, "autonomous_attempts")
            if autonomous and previous_autonomous_attempts >= MAX_AUTONOMOUS_ATTEMPTS:
                event["autonomous_retry_exhausted"] = True
                event["next_attempt_at"] = None
                self._delivery_scheduled.discard(event_id)
                self._delivery_modes.pop(event_id, None)
                try:
                    self._save_state_locked()
                except Exception:
                    self._note_maintenance_failure_locked("state_unavailable")
                done = self._delivery_done.pop(event_id, None)
                if done is not None:
                    done.set()
                return

            # Reserve every attempt durably before invoking an external
            # notifier. A process crash during delivery cannot reset the cap.
            event["attempts"] = previous_attempts + 1
            if autonomous:
                event["autonomous_attempts"] = previous_autonomous_attempts + 1
            previous_prerequisites = {
                key: dict(value) for key, value in self._health_prerequisites.items()
            }
            if event.get("rule") == "health_not_ready":
                incident_id = event.get("incident_id")
                if isinstance(incident_id, str):
                    receipt = self._health_prerequisites.get(incident_id)
                    if receipt is not None:
                        receipt["ready"] = True
            try:
                self._save_state_locked()
            except Exception:
                event["attempts"] = previous_attempts
                if autonomous:
                    event["autonomous_attempts"] = previous_autonomous_attempts
                self._health_prerequisites = previous_prerequisites
                self._note_maintenance_failure_locked("state_unavailable")
                self._reservation_retry_backoff_until[event_id] = (
                    time.monotonic() + RESERVATION_RETRY_BACKOFF_SECONDS
                )
                self._delivery_scheduled.discard(event_id)
                self._delivery_modes.pop(event_id, None)
                done = self._delivery_done.pop(event_id, None)
                if done is not None:
                    done.set()
                return
            self._reservation_retry_backoff_until.pop(event_id, None)
            payload = self._delivery_payload(event)
            notifier = self.notifier
        delivered = False
        error_name: str | None = None
        try:
            if notifier is not None:
                notifier(payload)
                delivered = True
        except Exception as exc:
            # Exception class/message is private implementation detail and must
            # never become durable alert metadata.
            error_name = self._delivery_error_code(exc)
        with self._lock:
            event = self._events.get(event_id)
            if event is not None:
                # An acknowledgement racing an attempt wins; the attempt is
                # still recorded but cannot resurrect the event.
                event_before_result: dict[str, Any] | None = None
                if event.get("delivery_status") != "acknowledged":
                    # Capture the post-reservation row after the notifier has
                    # returned, so a concurrent coalesced update is retained.
                    event_before_result = dict(event)
                    if delivered:
                        event["delivery_status"] = "delivered"
                        event["delivered_at"] = _utc_iso(self._clock.utc_now())
                        event["last_error"] = None
                    else:
                        event["delivery_status"] = "pending"
                        event["last_error"] = error_name
                        if autonomous:
                            event["next_attempt_at"] = None
                            autonomous_attempts = self._attempt_count(
                                event, "autonomous_attempts"
                            )
                            if autonomous_attempts < MAX_AUTONOMOUS_ATTEMPTS:
                                delay = AUTONOMOUS_RETRY_DELAYS[autonomous_attempts - 1]
                                delay *= random.uniform(RETRY_JITTER_LOW, RETRY_JITTER_HIGH)
                                event["next_attempt_at"] = _utc_iso(
                                    self._clock.utc_now() + timedelta(seconds=delay)
                                )
                            else:
                                event["autonomous_retry_exhausted"] = True
                previous_open_incident = (
                    dict(self._open_incident)
                    if self._open_incident is not None
                    else None
                )
                previous_prerequisites = {
                    key: dict(value) for key, value in self._health_prerequisites.items()
                }
                if (
                    event.get("rule") == "health_recovered"
                    and event.get("delivery_status") in {"delivered", "acknowledged"}
                    and isinstance(event.get("incident_id"), str)
                ):
                    if (
                        self._open_incident is not None
                        and self._open_incident.get("incident_id")
                        == event.get("incident_id")
                    ):
                        self._open_incident = None
                    # The prerequisite must survive queue admission and failed
                    # delivery, but no longer needs to be retained after the
                    # recovery receipt reaches a terminal state.
                    self._health_prerequisites.pop(str(event["incident_id"]), None)
                try:
                    # The state snapshot is the durable delivery result. The
                    # JSONL journal is secondary evidence and must not turn a
                    # successful or acknowledged attempt back into pending.
                    events_before_retain = dict(self._events)
                    retention_before_retain = self._snapshot_retention_locked()
                    self._retain_bounded_locked()
                    self._save_state_locked()
                except AtomicWritePostReplaceError:
                    # The updated result is already visible in state.json;
                    # do not roll memory back over that post-replace commit.
                    self._note_maintenance_failure_locked("state_unavailable")
                except Exception:
                    self._events = events_before_retain
                    restored_event = self._events.get(event_id)
                    if (
                        event_before_result is not None
                        and restored_event is not None
                        and restored_event.get("delivery_status") != "acknowledged"
                    ):
                        restored_event.clear()
                        restored_event.update(event_before_result)
                    self._restore_retention_locked(retention_before_retain)
                    self._open_incident = previous_open_incident
                    self._health_prerequisites = previous_prerequisites
                    self._note_maintenance_failure_locked("state_unavailable")
                    # Restore the last durable reservation; a later retry can
                    # make the result visible through the normal commit path.
                    pass
                try:
                    self._append_log_locked(
                        {
                            "kind": "alert_delivery",
                            "event_id": event_id,
                            "ts": _utc_iso(self._clock.utc_now()),
                            "status": event.get("delivery_status"),
                            "attempts": event["attempts"],
                            "error": error_name,
                        }
                    )
                except Exception:
                    self._note_maintenance_failure_locked("state_unavailable")
                self._schedule_waiting_recoveries_locked(event_id)
            self._delivery_scheduled.discard(event_id)
            self._delivery_modes.pop(event_id, None)
            done = self._delivery_done.pop(event_id, None)
            if done is not None:
                done.set()

    def _delivery_payload(self, event: dict[str, Any]) -> dict[str, Any]:
        allowed = (
            "event_id", "incident_id", "rule", "severity", "ts", "last_seen_at",
            "count", "coalesced_hits", "agent_id", "key_id", "peer_ip", "request_id",
            "health_state",
            "downtime_seconds", "failed_requests", "outage_seconds", "legacy_groups",
        )
        return {key: event[key] for key in allowed if key in event}

    @staticmethod
    def _canonical_utc(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (TypeError, ValueError, OverflowError):
            return None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        try:
            return _utc_iso(parsed)
        except (TypeError, ValueError, OverflowError):
            return None

    def _sanitize_event(
        self, event: dict[str, Any], *, count_invalid: bool = False
    ) -> dict[str, Any]:
        """Project legacy/untrusted rows onto the typed alert schema."""
        invalid = False
        result: dict[str, Any] = {"kind": "alert"}
        allowed_keys = {
            "event_id", "kind", "rule", "severity", "ts", "last_seen_at",
            "count", "coalesced_hits", "agent_id", "key_id", "delivery_status",
            "attempts", "last_error", "delivered_at", "acknowledged_at",
            "acknowledged_by", "health_state", "downtime_seconds", "incident_id",
            "failed_requests", "outage_seconds",
            "next_attempt_at", "autonomous_attempts", "autonomous_retry_exhausted",
            "legacy_groups", "legacy_groups_proof", "peer_ip",
            "request_id",
        }
        invalid = any(key not in allowed_keys for key in event)
        legacy_groups: list[str] = []
        for key, value in event.items():
            if key not in allowed_keys and isinstance(value, str):
                legacy_groups.append(self._legacy_digest(value))
        for key in ("acknowledged_by", "last_error"):
            value = event.get(key)
            if (
                isinstance(value, str)
                and value != "local-operator"
                and not (key == "last_error" and value in DELIVERY_ERRORS)
            ):
                legacy_groups.append(self._legacy_digest(value))
                invalid = True
        provided_groups = event.get("legacy_groups")
        provided_proof = event.get("legacy_groups_proof")
        trusted_groups = (
            isinstance(provided_groups, list)
            and all(isinstance(value, str) and _LEGACY_ID_RE.fullmatch(value) for value in provided_groups)
            and self._valid_legacy_proof(provided_proof)
            and hmac.compare_digest(
                provided_proof,
                self._legacy_groups_proof(
                    str(event.get("event_id", "unknown-event-id")),
                    [value for value in provided_groups if isinstance(value, str)],
                )
                or "",
            )
        )
        if isinstance(provided_groups, list):
            for value in provided_groups:
                if isinstance(value, str) and trusted_groups:
                    legacy_groups.append(value)
                elif isinstance(value, str):
                    legacy_groups.append(self._legacy_digest(value))
                    invalid = True
        if legacy_groups:
            result["legacy_groups"] = sorted(set(legacy_groups))
        raw_id = event.get("event_id")
        if isinstance(raw_id, str) and _GENERATED_EVENT_ID_RE.fullmatch(raw_id):
            result["event_id"] = raw_id
        elif isinstance(raw_id, str) and _LEGACY_ID_RE.fullmatch(raw_id):
            result["event_id"] = self._legacy_digest(raw_id)
            invalid = True
        elif isinstance(raw_id, str):
            result["event_id"] = self._legacy_digest(raw_id)
            invalid = True
        else:
            result["event_id"] = self._legacy_digest("unknown-event-id")
            invalid = True

        for key in ("rule", "severity", "health_state"):
            if key not in event:
                continue
            value = event[key]
            allowed = {
                "rule": ALERT_RULES,
                "severity": ALERT_SEVERITIES,
                "health_state": HEALTH_STATES,
            }[key]
            if isinstance(value, str) and value in allowed:
                result[key] = value
            else:
                result[key] = "unknown"
                invalid = True

        if "delivery_status" in event:
            status = event["delivery_status"]
            if isinstance(status, str) and status in DELIVERY_STATUSES:
                result["delivery_status"] = status
            else:
                result["delivery_status"] = "unknown"
                invalid = True

        if "peer_ip" in event:
            peer_ip = self._valid_peer_ip(event.get("peer_ip"))
            if peer_ip is None:
                invalid = True
            else:
                result["peer_ip"] = peer_ip

        if "request_id" in event:
            request_id = self._valid_request_id(event.get("request_id"))
            if result.get("rule") in _PEER_ALERT_RULES and request_id is not None:
                result["request_id"] = request_id
            else:
                invalid = True

        for key in _UTC_FIELDS:
            if key not in event or event[key] is None:
                continue
            parsed = self._canonical_utc(event[key])
            if parsed is None:
                invalid = True
                if key == "next_attempt_at":
                    self._invalid_due_rows += 1
                continue
            result[key] = parsed

        for key in _INTEGER_FIELDS:
            if key not in event:
                continue
            value = event[key]
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or (isinstance(value, float) and not math.isfinite(value))
                or value < 0
            ):
                invalid = True
                continue
            result[key] = int(round(value))
        for key in ("attempts", "autonomous_attempts", "count", "coalesced_hits"):
            result.setdefault(key, 0)

        if "autonomous_retry_exhausted" in event:
            value = event["autonomous_retry_exhausted"]
            if isinstance(value, bool):
                result["autonomous_retry_exhausted"] = value
            else:
                invalid = True

        raw_incident = event.get("incident_id")
        if raw_incident is not None:
            result["incident_id"] = self._canonical_incident_id_locked(raw_incident)
            invalid |= not (
                isinstance(raw_incident, str)
                and _GENERATED_INCIDENT_ID_RE.fullmatch(raw_incident)
            )
            if not (
                isinstance(raw_incident, str)
                and _GENERATED_INCIDENT_ID_RE.fullmatch(raw_incident)
            ):
                legacy_groups.append(
                    raw_incident
                    if isinstance(raw_incident, str) and _LEGACY_ID_RE.fullmatch(raw_incident)
                    else self._legacy_digest(raw_incident)
                )
                result["legacy_groups"] = sorted(set(legacy_groups))

        raw_agent = event.get("agent_id")
        raw_key = event.get("key_id")
        if "agent_id" in event or "key_id" in event:
            if raw_agent == UNKNOWN_ID or raw_key == UNKNOWN_ID:
                if raw_agent == UNKNOWN_ID:
                    result["agent_id"] = UNKNOWN_ID
                if raw_key == UNKNOWN_ID:
                    result["key_id"] = UNKNOWN_ID
                raw_agent = None if raw_agent == UNKNOWN_ID else raw_agent
                raw_key = None if raw_key == UNKNOWN_ID else raw_key
            agent_id, key_id = self._registered_ids(
                raw_agent if isinstance(raw_agent, str) else None,
                raw_key if isinstance(raw_key, str) else None,
                result.get("ts") if isinstance(result.get("ts"), str) else None,
            )
            if agent_id is not None and key_id is not None:
                result["agent_id"] = agent_id
                result["key_id"] = key_id
            elif raw_agent is None and raw_key is None:
                result.setdefault("agent_id", None)
                result.setdefault("key_id", None)
            else:
                if raw_agent is not None:
                    result["agent_id"] = UNKNOWN_ID
                if raw_key is not None:
                    result["key_id"] = UNKNOWN_ID
                invalid = True

        if "last_error" in event:
            error = event["last_error"]
            if error is None:
                result["last_error"] = None
            else:
                result["last_error"] = (
                    error
                    if isinstance(error, str) and error in DELIVERY_ERRORS
                    else "delivery_failed"
                )
                invalid |= not (isinstance(error, str) and error in DELIVERY_ERRORS)
        if result.get("delivery_status") == "acknowledged":
            result["acknowledged_by"] = "local-operator"

        if count_invalid and invalid:
            self._invalid_state_rows += 1
        if legacy_groups:
            proof = self._legacy_groups_proof(result["event_id"], legacy_groups)
            if proof is not None:
                result["legacy_groups_proof"] = proof
        return result

    @staticmethod
    def _is_scalar(value: Any) -> bool:
        return value is None or isinstance(value, (str, bool, int, float))

    @staticmethod
    def _attempt_count(event: dict[str, Any], field: str = "attempts") -> int:
        value = event.get(field, 0)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
        return 0

    def _recovery_dependency_locked(
        self, event: dict[str, Any]
    ) -> dict[str, Any] | None:
        if event.get("rule") != "health_recovered":
            return None
        incident_id = event.get("incident_id")
        if not isinstance(incident_id, str):
            return None
        matches = [
            candidate
            for candidate in self._events.values()
            if candidate is not event
            and candidate.get("rule") == "health_not_ready"
            and candidate.get("incident_id") == incident_id
        ]
        if matches:
            return min(matches, key=lambda candidate: str(candidate.get("ts", "")))
        receipt = self._health_prerequisites.get(incident_id)
        if isinstance(receipt, dict) and receipt.get("ready") is True:
            return {
                "event_id": receipt.get("event_id", ""),
                "incident_id": incident_id,
                "delivery_status": "delivered",
                "attempts": 1,
            }
        return None

    def _schedule_waiting_recoveries_locked(self, dependency_id: str) -> None:
        dependency = self._events.get(dependency_id)
        incident_id = dependency.get("incident_id") if dependency is not None else None
        if dependency is not None and dependency.get("rule") != "health_not_ready":
            return
        if incident_id is None:
            for candidate_incident, receipt in self._health_prerequisites.items():
                if receipt.get("event_id") == dependency_id:
                    incident_id = candidate_incident
                    break
        if not isinstance(incident_id, str):
            return
        for event_id, event in self._events.items():
            if (
                event.get("delivery_status") == "pending"
                and event.get("rule") == "health_recovered"
                and event.get("incident_id") == incident_id
                and event_id not in self._delivery_scheduled
                and self._autonomous_enqueue_allowed_locked(event, event_id=event_id)
            ):
                self._delivery_done.setdefault(event_id, threading.Event())
                self._schedule_event_locked(event_id, autonomous=True)

    def _autonomous_enqueue_allowed_locked(
        self, event: dict[str, Any], *, event_id: str | None = None
    ) -> bool:
        """Apply one due/count/dependency guard to every autonomous enqueue path."""
        if event.get("delivery_status") != "pending":
            return False
        if event.get("autonomous_retry_exhausted") is True:
            return False
        if self._attempt_count(event, "autonomous_attempts") >= MAX_AUTONOMOUS_ATTEMPTS:
            return False

        next_attempt_at = event.get("next_attempt_at")
        if next_attempt_at is not None:
            if not isinstance(next_attempt_at, str):
                return False
            try:
                due = datetime.fromisoformat(next_attempt_at.replace("Z", "+00:00"))
            except (TypeError, ValueError):
                return False
            if due.tzinfo is None or due.utcoffset() is None:
                return False
            now = self._clock.utc_now()
            if due.astimezone(timezone.utc) > now.astimezone(timezone.utc):
                return False

        if event_id is not None:
            blocked_until = self._reservation_retry_backoff_until.get(event_id)
            if blocked_until is not None:
                if time.monotonic() < blocked_until:
                    return False
                self._reservation_retry_backoff_until.pop(event_id, None)

        if event.get("rule") == "health_recovered":
            dependency = self._recovery_dependency_locked(event)
            if dependency is None or dependency is event:
                return False
            if (
                self._attempt_count(dependency) < 1
            ):
                return False
        return True

    def _schedule_due_retries_locked(self) -> None:
        for event_id, event in self._events.items():
            if (
                event.get("delivery_status") != "pending"
                or event_id in self._delivery_scheduled
            ):
                continue
            if self._autonomous_enqueue_allowed_locked(event, event_id=event_id):
                self._schedule_event_locked(event_id, autonomous=True)

    def _load_state(self) -> None:
        if not self._state_path.exists():
            return
        try:
            validate_private_file(self._state_path, root=self._root)
            if self._state_path.stat().st_size > MAX_STATE_BYTES:
                self._invalid_state_rows += 1
                self._maintenance_error = "snapshot_too_large"
                self._state_writes_blocked = True
                return
        except Exception:
            self._invalid_state_rows += 1
            self._maintenance_error = "state_unavailable"
            self._state_writes_blocked = True
            return
        try:
            with self._state_path.open("rb") as stream:
                raw = stream.read(MAX_STATE_BYTES + 1)
            if len(raw) > MAX_STATE_BYTES:
                self._invalid_state_rows += 1
                self._maintenance_error = "snapshot_too_large"
                self._state_writes_blocked = True
                return
            data = json.loads(raw.decode("utf-8"), parse_constant=_parse_json_constant)
        except Exception:
            self._invalid_state_rows += 1
            self._maintenance_error = "state_unavailable"
            self._state_writes_blocked = True
            return
        if not isinstance(data, dict):
            self._invalid_state_rows += 1
            self._maintenance_error = "state_unavailable"
            self._state_writes_blocked = True
            return

        for key in ("invalid_state_rows", "invalid_due_rows", "maintenance_failures"):
            value = data.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                setattr(self, f"_{key}", max(getattr(self, f"_{key}"), value))
        invalid_state_rows_before_load = self._invalid_state_rows
        invalid_due_rows_before_load = self._invalid_due_rows
        dropped = data.get("alerts_dropped")
        if isinstance(dropped, int) and not isinstance(dropped, bool) and dropped >= 0:
            self._alerts_dropped = dropped

        preserved_ids_field_present = "preserved_event_ids" in data
        persisted_preserved_ids: set[str] = set()
        malformed_preserved_ids = False
        if preserved_ids_field_present:
            raw_preserved_ids = data.get("preserved_event_ids")
            if isinstance(raw_preserved_ids, list):
                for raw_event_id in raw_preserved_ids:
                    if isinstance(raw_event_id, str) and _GENERATED_EVENT_ID_RE.fullmatch(
                        raw_event_id
                    ) is not None:
                        persisted_preserved_ids.add(raw_event_id)
                    else:
                        malformed_preserved_ids = True
            else:
                malformed_preserved_ids = True
            if malformed_preserved_ids:
                # A malformed protection list must not make valid history
                # eligible for eviction. Fall back to classifying the loaded
                # rows below and rewrite the metadata after startup.
                self._invalid_state_rows += 1

        prerequisites = data.get("health_prerequisites")
        if isinstance(prerequisites, list):
            for raw_receipt in prerequisites[:MAX_HEALTH_PREREQUISITES]:
                if not isinstance(raw_receipt, dict):
                    self._invalid_state_rows += 1
                    continue
                incident_id = raw_receipt.get("incident_id")
                event_id = raw_receipt.get("event_id")
                ready = raw_receipt.get("ready")
                if (
                    isinstance(incident_id, str)
                    and isinstance(event_id, str)
                    and _GENERATED_EVENT_ID_RE.fullmatch(event_id) is not None
                    and isinstance(ready, bool)
                ):
                    self._health_prerequisites[
                        self._canonical_incident_id_locked(incident_id)
                    ] = {"event_id": event_id, "ready": ready}
                else:
                    self._invalid_state_rows += 1
        elif prerequisites is not None:
            self._invalid_state_rows += 1

        fetch_receipts = data.get("fetch_page_receipts")
        if isinstance(fetch_receipts, list):
            for raw_receipt in fetch_receipts[:MAX_HEALTH_PREREQUISITES]:
                if not isinstance(raw_receipt, dict):
                    self._invalid_state_rows += 1
                    continue
                incident_id = raw_receipt.get("incident_id")
                event_id = raw_receipt.get("event_id")
                if (
                    isinstance(incident_id, str)
                    and isinstance(event_id, str)
                    and _GENERATED_EVENT_ID_RE.fullmatch(event_id) is not None
                ):
                    self._fetch_page_receipts[
                        self._canonical_incident_id_locked(incident_id)
                    ] = event_id
                else:
                    self._invalid_state_rows += 1
        elif fetch_receipts is not None:
            self._invalid_state_rows += 1

        events = data.get("events")
        migrated_events: list[dict[str, Any]] = []
        migrated_snapshot = False
        loaded_history_ids: set[str] = set()
        if not isinstance(events, list):
            self._invalid_state_rows += 1
        else:
            for ev in events:
                if not isinstance(ev, dict):
                    self._invalid_state_rows += 1
                    continue
                before_invalid = self._invalid_state_rows
                clean = self._sanitize_event(ev, count_invalid=True)
                self._events[clean["event_id"]] = clean
                if (
                    ev.get("kind") == "alert"
                    and isinstance(ev.get("rule"), str)
                    and ev["rule"] in ALERT_RULES
                    and isinstance(ev.get("severity"), str)
                    and ev["severity"] in ALERT_SEVERITIES
                    and isinstance(ev.get("delivery_status"), str)
                    and ev["delivery_status"] in DELIVERY_STATUSES
                    and self._canonical_utc(ev.get("ts")) is not None
                    and isinstance(ev.get("event_id"), str)
                    and _GENERATED_EVENT_ID_RE.fullmatch(ev["event_id"]) is not None
                ):
                    loaded_history_ids.add(clean["event_id"])
                if self._invalid_state_rows > before_invalid:
                    migrated_events.append(clean)

        if not preserved_ids_field_present or malformed_preserved_ids:
            self._preserved_event_ids = loaded_history_ids
            migrated_snapshot |= malformed_preserved_ids
        else:
            # Only IDs that still have a loaded row are meaningful. A present
            # empty list intentionally means that every row is new-version
            # history and may be bounded normally.
            self._preserved_event_ids = {
                event_id
                for event_id in persisted_preserved_ids
                if event_id in self._events
            }

        pending_ids = {
            event_id
            for event_id, event in self._events.items()
            if event.get("delivery_status") == "pending"
        }
        if len(pending_ids) > MAX_PENDING_EVENTS:
            # This is pre-existing history from an older writer.  Retention
            # must not silently turn a valid upgrade into data loss; new
            # emissions are bounded separately in _emit_or_coalesce_locked.
            self._pending_history_overflow = True

        incident = data.get("open_incident")
        if isinstance(incident, dict):
            first_seen_at = self._canonical_utc(incident.get("first_seen_at"))
            incident_id = incident.get("incident_id")
            if first_seen_at is not None and isinstance(incident_id, str):
                self._open_incident = {
                    "incident_id": self._canonical_incident_id_locked(incident_id),
                    "first_seen_at": first_seen_at,
                    "alerted": bool(incident.get("alerted", False)),
                }
                if not _GENERATED_INCIDENT_ID_RE.fullmatch(incident_id):
                    migrated_snapshot = True
                # Optional: the last not-ready observation, stored when a
                # return to ready starts the recovery grace. A malformed value
                # is dropped; the incident itself still restores.
                last_not_ready_at = self._canonical_utc(incident.get("last_not_ready_at"))
                if last_not_ready_at is not None:
                    self._open_incident["last_not_ready_at"] = last_not_ready_at
            else:
                self._invalid_state_rows += 1

        # A recovery is committed together with closure of its source
        # incident.  Reconcile snapshots written by older versions that could
        # leave both records open, and rebuild the independent delivery
        # prerequisite when that older snapshot did not retain it.
        recoveries_by_incident: dict[str, dict[str, Any]] = {}
        parents_by_incident: dict[str, dict[str, Any]] = {}
        fetch_recovered_incidents: set[str] = set()
        for event in self._events.values():
            incident_id = event.get("incident_id")
            if not isinstance(incident_id, str):
                continue
            if event.get("rule") == "health_recovered":
                recoveries_by_incident[incident_id] = event
            elif event.get("rule") == "health_not_ready":
                parents_by_incident.setdefault(incident_id, event)
            elif event.get("rule") == "fetch_recovered":
                fetch_recovered_incidents.add(incident_id)
        for incident_id in fetch_recovered_incidents:
            if self._fetch_page_receipts.pop(
                self._canonical_incident_id_locked(incident_id), None
            ) is not None:
                migrated_snapshot = True
        for incident_id, recovery in recoveries_by_incident.items():
            parent = parents_by_incident.get(incident_id)
            if recovery.get("delivery_status") in {"delivered", "acknowledged"}:
                if self._health_prerequisites.pop(incident_id, None) is not None:
                    migrated_snapshot = True
            elif parent is not None and incident_id not in self._health_prerequisites:
                self._health_prerequisites[incident_id] = {
                    "event_id": str(parent.get("event_id", "")),
                    "ready": self._attempt_count(parent) >= 1,
                }
                migrated_snapshot = True

        if self._open_incident is not None:
            open_incident_id = self._open_incident.get("incident_id")
            if isinstance(open_incident_id, str) and open_incident_id in recoveries_by_incident:
                self._open_incident = None
                migrated_snapshot = True

        before_count = len(self._events)
        before_dropped = self._alerts_dropped
        self._retain_bounded_locked()
        if (
            len(self._events) != before_count
            or self._alerts_dropped != before_dropped
            or self._invalid_state_rows > invalid_state_rows_before_load
            or self._invalid_due_rows > invalid_due_rows_before_load
            or migrated_snapshot
        ):
            try:
                if self._state_writes_blocked:
                    return
                self._save_state_locked()
                for event in migrated_events:
                    self._append_log_locked(event)
            except Exception:
                self._note_maintenance_failure_locked("state_unavailable")

    def _save_state_locked(
        self, *, before_replace: Callable[[], None] | None = None
    ) -> None:
        if self._state_writes_blocked:
            raise OSError("state_unavailable")
        payload: dict[str, Any] = {
            "events": list(self._events.values()),
            "preserved_event_ids": sorted(self._preserved_event_ids),
            "alerts_dropped": self._alerts_dropped,
            "invalid_state_rows": self._invalid_state_rows,
            "invalid_due_rows": self._invalid_due_rows,
            "maintenance_failures": self._maintenance_failures,
        }
        if self._open_incident is not None:
            payload["open_incident"] = dict(self._open_incident)
        if self._health_prerequisites:
            payload["health_prerequisites"] = [
                {"incident_id": incident_id, **receipt}
                for incident_id, receipt in list(
                    self._health_prerequisites.items()
                )[:MAX_HEALTH_PREREQUISITES]
            ]
        if self._fetch_page_receipts:
            payload["fetch_page_receipts"] = [
                {"incident_id": incident_id, "event_id": event_id}
                for incident_id, event_id in list(
                    self._fetch_page_receipts.items()
                )[:MAX_HEALTH_PREREQUISITES]
            ]
        encoded = (
            json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n"
        ).encode("utf-8")
        if len(encoded) > MAX_STATE_BYTES:
            # Refuse before replacement.  In particular, a legacy snapshot
            # that fits the input bound must remain readable if sanitization
            # expands its materialized representation.
            self._state_writes_blocked = True
            self._maintenance_error = "snapshot_too_large"
            raise OSError("snapshot_too_large")
        kwargs: dict[str, Any] = {"root": self._root}
        if before_replace is not None:
            kwargs["before_replace"] = before_replace
        atomic_write_private_file(self._state_path, encoded, **kwargs)

    def _sanitize_log_entry(self, entry: Any, raw_line: str | None = None) -> dict[str, Any]:
        """Convert one journal row to the same value-free typed contract."""
        if not isinstance(entry, dict):
            self._invalid_state_rows += 1
            return {
                "kind": "legacy",
                "event_id": self._legacy_digest(raw_line or "invalid-journal-row"),
            }
        result: dict[str, Any] = {}
        kind = entry.get("kind")
        allowed_kinds = {
            "alert",
            "alert_delivery",
            "alert_ack",
            "detector_restart",
            "legacy",
        }
        result["kind"] = kind if isinstance(kind, str) and kind in allowed_kinds else "legacy"
        if result["kind"] == "legacy":
            self._invalid_state_rows += 1
        known_log_keys = {
            "kind", "event_id", "incident_id", "ts", "status", "delivery_status",
            "error", "attempts", "rebuilt_events", "window_seconds", "acknowledged_by",
            "rule", "severity", "health_state", "count", "coalesced_hits",
            "downtime_seconds", "failed_requests", "outage_seconds", "agent_id",
            "key_id", "peer_ip", "legacy_groups",
            "legacy_groups_proof", "request_id",
        }
        legacy_groups: list[str] = []
        for key, value in entry.items():
            if key not in known_log_keys and isinstance(value, str):
                legacy_groups.append(self._legacy_digest(value))
        if legacy_groups:
            result["legacy_groups"] = sorted(set(legacy_groups))
        for key, allowed in (
            ("rule", ALERT_RULES),
            ("severity", ALERT_SEVERITIES),
            ("health_state", HEALTH_STATES),
        ):
            value = entry.get(key)
            if isinstance(value, str) and value in allowed:
                result[key] = value
            elif value is not None:
                result[key] = "unknown"
                self._invalid_state_rows += 1
        event_id = entry.get("event_id")
        if isinstance(event_id, str) and _GENERATED_EVENT_ID_RE.fullmatch(event_id):
            result["event_id"] = event_id
        elif isinstance(event_id, str) and _LEGACY_ID_RE.fullmatch(event_id):
            result["event_id"] = self._legacy_digest(event_id)
            self._invalid_state_rows += 1
        elif event_id is not None:
            result["event_id"] = self._legacy_digest(event_id)
            self._invalid_state_rows += 1
        for key in ("incident_id",):
            value = entry.get(key)
            if value is not None:
                result[key] = self._canonical_incident_id_locked(value)
        parsed_ts = self._canonical_utc(entry.get("ts"))
        if parsed_ts is not None:
            result["ts"] = parsed_ts
        elif "ts" in entry:
            self._invalid_state_rows += 1
        status = entry.get("status", entry.get("delivery_status"))
        if isinstance(status, str) and status in DELIVERY_STATUSES:
            result["status"] = status
        elif status is not None:
            result["status"] = "unknown"
            self._invalid_state_rows += 1
        error = entry.get("error")
        if error is not None:
            valid_error = isinstance(error, str) and error in DELIVERY_ERRORS
            result["error"] = error if valid_error else "delivery_failed"
            if not valid_error:
                self._invalid_state_rows += 1
        for key in ("attempts", "rebuilt_events", "window_seconds"):
            value = entry.get(key)
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and (not isinstance(value, float) or math.isfinite(value))
                and value >= 0
            ):
                result[key] = int(round(value))
            elif value is not None:
                self._invalid_state_rows += 1
        for key in (
            "count",
            "coalesced_hits",
            "downtime_seconds",
            "failed_requests",
            "outage_seconds",
        ):
            value = entry.get(key)
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and (not isinstance(value, float) or math.isfinite(value))
                and value >= 0
            ):
                result[key] = int(round(value))
            elif value is not None:
                self._invalid_state_rows += 1
        peer_ip = self._valid_peer_ip(entry.get("peer_ip"))
        if entry.get("peer_ip") is not None:
            if peer_ip is not None:
                result["peer_ip"] = peer_ip
            else:
                self._invalid_state_rows += 1
        if "request_id" in entry:
            request_id = self._valid_request_id(entry.get("request_id"))
            if (
                result.get("kind") == "alert"
                and result.get("rule") in _PEER_ALERT_RULES
                and request_id is not None
            ):
                result["request_id"] = request_id
            else:
                self._invalid_state_rows += 1
        agent_id, key_id = self._registered_ids(
            entry.get("agent_id") if isinstance(entry.get("agent_id"), str) else None,
            entry.get("key_id") if isinstance(entry.get("key_id"), str) else None,
            result.get("ts") if isinstance(result.get("ts"), str) else None,
        )
        if agent_id is not None:
            result["agent_id"] = agent_id
        if key_id is not None:
            result["key_id"] = key_id
        acknowledged_by = entry.get("acknowledged_by")
        if isinstance(acknowledged_by, str) and acknowledged_by != "local-operator":
            legacy_groups.append(self._legacy_digest(acknowledged_by))
        if acknowledged_by is not None:
            result["acknowledged_by"] = "local-operator"
        incident_value = entry.get("incident_id")
        if isinstance(incident_value, str) and not _GENERATED_INCIDENT_ID_RE.fullmatch(
            incident_value
        ):
            legacy_groups.append(
                incident_value
                if _LEGACY_ID_RE.fullmatch(incident_value)
                else self._legacy_digest(incident_value)
            )
        provided_groups = entry.get("legacy_groups")
        provided_proof = entry.get("legacy_groups_proof")
        trusted_groups = (
            isinstance(provided_groups, list)
            and all(isinstance(value, str) and _LEGACY_ID_RE.fullmatch(value) for value in provided_groups)
            and self._valid_legacy_proof(provided_proof)
            and hmac.compare_digest(
                provided_proof,
                self._legacy_groups_proof(
                    str(result.get("event_id", "unknown-event-id")),
                    [value for value in provided_groups if isinstance(value, str)],
                )
                or "",
            )
        )
        if isinstance(provided_groups, list):
            for value in provided_groups:
                if isinstance(value, str):
                    legacy_groups.append(value if trusted_groups else self._legacy_digest(value))
        if legacy_groups:
            result["legacy_groups"] = sorted(set(legacy_groups))
            proof = self._legacy_groups_proof(result.get("event_id", ""), legacy_groups)
            if proof is not None:
                result["legacy_groups_proof"] = proof
        return result

    def _migrate_legacy_journal(self) -> None:
        if self._salt_unavailable or self._state_writes_blocked or not self._alerts_log_path.exists():
            return
        try:
            validate_private_file(self._alerts_log_path, root=self._root)
            size = self._alerts_log_path.stat().st_size
            offset = max(0, size - MAX_JOURNAL_BYTES)
            with self._alerts_log_path.open("rb") as stream:
                previous_byte = b"\n"
                if offset:
                    stream.seek(offset - 1)
                    previous_byte = stream.read(1)
                    stream.seek(offset)
                raw = stream.read(MAX_JOURNAL_BYTES)
            oversized = size > MAX_JOURNAL_BYTES
            lines = raw.splitlines()
            sanitized_lines: list[bytes] = []
            changed = oversized
            if oversized and offset and previous_byte != b"\n":
                # A tail may begin in the middle of a row; only complete rows
                # are eligible for migration, retaining the newest records.
                first_break = raw.find(b"\n")
                if first_break >= 0:
                    lines = raw[first_break + 1 :].splitlines()
                else:
                    lines = []
            for raw_line in lines:
                try:
                    text = raw_line.decode("utf-8")
                    entry = json.loads(text, parse_constant=_parse_json_constant)
                except Exception:
                    entry = None
                    text = raw_line.decode("utf-8", "replace")
                clean = self._sanitize_log_entry(entry, text)
                encoded = (json.dumps(clean, separators=(",", ":")) + "\n").encode("utf-8")
                sanitized_lines.append(encoded)
                if encoded.rstrip(b"\n") != raw_line:
                    changed = True
            retained_lines: list[bytes] = []
            retained_bytes = 0
            for line in reversed(sanitized_lines):
                if retained_bytes + len(line) > MAX_JOURNAL_BYTES:
                    break
                retained_lines.append(line)
                retained_bytes += len(line)
            sanitized_lines = list(reversed(retained_lines))
            if changed:
                atomic_write_private_file(
                    self._alerts_log_path,
                    b"".join(sanitized_lines),
                    root=self._root,
                )
                try:
                    self._save_state_locked()
                except Exception:
                    self._note_maintenance_failure_locked("state_unavailable")
        except Exception:
            self._note_maintenance_failure_locked("state_unavailable")

    def get_open_incident(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self._open_incident) if self._open_incident is not None else None

    def persist_open_incident(
        self, *, incident_id: str, first_seen_at: str, alerted: bool = False
    ) -> bool:
        with self._lock:
            parsed = self._canonical_utc(first_seen_at)
            if parsed is None:
                self._invalid_state_rows += 1
                return False
            self._open_incident = {
                "incident_id": self._canonical_incident_id_locked(incident_id),
                "first_seen_at": parsed,
                "alerted": bool(alerted),
            }
            try:
                self._save_state_locked()
            except Exception:
                self._note_maintenance_failure_locked("state_unavailable")
                return False
            return True

    def update_open_incident(self, *, alerted: bool) -> bool:
        with self._lock:
            if self._open_incident is None:
                return False
            self._open_incident["alerted"] = bool(alerted)
            try:
                self._save_state_locked()
            except Exception:
                self._note_maintenance_failure_locked("state_unavailable")
                return False
            return True

    def set_open_incident_last_not_ready(self, *, last_not_ready_at: str | None) -> bool:
        """Store or remove the last not-ready observation of the open incident.

        The service stores it when a return to ready starts the recovery grace
        and removes it when a not-ready poll ends that grace. A daemon that
        restarts inside the grace then reports the outage to the stored
        observation, and a restart during a continuing outage still reports
        the outage up to the restart. Removing a value that is not stored
        succeeds without a write, with or without an open incident.
        """
        with self._lock:
            if self._open_incident is None:
                return last_not_ready_at is None
            if last_not_ready_at is None:
                if "last_not_ready_at" not in self._open_incident:
                    return True
                updated = {
                    key: value
                    for key, value in self._open_incident.items()
                    if key != "last_not_ready_at"
                }
            else:
                parsed = self._canonical_utc(last_not_ready_at)
                if parsed is None:
                    self._invalid_state_rows += 1
                    return False
                updated = dict(self._open_incident)
                updated["last_not_ready_at"] = parsed
            previous = self._open_incident
            self._open_incident = updated
            try:
                self._save_state_locked()
            except Exception:
                self._open_incident = previous
                self._note_maintenance_failure_locked("state_unavailable")
                return False
            return True

    def clear_open_incident(self) -> bool:
        with self._lock:
            previous = self._open_incident
            self._open_incident = None
            try:
                self._save_state_locked()
            except Exception:
                self._open_incident = previous
                self._note_maintenance_failure_locked("state_unavailable")
                raise
            return True

    def _append_log_locked(self, entry: dict[str, Any]) -> None:
        if self._state_writes_blocked:
            raise OSError("state_unavailable")
        entry = self._sanitize_log_entry(entry)
        fd = open_private_append(self._alerts_log_path, root=self._root)
        try:
            line = (
                json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n"
            ).encode("utf-8")
            view = memoryview(line)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            size = self._alerts_log_path.stat().st_size
            if size > MAX_JOURNAL_BYTES:
                offset = size - MAX_JOURNAL_BYTES
                with self._alerts_log_path.open("rb") as stream:
                    previous_byte = b"\n"
                    if offset:
                        stream.seek(offset - 1)
                        previous_byte = stream.read(1)
                        stream.seek(offset)
                    raw = stream.read(MAX_JOURNAL_BYTES)
                if offset and previous_byte != b"\n":
                    first_break = raw.find(b"\n")
                    raw = raw[first_break + 1 :] if first_break >= 0 else b""

                sanitized_rows: list[bytes] = []
                for raw_row in raw.splitlines(keepends=True):
                    if not raw_row.endswith(b"\n"):
                        continue
                    text = raw_row.decode("utf-8", "replace")
                    try:
                        parsed = json.loads(
                            text,
                            parse_constant=_parse_json_constant,
                        )
                    except Exception:
                        parsed = None
                    clean = self._sanitize_log_entry(parsed, text)
                    sanitized_rows.append(
                        (
                            json.dumps(clean, separators=(",", ":"), ensure_ascii=False)
                            + "\n"
                        ).encode("utf-8")
                    )

                retained: list[bytes] = []
                retained_bytes = 0
                for sanitized_row in reversed(sanitized_rows):
                    if retained_bytes + len(sanitized_row) > MAX_JOURNAL_BYTES:
                        break
                    retained.append(sanitized_row)
                    retained_bytes += len(sanitized_row)
                retained.reverse()
                atomic_write_private_file(
                    self._alerts_log_path,
                    b"".join(retained),
                    root=self._root,
                )
        except OSError:
            self._note_maintenance_failure_locked("state_unavailable")

    def _retain_bounded_locked(self) -> None:
        self._preserved_event_ids.intersection_update(self._events)
        pending = [
            event_id
            for event_id, event in self._events.items()
            if event.get("delivery_status") == "pending"
        ]
        if len(pending) <= MAX_PENDING_EVENTS:
            self._pending_history_overflow = False
        exhausted = [
            event_id
            for event_id in pending
            if event_id not in self._preserved_event_ids
            if self._events[event_id].get("autonomous_retry_exhausted") is True
        ]
        overflow = max(0, len(pending) - MAX_PENDING_EVENTS)
        non_exhausted = [
            event_id
            for event_id in pending
            if event_id not in exhausted
            and event_id not in self._preserved_event_ids
        ]
        eviction = exhausted[:overflow]
        eviction.extend(non_exhausted[: max(0, overflow - len(eviction))])
        for event_id in eviction:
            self._events.pop(event_id, None)
            self._delivery_scheduled.discard(event_id)
            self._delivery_modes.pop(event_id, None)
            self._reservation_retry_backoff_until.pop(event_id, None)
            self._alerts_dropped += 1
        completed = [
            event_id
            for event_id, event in self._events.items()
            if event.get("delivery_status") != "pending"
            and event_id not in self._preserved_event_ids
        ]
        completed.sort(key=lambda event_id: str(self._events[event_id].get("ts", "")))
        for event_id in completed[: max(0, len(completed) - MAX_RETAINED_EVENTS)]:
            self._events.pop(event_id, None)
            self._delivery_scheduled.discard(event_id)
            self._delivery_modes.pop(event_id, None)
            self._reservation_retry_backoff_until.pop(event_id, None)
            self._alerts_dropped += 1

    def _snapshot_retention_locked(
        self,
    ) -> tuple[set[str], bool, int, set[str], dict[str, bool], dict[str, float]]:
        return (
            set(self._preserved_event_ids),
            self._pending_history_overflow,
            self._alerts_dropped,
            set(self._delivery_scheduled),
            dict(self._delivery_modes),
            dict(self._reservation_retry_backoff_until),
        )

    def _restore_retention_locked(
        self,
        snapshot: tuple[set[str], bool, int, set[str], dict[str, bool], dict[str, float]],
    ) -> None:
        (
            preserved_event_ids,
            pending_history_overflow,
            alerts_dropped,
            delivery_scheduled,
            delivery_modes,
            reservation_retry_backoff_until,
        ) = snapshot
        self._preserved_event_ids = set(preserved_event_ids)
        self._pending_history_overflow = pending_history_overflow
        self._alerts_dropped = alerts_dropped
        self._delivery_scheduled = set(delivery_scheduled)
        self._delivery_modes = dict(delivery_modes)
        self._reservation_retry_backoff_until = dict(reservation_retry_backoff_until)

    def _prune_reads_locked(self, agent_id: str, now: float) -> list[tuple[float, str]]:
        items = [
            (ts, name)
            for ts, name in self._agent_reads.get(agent_id, [])
            if (now - ts) < self._window_seconds
        ]
        if items:
            self._agent_reads[agent_id] = items
        else:
            self._agent_reads.pop(agent_id, None)
        return items

    def _prune_ts_locked(self, bucket: dict[str, list[float]], key: str, now: float) -> list[float]:
        items = [ts for ts in bucket.get(key, []) if (now - ts) < self._window_seconds]
        if items:
            bucket[key] = items
        else:
            bucket.pop(key, None)
        return items

    def _emit_or_coalesce_locked(
        self,
        *,
        rule: str,
        severity: str,
        subject: str,
        count: int,
        peer_ip: str | None,
        agent_id: str | None,
        key_id: str | None,
        correlation_id: str | None,
        now: float,
        coalesce: bool = True,
        extra: dict[str, Any] | None = None,
        incident_alerted: bool = False,
        clear_incident: bool = False,
    ) -> dict[str, Any] | None:
        valid_request_id: str | None = None
        if rule in _PEER_ALERT_RULES:
            valid_request_id = self._valid_request_id(correlation_id)
            if valid_request_id is None:
                self._invalid_state_rows += 1
        valid_peer_ip = self._valid_peer_ip(peer_ip)
        if peer_ip is not None and valid_peer_ip is None:
            # Validate before the coalescing early return so malformed input
            # is counted even when it shares an active notification bucket.
            self._invalid_state_rows += 1
        coalesce_key = (rule, subject)
        prev = self._coalesce.get(coalesce_key)
        if coalesce and prev is not None and (now - prev[0]) < self._coalesce_seconds:
            # Coalesce notification while updating observed count on the active alert.
            existing = self._events.get(prev[1])
            if existing is not None:
                existing["count"] = max(existing["count"], count)
                existing["coalesced_hits"] = existing.get("coalesced_hits", 0) + 1
                existing["last_seen_at"] = _utc_iso(self._clock.utc_now())
                self._alerts_dropped += 1
                try:
                    self._save_state_locked()
                except Exception:
                    self._note_maintenance_failure_locked("state_unavailable")
            return None

        event_id = f"alrt_{secrets.token_hex(8)}"
        now_iso = _utc_iso(self._clock.utc_now())
        registered_agent, registered_key = self._registered_ids(
            agent_id, key_id, now_iso
        )
        stored_agent = (
            registered_agent
            if registered_agent is not None
            else (UNKNOWN_ID if isinstance(agent_id, str) else None)
        )
        stored_key = (
            registered_key
            if registered_key is not None
            else (UNKNOWN_ID if isinstance(key_id, str) else None)
        )
        event: dict[str, Any] = {
            "event_id": event_id,
            "kind": "alert",
            "rule": rule,
            "severity": severity,
            "ts": now_iso,
            "last_seen_at": now_iso,
            "count": int(max(0, count)),
            "coalesced_hits": 0,
            "agent_id": stored_agent,
            "key_id": stored_key,
            "delivery_status": "pending",
            "attempts": 0,
            "autonomous_attempts": 0,
            "autonomous_retry_exhausted": False,
            "next_attempt_at": None,
            "last_error": None,
            "delivered_at": None,
            "acknowledged_at": None,
            "acknowledged_by": None,
        }
        if peer_ip is not None:
            if valid_peer_ip is not None:
                event["peer_ip"] = valid_peer_ip
        if valid_request_id is not None:
            event["request_id"] = valid_request_id
        if extra:
            for field_name in (
                "health_state",
                "downtime_seconds",
                "incident_id",
                "failed_requests",
                "outage_seconds",
            ):
                if field_name in extra:
                    event[field_name] = extra[field_name]
        event = self._sanitize_event(event)
        events_before_retain = dict(self._events)
        retention_before_retain = self._snapshot_retention_locked()
        pending_count = sum(
            1 for item in self._events.values() if item.get("delivery_status") == "pending"
        )
        if pending_count >= MAX_PENDING_EVENTS:
            # An upgraded snapshot may already be over the cap.  Never grow
            # it further or evict its valid pending history; normal snapshots
            # may still replace one exhausted row with the new event.
            exhausted = None if self._pending_history_overflow else next(
                (
                    event_id
                    for event_id, item in self._events.items()
                    if item.get("delivery_status") == "pending"
                    and event_id not in self._preserved_event_ids
                    and item.get("autonomous_retry_exhausted") is True
                ),
                None,
            )
            if exhausted is None:
                self._alerts_dropped += 1
                try:
                    self._save_state_locked()
                except Exception:
                    self._note_maintenance_failure_locked("state_unavailable")
                return None
            self._events.pop(exhausted)
            self._alerts_dropped += 1
        previous_incident = (
            dict(self._open_incident) if self._open_incident is not None else None
        )
        previous_prerequisites = {
            key: dict(value) for key, value in self._health_prerequisites.items()
        }
        previous_fetch_receipts = dict(self._fetch_page_receipts)
        incident_id = event.get("incident_id")
        if rule == "health_not_ready" and isinstance(incident_id, str):
            self._health_prerequisites[incident_id] = {
                "event_id": event_id,
                "ready": False,
            }
        elif rule == "fetch_failing" and isinstance(incident_id, str):
            self._fetch_page_receipts[incident_id] = event_id
        elif rule == "fetch_recovered" and isinstance(incident_id, str):
            self._fetch_page_receipts.pop(incident_id, None)
        if incident_alerted and self._open_incident is not None:
            self._open_incident["alerted"] = True
        if clear_incident:
            if (
                rule != "health_recovered"
                or self._open_incident is None
                or self._open_incident.get("incident_id") == incident_id
            ):
                self._open_incident = None
        self._events[event_id] = event
        self._retain_bounded_locked()
        if coalesce:
            self._coalesce[coalesce_key] = (now, event_id)
        if self.notifier is not None:
            self._delivery_done[event_id] = threading.Event()
        try:
            # The state snapshot is the durable commit point. A journal
            # append failure after it must not cause a second alert on the
            # next health poll.
            self._save_state_locked()
        except AtomicWritePostReplaceError:
            # The snapshot is visible even though its directory sync failed.
            # Keep memory aligned with that visible commit, just like ack.
            self._note_maintenance_failure_locked("state_unavailable")
        except Exception:
            self._note_maintenance_failure_locked("state_unavailable")
            self._open_incident = previous_incident
            self._health_prerequisites = previous_prerequisites
            self._fetch_page_receipts = previous_fetch_receipts
            self._events = events_before_retain
            self._restore_retention_locked(retention_before_retain)
            self._delivery_done.pop(event_id, None)
            if coalesce and self._coalesce.get(coalesce_key, (None, None))[1] == event_id:
                self._coalesce.pop(coalesce_key, None)
            raise
        try:
            self._append_log_locked(event)
        except Exception:
            self._note_maintenance_failure_locked("state_unavailable")
        if self.notifier is not None:
            if not self._schedule_event_locked(event_id):
                self._delivery_done.pop(event_id, None)
        return self._sanitize_event(event)

    def _schedule_event_locked(self, event_id: str, *, autonomous: bool = True) -> bool:
        if event_id in self._delivery_scheduled:
            return False
        if autonomous:
            event = self._events.get(event_id)
            if event is None or not self._autonomous_enqueue_allowed_locked(
                event, event_id=event_id
            ):
                return False
        self._delivery_scheduled.add(event_id)
        self._delivery_modes[event_id] = autonomous
        try:
            self._delivery_queue.put_nowait(event_id)
        except queue.Full:
            self._delivery_scheduled.discard(event_id)
            self._delivery_modes.pop(event_id, None)
            return False
        return True

    def record_write(self, *, peer_ip: str, request_id: str, agent_id: str | None, key_id: str | None, outcome: str, rule: str = "secret_create") -> None:
        """Record one vault write request (create or rename) for the write-alert rule."""
        if rule not in ("secret_create", "secret_rename"):
            rule = "secret_create"
        with self._lock:
            self._emit_or_coalesce_locked(
                rule=rule, severity=_WRITE_SEVERITY.get(outcome, "critical"),
                subject=request_id, count=1, peer_ip=peer_ip, agent_id=agent_id,
                key_id=key_id, correlation_id=request_id, now=self._clock.monotonic(),
            )
        self.wait_for_delivery()

    def record_successful_read(
        self,
        *,
        agent_id: str,
        key_id: str,
        item_name: str,
        peer_ip: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            now = self._clock.monotonic()
            entries = self._prune_reads_locked(agent_id, now)
            entries.append((now, item_name))
            self._agent_reads[agent_id] = entries
            distinct_count = len({name for _ts, name in entries})
            if distinct_count >= self._rapid_reads_threshold:
                return self._emit_or_coalesce_locked(
                    rule="rapid_distinct_reads",
                    severity="warning",
                    subject=f"agent:{agent_id}",
                    count=distinct_count,
                    peer_ip=peer_ip,
                    agent_id=agent_id,
                    key_id=key_id,
                    correlation_id=request_id,
                    now=now,
                )
            return None

    def record_unknown_source(
        self,
        *,
        peer_ip: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            now = self._clock.monotonic()
            hits = self._prune_ts_locked(self._unknown_source_counts, peer_ip, now)
            hits.append(now)
            self._unknown_source_counts[peer_ip] = hits
            return self._emit_or_coalesce_locked(
                rule="unknown_source",
                severity="critical",
                subject=f"peer:{peer_ip}",
                count=len(hits),
                peer_ip=peer_ip,
                agent_id=None,
                key_id=None,
                correlation_id=request_id,
                now=now,
            )

    def record_auth_or_scope_denial(
        self,
        *,
        peer_ip: str,
        request_id: str,
        verified_agent_id: str | None = None,
        verified_key_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Record an authentication or scope denial.

        Only cryptographically verified keys can accumulate under verified_key_id;
        unverified key IDs NEVER implicate an agent or key.
        """
        emitted: list[dict[str, Any]] = []
        with self._lock:
            now = self._clock.monotonic()
            peer_hits = self._prune_ts_locked(self._peer_denials, peer_ip, now)
            peer_hits.append(now)
            self._peer_denials[peer_ip] = peer_hits
            if len(peer_hits) >= self._repeated_denials_threshold:
                ev = self._emit_or_coalesce_locked(
                    rule="repeated_denials",
                    severity="critical",
                    subject=f"peer:{peer_ip}",
                    count=len(peer_hits),
                    peer_ip=peer_ip,
                    agent_id=verified_agent_id,
                    key_id=verified_key_id,
                    correlation_id=request_id,
                    now=now,
                )
                if ev is not None:
                    emitted.append(ev)

            if verified_key_id is not None:
                key_hits = self._prune_ts_locked(self._key_denials, verified_key_id, now)
                key_hits.append(now)
                self._key_denials[verified_key_id] = key_hits
                if len(key_hits) >= self._repeated_denials_threshold:
                    ev = self._emit_or_coalesce_locked(
                        rule="repeated_denials",
                        severity="critical",
                        subject=f"key:{verified_key_id}",
                        count=len(key_hits),
                        peer_ip=peer_ip,
                        agent_id=verified_agent_id,
                        key_id=verified_key_id,
                        correlation_id=request_id,
                        now=now,
                    )
                    if ev is not None:
                        emitted.append(ev)
        return emitted

    def rebuild_from_audit(self, recent_records: list[dict[str, Any]]) -> int:
        """Record detector restart and rebuild the rolling 60s windows from audit records."""
        with self._lock:
            now_mono = self._clock.monotonic()
            now_utc = self._clock.utc_now()
            rebuilt = 0

            for rec in recent_records:
                ts_str = rec.get("ts")
                if not isinstance(ts_str, str):
                    continue
                try:
                    rec_utc = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                except ValueError:
                    continue
                age = (now_utc - rec_utc).total_seconds()
                if age < 0 or age >= self._window_seconds:
                    continue
                mono_ts = now_mono - age
                op = rec.get("operation")
                result = rec.get("result")
                reason = rec.get("reason")

                if op in ("fetch", "check") and result == "ok":
                    agent_id = rec.get("agent_id")
                    item_name = rec.get("item_name")
                    if isinstance(agent_id, str) and isinstance(item_name, str):
                        self._agent_reads.setdefault(agent_id, []).append(
                            (mono_ts, item_name)
                        )
                        rebuilt += 1
                elif op in ("fetch", "check") and (
                    result == "revoked"
                    or (
                        result == "denied"
                        and reason
                        in (
                            "missing_credentials",
                            "malformed_credentials",
                            "invalid_credentials",
                            "scope_denied",
                        )
                    )
                ):
                    peer_ip = rec.get("peer_ip")
                    if isinstance(peer_ip, str):
                        self._peer_denials.setdefault(peer_ip, []).append(mono_ts)
                        rebuilt += 1
                    key_id = rec.get("key_id")
                    if isinstance(key_id, str):
                        self._key_denials.setdefault(key_id, []).append(mono_ts)

            self._append_log_locked(
                {
                    "kind": "detector_restart",
                    "ts": _utc_iso(now_utc),
                    "rebuilt_events": rebuilt,
                    "window_seconds": self._window_seconds,
                }
            )
            return rebuilt

    def retry_pending(self) -> dict[str, int]:
        """Queue one explicit attempt for each selected pending event."""
        if self.notifier is None:
            return {"attempted": 0, "delivered": 0, "failed": 0, "unfinished": 0}
        selected: list[tuple[str, threading.Event]] = []
        with self._lock:
            candidates = sorted(
                (
                    pair
                    for pair in self._events.items()
                    if pair[1].get("delivery_status") == "pending"
                ),
                key=lambda pair: (
                    self._attempt_count(pair[1]),
                    str(pair[1].get("ts", "")),
                ),
            )
            for event_id, event in candidates[:MAX_PENDING_EVENTS]:
                if event_id in self._delivery_scheduled:
                    continue
                if event.get("rule") == "health_recovered":
                    dependency = self._recovery_dependency_locked(event)
                    if dependency is None:
                        continue
                    if self._attempt_count(dependency) < 1:
                        continue
                done = threading.Event()
                self._delivery_done[event_id] = done
                if self._schedule_event_locked(event_id, autonomous=False):
                    selected.append((event_id, done))
                else:
                    self._delivery_done.pop(event_id, None)
        # Keep explicit retries below the admin socket's five-second request
        # deadline, leaving a response margin for auditing and serialization.
        deadline = time.monotonic() + EXPLICIT_RETRY_WAIT_SECONDS
        for _event_id, done in selected:
            remaining = max(0.0, deadline - time.monotonic())
            if remaining <= 0:
                break
            done.wait(timeout=remaining)
        delivered = 0
        failed = 0
        unfinished = 0
        with self._lock:
            for event_id, _done in selected:
                event = self._events.get(event_id)
                if event_id in self._delivery_scheduled:
                    unfinished += 1
                elif event is not None and event.get("delivery_status") == "delivered":
                    delivered += 1
                else:
                    failed += 1
        return {
            "attempted": len(selected),
            "delivered": delivered,
            "failed": failed,
            "unfinished": unfinished,
        }

    def acknowledge(
        self,
        event_id: str,
        *,
        operator: str = "operator",
        before_commit: Callable[[str, str], None] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            event = self._events.get(event_id)
            if event is None:
                raise KeyError(f"Unknown alert event_id: {event_id}")
            if event.get("delivery_status") == "acknowledged":
                # Idempotent acknowledgement: the first durable timestamp wins.
                return self._sanitize_event(event)
            previous_events = {
                current_id: dict(current_event)
                for current_id, current_event in self._events.items()
            }
            previous_retention = self._snapshot_retention_locked()
            previous_prerequisites = {
                key: dict(value) for key, value in self._health_prerequisites.items()
            }
            now_iso = _utc_iso(self._clock.utc_now())
            event["delivery_status"] = "acknowledged"
            event["acknowledged_at"] = now_iso
            event["acknowledged_by"] = "local-operator"
            if event.get("rule") == "health_recovered" and isinstance(
                event.get("incident_id"), str
            ):
                self._health_prerequisites.pop(str(event["incident_id"]), None)
            callback = before_commit or self._ack_before_commit
            self._retain_bounded_locked()
            try:
                self._save_state_locked(
                    before_replace=(
                        (lambda: self._invoke_ack_callback(callback, event_id, now_iso))
                        if callback is not None
                        else None
                    )
                )
            except AtomicWritePostReplaceError:
                # The new snapshot is already visible. Keep memory aligned with
                # it even though directory durability could not be confirmed.
                self._note_maintenance_failure_locked("state_unavailable")
                return self._sanitize_event(event)
            except Exception:
                self._events = previous_events
                self._restore_retention_locked(previous_retention)
                self._health_prerequisites = previous_prerequisites
                self._note_maintenance_failure_locked("state_unavailable")
                raise
            try:
                self._append_log_locked(
                    {
                        "kind": "alert_ack",
                        "event_id": event_id,
                        "ts": now_iso,
                        "acknowledged_by": "local-operator",
                    }
                )
            except Exception:
                self._note_maintenance_failure_locked("state_unavailable")
            return self._sanitize_event(event)

    def list_alerts(self, *, pending_only: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            events = list(self._events.values())
            if pending_only:
                events = [e for e in events if e.get("delivery_status") == "pending"]
            return [self._sanitize_event(e) for e in events]

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            pending = [
                e for e in self._events.values() if e.get("delivery_status") == "pending"
            ]
            oldest = next(
                (e.get("ts") for e in pending if isinstance(e.get("ts"), str)),
                None,
            )
            oldest_age: float | None = None
            if oldest is not None:
                try:
                    parsed = datetime.fromisoformat(oldest.replace("Z", "+00:00"))
                    oldest_age = max(0.0, (self._clock.utc_now() - parsed).total_seconds())
                except (TypeError, ValueError):
                    oldest_age = None
            return {
                "alert_total": len(self._events),
                "alert_backlog": len(pending),
                "oldest_pending_alert_utc": oldest,
                "oldest_pending_alert_age_seconds": oldest_age,
                "delivery_config_error": self._delivery_config_error,
                "alerts_dropped": self._alerts_dropped,
                "invalid_state_rows": self._invalid_state_rows,
                "invalid_due_rows": self._invalid_due_rows,
                "maintenance_failures": self._maintenance_failures,
                "maintenance_error": self._maintenance_error,
                "state_writes_blocked": self._state_writes_blocked,
            }

    def wait_for_delivery(self, *, timeout: float = 1.0) -> None:
        """Wait briefly for currently queued attempts, without holding the alert lock."""
        deadline = time.monotonic() + max(0.0, timeout)
        while time.monotonic() < deadline:
            with self._lock:
                pending = [
                    done for event_id, done in self._delivery_done.items()
                    if event_id in self._delivery_scheduled
                ]
            if not pending:
                return
            remaining = max(0.0, deadline - time.monotonic())
            pending[0].wait(timeout=min(0.05, remaining))

    def shutdown(self, *, timeout: float | None = None) -> None:
        self._delivery_stop.set()
        thread = self._delivery_thread
        if thread is not None:
            thread.join(timeout=None if timeout is None else max(0.0, timeout))

    def record_health_not_ready(
        self, *, health_state: str, downtime_seconds: float, incident_id: str
    ) -> dict[str, Any] | None:
        with self._lock:
            canonical_incident = self._canonical_incident_id_locked(incident_id)
            return self._emit_or_coalesce_locked(
                rule="health_not_ready",
                severity="critical",
                subject="broker",
                count=1,
                peer_ip=None,
                agent_id=None,
                key_id=None,
                correlation_id=None,
                now=self._clock.monotonic(),
                coalesce=False,
                extra={
                    "health_state": health_state,
                    "downtime_seconds": round(max(0.0, downtime_seconds), 3),
                    "incident_id": canonical_incident,
                },
                incident_alerted=True,
            )

    def record_health_recovered(
        self, *, health_state: str, downtime_seconds: float, incident_id: str
    ) -> dict[str, Any] | None:
        duration = round(max(0.0, downtime_seconds), 3)
        with self._lock:
            canonical_incident = self._canonical_incident_id_locked(incident_id)
            existing_recovery = next(
                (
                    event
                    for event in self._events.values()
                    if event.get("rule") == "health_recovered"
                    and event.get("incident_id") == canonical_incident
                ),
                None,
            )
            if existing_recovery is not None:
                # A persisted recovery is the durable receipt for this
                # incident.  Reuse it after restart instead of creating a
                # second event (and a second receiver notification).
                return self._sanitize_event(existing_recovery)
            parent = next(
                (
                    event
                    for event in self._events.values()
                    if event.get("rule") == "health_not_ready"
                    and event.get("incident_id") == canonical_incident
                ),
                None,
            )
            receipt = self._health_prerequisites.get(canonical_incident)
            if parent is None and not (
                isinstance(receipt, dict) and receipt.get("ready") is True
            ):
                return None
            if receipt is None and parent is not None:
                self._health_prerequisites[canonical_incident] = {
                    "event_id": str(parent.get("event_id", "")),
                    "ready": self._attempt_count(parent) >= 1,
                }
            return self._emit_or_coalesce_locked(
                rule="health_recovered",
                severity="warning",
                subject=f"broker downtime={duration:g}s",
                count=1,
                peer_ip=None,
                agent_id=None,
                key_id=None,
                correlation_id=None,
                now=self._clock.monotonic(),
                coalesce=False,
                extra={
                    "health_state": health_state,
                    "downtime_seconds": duration,
                    "incident_id": canonical_incident,
                },
                # Queue admission is the durable health transition.  Delivery
                # remains independently gated by the outage prerequisite.
                clear_incident=True,
            )

    def record_fetch_failing(
        self, *, failed_requests: int, outage_seconds: float, incident_id: str
    ) -> dict[str, Any] | None:
        """Report a broker that is serving requests but not returning them.

        ``busy`` is a serving state (the daemon is fielding a fetch), so it is
        intentionally not a ``health_not_ready`` signal.  This rule catches the
        real failure signal instead: requests that arrive and fail (HTTP 5xx /
        client-cancelled) while no request succeeds, once the failure window has
        both accumulated enough failures and stretched past the not-ready
        threshold.  It never touches the health incident slot.
        """
        with self._lock:
            canonical_incident = self._canonical_incident_id_locked(incident_id)
            return self._emit_or_coalesce_locked(
                rule="fetch_failing",
                severity="critical",
                subject="broker",
                count=failed_requests,
                peer_ip=None,
                agent_id=None,
                key_id=None,
                correlation_id=None,
                now=self._clock.monotonic(),
                coalesce=False,
                extra={
                    "failed_requests": failed_requests,
                    "outage_seconds": round(max(0.0, outage_seconds), 3),
                    "incident_id": canonical_incident,
                },
                incident_alerted=False,
            )

    def has_fetch_page(self, incident_id: str) -> bool:
        """True while a ``fetch_failing`` page (event or receipt) exists for the id."""
        with self._lock:
            canonical_incident = self._canonical_incident_id_locked(incident_id)
            if canonical_incident in self._fetch_page_receipts:
                return True
            return any(
                event.get("rule") == "fetch_failing"
                and event.get("incident_id") == canonical_incident
                for event in self._events.values()
            )

    def record_fetch_recovered(
        self, *, failed_requests: int, outage_seconds: float, incident_id: str
    ) -> dict[str, Any] | None:
        """Report the first successful fetch that closes a fetch incident.

        The recovery is a paired receipt for the open fetch incident and is only
        emitted when a prior ``fetch_failing`` event exists for the same id
        (mirrors the health recovery dependency).  It never clears the health
        incident slot.
        """
        duration = round(max(0.0, outage_seconds), 3)
        with self._lock:
            canonical_incident = self._canonical_incident_id_locked(incident_id)
            existing_recovery = next(
                (
                    event
                    for event in self._events.values()
                    if event.get("rule") == "fetch_recovered"
                    and event.get("incident_id") == canonical_incident
                ),
                None,
            )
            if existing_recovery is not None:
                return self._sanitize_event(existing_recovery)
            parent = next(
                (
                    event
                    for event in self._events.values()
                    if event.get("rule") == "fetch_failing"
                    and event.get("incident_id") == canonical_incident
                ),
                None,
            )
            if parent is None and canonical_incident not in self._fetch_page_receipts:
                # No page (event or receipt) to pair with.
                return None
            return self._emit_or_coalesce_locked(
                rule="fetch_recovered",
                severity="warning",
                subject=f"broker fetch outage={duration:g}s",
                count=failed_requests,
                peer_ip=None,
                agent_id=None,
                key_id=None,
                correlation_id=None,
                now=self._clock.monotonic(),
                coalesce=False,
                extra={
                    "failed_requests": failed_requests,
                    "outage_seconds": duration,
                    "incident_id": canonical_incident,
                },
                incident_alerted=False,
            )
