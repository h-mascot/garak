"""Core GarakService orchestrating fetch pipeline, release lock, revocation, health, and metrics."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import threading
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta, timezone
from typing import Any, Callable

from garak import __version__
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import Clock, SystemClock
from garak.config import GarakConfig
from garak.errors import (
    AmbiguousMatchError,
    AuditUnavailableError,
    ItemNotFoundError,
    KeyNotFoundError,
    StateUnavailableError,
    UnsupportedValueError,
    VaultError,
)
from garak.keystore import KeyStore
from garak.ratelimit import SlidingWindowRateLimiter
from garak.vault import FieldSelector, VaultAdapter


def _utc_iso(clock: Clock) -> str:
    return clock.utc_now().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _new_request_id() -> str:
    return f"req_{secrets.token_hex(12)}"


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


def parse_and_validate_fetch_body(
    content_type: str | None,
    raw_body: bytes,
    *,
    max_body_bytes: int,
    max_item_name_bytes: int,
    max_field_name_bytes: int,
) -> tuple[str, FieldSelector, bool]:
    """Strictly validate POST /v1/secrets/fetch input."""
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

    allowed_top = {"name", "selector", "check"}
    if not set(payload.keys()).issubset(allowed_top):
        raise ValueError("extra_properties")

    if "name" not in payload:
        raise ValueError("missing_name")
    name = payload["name"]
    if not isinstance(name, str) or len(name) == 0:
        raise ValueError("invalid_name")
    if _has_control_chars(name):
        raise ValueError("control_chars_in_name")
    if len(name.encode("utf-8")) > max_item_name_bytes:
        raise ValueError("name_too_long")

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

    return name, selector, is_check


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

        # Startup: flush any pending admin audit events and rebuild 60s alert windows.
        self._startup_recover()

    def _startup_recover(self) -> None:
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
        with self._queue_cond:
            self._accepting = False

    def shutdown(self) -> None:
        """Orderly shutdown: stop admissions, wait for active worker, lock vault, close stores."""
        self.stop_admissions()
        with self._worker_lock:
            self.vault.lock_on_shutdown()
        self.audit.close()
        self.keystore.close()

    def _record_metric(self, http_status: int, reason: str, latency_ms: float | None = None) -> None:
        with self._metrics_lock:
            self._status_reason_counts[(http_status, reason)] += 1
            if latency_ms is not None:
                self._fetch_latencies_ms.append(round(latency_ms, 2))
                if len(self._fetch_latencies_ms) > 1000:
                    self._fetch_latencies_ms = self._fetch_latencies_ms[-500:]

    def _safe_audit(self, record: dict[str, Any]) -> bool:
        """Best-effort audit for non-release events (returns False if audit unavailable)."""
        try:
            self.audit.write(record)
            return True
        except AuditUnavailableError:
            return False

    def _safe_alert(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        """Isolate alert storage I/O failures so HTTP JSON contracts never break."""
        try:
            fn(*args, **kwargs)
        except Exception:
            pass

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
        rec: dict[str, Any] = {
            "ts": _utc_iso(self.clock),
            "request_id": request_id,
            "operation": operation,
            "agent_id": agent_id,
            "agent_name": agent_name,
            "key_id": key_id,
            "item_name": item_name,
            "item_name_digest": item_name_digest,
            "peer_ip": peer_ip,
            "peer_uid": peer_uid,
            "result": result,
            "reason": reason,
            "http_status": http_status,
        }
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

        vault_ok, vault_state = self.vault.check_health()
        if not vault_ok:
            return 503, vault_state
        return 200, "ready"

    def handle_health(self, peer_ip: str) -> HttpResponse:
        request_id = _new_request_id()
        denied = self.check_peer_allowed(peer_ip, request_id)
        if denied is not None:
            return denied

        status_code, state = self.evaluate_health_state()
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
            body={"state": state, "request_id": request_id},
            headers={"Cache-Control": "no-store"},
        )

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
            self._record_metric(503, "state_unavailable")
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
            self._record_metric(401, reason)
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
            self._record_metric(503, "state_unavailable")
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
                self._record_metric(401, "key_revoked")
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
                self.alerts.record_auth_or_scope_denial(
                    peer_ip=peer_ip, request_id=request_id
                )
                self._record_metric(401, reason)
            return self._error_response(401, "unauthorized", request_id)

        rec = auth.record

        # 4. Input validation (400 bad_request).
        try:
            item_name, selector, is_check = parse_and_validate_fetch_body(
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
            self._record_metric(400, "bad_request")
            return self._error_response(400, "bad_request", request_id)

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
            self._record_metric(404, "scope_denied")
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
            self._record_metric(429, "rate_limited")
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
            self._record_metric(503, "shutting_down")
            return self._error_response(503, "unavailable", request_id)

        if not self.audit.is_healthy and not self.audit.probe_and_recover():
            self._record_metric(503, "audit_unavailable")
            return self._error_response(503, "unavailable", request_id)

        # Bounded queue admission (max 8 queued reads waiting for 1 serialized CLI worker).
        with self._queue_cond:
            if not self._accepting:
                self._record_metric(503, "shutting_down")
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
                self._record_metric(503, "queue_full")
                return self._error_response(503, "unavailable", request_id)

            self._queued_reads += 1
            try:
                deadline = arrival + self.config.read_timeout_seconds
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
                        self._record_metric(499, "cancelled")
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
                        self._record_metric(503, "queue_timeout")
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
                self._record_metric(499, "cancelled")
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
                self._record_metric(503, "read_timeout")
                return self._error_response(503, "unavailable", request_id)

            with self._worker_lock:
                value = self.vault.fetch_field(
                    item_name,
                    selector,
                    arrival_monotonic=arrival,
                    timeout_seconds=rem,
                    max_value_bytes=self.config.max_value_bytes,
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
            self._record_metric(404, exc.reason)
            return self._error_response(404, "not_found", request_id)
        except AmbiguousMatchError as exc:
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
            self._record_metric(409, exc.reason)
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
            self._record_metric(409, exc.reason)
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
            self._record_metric(503, exc.health_state)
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
            self._record_metric(499, "cancelled")
            return self._error_response(503, "unavailable", request_id)

        # 9. Final release check + durable audit-before-release serialized against revocation.
        with self._release_lock:
            try:
                latest_rec = self.keystore.get_key(rec.key_id)
            except StateUnavailableError:
                self._record_metric(503, "state_unavailable")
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
                self._record_metric(401, "key_revoked")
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
                self._record_metric(404, "scope_denied")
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
                self._record_metric(503, "audit_unavailable")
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
        self._record_metric(200, "ok", latency_ms=latency_ms)
        return HttpResponse(
            status=200,
            body=body,
            headers={"Cache-Control": "no-store"},
        )

    # --- Local Unix Admin Operations ---

    def flush_pending_admin_events(self) -> int:
        """Complete any pending admin audit events durably after a prior audit outage."""
        if not self.keystore.is_healthy:
            return 0
        pending = self.keystore.list_pending_admin_events()
        flushed = 0
        for ev in pending:
            op_id = ev["op_id"]
            payload = ev["payload"]
            self.audit.write(
                self._base_audit(
                    request_id=None,
                    operation=f"admin_{ev['event_type']}",
                    result="ok",
                    reason="recovered_pending_admin_event",
                    http_status=None,
                    peer_uid=payload.get("peer_uid"),
                    agent_id=payload.get("agent_id"),
                    agent_name=payload.get("agent_name"),
                    key_id=payload.get("key_id"),
                    extra={"op_id": op_id},
                )
            )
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
    ) -> dict[str, Any]:
        request_id = _new_request_id()
        now_iso = _utc_iso(self.clock)
        if not self.audit.probe_and_recover():
            raise AuditUnavailableError("audit_unavailable")

        with self._release_lock:
            record, raw_token = self.keystore.create_key(
                agent_id=agent_id,
                agent_name=agent_name,
                scopes=scopes,
                created_at_iso=now_iso,
            )
            op_id = f"create:{record.key_id}"
            self.keystore.record_pending_admin_event(
                op_id=op_id,
                event_type="key_create",
                payload={
                    "op_id": op_id,
                    "key_id": record.key_id,
                    "agent_id": record.agent_id,
                    "agent_name": record.agent_name,
                    "peer_uid": peer_uid,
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
                    extra={"scopes_count": len(record.scopes), "op_id": op_id},
                )
            )
            self.keystore.clear_pending_admin_event(op_id)

        return {
            "request_id": request_id,
            "key": record.to_public_dict(),
            "token": raw_token,
        }

    def admin_list_keys(self, *, peer_uid: int) -> dict[str, Any]:
        request_id = _new_request_id()
        keys = [rec.to_public_dict() for rec in self.keystore.list_keys()]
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
        return {"request_id": request_id, "keys": keys}

    def admin_revoke_key(self, *, key_id: str, peer_uid: int) -> dict[str, Any]:
        """Serialize revocation against in-flight reads; commit tombstone before audit."""
        request_id = _new_request_id()
        now_iso = _utc_iso(self.clock)

        with self._release_lock:
            record, already_revoked, op_id, has_pending = (
                self.keystore.commit_revocation(
                    key_id,
                    revoked_at_iso=now_iso,
                    peer_uid=peer_uid,
                )
            )
            # If audit previously failed, try recovery before writing the pending admin event.
            if not self.audit.is_healthy:
                self.audit.probe_and_recover()

            reason = "already_revoked" if (already_revoked and not has_pending) else "key_revoked"
            # If audit write fails here, tombstone stays committed & op_id stays pending!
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
                    extra={"op_id": op_id, "already_revoked": already_revoked},
                )
            )
            if has_pending:
                self.keystore.clear_pending_admin_event(op_id)

        return {
            "request_id": request_id,
            "op_id": op_id,
            "key_id": record.key_id,
            "agent_id": record.agent_id,
            "agent_name": record.agent_name,
            "revoked_at": record.revoked_at,
            "already_revoked": already_revoked,
        }

    def admin_status(self, *, peer_uid: int) -> dict[str, Any]:
        request_id = _new_request_id()
        status_code, state = self.evaluate_health_state()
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

        try:
            disk = shutil.disk_usage(self.config.home_dir)
            disk_free_bytes = disk.free
        except OSError:
            disk_free_bytes = None

        pending_admin = (
            len(self.keystore.list_pending_admin_events())
            if self.keystore.is_healthy
            else None
        )
        vault_metrics = self.vault.metrics()
        alert_metrics = self.alerts.metrics()

        avg_latency = (
            round(sum(latencies) / len(latencies), 2) if latencies else None
        )
        max_latency = max(latencies) if latencies else None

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
                "queue_depth": queue_depth,
                "last_sync_age_seconds": vault_metrics.get("last_sync_age_seconds"),
                "unlock_recovery_count": vault_metrics.get("unlock_recovery_count"),
                "audit_write_failures": self.audit.write_failure_count,
                "pending_admin_events": pending_admin,
                "disk_free_bytes": disk_free_bytes,
                "alert_backlog": alert_metrics["alert_backlog"],
                "oldest_pending_alert_utc": alert_metrics["oldest_pending_alert_utc"],
            },
        }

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
        self, *, event_id: str, operator: str, peer_uid: int
    ) -> dict[str, Any]:
        request_id = _new_request_id()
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
