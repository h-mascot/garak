"""Owner-only Unix domain socket server for Garak administration."""

from __future__ import annotations

import json
import inspect
import os
import re
import select
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from garak.errors import (
    AuditUnavailableError,
    KeyNotFoundError,
    StateUnavailableError,
    VaultError,
)
from garak.labels import valid_agent_id, valid_agent_name
from garak.security import ensure_private_dir, get_unix_peer_uid
from garak.service import (
    ADMIN_KEY_LIST_MAX_BYTES,
    _admin_key_list_empty_envelope_size,
    AdminPeerError,
    AdminRequestAbort,
    AdminRequestTimeout,
    GarakService,
)

MAX_ADMIN_MSG_BYTES = 65536
MAX_ADMIN_REPLY_BYTES = ADMIN_KEY_LIST_MAX_BYTES
MAX_ADMIN_CONNECTIONS = 32
MAX_ADMIN_DISPATCHES = 32
ADMIN_REQUEST_DEADLINE_SECONDS = 5.0
# The inventory reads the whole vault through the single CLI worker (bounded
# by the read timeout), so it gets its own wire deadline instead of the 5s
# used by key/status mutations.  Everything else keeps the short deadline.
ADMIN_INVENTORY_DEADLINE_SECONDS = 110.0
_HANDOFF_ID_RE = re.compile(r"create:op_[0-9a-f]{32}\Z")
_SAFE_VALUE_ERRORS = frozenset(
    {
        "agent_id_invalid",
        "agent_name_invalid",
        "invalid_limit",
        "invalid_offset",
        "replacement_key_id_required",
        "replacement_key_must_differ",
        "replacement_key_revoked",
        "replacement_key_mismatch",
        "replacement_key_invalid",
        "replacement_agent_mismatch",
        "replacement_key_handoff_pending",
        "rotation_action_required",
        "rotation_not_pending",
        "invalid_pending_rotation",
        "scope_entry_invalid",
        "scopes must be an explicit list of strings",
        "Each scope entry must be a non-empty string",
        "Scope entry contains control characters",
        "Scope entry exceeds 512 UTF-8 bytes",
        "credential_shaped",
        "handoff_not_pending",
        "handoff_id_mismatch",
        "invalid_handoff_id",
        "invalid_operation_id",
    }
)

_FIXED_VALUE_ERROR_RE = re.compile(r"^[a-z0-9_]+$")


@dataclass
class AdminRequestContext:
    """Cancellation/liveness state shared by socket dispatch and service commit."""

    deadline: float
    _peer_live: Any
    _cancel_event: threading.Event
    _cancel_reason: str | None = None

    def cancel(self, reason: str = "request_timeout") -> None:
        self._cancel_reason = reason
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def before_commit(self) -> None:
        if self._cancel_event.is_set() or time.monotonic() >= self.deadline:
            if self._cancel_reason == "peer_error":
                raise AdminPeerError()
            raise AdminRequestTimeout()
        try:
            live = bool(self._peer_live())
        except Exception:
            live = False
        if not live:
            self.cancel("peer_error")
            raise AdminPeerError()


class AdminSocketServer:
    """0600 Unix domain socket inside 0700 directory with kernel peer UID enforcement."""

    def __init__(
        self,
        socket_path: Path,
        service: GarakService,
        *,
        root: Path | None = None,
        allowed_uid: int | None = None,
        peer_uid_fn: Any = None,
    ) -> None:
        self._socket_path = socket_path
        self._service = service
        self._root = root
        self._allowed_uid = os.geteuid() if allowed_uid is None else allowed_uid
        self._peer_uid_fn = peer_uid_fn or get_unix_peer_uid

        self._sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._connection_slots = threading.BoundedSemaphore(MAX_ADMIN_CONNECTIONS)
        # Connection admission and backend work are separate resources.  A
        # timed-out status/list dispatch can finish in the background without
        # pinning a connection slot, while the backend remains bounded.
        self._dispatch_slots = threading.BoundedSemaphore(MAX_ADMIN_DISPATCHES)

    def start(self) -> None:
        ensure_private_dir(self._socket_path.parent, root=self._root)
        if self._socket_path.is_symlink():
            raise OSError(f"Refusing symlink at admin socket path: {self._socket_path}")
        if self._socket_path.exists():
            self._socket_path.unlink()

        old_umask = os.umask(0o177)
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.bind(str(self._socket_path))
            os.chmod(self._socket_path, 0o600)
            sock.listen(MAX_ADMIN_CONNECTIONS)
            sock.settimeout(0.2)
        finally:
            os.umask(old_umask)

        self._sock = sock
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._accept_loop,
            name="garak-admin-sock",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        try:
            if self._socket_path.exists() and not self._socket_path.is_symlink():
                self._socket_path.unlink()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._connection_slots.acquire(blocking=False):
                try:
                    conn.settimeout(ADMIN_REQUEST_DEADLINE_SECONDS)
                    self._send_json(conn, {"ok": False, "error": "too_many_connections"})
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
                continue
            t = threading.Thread(
                target=self._run_conn,
                args=(conn,),
                daemon=True,
            )
            try:
                t.start()
            except RuntimeError:
                self._connection_slots.release()
                try:
                    conn.close()
                except OSError:
                    pass

    def _run_conn(self, conn: socket.socket) -> None:
        try:
            self._handle_conn(conn)
        finally:
            self._connection_slots.release()

    @staticmethod
    def _socket_is_live(conn: socket.socket) -> bool:
        """Best-effort nonblocking EOF probe without consuming client bytes."""
        try:
            readable, _writable, _errors = select.select([conn], [], [], 0.0)
            if not readable:
                return True
            data = conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
            return bool(data)
        except (BlockingIOError, InterruptedError):
            return True
        except OSError:
            return False

    def _compensate_dispatch_result(
        self, result: dict[str, Any] | None, *, peer_uid: int
    ) -> None:
        if not isinstance(result, dict) or not result.get("ok"):
            return
        data = result.get("data")
        key = data.get("key") if isinstance(data, dict) else None
        key_id = key.get("key_id") if isinstance(key, dict) else None
        if not isinstance(key_id, str) or not key_id:
            return
        # A replay intentionally carries no one-time token.  A failed write
        # of that acknowledgement must not revoke an already-active key that
        # was created by an earlier request.
        if not isinstance(data.get("token"), str) or not data["token"]:
            return
        compensate = getattr(self._service, "compensate_undelivered_key", None)
        if not callable(compensate):
            return
        try:
            compensate(
                key_id=key_id,
                peer_uid=peer_uid,
                request_id=data.get("request_id") if isinstance(data, dict) else None,
            )
        except Exception:
            # The key tombstone path persists its pending audit event before
            # surfacing storage failure; never expose the exception over the
            # admin wire.
            pass

    @staticmethod
    def _fit_key_list_reply(response: dict[str, Any]) -> dict[str, Any]:
        """Fit key metadata to the exact encoded admin reply budget."""
        if not response.get("ok"):
            return response
        data = response.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
            return response
        if data.get("_wire_over_budget"):
            return {"ok": False, "error": "response_too_large"}
        keys = list(data["keys"])
        original_truncated = bool(data.get("truncated"))
        offset = data.get("offset", 0)
        has_cursor = isinstance(offset, int) and (
            original_truncated
            or "next_offset" in data
            or ("limit" not in data and "truncated" not in data)
        )

        # Fit each candidate as it will actually cross the socket.  In
        # particular, the JSON array brackets and the continuation cursor are
        # part of the budget; an arithmetic row counter is easy to get wrong
        # at the 1 MiB boundary.
        selected: list[Any] = []
        selected_bytes = 0
        for row in keys:
            encoded_row = json.dumps(
                row, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            candidate_count = len(selected) + 1
            candidate_size = (
                _admin_key_list_empty_envelope_size(
                    data,
                    cursor_offset=offset if has_cursor else None,
                    cursor_count=candidate_count,
                )
                + selected_bytes
                + len(encoded_row)
                + len(selected)
            )
            if candidate_size > MAX_ADMIN_REPLY_BYTES:
                if not selected:
                    # Keep the historical helper behavior for the old
                    # offset-only fixture, or an already-truncated page that
                    # has a continuation cursor.  A lone final page still
                    # returns the fixed oversize error.
                    if original_truncated or "next_offset" in data or (
                        "limit" not in data and "truncated" not in data
                    ):
                        legacy = dict(data)
                        legacy["keys"] = []
                        legacy["truncated"] = True
                        if isinstance(offset, int):
                            legacy["next_offset"] = offset + 1
                        return {"ok": True, "data": legacy}
                    return {"ok": False, "error": "response_too_large"}
                if not has_cursor:
                    return {"ok": False, "error": "response_too_large"}
                break
            selected.append(row)
            selected_bytes += len(encoded_row)

        if len(selected) == len(keys) and not original_truncated:
            return response
        if not has_cursor:
            return {"ok": False, "error": "response_too_large"}
        fitted = dict(data)
        fitted["keys"] = selected
        fitted["truncated"] = True
        if isinstance(offset, int):
            fitted["next_offset"] = (
                offset + len(selected)
                if selected
                else data.get("next_offset", offset + 1)
            )
        return {"ok": True, "data": fitted}

    def _send_json(
        self,
        conn: socket.socket,
        payload: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> bool:
        raw = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        if len(raw) > MAX_ADMIN_REPLY_BYTES:
            raw = b'{"ok":false,"error":"response_too_large"}\n'
            original_fits = False
        else:
            original_fits = True
        if deadline is not None:
            conn.settimeout(max(0.0, deadline - time.monotonic()))
        conn.sendall(raw)
        return original_fits

    def _handle_conn(
        self,
        conn: socket.socket,
        *,
        dispatch_done: threading.Event | None = None,
    ) -> None:
        deadline = time.monotonic() + ADMIN_REQUEST_DEADLINE_SECONDS
        dispatch_started = False
        try:
            conn.settimeout(max(0.0, deadline - time.monotonic()))
            try:
                peer_uid = int(self._peer_uid_fn(conn))
            except Exception:
                self._send_json(
                    conn,
                    {"ok": False, "error": "peer_uid_unavailable"},
                    deadline=deadline,
                )
                return

            if peer_uid != self._allowed_uid:
                self._send_json(
                    conn,
                    {"ok": False, "error": "unauthorized_uid"},
                    deadline=deadline,
                )
                return

            chunks: list[bytes] = []
            total = 0
            while total <= MAX_ADMIN_MSG_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._send_json(
                        conn,
                        {"ok": False, "error": "request_timeout"},
                        deadline=deadline,
                    )
                    return
                conn.settimeout(remaining)
                chunk = conn.recv(min(4096, MAX_ADMIN_MSG_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if b"\n" in chunk:
                    break
            if total > MAX_ADMIN_MSG_BYTES:
                self._send_json(
                    conn,
                    {"ok": False, "error": "request_too_large"},
                    deadline=deadline,
                )
                return

            raw_line = b"".join(chunks).split(b"\n", 1)[0]
            try:
                req = json.loads(raw_line.decode("utf-8"))
            except Exception:
                self._send_json(
                    conn,
                    {"ok": False, "error": "invalid_json"},
                    deadline=deadline,
                )
                return
            if not isinstance(req, dict):
                self._send_json(
                    conn,
                    {"ok": False, "error": "invalid_request"},
                    deadline=deadline,
                )
                return

            if req.get("action") == "inventory":
                deadline = time.monotonic() + ADMIN_INVENTORY_DEADLINE_SECONDS
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._send_json(
                    conn,
                    {"ok": False, "error": "request_timeout"},
                    deadline=deadline,
                )
                return
            result: list[dict[str, Any]] = []
            completed = threading.Event()
            request_aborted = threading.Event()
            handoff_lock = threading.Lock()
            context = AdminRequestContext(
                deadline=deadline,
                _peer_live=lambda: self._socket_is_live(conn),
                _cancel_event=request_aborted,
            )

            if not self._dispatch_slots.acquire(blocking=False):
                self._send_json(
                    conn,
                    {"ok": False, "error": "too_many_dispatches"},
                    deadline=deadline,
                )
                return

            def abort_request(reason: str) -> dict[str, Any] | None:
                # Publish the abort and inspect the dispatch result under one
                # lock.  This closes the narrow race where dispatch finished
                # committing immediately after the timeout branch inspected an
                # empty result list.
                with handoff_lock:
                    request_aborted.set()
                    context.cancel(reason)
                    return result[0] if result else None

            def dispatch() -> None:
                try:
                    try:
                        try:
                            dispatch_params = inspect.signature(self._dispatch).parameters
                            accepts_context = (
                                "request_context" in dispatch_params
                                or any(
                                    param.kind == inspect.Parameter.VAR_KEYWORD
                                    for param in dispatch_params.values()
                                )
                            )
                        except (TypeError, ValueError):
                            accepts_context = True
                        if accepts_context:
                            dispatched = self._dispatch(
                                req,
                                peer_uid=peer_uid,
                                request_context=context,
                            )
                        else:
                            # Keep test doubles and older embedders that still
                            # expose the two-argument private hook working.
                            dispatched = self._dispatch(req, peer_uid=peer_uid)
                        with handoff_lock:
                            result.append(dispatched)
                    except Exception:
                        with handoff_lock:
                            result.append({"ok": False, "error": "internal_error"})
                finally:
                    self._dispatch_slots.release()
                    with handoff_lock:
                        compensation = result[0] if request_aborted.is_set() and result else None
                    completed.set()
                    if dispatch_done is not None:
                        dispatch_done.set()
                    if compensation is not None:
                        self._compensate_dispatch_result(compensation, peer_uid=peer_uid)

            worker = threading.Thread(target=dispatch, daemon=True)
            worker.start()
            dispatch_started = True
            while not completed.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    compensation = abort_request("request_timeout")
                    if compensation is not None:
                        self._compensate_dispatch_result(compensation, peer_uid=peer_uid)
                    self._send_json(
                        conn,
                        {"ok": False, "error": "request_timeout"},
                        deadline=deadline,
                    )
                    return
                if not self._socket_is_live(conn):
                    compensation = abort_request("peer_error")
                    if compensation is not None:
                        self._compensate_dispatch_result(compensation, peer_uid=peer_uid)
                    return
                completed.wait(min(0.05, remaining))
            if time.monotonic() >= deadline or context.is_cancelled():
                compensation = abort_request("request_timeout")
                if compensation is not None:
                    self._compensate_dispatch_result(compensation, peer_uid=peer_uid)
                try:
                    self._send_json(
                        conn,
                        {"ok": False, "error": "request_timeout"},
                        deadline=deadline,
                    )
                except OSError:
                    pass
                return
            resp = result[0]
            if req.get("action") == "key.list":
                resp = self._fit_key_list_reply(resp)
            try:
                fits = self._send_json(conn, resp, deadline=deadline)
            except OSError:
                abort_request("peer_error")
                self._compensate_dispatch_result(resp, peer_uid=peer_uid)
                return
            if not fits:
                self._compensate_dispatch_result(resp, peer_uid=peer_uid)
        except OSError:
            pass
        finally:
            if dispatch_done is not None and not dispatch_started:
                dispatch_done.set()
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch(
        self,
        req: dict[str, Any],
        *,
        peer_uid: int,
        request_context: AdminRequestContext | None = None,
    ) -> dict[str, Any]:
        action = req.get("action")
        try:
            if action == "key.create":
                agent_id = req.get("agent_id")
                agent_name = req["agent_name"] if "agent_name" in req else agent_id
                scopes = req.get("scopes")
                if not valid_agent_id(agent_id):
                    return {"ok": False, "error": "invalid_agent_id"}
                if not valid_agent_name(agent_name):
                    return {"ok": False, "error": "invalid_agent_name"}
                if scopes is None or not isinstance(scopes, list):
                    return {"ok": False, "error": "explicit_scopes_required"}
                operation_id = req.get("idempotency_key", req.get("request_id"))
                if operation_id is not None and (
                    not isinstance(operation_id, str)
                    or not operation_id
                    or len(operation_id) > 128
                    or any(ord(char) < 0x20 or ord(char) == 0x7F for char in operation_id)
                ):
                    return {"ok": False, "error": "invalid_request"}
                data = self._service.admin_create_key(
                    agent_id=agent_id,
                    agent_name=agent_name,
                    scopes=scopes,
                    peer_uid=peer_uid,
                    request_context=request_context,
                    operation_id=operation_id,
                    handoff_required=request_context is not None,
                )
                return {"ok": True, "data": data}

            if action == "role.set":
                data = self._service.admin_set_role(agent_id=req.get("agent_id"), role=req.get("role"), peer_uid=peer_uid)
                return {"ok": True, "data": data}

            if action == "role.list":
                return {"ok": True, "data": self._service.admin_list_roles(peer_uid=peer_uid)}

            if action == "key.list":
                # A bare v1.0.0 request means the original unpaged list.  A
                # caller opting into pagination must provide a positive page.
                if "limit" not in req and "offset" not in req:
                    data = self._service.admin_list_keys(peer_uid=peer_uid, limit=None)
                else:
                    limit = req.get("limit", 100)
                    offset = req.get("offset", 0)
                    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10000:
                        return {"ok": False, "error": "invalid_limit"}
                    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
                        return {"ok": False, "error": "invalid_offset"}
                    data = self._service.admin_list_keys(
                        peer_uid=peer_uid, limit=limit, offset=offset
                    )
                return {"ok": True, "data": data}

            if action in ("key.revoke", "key.rotate"):
                key_id = req.get("key_id")
                if not isinstance(key_id, str) or not key_id.strip():
                    return {"ok": False, "error": "invalid_key_id"}
                replacement_key_id = req.get("replacement_key_id")
                if replacement_key_id is not None and (
                    not isinstance(replacement_key_id, str)
                    or not replacement_key_id.strip()
                ):
                    return {"ok": False, "error": "invalid_replacement_key_id"}
                if action == "key.revoke" and replacement_key_id is not None:
                    # Never let a mixed-version daemon interpret rotation as a
                    # plain revoke.  New clients use key.rotate explicitly.
                    return {"ok": False, "error": "rotation_action_required"}
                if action == "key.rotate" and replacement_key_id is None:
                    return {"ok": False, "error": "replacement_key_id_required"}
                data = self._service.admin_revoke_key(
                    key_id=key_id.strip(),
                    peer_uid=peer_uid,
                    replacement_key_id=(
                        replacement_key_id.strip()
                        if isinstance(replacement_key_id, str)
                        else None
                    ),
                    request_context=request_context,
                )
                return {"ok": True, "data": data}

            if action == "key.handoff":
                key_id = req.get("key_id")
                handoff_id = req.get("handoff_id")
                if not isinstance(key_id, str) or not key_id.strip():
                    return {"ok": False, "error": "invalid_key_id"}
                if (
                    not isinstance(handoff_id, str)
                    or _HANDOFF_ID_RE.fullmatch(handoff_id.strip()) is None
                ):
                    return {"ok": False, "error": "invalid_handoff_id"}
                data = self._service.admin_ack_key_handoff(
                    key_id=key_id.strip(),
                    handoff_id=handoff_id.strip(),
                    peer_uid=peer_uid,
                    request_context=request_context,
                )
                return {"ok": True, "data": data}

            if action == "status":
                data = self._service.admin_status(peer_uid=peer_uid)
                return {"ok": True, "data": data}

            if action == "inventory":
                # Unscoped, value-free inventory over the local admin socket.
                data = self._service.admin_inventory(peer_uid=peer_uid)
                return {"ok": True, "data": data}

            if action == "alert.list":
                pending_only = bool(req.get("pending_only", False))
                data = self._service.admin_list_alerts(
                    peer_uid=peer_uid, pending_only=pending_only
                )
                return {"ok": True, "data": data}

            if action == "alert.ack":
                event_id = req.get("event_id")
                if not isinstance(event_id, str) or not event_id.strip():
                    return {"ok": False, "error": "invalid_event_id"}
                # ``operator`` was accepted by an older client, but is no
                # longer caller-controlled metadata.  Ignore that legacy
                # extra and use the fixed local-admin identity.
                data = self._service.admin_ack_alert(
                    event_id=event_id.strip(),
                    operator="operator",
                    peer_uid=peer_uid,
                    request_context=request_context,
                )
                return {"ok": True, "data": data}

            if action == "alert.retry":
                data = self._service.admin_retry_alerts(peer_uid=peer_uid)
                return {"ok": True, "data": data}

            return {"ok": False, "error": "unknown_action"}
        except KeyNotFoundError:
            return {"ok": False, "error": "key_not_found"}
        except KeyError:
            return {"ok": False, "error": "alert_not_found"}
        except ValueError as exc:
            reason = str(exc)
            return {
                "ok": False,
                "error": f"invalid_argument:{reason}"
                if reason in _SAFE_VALUE_ERRORS
                and _FIXED_VALUE_ERROR_RE.fullmatch(reason)
                else "invalid_argument",
            }
        except AuditUnavailableError:
            return {"ok": False, "error": "audit_unavailable"}
        except StateUnavailableError:
            return {"ok": False, "error": "state_unavailable"}
        except VaultError:
            return {"ok": False, "error": "vault_unavailable"}
        except AdminRequestTimeout:
            return {"ok": False, "error": "request_timeout"}
        except AdminPeerError:
            return {"ok": False, "error": "peer_error"}
        except AdminRequestAbort as exc:
            return {"ok": False, "error": exc.reason}
