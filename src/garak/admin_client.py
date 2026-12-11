"""Local Unix-socket admin client for Garak key lifecycle, status, and alerts."""

from __future__ import annotations

import json
import os
import re
import socket
import time
from pathlib import Path
from typing import Any

from garak import DEFAULT_CLIENT_TIMEOUT_SECONDS
from garak.errors import GarakError, SecurityPathError
from garak.security import validate_private_file


class AdminClientError(GarakError):
    """Error communicating with or returned by the local Garak admin socket."""


MAX_ADMIN_REPLY_BYTES = 1_048_576
ADMIN_REQUEST_DEADLINE_SECONDS = 5.0
ADMIN_INVENTORY_DEADLINE_SECONDS = 110.0
_BROKER_REQUEST_ID_RE = re.compile(r"req_[0-9a-f]{24}\Z")

_ADMIN_ERROR_CODES = frozenset(
    {
        "too_many_connections",
        "too_many_dispatches",
        "peer_uid_unavailable",
        "peer_error",
        "unauthorized_uid",
        "request_timeout",
        "request_too_large",
        "invalid_json",
        "invalid_request",
        "internal_error",
        "invalid_agent_id",
        "invalid_agent_name",
        "explicit_scopes_required",
        "invalid_limit",
        "invalid_offset",
        "invalid_key_id",
        "invalid_replacement_key_id",
        "replacement_key_handoff_pending",
        "replacement_key_id_required",
        "replacement_key_must_differ",
        "replacement_key_revoked",
        "replacement_key_mismatch",
        "replacement_key_invalid",
        "replacement_agent_mismatch",
        "rotation_action_required",
        "rotation_not_pending",
        "invalid_pending_rotation",
        "invalid_handoff_id",
        "handoff_not_pending",
        "handoff_id_mismatch",
        "invalid_operation_id",
        "scope_entry_invalid",
        "credential_shaped",
        "invalid_event_id",
        "invalid_operator",
        "unknown_action",
        "key_not_found",
        "alert_not_found",
        "invalid_argument",
        "audit_unavailable",
        "state_unavailable",
        "vault_unavailable",
        "response_too_large",
    }
)


def _safe_admin_error(value: Any) -> str:
    """Map a socket error to a stable code without reflecting its payload."""
    if not isinstance(value, str):
        return "admin_error"
    if value.startswith("invalid_argument:"):
        fixed = value.split(":", 1)[1]
        if fixed in _ADMIN_ERROR_CODES:
            return fixed
        return "invalid_argument"
    if value in _ADMIN_ERROR_CODES:
        return value
    return "admin_error"


def _safe_request_id(value: Any) -> str | None:
    if isinstance(value, str) and _BROKER_REQUEST_ID_RE.fullmatch(value):
        return value
    return None


class AdminClient:
    def __init__(
        self, socket_path: Path, *, timeout: float = DEFAULT_CLIENT_TIMEOUT_SECONDS
    ) -> None:
        self._socket_path = socket_path
        self._timeout = timeout

    def request(
        self,
        payload: dict[str, Any],
        *,
        deadline_seconds: float = ADMIN_REQUEST_DEADLINE_SECONDS,
    ) -> dict[str, Any]:
        try:
            validate_private_file(self._socket_path, allow_socket=True)
        except (SecurityPathError, OSError):
            raise AdminClientError("unsafe_admin_socket") from None

        raw = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        deadline = time.monotonic() + min(self._timeout, deadline_seconds)
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(max(0.0, deadline - time.monotonic()))
            sock.connect(str(self._socket_path))
            sock.settimeout(max(0.0, deadline - time.monotonic()))
            sock.sendall(raw)
            chunks: list[bytes] = []
            total = 0
            while total <= MAX_ADMIN_REPLY_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AdminClientError("request_timeout")
                sock.settimeout(remaining)
                chunk = sock.recv(min(65536, MAX_ADMIN_REPLY_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_ADMIN_REPLY_BYTES:
                    raise AdminClientError("admin_response_too_large")
                if b"\n" in chunk:
                    break
        except AdminClientError:
            raise
        except socket.timeout:
            raise AdminClientError("request_timeout") from None
        except OSError:
            raise AdminClientError("admin_socket_error") from None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

        line = b"".join(chunks).split(b"\n", 1)[0]
        try:
            resp = json.loads(line.decode("utf-8"))
        except Exception as exc:
            raise AdminClientError("invalid_admin_response") from exc
        if not isinstance(resp, dict):
            raise AdminClientError("invalid_admin_response")
        if resp.get("ok") is not True:
            error = resp.get("error")
            if isinstance(error, dict):
                error = error.get("code")
            raise AdminClientError(_safe_admin_error(error))
        data = resp.get("data")
        if not isinstance(data, dict):
            raise AdminClientError("invalid_admin_data")
        if "request_id" in data:
            # Do not pass a caller-controlled marker through to CLI output or
            # receipts.  A missing ID is safe and keeps the response shape.
            data = dict(data)
            data["request_id"] = _safe_request_id(data.get("request_id"))
        return data

    def key_create(
        self,
        *,
        agent_id: str,
        agent_name: str,
        scopes: list[str],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": "key.create",
            "agent_id": agent_id,
            "agent_name": agent_name,
            "scopes": scopes,
        }
        if idempotency_key is not None:
            payload["idempotency_key"] = idempotency_key
        return self.request(payload)

    def key_list(
        self, *, limit: int | None = None, offset: int | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"action": "key.list"}
        if limit is not None:
            payload["limit"] = limit
        if offset is not None:
            payload["offset"] = offset
        return self.request(payload)

    def key_revoke(
        self,
        *,
        key_id: str,
        replacement_key_id: str | None = None,
    ) -> dict[str, Any]:
        """Revoke a key; use the distinct rotation action when replacing it."""
        if replacement_key_id is not None:
            return self.key_rotate(
                key_id=key_id, replacement_key_id=replacement_key_id
            )
        return self.request({"action": "key.revoke", "key_id": key_id})

    def key_rotate(
        self, *, key_id: str, replacement_key_id: str
    ) -> dict[str, Any]:
        """Revoke an old key with an explicit active replacement."""
        return self.request(
            {
                "action": "key.rotate",
                "key_id": key_id,
                "replacement_key_id": replacement_key_id,
            }
        )

    def key_handoff(self, *, key_id: str, handoff_id: str) -> dict[str, Any]:
        """Acknowledge delivery only after the protected output write succeeds."""
        return self.request(
            {"action": "key.handoff", "key_id": key_id, "handoff_id": handoff_id}
        )
    def role_set(self, *, agent_id: str, role: str) -> dict[str, Any]:
        return self.request({"action": "role.set", "agent_id": agent_id, "role": role})

    def role_list(self) -> dict[str, Any]:
        return self.request({"action": "role.list"})


    def status(self) -> dict[str, Any]:
        return self.request({"action": "status"})

    def inventory(self) -> dict[str, Any]:
        """Unscoped, value-free vault inventory (names, types, duplicate groups)."""
        return self.request(
            {"action": "inventory"},
            deadline_seconds=ADMIN_INVENTORY_DEADLINE_SECONDS,
        )

    def alert_list(self, *, pending_only: bool = False) -> dict[str, Any]:
        return self.request({"action": "alert.list", "pending_only": pending_only})

    def alert_ack(self, *, event_id: str) -> dict[str, Any]:
        return self.request({"action": "alert.ack", "event_id": event_id})

    def alert_retry(self) -> dict[str, Any]:
        return self.request({"action": "alert.retry"})


def is_fd_tty(fd: int) -> bool:
    try:
        return os.isatty(fd)
    except OSError:
        return True
