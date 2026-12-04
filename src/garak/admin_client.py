"""Local Unix-socket admin client for Garak key lifecycle, status, and alerts."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

from garak import DEFAULT_CLIENT_TIMEOUT_SECONDS
from garak.errors import GarakError, SecurityPathError
from garak.security import validate_private_file


class AdminClientError(GarakError):
    """Error communicating with or returned by the local Garak admin socket."""


class AdminClient:
    def __init__(
        self, socket_path: Path, *, timeout: float = DEFAULT_CLIENT_TIMEOUT_SECONDS
    ) -> None:
        self._socket_path = socket_path
        self._timeout = timeout

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            validate_private_file(self._socket_path, allow_socket=True)
        except SecurityPathError as exc:
            raise AdminClientError(f"unsafe_admin_socket: {exc}") from exc

        raw = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self._timeout)
        try:
            sock.connect(str(self._socket_path))
            sock.sendall(raw)
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
        except OSError as exc:
            raise AdminClientError(f"admin_socket_error: {exc}") from exc
        finally:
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
        if not resp.get("ok"):
            raise AdminClientError(str(resp.get("error", "admin_error")))
        data = resp.get("data")
        if not isinstance(data, dict):
            raise AdminClientError("invalid_admin_data")
        return data

    def key_create(
        self,
        *,
        agent_id: str,
        agent_name: str,
        scopes: list[str],
    ) -> dict[str, Any]:
        return self.request(
            {
                "action": "key.create",
                "agent_id": agent_id,
                "agent_name": agent_name,
                "scopes": scopes,
            }
        )

    def key_list(self) -> dict[str, Any]:
        return self.request({"action": "key.list"})

    def key_revoke(self, *, key_id: str) -> dict[str, Any]:
        return self.request({"action": "key.revoke", "key_id": key_id})

    def status(self) -> dict[str, Any]:
        return self.request({"action": "status"})

    def alert_list(self, *, pending_only: bool = False) -> dict[str, Any]:
        return self.request({"action": "alert.list", "pending_only": pending_only})

    def alert_ack(self, *, event_id: str, operator: str = "local-operator") -> dict[str, Any]:
        return self.request(
            {"action": "alert.ack", "event_id": event_id, "operator": operator}
        )

    def alert_retry(self) -> dict[str, Any]:
        return self.request({"action": "alert.retry"})


def is_fd_tty(fd: int) -> bool:
    try:
        return os.isatty(fd)
    except OSError:
        return True
