"""Host-local owner-only Unix domain socket server for Garak administration."""

from __future__ import annotations

import json
import os
import socket
import threading
from pathlib import Path
from typing import Any

from garak.errors import (
    AuditUnavailableError,
    KeyNotFoundError,
    StateUnavailableError,
)
from garak.security import ensure_private_dir, get_unix_peer_uid
from garak.service import GarakService

MAX_ADMIN_MSG_BYTES = 65536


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
            sock.listen(16)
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
            t = threading.Thread(
                target=self._handle_conn,
                args=(conn,),
                daemon=True,
            )
            t.start()

    def _send_json(self, conn: socket.socket, payload: dict[str, Any]) -> None:
        raw = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        conn.sendall(raw)

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(10.0)
            try:
                peer_uid = int(self._peer_uid_fn(conn))
            except Exception:
                self._send_json(conn, {"ok": False, "error": "peer_uid_unavailable"})
                return

            if peer_uid != self._allowed_uid:
                self._send_json(conn, {"ok": False, "error": "unauthorized_uid"})
                return

            chunks: list[bytes] = []
            total = 0
            while total < MAX_ADMIN_MSG_BYTES:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if b"\n" in chunk:
                    break
            if total > MAX_ADMIN_MSG_BYTES:
                self._send_json(conn, {"ok": False, "error": "request_too_large"})
                return

            raw_line = b"".join(chunks).split(b"\n", 1)[0]
            try:
                req = json.loads(raw_line.decode("utf-8"))
            except Exception:
                self._send_json(conn, {"ok": False, "error": "invalid_json"})
                return
            if not isinstance(req, dict):
                self._send_json(conn, {"ok": False, "error": "invalid_request"})
                return

            resp = self._dispatch(req, peer_uid=peer_uid)
            self._send_json(conn, resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch(self, req: dict[str, Any], *, peer_uid: int) -> dict[str, Any]:
        action = req.get("action")
        try:
            if action == "key.create":
                agent_id = req.get("agent_id")
                agent_name = req.get("agent_name") or agent_id
                scopes = req.get("scopes")
                if not isinstance(agent_id, str) or not agent_id.strip():
                    return {"ok": False, "error": "invalid_agent_id"}
                if not isinstance(agent_name, str) or not agent_name.strip():
                    return {"ok": False, "error": "invalid_agent_name"}
                if scopes is None or not isinstance(scopes, list):
                    return {"ok": False, "error": "explicit_scopes_required"}
                data = self._service.admin_create_key(
                    agent_id=agent_id,
                    agent_name=agent_name,
                    scopes=scopes,
                    peer_uid=peer_uid,
                )
                return {"ok": True, "data": data}

            if action == "key.list":
                data = self._service.admin_list_keys(peer_uid=peer_uid)
                return {"ok": True, "data": data}

            if action == "key.revoke":
                key_id = req.get("key_id")
                if not isinstance(key_id, str) or not key_id.strip():
                    return {"ok": False, "error": "invalid_key_id"}
                data = self._service.admin_revoke_key(
                    key_id=key_id.strip(), peer_uid=peer_uid
                )
                return {"ok": True, "data": data}

            if action == "status":
                data = self._service.admin_status(peer_uid=peer_uid)
                return {"ok": True, "data": data}

            if action == "alert.list":
                pending_only = bool(req.get("pending_only", False))
                data = self._service.admin_list_alerts(
                    peer_uid=peer_uid, pending_only=pending_only
                )
                return {"ok": True, "data": data}

            if action == "alert.ack":
                event_id = req.get("event_id")
                operator = req.get("operator", "local-operator")
                if not isinstance(event_id, str) or not event_id.strip():
                    return {"ok": False, "error": "invalid_event_id"}
                data = self._service.admin_ack_alert(
                    event_id=event_id.strip(),
                    operator=str(operator),
                    peer_uid=peer_uid,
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
            return {"ok": False, "error": f"invalid_argument:{exc}"}
        except AuditUnavailableError:
            return {"ok": False, "error": "audit_unavailable"}
        except StateUnavailableError:
            return {"ok": False, "error": "state_unavailable"}
