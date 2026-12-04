"""SQLite key verifier store, scopes, durable revocation tombstones, and pending admin events."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from garak import SCHEMA_VERSION
from garak.errors import KeyNotFoundError, SecurityPathError, StateUnavailableError
from garak.security import (
    atomic_write_private_file,
    compute_key_verifier,
    compute_name_digest,
    ensure_private_dir,
    generate_agent_key,
    parse_bearer_token,
    validate_private_dir,
    validate_private_file,
    verify_key_verifier,
)


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    agent_id: str
    agent_name: str
    scopes: tuple[str, ...]
    created_at: str
    revoked_at: str | None
    revoke_op_id: str | None = None

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def permits(self, item_name: str) -> bool:
        return scope_permits(self.scopes, item_name)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "scopes": list(self.scopes),
            "created_at": self.created_at,
            "revoked_at": self.revoked_at,
        }


@dataclass(frozen=True)
class AuthResult:
    status: str  # "valid", "revoked", "missing", "malformed", "unknown", "invalid"
    record: KeyRecord | None = None

    @property
    def is_cryptographically_verified(self) -> bool:
        return self.status in ("valid", "revoked") and self.record is not None


def scope_permits(scopes: tuple[str, ...], item_name: str) -> bool:
    """Evaluate stored scopes: empty -> deny all; '*' -> permit all; else exact match."""
    if not scopes:
        return False
    if "*" in scopes:
        return True
    return item_name in scopes


def _validate_scopes(scopes: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(scopes, (list, tuple)):
        raise ValueError("scopes must be an explicit list of strings")
    result: list[str] = []
    seen: set[str] = set()
    for entry in scopes:
        if not isinstance(entry, str) or len(entry) == 0:
            raise ValueError("Each scope entry must be a non-empty string")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in entry):
            raise ValueError("Scope entry contains control characters")
        if len(entry.encode("utf-8")) > 512:
            raise ValueError("Scope entry exceeds 512 UTF-8 bytes")
        if entry not in seen:
            seen.add(entry)
            result.append(entry)
    return tuple(result)


class KeyStore:
    """Owner-only SQLite verifier store with separate HMAC key and durable tombstones."""

    def __init__(
        self,
        db_path: Path,
        verifier_key_path: Path,
        *,
        root: Path | None = None,
    ) -> None:
        self._db_path = db_path
        self._verifier_key_path = verifier_key_path
        self._root = root
        self._lock = threading.RLock()
        self._verifier_key: bytes | None = None
        self._conn: sqlite3.Connection | None = None
        self._healthy: bool = False
        self._error_reason: str | None = None

        self._initialize()

    @property
    def is_healthy(self) -> bool:
        return self._healthy

    @property
    def error_reason(self) -> str | None:
        return self._error_reason

    def _fail_state(self, reason: str) -> None:
        self._healthy = False
        self._error_reason = reason
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        self._verifier_key = None

    def _initialize(self) -> None:
        try:
            ensure_private_dir(self._db_path.parent, root=self._root)
            validate_private_dir(self._db_path.parent, root=self._root)
        except SecurityPathError as exc:
            self._fail_state(f"unsafe_state_dir: {exc}")
            return

        db_exists = self._db_path.exists() or self._db_path.is_symlink()
        key_exists = (
            self._verifier_key_path.exists() or self._verifier_key_path.is_symlink()
        )

        # Missing verifier key with existing DB must refuse credentials and
        # mark state_unavailable; never recreate trust state automatically.
        if db_exists and not key_exists:
            self._fail_state("missing_verifier_key")
            return

        if key_exists:
            try:
                validate_private_file(self._verifier_key_path, root=self._root)
                key_bytes = self._verifier_key_path.read_bytes()
            except (SecurityPathError, OSError):
                self._fail_state("verifier_key_unreadable")
                return
            if len(key_bytes) != 32:
                self._fail_state("verifier_key_corrupt")
                return
            self._verifier_key = key_bytes
        else:
            key_bytes = secrets.token_bytes(32)
            try:
                atomic_write_private_file(
                    self._verifier_key_path, key_bytes, root=self._root
                )
            except (SecurityPathError, OSError):
                self._fail_state("verifier_key_create_failed")
                return
            self._verifier_key = key_bytes

        if db_exists:
            try:
                validate_private_file(self._db_path, root=self._root)
            except SecurityPathError:
                self._fail_state("unsafe_db_file")
                return

        try:
            conn = sqlite3.connect(
                str(self._db_path),
                isolation_level=None,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA foreign_keys = ON")

            # Integrity check on existing DB.
            integrity = conn.execute("PRAGMA quick_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                conn.close()
                self._fail_state("corrupt_db")
                return

            user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if db_exists:
                if user_version == 0:
                    # Check if this is truly an initialized DB or corrupt/empty file.
                    tables = {
                        r[0]
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }
                    if "keys" not in tables:
                        conn.close()
                        self._fail_state("corrupt_db_uninitialized")
                        return
                elif user_version > SCHEMA_VERSION:
                    # Stop safely if an earlier code release cannot interpret
                    # a newer schema version.
                    conn.close()
                    self._fail_state(f"unsupported_schema_version_{user_version}")
                    return
                elif user_version < SCHEMA_VERSION:
                    conn.close()
                    self._fail_state(f"unsupported_old_schema_{user_version}")
                    return
            else:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS keys (
                        key_id TEXT PRIMARY KEY,
                        agent_id TEXT NOT NULL,
                        agent_name TEXT NOT NULL,
                        scopes_json TEXT NOT NULL,
                        verifier_hex TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        revoked_at TEXT,
                        revoke_op_id TEXT
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS pending_admin_events (
                        op_id TEXT PRIMARY KEY,
                        event_type TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                conn.execute("COMMIT")

            self._enforce_db_permissions()
            self._conn = conn
            self._healthy = True
            self._error_reason = None
        except sqlite3.DatabaseError:
            self._fail_state("corrupt_db")
        except OSError:
            self._fail_state("db_io_error")

    def _enforce_db_permissions(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self._db_path}{suffix}")
            if p.exists() and not p.is_symlink():
                os.chmod(p, 0o600)

    def _require_healthy(self) -> tuple[sqlite3.Connection, bytes]:
        if not self._healthy or self._conn is None or self._verifier_key is None:
            raise StateUnavailableError(self._error_reason or "state_unavailable")
        return self._conn, self._verifier_key

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def name_digest(self, raw_name: str) -> str | None:
        with self._lock:
            if self._verifier_key is None:
                return None
            return compute_name_digest(self._verifier_key, raw_name)

    def _row_to_record(self, row: sqlite3.Row) -> KeyRecord:
        scopes_list = json.loads(row["scopes_json"])
        return KeyRecord(
            key_id=row["key_id"],
            agent_id=row["agent_id"],
            agent_name=row["agent_name"],
            scopes=tuple(scopes_list),
            created_at=row["created_at"],
            revoked_at=row["revoked_at"],
            revoke_op_id=row["revoke_op_id"],
        )

    def create_key(
        self,
        *,
        agent_id: str,
        agent_name: str,
        scopes: list[str] | tuple[str, ...],
        created_at_iso: str,
    ) -> tuple[KeyRecord, str]:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        if not isinstance(agent_name, str) or not agent_name.strip():
            raise ValueError("agent_name must be a non-empty string")
        norm_scopes = _validate_scopes(scopes)

        with self._lock:
            conn, vkey = self._require_healthy()
            key_id, secret_bytes, full_token = generate_agent_key()
            verifier_hex = compute_key_verifier(vkey, key_id, secret_bytes)
            del secret_bytes

            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO keys (
                        key_id, agent_id, agent_name, scopes_json,
                        verifier_hex, created_at, revoked_at, revoke_op_id
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (
                        key_id,
                        agent_id.strip(),
                        agent_name.strip(),
                        json.dumps(list(norm_scopes), separators=(",", ":")),
                        verifier_hex,
                        created_at_iso,
                    ),
                )
                conn.execute("COMMIT")
                self._enforce_db_permissions()
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc

            rec = KeyRecord(
                key_id=key_id,
                agent_id=agent_id.strip(),
                agent_name=agent_name.strip(),
                scopes=norm_scopes,
                created_at=created_at_iso,
                revoked_at=None,
                revoke_op_id=None,
            )
            return rec, full_token

    def authenticate_token(self, raw_token: str | None) -> AuthResult:
        with self._lock:
            conn, vkey = self._require_healthy()
            if not raw_token:
                return AuthResult(status="missing")
            parsed = parse_bearer_token(raw_token)
            if parsed is None:
                return AuthResult(status="malformed")
            key_id, secret_bytes = parsed
            try:
                row = conn.execute(
                    "SELECT * FROM keys WHERE key_id = ?", (key_id,)
                ).fetchone()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc

            if row is None:
                # Constant-time dummy work to avoid trivial timing oracle on unknown key_id.
                verify_key_verifier(vkey, key_id, secret_bytes, "0" * 64)
                return AuthResult(status="unknown")

            stored_verifier = row["verifier_hex"]
            if (
                not isinstance(stored_verifier, str)
                or len(stored_verifier) != 64
                or not all(c in "0123456789abcdefABCDEF" for c in stored_verifier)
            ):
                self._fail_state("corrupt_verifier_state")
                raise StateUnavailableError("corrupt_verifier_state")

            try:
                matched = verify_key_verifier(
                    vkey, key_id, secret_bytes, stored_verifier.lower()
                )
            except Exception as exc:
                self._fail_state("corrupt_verifier_state")
                raise StateUnavailableError("corrupt_verifier_state") from exc
            if not matched:
                return AuthResult(status="invalid")

            record = self._row_to_record(row)
            if record.is_revoked:
                return AuthResult(status="revoked", record=record)
            return AuthResult(status="valid", record=record)

    def get_key(self, key_id: str) -> KeyRecord | None:
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                row = conn.execute(
                    "SELECT * FROM keys WHERE key_id = ?", (key_id,)
                ).fetchone()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            if row is None:
                return None
            return self._row_to_record(row)

    def list_keys(self) -> list[KeyRecord]:
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                rows = conn.execute(
                    "SELECT * FROM keys ORDER BY created_at ASC, key_id ASC"
                ).fetchall()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            return [self._row_to_record(r) for r in rows]

    def commit_revocation(
        self,
        key_id: str,
        *,
        revoked_at_iso: str,
        peer_uid: int,
    ) -> tuple[KeyRecord, bool, str, bool]:
        """Durably commit revocation tombstone + pending admin audit event.

        Returns (record, already_revoked, op_id, has_pending_event).
        """
        op_id = f"revoke:{key_id}"
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM keys WHERE key_id = ?", (key_id,)
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    raise KeyNotFoundError(key_id)

                record = self._row_to_record(row)
                if not record.is_revoked:
                    conn.execute(
                        "UPDATE keys SET revoked_at = ?, revoke_op_id = ? WHERE key_id = ?",
                        (revoked_at_iso, op_id, key_id),
                    )
                    payload = {
                        "op_id": op_id,
                        "key_id": key_id,
                        "agent_id": record.agent_id,
                        "agent_name": record.agent_name,
                        "revoked_at": revoked_at_iso,
                        "peer_uid": peer_uid,
                    }
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO pending_admin_events
                            (op_id, event_type, payload_json, created_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (
                            op_id,
                            "key_revoke",
                            json.dumps(payload, separators=(",", ":")),
                            revoked_at_iso,
                        ),
                    )
                    conn.execute("COMMIT")
                    self._enforce_db_permissions()
                    updated = KeyRecord(
                        key_id=record.key_id,
                        agent_id=record.agent_id,
                        agent_name=record.agent_name,
                        scopes=record.scopes,
                        created_at=record.created_at,
                        revoked_at=revoked_at_iso,
                        revoke_op_id=op_id,
                    )
                    return updated, False, op_id, True

                pending_row = conn.execute(
                    "SELECT op_id FROM pending_admin_events WHERE op_id = ?",
                    (op_id,),
                ).fetchone()
                conn.execute("COMMIT")
                return record, True, op_id, (pending_row is not None)
            except KeyNotFoundError:
                raise
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc

    def record_pending_admin_event(
        self,
        *,
        op_id: str,
        event_type: str,
        payload: dict[str, Any],
        created_at_iso: str,
    ) -> None:
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO pending_admin_events
                        (op_id, event_type, payload_json, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        op_id,
                        event_type,
                        json.dumps(payload, separators=(",", ":")),
                        created_at_iso,
                    ),
                )
                conn.execute("COMMIT")
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc

    def clear_pending_admin_event(self, op_id: str) -> None:
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM pending_admin_events WHERE op_id = ?", (op_id,)
                )
                conn.execute("COMMIT")
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc

    def list_pending_admin_events(self) -> list[dict[str, Any]]:
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                rows = conn.execute(
                    "SELECT op_id, event_type, payload_json, created_at FROM pending_admin_events ORDER BY created_at ASC"
                ).fetchall()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            events: list[dict[str, Any]] = []
            for row in rows:
                events.append(
                    {
                        "op_id": row["op_id"],
                        "event_type": row["event_type"],
                        "payload": json.loads(row["payload_json"]),
                        "created_at": row["created_at"],
                    }
                )
            return events
