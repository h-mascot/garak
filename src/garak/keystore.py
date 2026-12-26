"""SQLite key verifier store, scopes, durable revocation tombstones, and pending admin events."""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from garak import SCHEMA_VERSION
from garak.errors import KeyNotFoundError, SecurityPathError, StateUnavailableError
from garak.labels import (
    credential_shaped,
    public_agent_projection,
    public_scope_projection,
    valid_agent_id,
    valid_agent_name,
)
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


_KEY_ID_RE = re.compile(r"^gk_[0-9a-f]{16}$")


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    agent_id: str
    agent_name: str
    scopes: tuple[str, ...]
    created_at: str
    revoked_at: str | None
    revoke_op_id: str | None = None
    handoff_at: str | None = None

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def permits(self, item_name: str) -> bool:
        return scope_permits(self.scopes, item_name)

    def to_public_dict(self) -> dict[str, Any]:
        # Keep the raw value on the private record for exact identity checks,
        # but never expose an unproven legacy/credential-shaped identifier in
        # an admin response.  Callers that compare identities must continue to
        # use ``agent_id`` rather than this projection.
        public = public_agent_projection(self.agent_id, self.agent_name)
        return {
            "key_id": self.key_id,
            **public,
            "scopes": [public_scope_projection(scope) for scope in self.scopes],
            "created_at": self.created_at,
            "revoked_at": self.revoked_at,
        }

    @property
    def has_verified_agent_id(self) -> bool:
        """Whether this record carries a current, non-credential-shaped ID."""
        return valid_agent_id(self.agent_id)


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
        if credential_shaped(entry):
            raise ValueError("credential_shaped")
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

        # A missing verifier key with an existing DB must refuse credentials and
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
                    # Stop safely if an earlier code release cannot interpret a
                    # newer schema version.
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
                        revoke_op_id TEXT,
                        handoff_at TEXT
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
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS admin_key_operations (
                        op_id TEXT PRIMARY KEY,
                        key_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS admin_key_operations_key_id "
                    "ON admin_key_operations(key_id)"
                )
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                conn.execute("COMMIT")

            # Nullable for compatibility with databases created by v1.0.0.
            # Legacy rows have no pending handoff event and remain implicitly
            # acknowledged; only new socket-issued rows are gated.
            columns = {
                str(row[1])
                for row in conn.execute("PRAGMA table_info(keys)").fetchall()
            }
            if "handoff_at" not in columns:
                conn.execute("ALTER TABLE keys ADD COLUMN handoff_at TEXT")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_key_operations (
                    op_id TEXT PRIMARY KEY,
                    key_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS admin_key_operations_key_id "
                "ON admin_key_operations(key_id)"
            )

            conn.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in conn.execute("PRAGMA table_info(keys)")}
            conn.execute("CREATE TABLE IF NOT EXISTS agent_roles (agent_id TEXT PRIMARY KEY, role TEXT NOT NULL CHECK (role IN ('read-only', 'read-write')))")
            if "can_write" in columns:
                for row in conn.execute("SELECT agent_id FROM keys WHERE can_write = 1").fetchall():
                    conn.execute("INSERT OR IGNORE INTO agent_roles VALUES (?, 'read-write')", (row[0].strip().casefold(),))
                conn.execute("ALTER TABLE keys DROP COLUMN can_write")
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
            handoff_at=(row["handoff_at"] if "handoff_at" in row.keys() else None),
        )

    def create_key(
        self,
        *,
        agent_id: str,
        agent_name: str,
        scopes: list[str] | tuple[str, ...],
        created_at_iso: str,
        before_commit: Callable[[], None] | None = None,
        operation_id: str | None = None,
        pending_event: dict[str, Any] | None = None,
    ) -> tuple[KeyRecord, str]:
        if not valid_agent_id(agent_id):
            raise ValueError("agent_id_invalid")
        if not valid_agent_name(agent_name):
            raise ValueError("agent_name_invalid")
        norm_scopes = _validate_scopes(scopes)

        with self._lock:
            conn, vkey = self._require_healthy()
            key_id, secret_bytes, full_token = generate_agent_key()
            verifier_hex = compute_key_verifier(vkey, key_id, secret_bytes)
            del secret_bytes
            record = KeyRecord(
                key_id=key_id,
                agent_id=agent_id.strip(),
                agent_name=agent_name.strip(),
                scopes=norm_scopes,
                created_at=created_at_iso,
                revoked_at=None,
                revoke_op_id=None,
                handoff_at=None,
            )

            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO keys (
                        key_id, agent_id, agent_name, scopes_json,
                        verifier_hex, created_at, revoked_at, revoke_op_id, handoff_at
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
                    """,
                    (
                        key_id,
                        record.agent_id,
                        record.agent_name,
                        json.dumps(list(norm_scopes), separators=(",", ":")),
                        verifier_hex,
                        created_at_iso,
                    ),
                )
                if operation_id is not None:
                    conn.execute(
                        """
                        INSERT INTO admin_key_operations
                            (op_id, key_id, status, created_at, updated_at)
                        VALUES (?, ?, 'pending', ?, ?)
                        """,
                        (operation_id, record.key_id, created_at_iso, created_at_iso),
                    )
                if pending_event is not None:
                    event_payload = dict(pending_event["payload"])
                    event_payload["key_id"] = record.key_id
                    event_payload.update(
                        public_agent_projection(record.agent_id, record.agent_name)
                    )
                    event_payload["scopes"] = [
                        public_scope_projection(scope) for scope in record.scopes
                    ]
                    conn.execute(
                        """
                        INSERT INTO pending_admin_events
                            (op_id, event_type, payload_json, created_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (
                            pending_event["op_id"],
                            pending_event["event_type"],
                            json.dumps(event_payload, separators=(",", ":")),
                            pending_event["created_at"],
                        ),
                    )
                # Permission changes are fallible preparation and must happen
                # while the insert can still be rolled back.
                self._enforce_db_permissions()
                if before_commit is not None:
                    before_commit()
                conn.execute("COMMIT")
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc
            except (OSError, RuntimeError):
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise

            return record, full_token

    def get_agent_role(self, agent_id: str) -> str:
        with self._lock:
            conn, _ = self._require_healthy()
            try:
                row = conn.execute(
                    "SELECT role FROM agent_roles WHERE agent_id = ?",
                    (agent_id.strip().casefold(),),
                ).fetchone()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            return row[0] if row else "read-only"

    def get_agent_roles_for_agents(self, agent_ids: list[str] | set[str] | tuple[str, ...]) -> dict[str, str]:
        """Bulk-load normalized agent_id -> role mapping for a bounded set of agents."""
        normalized = sorted({a.strip().casefold() for a in agent_ids if isinstance(a, str) and a.strip()})
        if not normalized:
            return {}
        with self._lock:
            conn, _ = self._require_healthy()
            result: dict[str, str] = {}
            try:
                # Chunk IN-clause safely below SQLite's parameter limit.
                for start in range(0, len(normalized), 256):
                    chunk = normalized[start : start + 256]
                    placeholders = ",".join("?" for _ in chunk)
                    rows = conn.execute(
                        f"SELECT agent_id, role FROM agent_roles WHERE agent_id IN ({placeholders})",
                        chunk,
                    ).fetchall()
                    for row in rows:
                        result[row[0]] = row[1]
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            return result

    # Every vault mutation is listed here; anything else is denied for every role.
    WRITE_ACTIONS = frozenset({"secret_create", "secret_rename"})

    def authorize_action(self, record: KeyRecord, action: str) -> bool:
        """Only a ``read-write`` agent may perform a write action."""
        return (
            action in self.WRITE_ACTIONS
            and self.get_agent_role(record.agent_id) == "read-write"
        )

    def list_roles(self) -> list[dict[str, str]]:
        with self._lock:
            conn, _ = self._require_healthy()
            try:
                agents = {
                    row[0].strip().casefold()
                    for row in conn.execute("SELECT agent_id FROM keys").fetchall()
                }
                roles_map = {
                    row[0]: row[1]
                    for row in conn.execute(
                        "SELECT agent_id, role FROM agent_roles"
                    ).fetchall()
                }
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            agents.update(roles_map.keys())
            return [
                {"agent_id": agent, "role": roles_map.get(agent, "read-only")}
                for agent in sorted(agents)
            ]

    def set_agent_role(self, agent_id: str, role: str, *, peer_uid: int, request_id: str, created_at_iso: str) -> dict[str, Any]:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("invalid_agent_id")
        if role not in ("read-only", "read-write"):
            raise ValueError("invalid_role")
        agent_id = agent_id.strip().casefold()
        with self._lock:
            conn, _ = self._require_healthy()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT role FROM agent_roles WHERE agent_id = ?", (agent_id,)
                ).fetchone()
                old_role = row[0] if row else "read-only"
                op_id = "role:" + request_id
                payload = {"op_id": op_id, "request_id": request_id, "agent_id": agent_id, "old_role": old_role, "new_role": role, "peer_uid": peer_uid}
                conn.execute("INSERT INTO agent_roles VALUES (?, ?) ON CONFLICT(agent_id) DO UPDATE SET role = excluded.role", (agent_id, role))
                conn.execute("INSERT INTO pending_admin_events VALUES (?, 'role_set', ?, ?)", (op_id, json.dumps(payload, separators=(",", ":")), created_at_iso))
                self._enforce_db_permissions()
                conn.execute("COMMIT")
                return payload
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc
            except OSError:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise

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

    def resolve_alert_identity(
        self,
        agent_id: Any,
        key_id: Any,
        event_ts: Any = None,
    ) -> bool:
        """Accept only a shape-valid, stored key/agent identity for an alert."""
        if not valid_agent_id(agent_id):
            return False
        if not isinstance(key_id, str) or _KEY_ID_RE.fullmatch(key_id) is None:
            return False
        record = self.get_key(key_id)
        if record is None or record.agent_id != agent_id:
            return False
        if event_ts is None:
            return True
        if not isinstance(event_ts, str):
            return False
        try:
            event_at = datetime.fromisoformat(event_ts.replace("Z", "+00:00"))
            created_at = datetime.fromisoformat(record.created_at.replace("Z", "+00:00"))
        except (TypeError, ValueError, OverflowError):
            return False
        if event_at.tzinfo is None or event_at.utcoffset() is None:
            return False
        if created_at.tzinfo is None or created_at.utcoffset() is None:
            return False
        return created_at <= event_at

    def list_keys(
        self,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[KeyRecord]:
        """Return public key records, optionally bounded for admin pagination.

        The default call retains the original unpaged list API for direct
        callers.  Pagination is deliberately implemented in the SQL query so
        a large verifier store never needs to materialize an unbounded admin
        reply first.
        """
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 0
        ):
            raise ValueError("invalid_limit")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("invalid_offset")
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                query = "SELECT * FROM keys ORDER BY created_at ASC, key_id ASC"
                params: tuple[int, int] | tuple[int] = ()
                if limit is not None:
                    query += " LIMIT ? OFFSET ?"
                    params = (limit, offset)
                elif offset:
                    query += " LIMIT -1 OFFSET ?"
                    params = (offset,)
                rows = conn.execute(query, params).fetchall()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            return [self._row_to_record(r) for r in rows]

    def get_pending_key_handoff(self, key_id: str) -> dict[str, Any] | None:
        """Find the durable handoff event for one newly-issued key."""
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                row = conn.execute(
                    "SELECT op_id, status FROM admin_key_operations "
                    "WHERE key_id = ? AND status = 'pending'",
                    (key_id,),
                ).fetchone()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            if row is not None:
                op_id = row["op_id"]
                event = self.get_pending_admin_event(op_id)
                if event is not None:
                    return event
                # The mapping is the eligibility gate even if an outbox row
                # was lost: fail closed until the handoff is repaired.
                return {
                    "op_id": op_id,
                    "event_type": "key_create",
                    "payload": {"key_id": key_id, "handoff_pending": True},
                    "created_at": None,
                }
            return None

    def get_key_operation(self, op_id: str) -> dict[str, Any] | None:
        """Return the durable request-to-key mapping, including terminal state."""
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                row = conn.execute(
                    "SELECT op_id, key_id, status, created_at, updated_at "
                    "FROM admin_key_operations WHERE op_id = ?",
                    (op_id,),
                ).fetchone()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            if row is None:
                return None
            return dict(row)

    def set_key_operation_status(self, op_id: str, status: str, updated_at_iso: str) -> None:
        if status not in {"pending", "acknowledged", "compensated"}:
            raise ValueError("invalid_key_operation_status")
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE admin_key_operations SET status = ?, updated_at = ? "
                    "WHERE op_id = ?",
                    (status, updated_at_iso, op_id),
                )
                conn.execute("COMMIT")
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc

    def acknowledge_key_handoff(
        self,
        *,
        key_id: str,
        handoff_id: str,
        acknowledged_at_iso: str,
        before_commit: Callable[[], None] | None = None,
    ) -> tuple[KeyRecord, bool]:
        """Durably mark a protected-FD handoff and make it rotation-eligible."""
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
                operation = conn.execute(
                    "SELECT op_id, status FROM admin_key_operations "
                    "WHERE op_id = ? AND key_id = ?",
                    (handoff_id, key_id),
                ).fetchone()
                if record.handoff_at is not None:
                    if operation is None or operation["status"] != "acknowledged":
                        conn.execute("ROLLBACK")
                        raise ValueError("handoff_id_mismatch")
                    conn.execute("COMMIT")
                    return record, True
                if operation is not None and operation["status"] == "acknowledged":
                    conn.execute("COMMIT")
                    return record, True
                if operation is None or operation["status"] != "pending":
                    conn.execute("ROLLBACK")
                    raise ValueError("handoff_not_pending")
                pending_row = conn.execute(
                    "SELECT payload_json FROM pending_admin_events WHERE op_id = ?",
                    (handoff_id,),
                ).fetchone()
                if pending_row is None:
                    conn.execute("ROLLBACK")
                    raise ValueError("handoff_not_pending")
                conn.execute(
                    "UPDATE keys SET handoff_at = ? WHERE key_id = ?",
                    (acknowledged_at_iso, key_id),
                )
                conn.execute(
                    "UPDATE admin_key_operations SET status = 'acknowledged', updated_at = ? "
                    "WHERE op_id = ?",
                    (acknowledged_at_iso, handoff_id),
                )
                conn.execute(
                    "DELETE FROM pending_admin_events WHERE op_id = ?",
                    (handoff_id,),
                )
                # Permission repair and the request liveness check are both
                # fallible preparation.  The guard must run immediately
                # before the durable acknowledgement commit.
                self._enforce_db_permissions()
                if before_commit is not None:
                    before_commit()
                conn.execute("COMMIT")
                return (
                    KeyRecord(
                        key_id=record.key_id,
                        agent_id=record.agent_id,
                        agent_name=record.agent_name,
                        scopes=record.scopes,
                        created_at=record.created_at,
                        revoked_at=record.revoked_at,
                        revoke_op_id=record.revoke_op_id,
                        handoff_at=acknowledged_at_iso,
                    ),
                    False,
                )
            except (KeyNotFoundError, ValueError):
                raise
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc
            except (OSError, RuntimeError):
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise

    def count_pending_admin_events(self) -> int:
        """Count pending rows without decoding every payload for status."""
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                row = conn.execute(
                    "SELECT COUNT(*) FROM pending_admin_events"
                ).fetchone()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            return int(row[0]) if row is not None else 0

    def commit_revocation(
        self,
        key_id: str,
        *,
        revoked_at_iso: str,
        peer_uid: int,
        lifecycle_kind: str | None = None,
        replacement_key_id: str | None = None,
        before_commit: Callable[[], None] | None = None,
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
                public = record.to_public_dict()
                # Revocation is also the terminal transition for an active
                # protected-FD handoff.  Keep the idempotency mapping as a
                # durable tombstone, but remove the pending delivery marker in
                # this same SQLite transaction.  This applies to legacy rows
                # that were already revoked before the mapping was repaired.
                pending_handoff = conn.execute(
                    "SELECT op_id FROM admin_key_operations "
                    "WHERE key_id = ? AND status = 'pending'",
                    (key_id,),
                ).fetchone()
                if pending_handoff is not None:
                    handoff_op_id = pending_handoff["op_id"]
                    conn.execute(
                        "UPDATE admin_key_operations SET status = 'compensated', "
                        "updated_at = ? WHERE op_id = ?",
                        (revoked_at_iso, handoff_op_id),
                    )
                    handoff_event = conn.execute(
                        "SELECT event_type, payload_json, created_at "
                        "FROM pending_admin_events WHERE op_id = ?",
                        (handoff_op_id,),
                    ).fetchone()
                    is_unrecorded_create = False
                    handoff_payload: dict[str, Any] | None = None
                    if (
                        handoff_event is not None
                        and handoff_event["event_type"] == "key_create"
                    ):
                        try:
                            decoded_payload = json.loads(handoff_event["payload_json"])
                        except (TypeError, ValueError) as exc:
                            conn.execute("ROLLBACK")
                            raise StateUnavailableError(
                                "invalid_pending_admin_event"
                            ) from exc
                        if not isinstance(decoded_payload, dict):
                            conn.execute("ROLLBACK")
                            raise StateUnavailableError("invalid_pending_admin_event")
                        handoff_payload = decoded_payload
                        is_unrecorded_create = (
                            handoff_payload.get("audit_committed") is not True
                        )
                    if is_unrecorded_create:
                            # The key-create audit write did not happen yet.
                            # Preserve a tokenless create row under the normal
                            # non-handoff identity so replay can emit it after
                            # the audit store recovers, while the original
                            # handoff mapping remains a terminal tombstone.
                            audit_only_op_id = f"create:{key_id}"
                            handoff_payload = {
                                "op_id": audit_only_op_id,
                                "key_id": key_id,
                                "agent_id": public["agent_id"],
                                "agent_name": public["agent_name"],
                                "scopes": public["scopes"],
                                "peer_uid": handoff_payload.get("peer_uid"),
                                "lifecycle_kind": "key_issued",
                                "handoff_pending": False,
                            }
                            conn.execute(
                                """
                                UPDATE pending_admin_events
                                SET op_id = ?, payload_json = ?
                                WHERE op_id = ?
                                """,
                                (
                                    audit_only_op_id,
                                    json.dumps(handoff_payload, separators=(",", ":")),
                                    handoff_op_id,
                                ),
                            )
                    else:
                        conn.execute(
                            "DELETE FROM pending_admin_events WHERE op_id = ?",
                            (handoff_op_id,),
                        )
                if not record.is_revoked:
                    conn.execute(
                        "UPDATE keys SET revoked_at = ?, revoke_op_id = ? WHERE key_id = ?",
                        (revoked_at_iso, op_id, key_id),
                    )
                    payload = {
                        "op_id": op_id,
                        "key_id": key_id,
                        "agent_id": public["agent_id"],
                        "agent_name": public["agent_name"],
                        "scopes": public["scopes"],
                        "revoked_at": revoked_at_iso,
                        "peer_uid": peer_uid,
                    }
                    # Lifecycle metadata and projected scopes are deliberately
                    # kept in the pending-event payload.  No raw key material
                    # or credential-shaped scope enters this durable record.
                    if lifecycle_kind is not None:
                        payload["lifecycle_kind"] = lifecycle_kind
                    if replacement_key_id is not None:
                        payload["replacement_key_id"] = replacement_key_id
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
                    self._enforce_db_permissions()
                    if before_commit is not None:
                        before_commit()
                    conn.execute("COMMIT")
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
                # A legacy already-revoked row may still carry an active
                # handoff mapping.  The cleanup above is a real mutation, so
                # apply the same permission preparation and cancellation guard
                # before publishing its commit.
                self._enforce_db_permissions()
                if before_commit is not None:
                    before_commit()
                conn.execute("COMMIT")
                return record, True, op_id, (pending_row is not None)
            except KeyNotFoundError:
                raise
            except sqlite3.DatabaseError as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                self._fail_state("db_write_error")
                raise StateUnavailableError("db_write_error") from exc
            except (OSError, RuntimeError, TypeError, ValueError):
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise

    def record_pending_admin_event(
        self,
        *,
        op_id: str,
        event_type: str,
        payload: dict[str, Any],
        created_at_iso: str,
        preserve_health: bool = False,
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
                except sqlite3.DatabaseError:
                    pass
                # A post-commit handoff marker is best-effort bookkeeping.  A
                # one-shot SQLite fault must still leave the live connection
                # usable for the compensating revoke of the already-issued
                # key.  Other callers retain the fail-closed state transition.
                if not preserve_health:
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
                except sqlite3.DatabaseError:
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

    def get_pending_admin_event(self, op_id: str) -> dict[str, Any] | None:
        """Return one pending admin event without changing its durable state."""
        with self._lock:
            conn, _vkey = self._require_healthy()
            try:
                row = conn.execute(
                    "SELECT op_id, event_type, payload_json, created_at "
                    "FROM pending_admin_events WHERE op_id = ?",
                    (op_id,),
                ).fetchone()
            except sqlite3.DatabaseError as exc:
                self._fail_state("db_read_error")
                raise StateUnavailableError("db_read_error") from exc
            if row is None:
                return None
            return {
                "op_id": row["op_id"],
                "event_type": row["event_type"],
                "payload": json.loads(row["payload_json"]),
                "created_at": row["created_at"],
            }
