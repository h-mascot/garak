"""Vault adapters: isolated Bitwarden CLI adapter and test FakeVaultAdapter."""

from __future__ import annotations

import copy
import errno
import fcntl
import json
import os
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from garak import DEFAULT_VAULT_ACCOUNT, DEFAULT_VAULT_URL
from garak.clock import Clock, SystemClock
from garak.config import GarakConfig
from garak.errors import (
    AmbiguousMatchError,
    ItemNotFoundError,
    MasterUnavailableError,
    UnsupportedValueError,
    VaultError,
    VaultLockedError,
    VaultMalformedResponseError,
    VaultUnauthenticatedError,
    VaultUnavailableError,
    VaultWrongServerError,
)
from garak.master import (
    BoundedMasterProvider,
    MasterProvider,
    _ChildOutputLimit,
    _communicate_bounded,
)
from garak.security import ensure_private_dir

BW_MASTER_ENV_VAR = "GARAK_BW_MASTER"
BW_FIELD_TEXT = 0
BW_FIELD_HIDDEN = 1
BW_ITEM_LOGIN = 1
BW_ITEM_SECURE_NOTE = 2

# Per-step Bitwarden CLI caps (bounded by remaining overall request deadline).
BW_STATUS_TIMEOUT = 30.0
BW_UNLOCK_TIMEOUT = 30.0
BW_SYNC_TIMEOUT = 60.0
BW_LIST_TIMEOUT = 60.0
BW_GET_TIMEOUT = 90.0
BW_LOCK_TIMEOUT = 20.0
# CLI output is read incrementally so a noisy child cannot make the broker
# retain unbounded data while it is still running.  Vault list/get responses
# can legitimately be much larger than an individual returned value.
BW_MAX_STDOUT_BYTES = 64 * 1024 * 1024
BW_MAX_STDERR_BYTES = 64 * 1024
MAX_JSON_DECODE_ATTEMPTS = 64
HEALTH_LOCK_WAIT_SECONDS = 0.05
LOCK_WAIT_SECONDS = 0.01


@dataclass(frozen=True)
class FieldSelector:
    kind: Literal["password", "username", "custom"]
    name: str | None = None


def parse_env_notes(notes: str, field: str) -> str | None:
    """Return a single unambiguous KEY=value from a .env-shaped note (matching vault-lookup).

    Ignores blank lines and '#' comments, strips optional 'export ' prefix,
    and strips matching surrounding single or double quotes.
    """
    hits: list[str] = []
    for line in notes.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            s = s[len("export ") :]
        if "=" not in s:
            continue
        key, val = s.split("=", 1)
        if key.strip() == field:
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
                val = val[1:-1]
            hits.append(val)
    if len(hits) == 1:
        return hits[0]
    if len(hits) > 1:
        raise AmbiguousMatchError("ambiguous_note_field")
    return None


def parse_bw_json(
    raw: bytes, *, expected_start: str, decode_errors: str = "replace"
) -> Any:
    """Parse JSON from bw CLI stdout using raw_decode at line-start candidates only.

    Skips leading warning lines (including warnings containing braces/brackets),
    accepts trailing whitespace/noise after the decoded JSON value, and bounds
    decode attempts to prevent quadratic rescanning on non-JSON payloads.
    """
    text = raw.decode("utf-8", errors=decode_errors)
    decoder = json.JSONDecoder()
    offset = 0
    attempts = 0
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith(expected_start):
            attempts += 1
            if attempts > MAX_JSON_DECODE_ATTEMPTS:
                break
            lead = len(line) - len(stripped)
            try:
                value, _end = decoder.raw_decode(text, offset + lead)
                return value
            except json.JSONDecodeError:
                pass
        offset += len(line)

    raise ValueError("bw_json_not_found")


def extract_field_from_item(
    item: dict[str, Any],
    expected_name: str,
    selector: FieldSelector,
    *,
    max_value_bytes: int = 65536,
) -> str:
    """Extract exactly one unambiguous, non-empty, supported field from a Bitwarden item.

    Rechecks exact case-sensitive item name equality before extraction.
    For custom selectors, checks exact custom text/hidden fields first, then falls back
    to KEY=value extraction from item notes (e.g. Secure Notes shaped like .env files).
    """
    if not isinstance(item, dict) or item.get("name") != expected_name:
        raise ItemNotFoundError("item_name_mismatch")

    value: Any = None
    if selector.kind == "password":
        if item.get("type") != BW_ITEM_LOGIN:
            raise ItemNotFoundError("unsupported_item_type")
        login = item.get("login")
        if not isinstance(login, dict):
            raise ItemNotFoundError("field_not_found")
        value = login.get("password")
        if not isinstance(value, str) or len(value) == 0:
            raise ItemNotFoundError("field_not_found")
    elif selector.kind == "username":
        if item.get("type") != BW_ITEM_LOGIN:
            raise ItemNotFoundError("unsupported_item_type")
        login = item.get("login")
        if not isinstance(login, dict):
            raise ItemNotFoundError("field_not_found")
        value = login.get("username")
        if not isinstance(value, str) or len(value) == 0:
            raise ItemNotFoundError("field_not_found")
    elif selector.kind == "custom":
        fields = item.get("fields")
        matches = [
            f
            for f in (fields if isinstance(fields, list) else [])
            if isinstance(f, dict) and f.get("name") == selector.name
        ]
        if len(matches) > 1:
            raise AmbiguousMatchError("ambiguous_field")
        if len(matches) == 1:
            field = matches[0]
            ftype = field.get("type")
            if ftype not in (BW_FIELD_TEXT, BW_FIELD_HIDDEN):
                raise ItemNotFoundError("unsupported_field_type")
            value = field.get("value")
            if not isinstance(value, str) or len(value) == 0:
                raise ItemNotFoundError("empty_field")
        elif isinstance(item.get("notes"), str) and selector.name is not None:
            note_val = parse_env_notes(item["notes"], selector.name)
            if note_val is None:
                raise ItemNotFoundError("field_not_found")
            if len(note_val) == 0:
                raise ItemNotFoundError("empty_field")
            value = note_val
        else:
            raise ItemNotFoundError("field_not_found")
    else:
        raise ItemNotFoundError("unsupported_selector")

    if len(value.encode("utf-8")) > max_value_bytes:
        raise UnsupportedValueError("value_too_large")

    return value


class VaultAdapter(Protocol):
    def check_health(self) -> tuple[bool, str]: ...
    def fetch_field(
        self,
        name: str,
        selector: FieldSelector,
        *,
        arrival_monotonic: float,
        timeout_seconds: float,
        max_value_bytes: int,
    ) -> str: ...
    def create_item(self, item: dict[str, Any], *, timeout_seconds: float) -> None: ...
    def lock_on_shutdown(self) -> None: ...
    def metrics(self) -> dict[str, Any]: ...


def _normalize_url(url: str | None) -> str:
    if not url:
        return ""
    return url.strip().rstrip("/")


def _is_session_invalidated_output(stderr_bytes: bytes, stdout_bytes: bytes) -> bool:
    combined = (stderr_bytes + b"\n" + stdout_bytes).lower()
    markers = (
        b"vault is locked",
        b"mac failed",
        b"invalid session",
        b"session key",
        b"not logged in",
    )
    return any(m in combined for m in markers)


class _StaleIndex(Exception):
    """Internal: cached name->UUID index did not resolve cleanly; rebuild it."""


class BitwardenCLIAdapter:
    """Read-only Vaultwarden adapter backed by an isolated `bw` CLI profile.

    Security invariants:
    - Sets BITWARDENCLI_APPDATA_DIR to Garak's private profile on every invocation.
    - Serializes all CLI operations under an in-process lock and cross-process flock.
    - Passes master only via short-lived child env (`--passwordenv`), never in argv.
    - Never calls `bw logout`; calls `bw lock` on orderly shutdown.
    - Never runs vault mutations (create/edit/delete).
    - Never includes stdout/stderr payloads in exceptions or logs.
    """

    def __init__(
        self,
        config: GarakConfig,
        master_provider: MasterProvider,
        *,
        clock: Clock | None = None,
    ) -> None:
        self._config = config
        self._master_provider = BoundedMasterProvider(master_provider)
        self._clock = clock or SystemClock()
        self._op_lock = threading.Lock()
        self._session: str | None = None
        self._last_sync_started_at: float | None = None
        self._last_sync_completed_at: float | None = None
        self._sync_ok: bool = False
        self._last_health_state: str = "locked"
        self._recovery_backoff_until: float = 0.0
        self._unlock_count: int = 0
        self._unlock_recovery_count: int = 0
        # Name -> UUID index (metadata only, never values). See item_index_ttl_seconds.
        self._index: dict[str, list[str]] | None = None
        self._index_built_at: float | None = None
        self._bg_stop = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self.background_sync_count: int = 0
        self.background_sync_failures: int = 0

        # Singleflight + short result cache for check_health() so /health cannot
        # serialize or starve fetches.
        self._health_sf_lock = threading.Lock()
        self._health_in_flight: threading.Event | None = None
        self._health_cached_result: tuple[bool, str] | None = None
        self._health_cached_at: float | None = None

        ensure_private_dir(self._config.home_dir)
        ensure_private_dir(self._config.state_dir, root=self._config.home_dir)
        ensure_private_dir(self._config.bw_appdata_dir, root=self._config.home_dir)

    def _base_env(
        self,
        *,
        session: str | None = None,
        master: str | None = None,
    ) -> dict[str, str]:
        env = {
            "PATH": os.environ.get(
                "PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
            ),
            "HOME": str(self._config.home_dir),
            "BITWARDENCLI_APPDATA_DIR": str(self._config.bw_appdata_dir),
            "NODE_NO_WARNINGS": "1",
        }
        if self._config.vault_ca_cert is not None:
            env["NODE_EXTRA_CA_CERTS"] = str(self._config.vault_ca_cert)
        if session is not None:
            env["BW_SESSION"] = session
        if master is not None:
            env[BW_MASTER_ENV_VAR] = master
        return env

    def _run_bw(
        self,
        args: list[str],
        *,
        timeout: float,
        session: str | None = None,
        master: str | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes, bytes]:
        cmd = [self._config.bw_binary, *args]
        env = self._base_env(session=session, master=master)
        # Start the wall-clock budget before launching the child so a slow
        # executable startup cannot extend the request deadline.
        deadline = time.monotonic() + timeout
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            raise VaultUnavailableError("bw_exec_failed") from exc
        try:
            rc, stdout, stderr = _communicate_bounded(
                proc,
                deadline=deadline,
                max_stdout_bytes=BW_MAX_STDOUT_BYTES,
                max_stderr_bytes=BW_MAX_STDERR_BYTES,
                input_bytes=input_bytes,
            )
        except _ChildOutputLimit:
            raise VaultUnavailableError("bw_output_too_large") from None
        except subprocess.TimeoutExpired:
            raise VaultUnavailableError("bw_timeout") from None
        return int(rc), stdout, stderr

    def _acquire_op_lock_until(self, deadline: float) -> None:
        """Acquire the in-process lock without crossing the request deadline."""
        remaining = self._step_timeout(deadline, float("inf"))
        wall_deadline = time.monotonic() + remaining
        while True:
            if self._op_lock.acquire(blocking=False):
                if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                    self._op_lock.release()
                    raise VaultUnavailableError("read_timeout")
                return
            if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                raise VaultUnavailableError("read_timeout")
            time.sleep(min(LOCK_WAIT_SECONDS, max(0.0, wall_deadline - time.monotonic())))

    def _acquire_profile_flock(
        self, *, blocking: bool = True, deadline: float | None = None
    ) -> int:
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(self._config.bw_lock_path), flags, 0o600)
        try:
            if not blocking or deadline is None:
                mode = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, mode)
            else:
                remaining = self._step_timeout(deadline, float("inf"))
                wall_deadline = time.monotonic() + remaining
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                            raise VaultUnavailableError("read_timeout")
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN):
                            raise
                        if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                            raise VaultUnavailableError("read_timeout") from None
                        time.sleep(
                            min(LOCK_WAIT_SECONDS, max(0.0, wall_deadline - time.monotonic()))
                        )
        except Exception:
            os.close(fd)
            raise
        return fd

    def _release_profile_flock(self, fd: int) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _step_timeout(self, deadline: float, step_cap: float) -> float:
        rem = deadline - self._clock.monotonic()
        if rem <= 0:
            raise VaultUnavailableError("read_timeout")
        return min(rem, step_cap)

    def _check_status_locked(self, deadline: float) -> dict[str, Any]:
        rc, stdout, _stderr = self._run_bw(
            ["status", "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_STATUS_TIMEOUT),
        )
        if rc != 0:
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("bw_status_failed")
        try:
            data = parse_bw_json(stdout, expected_start="{", decode_errors="strict")
        except Exception:
            self._last_health_state = "vault_unavailable"
            raise VaultMalformedResponseError() from None
        if not isinstance(data, dict):
            self._last_health_state = "vault_unavailable"
            raise VaultMalformedResponseError()

        status = data.get("status")
        if not isinstance(status, str):
            self._last_health_state = "vault_unavailable"
            raise VaultMalformedResponseError()
        # The CLI reports a logged-out profile with a null serverUrl and no account. Name that
        # state before the URL checks, which would otherwise file the commonest
        # operator-recoverable state as a malformed response.
        if status == "unauthenticated":
            self._last_health_state = "unauthenticated"
            raise VaultUnauthenticatedError("unauthenticated")

        expected_url = _normalize_url(self._config.vault_url)
        server_url = data.get("serverUrl")
        user_email = data.get("userEmail")
        if not isinstance(server_url, str) or (
            user_email is not None and not isinstance(user_email, str)
        ):
            self._last_health_state = "vault_unavailable"
            raise VaultMalformedResponseError()
        actual_url = _normalize_url(server_url)
        if actual_url != expected_url:
            self._last_health_state = "wrong_server"
            raise VaultWrongServerError("wrong_server_url")

        if user_email and user_email.lower() != self._config.vault_account.lower():
            self._last_health_state = "wrong_server"
            raise VaultWrongServerError("wrong_account")

        return data

    def _unlock_locked(self, deadline: float) -> str:
        master = self._master_provider.get_master(
            timeout=self._step_timeout(deadline, BW_UNLOCK_TIMEOUT)
        )
        rc, stdout, _stderr = self._run_bw(
            [
                "unlock",
                "--passwordenv",
                BW_MASTER_ENV_VAR,
                "--raw",
                "--nointeraction",
            ],
            timeout=self._step_timeout(deadline, BW_UNLOCK_TIMEOUT),
            master=master,
        )
        # Drop local reference to master promptly.
        del master
        if rc != 0:
            self._last_health_state = "locked"
            raise VaultLockedError("unlock_failed")
        try:
            unlock_text = stdout.decode("utf-8", errors="strict")
        except (UnicodeDecodeError, AttributeError):
            self._last_health_state = "vault_unavailable"
            raise VaultMalformedResponseError() from None
        lines = [ln.strip() for ln in unlock_text.splitlines() if ln.strip()]
        session = lines[-1] if lines else ""
        if not session:
            self._last_health_state = "locked"
            raise VaultLockedError("empty_session")
        if any(not char.isprintable() for char in session):
            self._last_health_state = "vault_unavailable"
            raise VaultMalformedResponseError() from None
        self._session = session
        self._unlock_count += 1
        return session

    def _ensure_session_locked(self, deadline: float) -> str:
        now = self._clock.monotonic()
        if now < self._recovery_backoff_until:
            raise VaultLockedError("recovery_backoff")

        if self._session is not None:
            return self._session

        status_data = self._check_status_locked(deadline)
        status = status_data.get("status")
        if status == "locked":
            return self._unlock_locked(deadline)
        if status == "unlocked":
            # Status says unlocked only if BW_SESSION were present, which we don't pass to status.
            return self._unlock_locked(deadline)
        self._last_health_state = "vault_unavailable"
        raise VaultUnavailableError("unknown_bw_status")

    def _sync_locked(self, deadline: float) -> None:
        sync_started = self._clock.monotonic()
        rc, stdout, stderr = self._run_bw(
            ["sync", "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_SYNC_TIMEOUT),
            session=self._session,
        )
        if rc != 0:
            self._sync_ok = False
            if _is_session_invalidated_output(stderr, stdout):
                raise VaultLockedError("session_invalidated")
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("sync_failed")
        self._last_sync_started_at = sync_started
        self._last_sync_completed_at = self._clock.monotonic()
        self._sync_ok = True
        self._last_health_state = "ready"

    def _recover_once_locked(self, deadline: float) -> None:
        self._session = None
        self._index = None
        self._sync_ok = False
        try:
            self._check_status_locked(deadline)
            self._unlock_locked(deadline)
            self._unlock_recovery_count += 1
        except VaultError:
            self._recovery_backoff_until = (
                self._clock.monotonic() + self._config.recovery_backoff_seconds
            )
            raise

    def _index_usable(self) -> bool:
        ttl = self._config.item_index_ttl_seconds
        return (
            ttl > 0
            and self._index is not None
            and self._index_built_at is not None
            and (self._clock.monotonic() - self._index_built_at) < ttl
        )

    def _lookup_field_locked(
        self,
        name: str,
        selector: FieldSelector,
        *,
        deadline: float,
        max_value_bytes: int,
        use_index: bool = False,
    ) -> str:
        if use_index and self._index_usable():
            assert self._index is not None
            ids = self._index.get(name, [])
            if len(ids) != 1:
                raise _StaleIndex()
            rc, item_stdout, item_stderr = self._run_bw(
                ["get", "item", ids[0], "--nointeraction"],
                timeout=self._step_timeout(deadline, BW_GET_TIMEOUT),
                session=self._session,
            )
            if rc != 0:
                if _is_session_invalidated_output(item_stderr, item_stdout):
                    raise VaultLockedError("session_invalidated")
                raise _StaleIndex()
            try:
                item = parse_bw_json(item_stdout, expected_start="{")
            except Exception as exc:
                raise VaultUnavailableError("get_item_invalid_json") from exc
            del item_stdout
            if (
                not isinstance(item, dict)
                or item.get("name") != name
                or item.get("deletedDate")
            ):
                del item
                raise _StaleIndex()
            return extract_field_from_item(
                item,
                expected_name=name,
                selector=selector,
                max_value_bytes=max_value_bytes,
            )

        rc, stdout, stderr = self._run_bw(
            ["list", "items", "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_LIST_TIMEOUT),
            session=self._session,
        )
        if rc != 0:
            if _is_session_invalidated_output(stderr, stdout):
                raise VaultLockedError("session_invalidated")
            raise VaultUnavailableError("list_items_failed")

        try:
            raw_items = parse_bw_json(stdout, expected_start="[")
        except Exception as exc:
            raise VaultUnavailableError("list_items_invalid_json") from exc
        if not isinstance(raw_items, list):
            raise VaultUnavailableError("list_items_invalid_shape")

        # Retain only (id, name) metadata and immediately drop full records.
        index: list[tuple[str, str]] = []
        for entry in raw_items:
            if isinstance(entry, dict):
                item_id = entry.get("id")
                item_name = entry.get("name")
                if isinstance(item_id, str) and isinstance(item_name, str):
                    index.append((item_id, item_name))
        del raw_items
        del stdout

        if self._config.item_index_ttl_seconds > 0:
            by_name: dict[str, list[str]] = {}
            for item_id, item_name in index:
                by_name.setdefault(item_name, []).append(item_id)
            self._index = by_name
            self._index_built_at = self._clock.monotonic()

        matches = [item_id for item_id, item_name in index if item_name == name]
        del index
        if len(matches) == 0:
            raise ItemNotFoundError("item_not_found")
        if len(matches) > 1:
            raise AmbiguousMatchError("ambiguous_item")

        target_id = matches[0]
        rc, item_stdout, item_stderr = self._run_bw(
            ["get", "item", target_id, "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_GET_TIMEOUT),
            session=self._session,
        )
        if rc != 0:
            if _is_session_invalidated_output(item_stderr, item_stdout):
                raise VaultLockedError("session_invalidated")
            raise VaultUnavailableError("get_item_failed")

        try:
            item = parse_bw_json(item_stdout, expected_start="{")
        except Exception as exc:
            raise VaultUnavailableError("get_item_invalid_json") from exc
        del item_stdout

        return extract_field_from_item(
            item,
            expected_name=name,
            selector=selector,
            max_value_bytes=max_value_bytes,
        )

    def _invalidate_health_cache(self) -> None:
        with self._health_sf_lock:
            self._health_cached_result = None
            self._health_cached_at = None

    def _run_health_probe_locked(self) -> tuple[bool, str]:
        now = self._clock.monotonic()
        if now < self._recovery_backoff_until:
            return False, self._last_health_state
        if (
            self._session is not None
            and self._sync_ok
            and self._last_sync_completed_at is not None
            and (now - self._last_sync_completed_at)
            < self._config.sync_health_max_age_seconds
        ):
            return True, "ready"

        # Short health budget (<= 10s), never the full 105s fetch budget.
        deadline = now + self._config.health_check_timeout_seconds
        try:
            self._ensure_session_locked(deadline)
            try:
                self._sync_locked(deadline)
            except VaultLockedError:
                self._recover_once_locked(deadline)
                self._sync_locked(deadline)
            return True, "ready"
        except VaultError as exc:
            grace = self._config.health_slow_sync_grace_seconds
            last = self._last_sync_completed_at
            if (
                grace > 0
                and getattr(exc, "reason", "") in ("bw_timeout", "read_timeout")
                and self._session is not None
                and self._sync_ok
                and last is not None
                and (self._clock.monotonic() - last) < grace
            ):
                return True, "ready_stale_sync"
            self._last_health_state = exc.health_state
            return False, exc.health_state

    def last_sync_age_seconds(self) -> float | None:
        last = self._last_sync_completed_at
        if last is None:
            return None
        return max(0.0, self._clock.monotonic() - last)

    def check_health(self) -> tuple[bool, str]:
        """Bounded, singleflight health check that never starves in-flight fetches."""
        inflight_ev: threading.Event | None = None
        my_ev: threading.Event | None = None

        with self._health_sf_lock:
            now = self._clock.monotonic()
            if (
                self._health_cached_result is not None
                and self._health_cached_at is not None
                and (now - self._health_cached_at) < self._config.health_cache_ttl_seconds
            ):
                cached_ok, cached_state = self._health_cached_result
                if not cached_ok:
                    return cached_ok, cached_state
                if (
                    self._last_sync_completed_at is not None
                    and (now - self._last_sync_completed_at)
                    < self._config.sync_health_max_age_seconds
                ):
                    return cached_ok, cached_state

            if self._health_in_flight is not None:
                inflight_ev = self._health_in_flight
            else:
                my_ev = threading.Event()
                self._health_in_flight = my_ev

        if inflight_ev is not None:
            inflight_ev.wait(timeout=self._config.health_check_timeout_seconds + 0.5)
            with self._health_sf_lock:
                if self._health_cached_result is not None:
                    return self._health_cached_result
            return False, self._last_health_state

        assert my_ev is not None
        result: tuple[bool, str] = (False, self._last_health_state)
        try:
            acquired = self._op_lock.acquire(timeout=HEALTH_LOCK_WAIT_SECONDS)
            if not acquired:
                now = self._clock.monotonic()
                if (
                    self._session is not None
                    and self._sync_ok
                    and self._last_sync_completed_at is not None
                    and (now - self._last_sync_completed_at)
                    < self._config.sync_health_max_age_seconds
                ):
                    result = (True, "ready")
                elif self._last_health_state in (
                    "unauthenticated",
                    "wrong_server",
                    "master_unavailable",
                ):
                    result = (False, self._last_health_state)
                else:
                    result = (False, "busy")
            else:
                try:
                    try:
                        flock_fd = self._acquire_profile_flock(blocking=False)
                    except BlockingIOError:
                        result = (False, "busy")
                    else:
                        try:
                            result = self._run_health_probe_locked()
                        finally:
                            self._release_profile_flock(flock_fd)
                finally:
                    self._op_lock.release()
            return result
        finally:
            with self._health_sf_lock:
                self._health_cached_result = result
                self._health_cached_at = self._clock.monotonic()
                self._health_in_flight = None
                my_ev.set()

    def fetch_field(
        self,
        name: str,
        selector: FieldSelector,
        *,
        arrival_monotonic: float,
        timeout_seconds: float,
        max_value_bytes: int,
    ) -> str:
        # ``arrival_monotonic`` is the request's absolute start point.  Using
        # call-time + timeout here would let queue/lock contention extend the
        # caller's deadline.
        deadline = arrival_monotonic + timeout_seconds

        self._acquire_op_lock_until(deadline)
        flock_fd: int | None = None
        try:
            flock_fd = self._acquire_profile_flock(deadline=deadline)
            try:
                self._ensure_session_locked(deadline)
                needs_sync = not (
                    self._sync_ok
                    and self._last_sync_started_at is not None
                    and self._last_sync_started_at >= arrival_monotonic
                )
                max_age = self._config.fetch_sync_max_age_seconds
                if (
                    needs_sync
                    and max_age > 0
                    and self._sync_ok
                    and self._last_sync_completed_at is not None
                    and (self._clock.monotonic() - self._last_sync_completed_at) < max_age
                ):
                    needs_sync = False  # reuse a recent successful sync (opt-in)
                    skipped_sync = True
                else:
                    skipped_sync = False
                try:
                    if needs_sync:
                        self._sync_locked(deadline)
                    try:
                        return self._lookup_field_locked(
                            name,
                            selector,
                            deadline=deadline,
                            max_value_bytes=max_value_bytes,
                            use_index=True,
                        )
                    except _StaleIndex:
                        retry = True
                    except ItemNotFoundError:
                        # Only retry when this answer came from reused state.
                        retry = skipped_sync
                        if not retry:
                            raise
                    if retry:
                        self._index = None
                        if skipped_sync:
                            self._sync_locked(deadline)
                        return self._lookup_field_locked(
                            name,
                            selector,
                            deadline=deadline,
                            max_value_bytes=max_value_bytes,
                        )
                    raise AssertionError("unreachable")
                except VaultLockedError:
                    # Single serialized recovery under the same lock, then sync + lookup.
                    self._recover_once_locked(deadline)
                    self._sync_locked(deadline)
                    return self._lookup_field_locked(
                        name,
                        selector,
                        deadline=deadline,
                        max_value_bytes=max_value_bytes,
                    )
            finally:
                self._invalidate_health_cache()
                assert flock_fd is not None
                self._release_profile_flock(flock_fd)
        finally:
            self._op_lock.release()

    def create_item(self, item: dict[str, Any], *, timeout_seconds: float) -> None:
        deadline = self._clock.monotonic() + timeout_seconds
        with self._op_lock:
            fd = self._acquire_profile_flock(blocking=True)
            try:
                self._ensure_session_locked(deadline)
                self._sync_locked(deadline)
                def run(args: list[str], data: bytes | None = None) -> bytes:
                    rc, out, _ = self._run_bw(args, timeout=self._step_timeout(deadline, BW_LIST_TIMEOUT), session=self._session, input_bytes=data)
                    if rc != 0:
                        raise VaultUnavailableError("create_operation_failed")
                    return out
                entries = parse_bw_json(run(["list", "items", "--nointeraction"]), expected_start="[")
                if not isinstance(entries, list):
                    raise VaultUnavailableError("invalid_items")
                if any(isinstance(e, dict) and isinstance(e.get("name"), str) and e["name"].strip().casefold() == item["name"].strip().casefold() and not e.get("deletedDate") for e in entries):
                    raise FileExistsError("duplicate_item")
                folders = parse_bw_json(run(["list", "folders", "--nointeraction"]), expected_start="[")
                if not isinstance(folders, list):
                    raise VaultUnavailableError("invalid_folders")
                matches = [f for f in folders if isinstance(f, dict) and f.get("name") == "agent-created"]
                if len(matches) > 1:
                    raise VaultUnavailableError("ambiguous_folder")
                def encode(value: dict[str, Any]) -> bytes:
                    return run(["encode"], json.dumps(value, separators=(",", ":")).encode()).strip()
                if matches:
                    folder = matches[0]
                else:
                    folder = parse_bw_json(run(["create", "folder", "--nointeraction"], encode({"name": "agent-created"})), expected_start="{")
                if not isinstance(folder, dict) or not isinstance(folder.get("id"), str) or not folder["id"]:
                    raise VaultUnavailableError("invalid_folder")
                payload = dict(item, folderId=folder["id"])
                run(["create", "item", "--nointeraction"], encode(payload))
                self._index = None
                self._sync_locked(deadline)
            finally:
                self._invalidate_health_cache()
                self._release_profile_flock(fd)

    def start_background_sync(self) -> None:
        """Opt-in warmer: keep the last successful sync younger than fetch_sync_max_age_seconds.

        Never unlocks by itself (no master use): it only syncs an already-unlocked session.
        A failed sync clears _sync_ok, so the next fetch syncs itself and fails closed.
        """
        interval = self._config.background_sync_interval_seconds
        if interval <= 0 or self._bg_thread is not None:
            return

        def loop() -> None:
            while not self._bg_stop.wait(interval):
                if not self._op_lock.acquire(timeout=1.0):
                    continue  # a fetch is running; it syncs if it needs to
                try:
                    if self._session is None:
                        continue
                    last = self._last_sync_completed_at
                    if last is not None and (self._clock.monotonic() - last) < interval * 0.5:
                        continue
                    try:
                        flock_fd = self._acquire_profile_flock(blocking=False)
                    except BlockingIOError:
                        continue
                    try:
                        self._sync_locked(self._clock.monotonic() + BW_SYNC_TIMEOUT)
                        self.background_sync_count += 1
                    except Exception:
                        self._sync_ok = False
                        self.background_sync_failures += 1
                    finally:
                        self._invalidate_health_cache()
                        self._release_profile_flock(flock_fd)
                finally:
                    self._op_lock.release()

        self._bg_thread = threading.Thread(target=loop, name="garak-bg-sync", daemon=True)
        self._bg_thread.start()

    def lock_on_shutdown(self) -> None:
        """Orderly stop: lock the private profile and discard BW_SESSION (never logout)."""
        self._bg_stop.set()
        with self._op_lock:
            flock_fd = self._acquire_profile_flock()
            try:
                try:
                    self._run_bw(
                        ["lock", "--nointeraction"],
                        timeout=min(BW_LOCK_TIMEOUT, self._config.read_timeout_seconds),
                        session=self._session,
                    )
                except VaultError:
                    pass
                finally:
                    self._session = None
                    self._sync_ok = False
                    self._last_health_state = "locked"
            finally:
                self._release_profile_flock(flock_fd)

    def metrics(self) -> dict[str, Any]:
        last_sync_age: float | None = None
        if self._last_sync_completed_at is not None:
            last_sync_age = max(
                0.0, self._clock.monotonic() - self._last_sync_completed_at
            )
        return {
            "last_sync_age_seconds": last_sync_age,
            "unlock_count": self._unlock_count,
            "unlock_recovery_count": self._unlock_recovery_count,
            "sync_ok": self._sync_ok,
        }


class FakeVaultAdapter:
    """In-memory fake Vaultwarden adapter for unit and integration tests.

    Mirrors BitwardenCLIAdapter's exact state machine, serialization, single-recovery
    with backoff, sync sharing, and cache-vs-upstream behavior without touching real bw.
    """

    def __init__(
        self,
        *,
        master_provider: MasterProvider,
        expected_master: str,
        vault_url: str = DEFAULT_VAULT_URL,
        actual_server_url: str = DEFAULT_VAULT_URL,
        vault_account: str = DEFAULT_VAULT_ACCOUNT,
        actual_account: str = DEFAULT_VAULT_ACCOUNT,
        authenticated: bool = True,
        clock: Clock | None = None,
        sync_health_max_age_seconds: float = 60.0,
        recovery_backoff_seconds: float = 30.0,
        health_check_timeout_seconds: float = 10.0,
        health_cache_ttl_seconds: float = 5.0,
    ) -> None:
        self._master_provider = BoundedMasterProvider(master_provider)
        self.expected_master = expected_master
        self.vault_url = vault_url
        self.actual_server_url = actual_server_url
        self.vault_account = vault_account
        self.actual_account = actual_account
        self.authenticated = authenticated
        self._clock = clock or SystemClock()
        self._sync_health_max_age = sync_health_max_age_seconds
        self._recovery_backoff_seconds = recovery_backoff_seconds
        self._health_check_timeout = health_check_timeout_seconds
        self._health_cache_ttl = health_cache_ttl_seconds

        self._op_lock = threading.Lock()
        self._health_sf_lock = threading.Lock()
        self._health_in_flight: threading.Event | None = None
        self._health_cached_result: tuple[bool, str] | None = None
        self._health_cached_at: float | None = None
        self.health_probe_count: int = 0
        self._upstream_items: list[dict[str, Any]] = []
        self._cached_items: list[dict[str, Any]] = []
        self._session: str | None = None
        self._session_invalidated: bool = False
        self.upstream_down: bool = False
        self.sync_delay_seconds: float = 0.0
        self.lookup_delay_seconds: float = 0.0
        self.unlock_delay_seconds: float = 0.0

        self._last_sync_started_at: float | None = None
        self._last_sync_completed_at: float | None = None
        self._sync_ok: bool = False
        self._last_health_state: str = "locked"
        self._recovery_backoff_until: float = 0.0
        self.unlock_count: int = 0
        self.unlock_recovery_count: int = 0
        self.sync_count: int = 0
        self.lock_count: int = 0
        self.logout_count: int = 0

    def set_items(self, items: list[dict[str, Any]]) -> None:
        self._upstream_items = copy.deepcopy(items)

    def add_login_item(
        self,
        item_id: str,
        name: str,
        password: str | None,
        *,
        fields: list[dict[str, Any]] | None = None,
        notes: str | None = None,
        item_type: int = BW_ITEM_LOGIN,
    ) -> None:
        item: dict[str, Any] = {
            "id": item_id,
            "type": item_type,
            "name": name,
        }
        if item_type == BW_ITEM_LOGIN:
            item["login"] = {"password": password}
        if fields is not None:
            item["fields"] = copy.deepcopy(fields)
        if notes is not None:
            item["notes"] = notes
        self._upstream_items.append(item)

    def add_secure_note(
        self,
        item_id: str,
        name: str,
        notes: str,
        *,
        fields: list[dict[str, Any]] | None = None,
    ) -> None:
        self.add_login_item(
            item_id,
            name,
            None,
            fields=fields,
            notes=notes,
            item_type=BW_ITEM_SECURE_NOTE,
        )

    def invalidate_session(self) -> None:
        self._session_invalidated = True

    def _check_profile_locked(self) -> None:
        if _normalize_url(self.actual_server_url) != _normalize_url(self.vault_url):
            self._last_health_state = "wrong_server"
            raise VaultWrongServerError("wrong_server_url")
        if not self.authenticated:
            self._last_health_state = "unauthenticated"
            raise VaultUnauthenticatedError("unauthenticated")
        if self.actual_account.lower() != self.vault_account.lower():
            self._last_health_state = "wrong_server"
            raise VaultWrongServerError("wrong_account")

    def _unlock_locked(self, deadline: float | None = None) -> None:
        timeout: float | None = None
        if deadline is not None:
            timeout = deadline - self._clock.monotonic()
            if timeout <= 0:
                raise VaultUnavailableError("read_timeout")
        master = self._master_provider.get_master(timeout=timeout)
        if self.unlock_delay_seconds > 0:
            if timeout is not None and self.unlock_delay_seconds > timeout:
                time.sleep(timeout)
                raise VaultUnavailableError("unlock_timeout")
            time.sleep(self.unlock_delay_seconds)
        if master != self.expected_master:
            self._last_health_state = "locked"
            raise VaultLockedError("wrong_master")
        self._session = f"fake-session-{self.unlock_count + 1}"
        self._session_invalidated = False
        self.unlock_count += 1

    def _ensure_session_locked(self, deadline: float | None = None) -> None:
        now = self._clock.monotonic()
        if now < self._recovery_backoff_until:
            raise VaultLockedError("recovery_backoff")
        if self._session is not None:
            return
        self._check_profile_locked()
        self._unlock_locked(deadline)

    def _sync_locked(self, timeout: float) -> None:
        sync_started = self._clock.monotonic()
        if self.sync_delay_seconds > 0:
            if self.sync_delay_seconds > timeout:
                time.sleep(timeout)
                self._sync_ok = False
                raise VaultUnavailableError("sync_timeout")
            time.sleep(self.sync_delay_seconds)
        if self._session is None or self._session_invalidated:
            self._sync_ok = False
            raise VaultLockedError("session_invalidated")
        if self.upstream_down:
            self._sync_ok = False
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("upstream_down")
        self._cached_items = copy.deepcopy(self._upstream_items)
        self.sync_count += 1
        self._last_sync_started_at = sync_started
        self._last_sync_completed_at = self._clock.monotonic()
        self._sync_ok = True
        self._last_health_state = "ready"

    def _recover_once_locked(self, deadline: float | None = None) -> None:
        self._session = None
        self._sync_ok = False
        try:
            self._check_profile_locked()
            self._unlock_locked(deadline)
            self.unlock_recovery_count += 1
        except VaultError:
            self._recovery_backoff_until = (
                self._clock.monotonic() + self._recovery_backoff_seconds
            )
            raise

    def _lookup_locked(
        self,
        name: str,
        selector: FieldSelector,
        *,
        timeout: float,
        max_value_bytes: int,
    ) -> str:
        if self.lookup_delay_seconds > 0:
            if self.lookup_delay_seconds > timeout:
                time.sleep(timeout)
                raise VaultUnavailableError("lookup_timeout")
            time.sleep(self.lookup_delay_seconds)
        if self._session is None or self._session_invalidated:
            raise VaultLockedError("session_invalidated")

        index = [(it["id"], it["name"]) for it in self._cached_items]
        matches = [item_id for item_id, item_name in index if item_name == name]
        if len(matches) == 0:
            raise ItemNotFoundError("item_not_found")
        if len(matches) > 1:
            raise AmbiguousMatchError("ambiguous_item")

        target_id = matches[0]
        target_item = next(
            (it for it in self._cached_items if it["id"] == target_id), None
        )
        if target_item is None:
            raise ItemNotFoundError("item_deleted")
        return extract_field_from_item(
            target_item,
            expected_name=name,
            selector=selector,
            max_value_bytes=max_value_bytes,
        )

    def check_health(self) -> tuple[bool, str]:
        inflight_ev: threading.Event | None = None
        my_ev: threading.Event | None = None

        with self._health_sf_lock:
            now = self._clock.monotonic()
            if (
                self._health_cached_result is not None
                and self._health_cached_at is not None
                and (now - self._health_cached_at) < self._health_cache_ttl
            ):
                cached_ok, cached_state = self._health_cached_result
                if not cached_ok:
                    return cached_ok, cached_state
                if (
                    self._last_sync_completed_at is not None
                    and (now - self._last_sync_completed_at) < self._sync_health_max_age
                ):
                    return cached_ok, cached_state
            if self._health_in_flight is not None:
                inflight_ev = self._health_in_flight
            else:
                my_ev = threading.Event()
                self._health_in_flight = my_ev

        if inflight_ev is not None:
            inflight_ev.wait(timeout=self._health_check_timeout + 0.5)
            with self._health_sf_lock:
                if self._health_cached_result is not None:
                    return self._health_cached_result
            return False, self._last_health_state

        assert my_ev is not None
        result: tuple[bool, str] = (False, self._last_health_state)
        try:
            acquired = self._op_lock.acquire(timeout=HEALTH_LOCK_WAIT_SECONDS)
            if not acquired:
                now = self._clock.monotonic()
                if (
                    self._session is not None
                    and not self._session_invalidated
                    and self._sync_ok
                    and self._last_sync_completed_at is not None
                    and (now - self._last_sync_completed_at) < self._sync_health_max_age
                ):
                    result = (True, "ready")
                elif self._last_health_state in (
                    "unauthenticated",
                    "wrong_server",
                    "master_unavailable",
                ):
                    result = (False, self._last_health_state)
                else:
                    result = (False, "busy")
            else:
                try:
                    now = self._clock.monotonic()
                    if now < self._recovery_backoff_until:
                        result = (False, self._last_health_state)
                    elif (
                        self._session is not None
                        and not self._session_invalidated
                        and self._sync_ok
                        and self._last_sync_completed_at is not None
                        and (now - self._last_sync_completed_at)
                        < self._sync_health_max_age
                    ):
                        result = (True, "ready")
                    else:
                        self.health_probe_count += 1
                        try:
                            health_deadline = now + self._health_check_timeout
                            self._ensure_session_locked(health_deadline)
                            try:
                                self._sync_locked(
                                    timeout=health_deadline - self._clock.monotonic()
                                )
                            except VaultLockedError:
                                self._recover_once_locked(health_deadline)
                                self._sync_locked(
                                    timeout=health_deadline - self._clock.monotonic()
                                )
                            result = (True, "ready")
                        except VaultError as exc:
                            self._last_health_state = exc.health_state
                            result = (False, exc.health_state)
                finally:
                    self._op_lock.release()
            return result
        finally:
            with self._health_sf_lock:
                self._health_cached_result = result
                self._health_cached_at = self._clock.monotonic()
                self._health_in_flight = None
                my_ev.set()

    def fetch_field(
        self,
        name: str,
        selector: FieldSelector,
        *,
        arrival_monotonic: float,
        timeout_seconds: float,
        max_value_bytes: int,
    ) -> str:
        # Preserve the caller's absolute request deadline across queue and
        # lock waits; do not restart the budget when the worker begins.
        deadline = arrival_monotonic + timeout_seconds

        def remaining() -> float:
            rem = deadline - self._clock.monotonic()
            if rem <= 0:
                raise VaultUnavailableError("read_timeout")
            return rem

        initial_remaining = deadline - self._clock.monotonic()
        if initial_remaining <= 0:
            raise VaultUnavailableError("read_timeout")
        wall_deadline = time.monotonic() + initial_remaining
        while not self._op_lock.acquire(blocking=False):
            if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                raise VaultUnavailableError("read_timeout")
            time.sleep(min(LOCK_WAIT_SECONDS, max(0.0, wall_deadline - time.monotonic())))
        try:
            try:
                self._ensure_session_locked(deadline)
                needs_sync = not (
                    self._sync_ok
                    and self._last_sync_started_at is not None
                    and self._last_sync_started_at >= arrival_monotonic
                )
                try:
                    if needs_sync:
                        self._sync_locked(remaining())
                    return self._lookup_locked(
                        name,
                        selector,
                        timeout=remaining(),
                        max_value_bytes=max_value_bytes,
                    )
                except VaultLockedError:
                    self._recover_once_locked(deadline)
                    self._sync_locked(remaining())
                    return self._lookup_locked(
                        name,
                        selector,
                        timeout=remaining(),
                        max_value_bytes=max_value_bytes,
                    )
            finally:
                with self._health_sf_lock:
                    self._health_cached_result = None
                    self._health_cached_at = None
        finally:
            self._op_lock.release()

    def lock_on_shutdown(self) -> None:
        with self._op_lock:
            self._session = None
            self._sync_ok = False
            self._last_health_state = "locked"
            self.lock_count += 1

    def metrics(self) -> dict[str, Any]:
        last_sync_age: float | None = None
        if self._last_sync_completed_at is not None:
            last_sync_age = max(
                0.0, self._clock.monotonic() - self._last_sync_completed_at
            )
        return {
            "last_sync_age_seconds": last_sync_age,
            "unlock_count": self.unlock_count,
            "unlock_recovery_count": self.unlock_recovery_count,
            "sync_ok": self._sync_ok,
        }
