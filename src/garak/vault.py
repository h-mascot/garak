"""Vault adapters: isolated Bitwarden CLI adapter and test FakeVaultAdapter."""

from __future__ import annotations

import base64
import copy
import errno
import fcntl
import json
import os
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Literal, Protocol

from garak import DEFAULT_VAULT_ACCOUNT, DEFAULT_VAULT_URL
from garak.bw_profile import ProfileGuard
from garak.clock import Clock, SystemClock
from garak.config import GarakConfig
from garak.errors import (
    AmbiguousMatchError,
    ItemNotFoundError,
    MasterUnavailableError,
    TargetNameExistsError,
    UnsupportedValueError,
    VaultError,
    VaultLockedError,
    VaultLowDiskError,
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
BW_ITEM_CARD = 3
BW_ITEM_IDENTITY = 4
# Value-free label for a Bitwarden item type. Types Garak does not model
# (for example SSH keys) are reported as "other" rather than mislabelled.
_ITEM_TYPE_LABELS = {
    BW_ITEM_LOGIN: "login",
    BW_ITEM_SECURE_NOTE: "secure_note",
    BW_ITEM_CARD: "card",
    BW_ITEM_IDENTITY: "identity",
}
_ITEM_TYPE_OTHER = "other"
# Custom text fields (any casing) whose comma-separated values act as tags.
_TAG_FIELD_NAMES = frozenset({"tag", "tags"})
MAX_TAG_LENGTH = 256
CANDIDATES_CAP = 25

# Per-step Bitwarden CLI caps (bounded by remaining overall request deadline).
BW_STATUS_TIMEOUT = 30.0
BW_UNLOCK_TIMEOUT = 30.0
BW_SYNC_TIMEOUT = 60.0
BW_LIST_TIMEOUT = 60.0
BW_GET_TIMEOUT = 90.0
BW_EDIT_TIMEOUT = 90.0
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


@dataclass(frozen=True)
class ItemSummary:
    """Value-free metadata for one live (non-deleted) vault item.

    Only identifiers, the item name, type, login username, folder/collection
    ids, and tag labels are retained.  Custom field *names* are kept for
    non-hidden text fields only; hidden field names, every field value, note
    text, and URIs are dropped as soon as the summary is built.
    """

    item_id: str
    name: str
    item_type: int
    username: str | None
    folder_id: str | None
    collection_ids: tuple[str, ...]
    tags: tuple[str, ...]
    has_password: bool
    text_fields: tuple[str, ...]
    has_hidden_fields: bool
    has_env_notes: bool


@dataclass(frozen=True)
class VaultCatalog:
    """One bounded snapshot of item metadata plus folder/collection names."""

    items: tuple[ItemSummary, ...]
    folder_names: dict[str, str]
    collection_names: dict[str, str]


def item_type_label(item_type: int) -> str:
    return _ITEM_TYPE_LABELS.get(item_type, _ITEM_TYPE_OTHER)


def _non_empty_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _item_tags(entry: dict[str, Any]) -> tuple[str, ...]:
    """Tag labels from non-hidden custom text fields named ``tag``/``tags``.

    Hidden fields are never indexed.  Values are split on commas and trimmed;
    only the tag labels are retained.
    """
    tags: list[str] = []
    fields = entry.get("fields")
    for field in fields if isinstance(fields, list) else []:
        if not isinstance(field, dict) or field.get("type") != BW_FIELD_TEXT:
            continue
        fname = field.get("name")
        if not isinstance(fname, str) or fname.strip().casefold() not in _TAG_FIELD_NAMES:
            continue
        value = field.get("value")
        if not isinstance(value, str):
            continue
        for part in value.split(","):
            part = part.strip()
            if part and len(part) <= MAX_TAG_LENGTH and part not in tags:
                tags.append(part)
    return tuple(tags)


def _notes_have_env_pairs(notes: str) -> bool:
    """Whether a note carries at least one KEY=value line; values are never retained."""
    for line in notes.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :]
        key, sep, _value = stripped.partition("=")
        if sep and key.strip():
            return True
    return False


def summarize_item(entry: Any) -> ItemSummary | None:
    """Project one ``bw list items`` entry onto value-free metadata."""
    if not isinstance(entry, dict):
        return None
    item_id = entry.get("id")
    name = entry.get("name")
    if not isinstance(item_id, str) or not item_id or not isinstance(name, str):
        return None
    raw_type = entry.get("type")
    if isinstance(raw_type, bool) or not isinstance(raw_type, int):
        raw_type = 0
    item_type = raw_type
    username: str | None = None
    has_password = False
    if item_type == BW_ITEM_LOGIN:
        login = entry.get("login")
        if isinstance(login, dict):
            username = _non_empty_str(login.get("username"))
            has_password = _non_empty_str(login.get("password")) is not None
    folder_id = _non_empty_str(entry.get("folderId"))
    raw_collections = entry.get("collectionIds")
    if isinstance(raw_collections, list):
        collection_ids = tuple(
            dict.fromkeys(c for c in raw_collections if isinstance(c, str) and c)
        )
    else:
        collection_ids = ()
    text_fields: list[str] = []
    has_hidden_fields = False
    fields = entry.get("fields")
    for field in fields if isinstance(fields, list) else []:
        if not isinstance(field, dict):
            continue
        value = field.get("value")
        if not isinstance(value, str) or not value:
            continue
        ftype = field.get("type")
        if ftype == BW_FIELD_TEXT:
            fname = field.get("name")
            if isinstance(fname, str) and fname and fname not in text_fields:
                text_fields.append(fname)
        elif ftype == BW_FIELD_HIDDEN:
            has_hidden_fields = True
    return ItemSummary(
        item_id=item_id,
        name=name,
        item_type=item_type,
        username=username,
        folder_id=folder_id,
        collection_ids=collection_ids,
        tags=_item_tags(entry),
        has_password=has_password,
        text_fields=tuple(text_fields),
        has_hidden_fields=has_hidden_fields,
        has_env_notes=_notes_have_env_pairs(entry.get("notes"))
        if isinstance(entry.get("notes"), str)
        else False,
    )


def summarize_live_items(entries: list[Any]) -> list[ItemSummary]:
    """Summarize every non-deleted entry, dropping raw records from scope."""
    summaries: list[ItemSummary] = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("deletedDate"):
            continue
        summary = summarize_item(entry)
        if summary is not None:
            summaries.append(summary)
    return summaries


def item_is_readable(summary: ItemSummary) -> bool:
    """Whether any Garak selector can return a value for this item."""
    return bool(
        summary.has_password
        or summary.username
        or summary.text_fields
        or summary.has_hidden_fields
        or summary.has_env_notes
    )


def item_readable_fields(summary: ItemSummary) -> list[str]:
    """Discoverable selectors: built-ins plus non-hidden text custom field names.

    Hidden custom fields and KEY=value note entries are deliberately not
    named here; they still make the item readable through a selector the
    caller must already know.
    """
    fields: list[str] = []
    if summary.has_password:
        fields.append("password")
    if summary.username:
        fields.append("username")
    fields.extend(summary.text_fields)
    return fields


def item_unreadable_reason(summary: ItemSummary) -> str | None:
    if item_is_readable(summary):
        return None
    if summary.item_type in (BW_ITEM_LOGIN, BW_ITEM_SECURE_NOTE):
        return "no_readable_field"
    return "unsupported_item_type"


def candidate_public_dict(summary: ItemSummary) -> dict[str, Any]:
    """The only item metadata a structured 409 may carry."""
    return {
        "item_id": summary.item_id,
        "username": summary.username,
        "item_type": item_type_label(summary.item_type),
    }


def select_named_item(
    summaries: list[ItemSummary], *, name: str, match_username: str | None
) -> ItemSummary:
    """Resolve exactly one live item by exact name, optionally by username.

    ``match_username`` is a case-insensitive exact match on the login username;
    non-login items are ignored when it is given.
    """
    matches = [summary for summary in summaries if summary.name == name]
    if not matches:
        raise ItemNotFoundError("item_not_found")
    if match_username is not None:
        wanted = match_username.casefold()
        matches = [
            summary
            for summary in matches
            if summary.item_type == BW_ITEM_LOGIN
            and summary.username is not None
            and summary.username.casefold() == wanted
        ]
        if not matches:
            raise ItemNotFoundError("username_not_found")
    if len(matches) > 1:
        raise AmbiguousMatchError(
            "ambiguous_item",
            candidates=[candidate_public_dict(summary) for summary in matches],
        )
    return matches[0]


def item_has_tag(summary: ItemSummary, tag: str, catalog: VaultCatalog) -> bool:
    """Case-insensitive exact tag match on custom tags, folder, or collections."""
    wanted = tag.strip().casefold()
    if not wanted:
        return False
    if any(existing.casefold() == wanted for existing in summary.tags):
        return True
    folder_name = catalog.folder_names.get(summary.folder_id or "")
    if folder_name is not None and folder_name.casefold() == wanted:
        return True
    return any(
        catalog.collection_names.get(collection_id, "").casefold() == wanted
        for collection_id in summary.collection_ids
    )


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
        match_username: str | None = None,
        item_id: str | None = None,
    ) -> str: ...
    def create_item(self, item: dict[str, Any], *, timeout_seconds: float) -> None: ...
    def rename_item(
        self,
        *,
        name: str,
        new_name: str,
        timeout_seconds: float,
        match_username: str | None = None,
        item_id: str | None = None,
    ) -> dict[str, str]: ...
    def list_items(
        self,
        *,
        arrival_monotonic: float,
        timeout_seconds: float,
        include_collections: bool = False,
    ) -> VaultCatalog: ...
    def lock_on_shutdown(self) -> None: ...
    def metrics(self) -> dict[str, Any]: ...


def _normalize_url(url: str | None) -> str:
    if not url:
        return ""
    return url.strip().rstrip("/")


def _encode_bw_payload(value: dict[str, Any]) -> bytes:
    """Base64-encode UTF-8 JSON for Bitwarden CLI stdin (matching ``bw encode``)."""
    return base64.b64encode(
        json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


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
    - Guards the profile file: below the configured free-space floor no `bw`
      command that can rewrite bw-profile/data.json runs, a last-known-good
      copy (data.json.lkg) is kept current before every such command, and a
      damaged data.json is restored from it before the next command.
    - The read path never mutates the vault.  Create and rename are explicit,
      role-gated operations whose encoded payload travels over stdin, never argv.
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
        # Disk floor, profile validation, and last-known-good backup.  Every
        # _run_bw call is bracketed by it under the locks held by the caller.
        self._profile = ProfileGuard(config)
        # Name -> UUID index (metadata only, never values). See item_index_ttl_seconds.
        self._index: dict[str, list[str]] | None = None
        self._index_built_at: float | None = None
        self._agent_folder_id: str | None = None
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

    def set_audit_sink(self, sink: Callable[[dict[str, Any]], None] | None) -> None:
        """Receive profile-protection events (disk floor, backup, restore).

        Each event is a value-free dict with ``result`` and ``reason`` keys plus
        byte counts; the service projects it into a ``bw_profile`` audit row.
        """
        self._profile.set_event_sink(sink)

    def recover_profile_on_startup(self) -> None:
        """Validate the on-disk profile once and restore it from the backup if damaged.

        Runs under the same in-process lock and profile flock as every `bw`
        call.  The first `bw` call would do the same check lazily; the daemon
        calls this before its listeners go live so a damaged profile is
        repaired before anything observes the broker.  The flock is only
        tried without waiting: when another holder (doctor, an operator's
        ``bw``) has it, startup does not block and the first ``bw`` call
        performs the check instead.
        """
        with self._op_lock:
            try:
                flock_fd = self._acquire_profile_flock(blocking=False)
            except BlockingIOError:
                return
            try:
                self._profile.startup()
            finally:
                self._release_profile_flock(flock_fd)

    def _guard_before_bw_locked(self, command: str) -> None:
        profile = getattr(self, "_profile", None)
        if profile is None:
            return
        try:
            profile.before_bw(command)
        except VaultLowDiskError as exc:
            # Nothing ran, but the refusal is the broker's state from now on.
            # Name it at once: otherwise a warm adapter keeps answering
            # /health "ready" on the strength of a recent sync while every
            # fetch fails.  The next probe re-tries the floor itself, so the
            # state recovers by itself once space is freed.
            self._last_health_state = exc.health_state
            self._invalidate_health_cache()
            raise
        except VaultError:
            raise
        except Exception as exc:
            self._profile_refused()
            raise VaultUnavailableError("profile_guard_failed") from exc

    def _run_bw(
        self,
        args: list[str],
        *,
        timeout: float,
        session: str | None = None,
        master: str | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes, bytes]:
        command = args[0] if args else ""
        # Before a profile write: refuse below the free-space floor and make
        # sure the last-known-good copy holds the current authenticated
        # profile.  After any command: restore it when bw damaged data.json.
        self._guard_before_bw_locked(command)
        try:
            rc, stdout, stderr = self._spawn_bw(
                args, timeout=timeout, session=session, master=master, input_bytes=input_bytes
            )
        except VaultError:
            self._profile_after_bw(command)
            raise
        if self._profile_after_bw(command):
            # bw damaged data.json (and the backup restored it, when one was
            # usable): whatever session or state this call produced is gone,
            # and the caller's single recovery (status, unlock, sync) retries
            # against the repaired profile or reports the CLI's own answer.
            raise VaultLockedError("session_invalidated")
        return int(rc), stdout, stderr

    def _profile_after_bw(self, command: str) -> bool:
        try:
            return self._profile.after_bw(command)
        except Exception as exc:
            self._profile_refused()
            raise VaultUnavailableError("profile_guard_failed") from exc

    def _profile_refused(self) -> None:
        """The guard refused the profile itself: a swapped directory, an unsafe data.json.

        Nothing can run against it until an operator puts it right, so a sync
        that succeeded before the swap says nothing about the broker.  Name
        that now and drop the cached health answer, instead of a warm adapter
        answering ``ready`` for ``sync_health_max_age_seconds`` while every
        fetch fails ``profile_guard_failed``; the next probe runs into the
        refusal itself and keeps reporting it.
        """
        self._sync_ok = False
        self._last_health_state = "vault_unavailable"
        self._invalidate_health_cache()

    def _spawn_bw(
        self,
        args: list[str],
        *,
        timeout: float,
        session: str | None,
        master: str | None,
        input_bytes: bytes | None,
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
        self._agent_folder_id = None
        self._sync_ok = False
        try:
            self._check_status_locked(deadline)
            self._unlock_locked(deadline)
            self._unlock_recovery_count += 1
        except VaultError as exc:
            self._recovery_backoff_until = (
                self._clock.monotonic() + self._config.recovery_backoff_seconds
            )
            # Name the failure now: during the backoff health and fetches
            # report this state, and a refusal raised before the CLI ran (the
            # disk floor) would otherwise leave the previous state in place.
            self._last_health_state = exc.health_state
            raise

    def _index_usable(self) -> bool:
        ttl = self._config.item_index_ttl_seconds
        return (
            ttl > 0
            and self._index is not None
            and self._index_built_at is not None
            and (self._clock.monotonic() - self._index_built_at) < ttl
        )

    def _list_summaries_locked(self, deadline: float) -> list[ItemSummary]:
        """Return value-free metadata for every live item and refresh the name index.

        Deleted (trashed) items are excluded.  Only identifiers, names, types,
        and usernames are retained; the raw records are dropped immediately.
        """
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

        summaries = summarize_live_items(raw_items)
        del raw_items
        del stdout

        if self._config.item_index_ttl_seconds > 0:
            by_name: dict[str, list[str]] = {}
            for summary in summaries:
                by_name.setdefault(summary.name, []).append(summary.item_id)
            self._index = by_name
            self._index_built_at = self._clock.monotonic()
        return summaries

    def _get_item_by_id_locked(self, item_id: str, deadline: float) -> dict[str, Any]:
        """Fetch one full item by id; the caller drops it as soon as possible."""
        rc, item_stdout, item_stderr = self._run_bw(
            ["get", "item", item_id, "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_GET_TIMEOUT),
            session=self._session,
        )
        if rc != 0:
            if _is_session_invalidated_output(item_stderr, item_stdout):
                raise VaultLockedError("session_invalidated")
            if b"not found" in (item_stderr + b"\n" + item_stdout).lower():
                raise ItemNotFoundError("item_not_found")
            raise VaultUnavailableError("get_item_failed")
        try:
            item = parse_bw_json(item_stdout, expected_start="{")
        except Exception as exc:
            raise VaultUnavailableError("get_item_invalid_json") from exc
        if not isinstance(item, dict):
            raise VaultUnavailableError("get_item_invalid_json")
        return item

    @staticmethod
    def _release_item(item: dict[str, Any]) -> None:
        """Drop a full item record promptly (best effort on CPython)."""
        item.clear()
        del item

    def _lookup_field_locked(
        self,
        name: str,
        selector: FieldSelector,
        *,
        deadline: float,
        max_value_bytes: int,
        use_index: bool = False,
        match_username: str | None = None,
        item_id: str | None = None,
    ) -> str:
        if item_id is not None:
            # Explicit selector: the fetched item must carry the requested
            # (scope-checked) name, otherwise it is indistinguishable from absent.
            item = self._get_item_by_id_locked(item_id, deadline)
            if item.get("name") != name or item.get("deletedDate"):
                self._release_item(item)
                raise ItemNotFoundError("item_name_mismatch")
            try:
                return extract_field_from_item(
                    item,
                    expected_name=name,
                    selector=selector,
                    max_value_bytes=max_value_bytes,
                )
            finally:
                self._release_item(item)

        if use_index and match_username is None and self._index_usable():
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
                self._release_item(item)
                raise _StaleIndex()
            try:
                return extract_field_from_item(
                    item,
                    expected_name=name,
                    selector=selector,
                    max_value_bytes=max_value_bytes,
                )
            finally:
                self._release_item(item)

        summaries = self._list_summaries_locked(deadline)
        try:
            target = select_named_item(
                summaries, name=name, match_username=match_username
            )
            target_id = target.item_id
        finally:
            del summaries

        item = self._get_item_by_id_locked(target_id, deadline)
        if item.get("deletedDate"):
            self._release_item(item)
            raise ItemNotFoundError("item_not_found")
        try:
            return extract_field_from_item(
                item,
                expected_name=name,
                selector=selector,
                max_value_bytes=max_value_bytes,
            )
        finally:
            self._release_item(item)

    def _invalidate_health_cache(self) -> None:
        with self._health_sf_lock:
            self._health_cached_result = None
            self._health_cached_at = None

    def _effective_sync_health_max_age(self) -> float:
        """Maximum sync age considered fresh for /health without spawning a probe.

        At least as wide as ``fetch_sync_max_age_seconds`` and, when the
        background warmer is enabled, one full warmer interval plus its bounded
        sync duration so /health neither spawns doomed 10 s sync probes between
        background syncs nor flips to 503 busy while a normal background sync
        is in flight.
        """
        max_age = float(self._config.sync_health_max_age_seconds)
        fetch_max_age = float(self._config.fetch_sync_max_age_seconds)
        if fetch_max_age > max_age:
            max_age = fetch_max_age
        bg_interval = float(self._config.background_sync_interval_seconds)
        if bg_interval > 0:
            bg_window = bg_interval + min(
                BW_SYNC_TIMEOUT, float(self._config.read_timeout_seconds)
            )
            if bg_window > max_age:
                max_age = bg_window
        return max_age

    def _sync_fresh_for_health(self, now: float) -> bool:
        """Whether the last successful sync is young enough to answer /health from without probing.

        Never while the disk floor is refusing profile writes or after the
        guard refused the profile itself (both clear the sync): a recent sync
        says nothing about whether the broker can still operate, so in that
        state the floor or the guard is probed again, which is also how the
        state recovers by itself once space is freed or the profile is put
        right.
        """
        return (
            self._last_health_state != "low_disk"
            and self._session is not None
            and self._sync_ok
            and self._last_sync_completed_at is not None
            and (now - self._last_sync_completed_at) < self._effective_sync_health_max_age()
        )

    def _sync_within_slow_grace(self, now: float) -> bool:
        """Whether a slow or in-flight sync still qualifies for 200 ready_stale_sync."""
        grace = float(self._config.health_slow_sync_grace_seconds)
        return (
            grace > 0
            and self._last_health_state != "low_disk"
            and self._session is not None
            and self._sync_ok
            and self._last_sync_completed_at is not None
            and (now - self._last_sync_completed_at) < grace
        )

    def _run_health_probe_locked(self) -> tuple[bool, str]:
        now = self._clock.monotonic()
        if now < self._recovery_backoff_until:
            return False, self._last_health_state
        if self._sync_fresh_for_health(now):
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
            if (
                getattr(exc, "reason", "") in ("bw_timeout", "read_timeout")
                and self._sync_within_slow_grace(self._clock.monotonic())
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
                # The same test the probe's fast path makes: a ready answer is
                # worth serving only while the sync it was computed from is
                # still fresh and nothing has flipped since.  A refusal drops
                # the cache, but a check that computed its answer just before
                # the flip may have stored it just after.
                if cached_state == "ready" and self._sync_fresh_for_health(now):
                    return cached_ok, cached_state
                if cached_state == "ready_stale_sync" and self._sync_within_slow_grace(now):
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
                if self._sync_fresh_for_health(now):
                    result = (True, "ready")
                elif self._sync_within_slow_grace(now):
                    result = (True, "ready_stale_sync")
                elif self._last_health_state in (
                    "unauthenticated",
                    "wrong_server",
                    "master_unavailable",
                    "low_disk",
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
        match_username: str | None = None,
        item_id: str | None = None,
    ) -> str:
        # ``arrival_monotonic`` is the request's absolute start point.  Using
        # call-time + timeout here would let queue/lock contention extend the
        # caller's deadline.
        deadline = arrival_monotonic + timeout_seconds
        # The name->UUID index cannot answer a username- or id-qualified lookup.
        use_index = match_username is None and item_id is None

        def lookup() -> str:
            return self._lookup_field_locked(
                name,
                selector,
                deadline=deadline,
                max_value_bytes=max_value_bytes,
                use_index=use_index,
                match_username=match_username,
                item_id=item_id,
            )

        self._acquire_op_lock_until(deadline)
        flock_fd: int | None = None
        try:
            flock_fd = self._acquire_profile_flock(deadline=deadline)
            try:
                self._ensure_session_locked(deadline)
                try:
                    skipped_sync = self._sync_for_read_locked(deadline, arrival_monotonic)
                    try:
                        return lookup()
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
                        return lookup()
                    raise AssertionError("unreachable")
                except VaultLockedError:
                    # Single serialized recovery under the same lock, then sync + lookup.
                    self._recover_once_locked(deadline)
                    self._sync_locked(deadline)
                    return lookup()
            finally:
                self._invalidate_health_cache()
                assert flock_fd is not None
                self._release_profile_flock(flock_fd)
        finally:
            self._op_lock.release()

    def _sync_for_read_locked(self, deadline: float, arrival_monotonic: float) -> bool:
        """Sync unless a sync already started after arrival.

        Returns True when a recent successful sync was reused instead (only
        possible when ``fetch_sync_max_age_seconds`` is enabled).
        """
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
            return True  # reuse a recent successful sync (opt-in)
        if needs_sync:
            self._sync_locked(deadline)
        return False

    def _sync_before_create_locked(
        self, deadline: float, arrival_monotonic: float | None
    ) -> None:
        if arrival_monotonic is not None:
            self._sync_for_read_locked(deadline, arrival_monotonic)
            return
        max_age = self._config.fetch_sync_max_age_seconds
        if (
            max_age > 0
            and self._sync_ok
            and self._last_sync_completed_at is not None
            and (self._clock.monotonic() - self._last_sync_completed_at) < max_age
        ):
            return
        self._sync_locked(deadline)

    def create_item(
        self,
        item: dict[str, Any],
        *,
        timeout_seconds: float,
        arrival_monotonic: float | None = None,
    ) -> None:
        now = self._clock.monotonic()
        deadline = (now if arrival_monotonic is None else arrival_monotonic) + timeout_seconds
        self._acquire_op_lock_until(deadline)
        flock_fd: int | None = None
        state: dict[str, bool] = {}
        try:
            flock_fd = self._acquire_profile_flock(deadline=deadline)
            try:
                # Refuse a profile write below the disk floor at once before any
                # read-only listing runs when sync reuse is active.
                self._guard_before_bw_locked("create")
                self._ensure_session_locked(deadline)
                try:
                    self._sync_before_create_locked(deadline, arrival_monotonic)
                    self._create_item_locked(
                        item, deadline=deadline, use_index=True, state=state
                    )
                except VaultLockedError:
                    self._agent_folder_id = None
                    self._recover_once_locked(deadline)
                    self._sync_locked(deadline)
                    self._create_item_locked(
                        item, deadline=deadline, use_index=False, state=state
                    )
            finally:
                self._invalidate_health_cache()
                assert flock_fd is not None
                self._release_profile_flock(flock_fd)
        finally:
            self._op_lock.release()

    def _resolve_agent_folder_id_locked(self, deadline: float) -> tuple[str, bool]:
        cached = getattr(self, "_agent_folder_id", None)
        if isinstance(cached, str) and cached:
            return cached, True
        rc, out, err = self._run_bw(
            ["list", "folders", "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_LIST_TIMEOUT),
            session=self._session,
        )
        if rc != 0:
            if _is_session_invalidated_output(err, out):
                raise VaultLockedError("session_invalidated")
            raise VaultUnavailableError("create_operation_failed")
        try:
            folders = parse_bw_json(out, expected_start="[")
        except Exception as exc:
            raise VaultUnavailableError("invalid_folders") from exc
        if not isinstance(folders, list):
            raise VaultUnavailableError("invalid_folders")
        matches = [
            f for f in folders if isinstance(f, dict) and f.get("name") == "agent-created"
        ]
        if len(matches) > 1:
            raise VaultUnavailableError("ambiguous_folder")
        if matches:
            folder = matches[0]
        else:
            rc, folder_out, folder_err = self._run_bw(
                ["create", "folder", "--nointeraction"],
                timeout=self._step_timeout(deadline, BW_EDIT_TIMEOUT),
                session=self._session,
                input_bytes=_encode_bw_payload({"name": "agent-created"}),
            )
            if rc != 0:
                if _is_session_invalidated_output(folder_err, folder_out):
                    raise VaultLockedError("session_invalidated")
                raise VaultUnavailableError("create_operation_failed")
            try:
                folder = parse_bw_json(folder_out, expected_start="{")
            except Exception as exc:
                raise VaultUnavailableError("invalid_folder") from exc
        if (
            not isinstance(folder, dict)
            or not isinstance(folder.get("id"), str)
            or not folder["id"]
        ):
            raise VaultUnavailableError("invalid_folder")
        folder_id = folder["id"]
        self._agent_folder_id = folder_id
        return folder_id, False

    def _create_item_locked(
        self,
        item: dict[str, Any],
        *,
        deadline: float,
        use_index: bool,
        state: dict[str, bool],
    ) -> None:
        wanted = item["name"].strip().casefold()
        if use_index and self._index_usable():
            assert self._index is not None
            has_duplicate = any(
                existing.strip().casefold() == wanted for existing in self._index
            )
        else:
            summaries = self._list_summaries_locked(deadline)
            try:
                has_duplicate = any(
                    summary.name.strip().casefold() == wanted for summary in summaries
                )
            finally:
                del summaries
        if has_duplicate:
            if state.get("attempted"):
                return
            raise FileExistsError("duplicate_item")

        folder_id, used_cached_folder = self._resolve_agent_folder_id_locked(deadline)
        payload = dict(item, folderId=folder_id)
        encoded = _encode_bw_payload(payload)
        del payload

        prev_index = self._index
        self._index = None
        state["attempted"] = True
        try:
            rc, create_out, create_err = self._run_bw(
                ["create", "item", "--nointeraction"],
                timeout=self._step_timeout(deadline, BW_EDIT_TIMEOUT),
                session=self._session,
                input_bytes=encoded,
            )
            if (
                rc != 0
                and used_cached_folder
                and not _is_session_invalidated_output(create_err, create_out)
            ):
                self._agent_folder_id = None
                folder_id, _ = self._resolve_agent_folder_id_locked(deadline)
                del encoded
                payload = dict(item, folderId=folder_id)
                encoded = _encode_bw_payload(payload)
                del payload
                rc, create_out, create_err = self._run_bw(
                    ["create", "item", "--nointeraction"],
                    timeout=self._step_timeout(deadline, BW_EDIT_TIMEOUT),
                    session=self._session,
                    input_bytes=encoded,
                )
        finally:
            del encoded

        if rc != 0:
            state["attempted"] = False
            if _is_session_invalidated_output(create_err, create_out):
                raise VaultLockedError("session_invalidated")
            self._agent_folder_id = None
            raise VaultUnavailableError("create_operation_failed")

        created_id: str | None = None
        try:
            created = parse_bw_json(create_out, expected_start="{")
            if isinstance(created, dict):
                raw_id = created.get("id")
                if isinstance(raw_id, str) and raw_id:
                    created_id = raw_id
                self._release_item(created)
        except Exception:
            created_id = None
        finally:
            del create_out

        if prev_index is not None and created_id is not None:
            prev_index.setdefault(item["name"], []).append(created_id)
            self._index = prev_index

    def rename_item(
        self,
        *,
        name: str,
        new_name: str,
        timeout_seconds: float,
        match_username: str | None = None,
        item_id: str | None = None,
    ) -> dict[str, str]:
        """Rename exactly one live item, changing nothing but its name.

        The full item is fetched, only ``name`` is replaced, and the encoded
        item is piped to ``bw edit item <id>`` over stdin (never argv).  The
        name index is dropped before the post-edit sync so no later request
        can resolve through the stale mapping.
        """
        deadline = self._clock.monotonic() + timeout_seconds
        self._acquire_op_lock_until(deadline)
        flock_fd: int | None = None
        state: dict[str, str] = {}
        try:
            flock_fd = self._acquire_profile_flock(deadline=deadline)
            try:
                self._ensure_session_locked(deadline)
                try:
                    # ``bw edit`` rewrites the whole item.  Always sync first so
                    # the edit can never overwrite a newer upstream change with
                    # stale content.
                    self._sync_locked(deadline)
                    return self._rename_locked(
                        deadline,
                        name=name,
                        new_name=new_name,
                        match_username=match_username,
                        item_id=item_id,
                        state=state,
                    )
                except VaultLockedError:
                    self._recover_once_locked(deadline)
                    self._sync_locked(deadline)
                    return self._rename_locked(
                        deadline,
                        name=name,
                        new_name=new_name,
                        match_username=match_username,
                        item_id=item_id,
                        state=state,
                    )
            finally:
                self._invalidate_health_cache()
                assert flock_fd is not None
                self._release_profile_flock(flock_fd)
        finally:
            self._op_lock.release()

    def _rename_locked(
        self,
        deadline: float,
        *,
        name: str,
        new_name: str,
        match_username: str | None,
        item_id: str | None,
        state: dict[str, str],
    ) -> dict[str, str]:
        summaries = self._list_summaries_locked(deadline)
        attempted_id = state.get("attempted_id")
        if attempted_id is not None and item_id is None:
            # A previous attempt may have committed before its session
            # dropped: the same item now carrying new_name is a done rename.
            for summary in summaries:
                if summary.item_id == attempted_id and summary.name == new_name:
                    del summaries
                    return {"item_id": attempted_id, "old_name": name, "new_name": new_name}
        if item_id is None:
            target = select_named_item(summaries, name=name, match_username=match_username)
            target_id = target.item_id
        else:
            target_id = item_id
        wanted = new_name.strip().casefold()
        if any(
            summary.item_id != target_id and summary.name.strip().casefold() == wanted
            for summary in summaries
        ):
            del summaries
            raise TargetNameExistsError("target_name_exists")
        del summaries

        item = self._get_item_by_id_locked(target_id, deadline)
        if item.get("name") != name or item.get("deletedDate"):
            self._release_item(item)
            raise ItemNotFoundError(
                "item_name_mismatch" if item_id is not None else "item_not_found"
            )
        item["name"] = new_name  # the only field this operation ever changes
        state["attempted_id"] = target_id
        try:
            encoded = _encode_bw_payload(item)
        finally:
            self._release_item(item)
        # A mutation is about to be attempted: the name->UUID index must not
        # outlive it, whether the edit succeeds, fails, or the session drops.
        self._index = None
        rc, edit_stdout, edit_stderr = self._run_bw(
            ["edit", "item", target_id, "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_EDIT_TIMEOUT),
            session=self._session,
            input_bytes=encoded,
        )
        del encoded
        if rc != 0:
            if _is_session_invalidated_output(edit_stderr, edit_stdout):
                raise VaultLockedError("session_invalidated")
            raise VaultUnavailableError("edit_operation_failed")
        del edit_stdout
        self._sync_locked(deadline)
        return {"item_id": target_id, "old_name": name, "new_name": new_name}

    def list_items(
        self,
        *,
        arrival_monotonic: float,
        timeout_seconds: float,
        include_collections: bool = False,
    ) -> VaultCatalog:
        """Return value-free metadata for every live item (names, types, usernames, tags)."""
        deadline = arrival_monotonic + timeout_seconds
        self._acquire_op_lock_until(deadline)
        flock_fd: int | None = None
        try:
            flock_fd = self._acquire_profile_flock(deadline=deadline)
            try:
                self._ensure_session_locked(deadline)
                try:
                    self._sync_for_read_locked(deadline, arrival_monotonic)
                    return self._catalog_locked(deadline, include_collections)
                except VaultLockedError:
                    self._recover_once_locked(deadline)
                    self._sync_locked(deadline)
                    return self._catalog_locked(deadline, include_collections)
            finally:
                self._invalidate_health_cache()
                assert flock_fd is not None
                self._release_profile_flock(flock_fd)
        finally:
            self._op_lock.release()

    def _catalog_locked(
        self, deadline: float, include_collections: bool
    ) -> VaultCatalog:
        summaries = self._list_summaries_locked(deadline)
        folder_names = self._list_names_locked(deadline, "folders")
        collection_names = (
            self._list_names_locked(deadline, "collections")
            if include_collections
            else {}
        )
        return VaultCatalog(
            items=tuple(summaries),
            folder_names=folder_names,
            collection_names=collection_names,
        )

    def _list_names_locked(self, deadline: float, kind: str) -> dict[str, str]:
        """Map id -> name for ``bw list folders``/``collections``."""
        rc, stdout, stderr = self._run_bw(
            ["list", kind, "--nointeraction"],
            timeout=self._step_timeout(deadline, BW_LIST_TIMEOUT),
            session=self._session,
        )
        if rc != 0:
            if _is_session_invalidated_output(stderr, stdout):
                raise VaultLockedError("session_invalidated")
            raise VaultUnavailableError(f"list_{kind}_failed")
        try:
            raw = parse_bw_json(stdout, expected_start="[")
        except Exception as exc:
            raise VaultUnavailableError(f"list_{kind}_invalid_json") from exc
        if not isinstance(raw, list):
            raise VaultUnavailableError(f"list_{kind}_invalid_shape")
        names: dict[str, str] = {}
        for entry in raw:
            if (
                isinstance(entry, dict)
                and isinstance(entry.get("id"), str)
                and isinstance(entry.get("name"), str)
            ):
                names[entry["id"]] = entry["name"]
        return names

    def start_background_sync(self) -> None:
        """Opt-in warmer: keep the last successful sync younger than fetch_sync_max_age_seconds.

        Never unlocks by itself (no master use): it only syncs an already-unlocked session.
        A failed sync clears _sync_ok, so the next fetch syncs itself and fails closed.
        A sync refused by the disk floor or merely timed out leaves _sync_ok intact so
        the last successful sync keeps serving reads until fetch_sync_max_age_seconds
        (and health_slow_sync_grace_seconds) expires on its own.
        """
        interval = self._config.background_sync_interval_seconds
        if interval <= 0 or self._bg_thread is not None:
            return

        def loop() -> None:
            wait_seconds = interval
            while not self._bg_stop.wait(wait_seconds):
                contended = self._background_sync_once()
                wait_seconds = min(interval, 10.0) if contended else interval

        self._bg_thread = threading.Thread(target=loop, name="garak-bg-sync", daemon=True)
        self._bg_thread.start()

    def _background_sync_once(self) -> bool:
        """One warmer pass: sync the unlocked session when its last sync is aging.

        Skipped without a word when a foreground operation holds the lock, no
        session is unlocked, the last sync is still young, or another holder
        has the profile lock.  Returns True only when lock contention skipped
        the pass so the warmer loop can retry shortly.  A sync refused by the
        disk floor or timed out is counted as a failure without clearing
        ``_sync_ok``; a real sync failure clears ``_sync_ok`` and fails closed.
        """
        interval = self._config.background_sync_interval_seconds
        if not self._op_lock.acquire(timeout=1.0):
            return True
        try:
            if self._session is None:
                return False
            last = self._last_sync_completed_at
            if (
                self._sync_ok
                and last is not None
                and (self._clock.monotonic() - last) < interval * 0.5
            ):
                return False
            try:
                flock_fd = self._acquire_profile_flock(blocking=False)
            except BlockingIOError:
                return True
            try:
                sync_budget = min(
                    BW_SYNC_TIMEOUT, float(self._config.read_timeout_seconds)
                )
                self._sync_locked(self._clock.monotonic() + sync_budget)
                self.background_sync_count += 1
            except VaultLowDiskError as exc:
                self._last_health_state = exc.health_state
                self.background_sync_failures += 1
            except VaultUnavailableError as exc:
                if exc.reason not in ("bw_timeout", "read_timeout"):
                    self._sync_ok = False
                self.background_sync_failures += 1
            except Exception:
                self._sync_ok = False
                self.background_sync_failures += 1
            finally:
                self._invalidate_health_cache()
                self._release_profile_flock(flock_fd)
            return False
        finally:
            self._op_lock.release()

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
                    self._index = None
                    self._agent_folder_id = None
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
            **self._profile.metrics(),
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
        # Optional folder/collection names for tag search tests (id -> name).
        self.folders: dict[str, str] = {}
        self.collections: dict[str, str] = {}
        # (item_id, old_name, new_name) for every committed fake rename.
        self.rename_calls: list[tuple[str, str, str]] = []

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
        match_username: str | None = None,
        item_id: str | None = None,
    ) -> str:
        if self.lookup_delay_seconds > 0:
            if self.lookup_delay_seconds > timeout:
                time.sleep(timeout)
                raise VaultUnavailableError("lookup_timeout")
            time.sleep(self.lookup_delay_seconds)
        if self._session is None or self._session_invalidated:
            raise VaultLockedError("session_invalidated")

        if item_id is not None:
            target_item = next(
                (it for it in self._cached_items if it["id"] == item_id), None
            )
            if target_item is None:
                raise ItemNotFoundError("item_not_found")
            if target_item.get("name") != name or target_item.get("deletedDate"):
                raise ItemNotFoundError("item_name_mismatch")
        else:
            summaries = summarize_live_items(self._cached_items)
            target = select_named_item(
                summaries, name=name, match_username=match_username
            )
            target_item = next(
                (it for it in self._cached_items if it["id"] == target.item_id), None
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
        match_username: str | None = None,
        item_id: str | None = None,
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
                        match_username=match_username,
                        item_id=item_id,
                    )
                except VaultLockedError:
                    self._recover_once_locked(deadline)
                    self._sync_locked(remaining())
                    return self._lookup_locked(
                        name,
                        selector,
                        timeout=remaining(),
                        max_value_bytes=max_value_bytes,
                        match_username=match_username,
                        item_id=item_id,
                    )
            finally:
                with self._health_sf_lock:
                    self._health_cached_result = None
                    self._health_cached_at = None
        finally:
            self._op_lock.release()

    def _acquire_until(self, deadline: float) -> None:
        initial_remaining = deadline - self._clock.monotonic()
        if initial_remaining <= 0:
            raise VaultUnavailableError("read_timeout")
        wall_deadline = time.monotonic() + initial_remaining
        while not self._op_lock.acquire(blocking=False):
            if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                raise VaultUnavailableError("read_timeout")
            time.sleep(min(LOCK_WAIT_SECONDS, max(0.0, wall_deadline - time.monotonic())))

    def rename_item(
        self,
        *,
        name: str,
        new_name: str,
        timeout_seconds: float,
        match_username: str | None = None,
        item_id: str | None = None,
    ) -> dict[str, str]:
        deadline = self._clock.monotonic() + timeout_seconds

        def remaining() -> float:
            rem = deadline - self._clock.monotonic()
            if rem <= 0:
                raise VaultUnavailableError("read_timeout")
            return rem

        self._acquire_until(deadline)
        try:
            try:
                self._ensure_session_locked(deadline)
                try:
                    self._sync_locked(remaining())
                    return self._rename_locked(
                        name=name,
                        new_name=new_name,
                        match_username=match_username,
                        item_id=item_id,
                    )
                except VaultLockedError:
                    self._recover_once_locked(deadline)
                    self._sync_locked(remaining())
                    return self._rename_locked(
                        name=name,
                        new_name=new_name,
                        match_username=match_username,
                        item_id=item_id,
                    )
            finally:
                with self._health_sf_lock:
                    self._health_cached_result = None
                    self._health_cached_at = None
        finally:
            self._op_lock.release()

    def _rename_locked(
        self,
        *,
        name: str,
        new_name: str,
        match_username: str | None,
        item_id: str | None,
    ) -> dict[str, str]:
        summaries = summarize_live_items(self._cached_items)
        if item_id is None:
            target = select_named_item(
                summaries, name=name, match_username=match_username
            )
            target_id = target.item_id
        else:
            target_id = item_id
        wanted = new_name.strip().casefold()
        if any(
            summary.item_id != target_id and summary.name.strip().casefold() == wanted
            for summary in summaries
        ):
            raise TargetNameExistsError("target_name_exists")
        target_item = next(
            (it for it in self._cached_items if it["id"] == target_id), None
        )
        if target_item is None:
            raise ItemNotFoundError("item_not_found")
        if target_item.get("name") != name or target_item.get("deletedDate"):
            raise ItemNotFoundError(
                "item_name_mismatch" if item_id is not None else "item_not_found"
            )
        # Only the name changes, in the synced view and upstream alike.
        for store in (self._cached_items, self._upstream_items):
            for entry in store:
                if entry.get("id") == target_id:
                    entry["name"] = new_name
        self.rename_calls.append((target_id, name, new_name))
        return {"item_id": target_id, "old_name": name, "new_name": new_name}

    def list_items(
        self,
        *,
        arrival_monotonic: float,
        timeout_seconds: float,
        include_collections: bool = False,
    ) -> VaultCatalog:
        deadline = arrival_monotonic + timeout_seconds

        def remaining() -> float:
            rem = deadline - self._clock.monotonic()
            if rem <= 0:
                raise VaultUnavailableError("read_timeout")
            return rem

        self._acquire_until(deadline)
        try:
            try:
                self._ensure_session_locked(deadline)
                try:
                    self._sync_locked(remaining())
                    return self._catalog_locked()
                except VaultLockedError:
                    self._recover_once_locked(deadline)
                    self._sync_locked(remaining())
                    return self._catalog_locked()
            finally:
                with self._health_sf_lock:
                    self._health_cached_result = None
                    self._health_cached_at = None
        finally:
            self._op_lock.release()

    def _catalog_locked(self) -> VaultCatalog:
        return VaultCatalog(
            items=tuple(summarize_live_items(self._cached_items)),
            folder_names=dict(self.folders),
            collection_names=dict(self.collections),
        )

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
