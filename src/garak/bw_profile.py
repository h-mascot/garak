"""Protection for the Bitwarden CLI profile file (``bw-profile/data.json``).

The Bitwarden CLI rewrites ``data.json`` in place and non-atomically on
``sync``, ``unlock``, ``lock`` and every vault mutation.  On a full disk that
write truncates the file; the CLI then finds invalid JSON on its next start,
reinitialises the profile to a blank default, and the broker is stranded in
``unauthenticated`` until an operator logs in again.  This module adds three
guards, all applied by :class:`garak.vault.BitwardenCLIAdapter` while it holds
the profile lock, so no two checks or copies race each other:

- a free-space floor: below ``min_free_disk_bytes`` no ``bw`` command that can
  rewrite the profile is started;
- a structural validator deciding whether a ``data.json`` is an authenticated
  profile (a blank default never is);
- an atomic last-known-good copy (``data.json.lkg``) kept current before every
  profile write and restored automatically whenever ``data.json`` is found
  missing, truncated, invalid, or wiped.

Nothing here logs, returns, or retains file contents beyond the moment they
are copied; audit events carry reason codes and byte counts only.

Two on-disk layouts of ``data.json`` are understood.  Every CLI with
``stateVersion`` 60 or later (2025.12+) keeps the known accounts under
``global_account_accounts`` and ``global_account_activeAccountId`` and the
credentials and environment under per-account flat keys such as
``user_<userId>_token_accessToken`` and ``user_<userId>_environment_environment``.
Older files keep ``authenticatedAccounts`` with one record per user id and the
environment under ``global.environment``.  A file is a valid profile when
either layout proves a logged-in account; see :func:`validate_profile_document`.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import stat
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from garak.config import GarakConfig
from garak.errors import SecurityPathError, VaultLowDiskError
from garak.security import AtomicWritePostReplaceError, validate_private_dir

PROFILE_FILE_NAME = "data.json"
LKG_FILE_NAME = "data.json.lkg"
# The whole encrypted vault lives in data.json (about 1.4 KB per item).  This
# is the same bound doctor applies: it admits roughly 45,000 items and still
# bounds the read, the parse, and the backup copy.
MAX_PROFILE_BYTES = 64 * 1024 * 1024
# ``bw`` subcommands that never write the profile.  Everything else (status,
# unlock, lock, sync, create, edit, and anything unknown) is treated as a
# profile write: ``status`` initialises an absent profile and newer CLIs
# migrate profile state on upgrade, so it is not read-only either.
READ_ONLY_COMMANDS = frozenset({"list", "get", "encode"})
# A damaged file whose mtime is this recent may simply be mid-write by another
# process (an operator's manual ``bw``).  Wait once, re-read, and only then
# treat it as damaged.
FRESH_MODIFICATION_SECONDS = 2.0
RESTORE_SETTLE_SECONDS = 0.5
_WALK_MAX_DEPTH = 5
_WALK_NODE_BUDGET = 256
_MAX_URL_CHARS = 2048
_MAX_PARENT_WALK = 256

# Flat state-provider keys of the stateVersion >= 60 layout.  The CLI builds
# them as ``global_<state>_<key>`` and ``user_<userId>_<state>_<key>``.
STATE_KEY_ACCOUNTS = "global_account_accounts"
STATE_KEY_ACTIVE_ACCOUNT = "global_account_activeAccountId"
STATE_KEY_ENVIRONMENT = "global_environment_environment"
ACCOUNT_STATE = "account"
TOKEN_STATE = "token"
ENVIRONMENT_STATE = "environment"
# A cloud region resolves to its API host whatever ``urls`` says: the CLI
# stores ``urls: null`` (or an all-null record) for a cloud account and
# derives every URL from the region at run time.
CLOUD_REGION_API_URLS = {"US": "https://api.bitwarden.com", "EU": "https://api.bitwarden.eu"}


def user_state_key(user_id: str, state: str, key: str) -> str:
    """The CLI's per-account state-provider key, ``user_<userId>_<state>_<key>``."""
    return f"user_{user_id}_{state}_{key}"


# --------------------------------------------------------------------------- #
# Free space
# --------------------------------------------------------------------------- #


def free_disk_bytes(path: Path) -> int:
    """Bytes available to the current user on the filesystem holding ``path``.

    ``path`` need not exist yet (a fresh install has no ``bw-profile/``): the
    nearest existing ancestor is measured instead.  Fails closed with
    ``OSError`` when that ancestor is not a directory or is a symlink, when it
    cannot be inspected, or when no ancestor exists at all.
    """
    candidate = Path(path)
    for _ in range(_MAX_PARENT_WALK):
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            parent = candidate.parent
            if parent == candidate:
                break
            candidate = parent
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise OSError("not a directory")
        return int(shutil.disk_usage(candidate).free)
    raise OSError("no existing directory")


# --------------------------------------------------------------------------- #
# Validator
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ProfileVerdict:
    """Value-free result of validating one ``data.json`` candidate."""

    reason: str
    size_bytes: int | None = None

    @property
    def valid(self) -> bool:
        return self.reason == "ok"


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def _reject_json_constant(_token: str) -> Any:
    raise ValueError("non_finite_number")


def _walk_strings(value: Any, *, max_depth: int, budget: list[int]) -> Iterator[str]:
    """Yield every string at or below ``value`` within a bounded depth and node count."""
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        if max_depth <= 0:
            return
        for child in value.values():
            yield from _walk_strings(child, max_depth=max_depth - 1, budget=budget)
    elif isinstance(value, list):
        if max_depth <= 0:
            return
        for child in value:
            yield from _walk_strings(child, max_depth=max_depth - 1, budget=budget)


def _url_origin(text: str) -> tuple[str, str, int] | None:
    """Return ``(scheme, host, port)`` for an http(s) URL string, else None."""
    candidate = text.strip()
    if not candidate or len(candidate) > _MAX_URL_CHARS or any(c.isspace() for c in candidate):
        return None
    try:
        parts = urlsplit(candidate)
        if parts.scheme not in ("http", "https") or parts.hostname is None:
            return None
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return parts.scheme, parts.hostname, int(port)


def _expected_origin(url: str | None) -> tuple[str, str, int] | None:
    return _url_origin(url) if url else None


_CLOUD_REGION_ORIGINS = {
    region: _url_origin(url) for region, url in CLOUD_REGION_API_URLS.items()
}


def _named_origins(*blocks: Any) -> set[tuple[str, str, int]]:
    """Every http(s) origin stored under the given URL blocks (bounded walk)."""
    origins: set[tuple[str, str, int]] = set()
    budget = [_WALK_NODE_BUDGET]
    for block in blocks:
        for text in _walk_strings(block, max_depth=_WALK_MAX_DEPTH, budget=budget):
            origin = _url_origin(text)
            if origin is not None:
                origins.add(origin)
    return origins


def _server_state(environment: Any, expected: tuple[str, str, int] | None) -> str | None:
    """Compare the active environment's server with the configured origin.

    Returns ``None`` when no server is configured (nothing to compare),
    otherwise ``"ok"`` or ``"wrong_server"``.  The region decides first: ``US``
    and ``EU`` resolve to their cloud API origin even when ``urls`` is empty or
    all null, and any URLs stored beside such a region are stale leftovers
    that are ignored.  A self-hosted (or unnamed) region must name the
    configured origin among its own URLs.  No environment at all, or one
    without a usable URL, is not a match: the check fails closed.  Origins are
    compared rather than exact strings because the CLI stores several
    path-suffixed URLs (``/api``, ``/identity``, ``/icons``) for one server.
    """
    if expected is None:
        return None
    if not isinstance(environment, dict):
        return "wrong_server"
    region = environment.get("region")
    if isinstance(region, str):
        cloud = _CLOUD_REGION_ORIGINS.get(region.strip().upper())
        if cloud is not None:
            return "ok" if cloud == expected else "wrong_server"
    origins = _named_origins(environment.get("urls"), environment.get("selfHosted"))
    if not origins:
        return "wrong_server"
    return "ok" if expected in origins else "wrong_server"


def _decides_environment(block: Any) -> bool:
    return isinstance(block, dict) and bool(block)


def _active_environment(document: dict[str, Any], user_id: str | None) -> Any:
    """The environment block that governs the active account, most specific first.

    A per-account block (``user_<userId>_environment_environment``) wins over
    the global one (``global_environment_environment``), which in turn wins
    over the legacy ``global.environment``.
    """
    if user_id is not None:
        own = document.get(user_state_key(user_id, ENVIRONMENT_STATE, "environment"))
        if _decides_environment(own):
            return own
    global_block = document.get(STATE_KEY_ENVIRONMENT)
    if _decides_environment(global_block):
        return global_block
    global_state = document.get("global")
    return global_state.get("environment") if isinstance(global_state, dict) else None


def _non_empty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_profile_for(profile: Any, user_id: str, *, require_owner: bool = False) -> bool:
    """Whether ``profile`` is a profile object with an email and a compatible owner.

    ``userId`` may be absent where the record's own key already names the
    account; a search that falls back to a nested location must see it, and it
    must equal ``user_id``.  A different ``userId`` is never accepted.
    """
    if not isinstance(profile, dict):
        return False
    if not _non_empty(profile.get("email")):
        return False
    owner = profile.get("userId")
    if require_owner:
        return isinstance(owner, str) and owner == user_id
    return owner is None or (isinstance(owner, str) and owner == user_id)


def _account_profile(record: Any, user_id: str) -> dict[str, Any] | None:
    """Locate the profile object of one account record.

    Current CLI layouts keep it at ``<userId>.profile`` or
    ``<userId>.data.profile``; a bounded search admits one that nests it a
    little deeper, as long as it names this account's ``userId``.
    """
    if not isinstance(record, dict):
        return None
    data = record.get("data")
    if isinstance(data, dict) and _is_profile_for(data.get("profile"), user_id):
        profile = data["profile"]
        return profile  # type: ignore[return-value]
    if _is_profile_for(record.get("profile"), user_id):
        return record["profile"]  # type: ignore[return-value]

    def search(value: Any, depth: int) -> dict[str, Any] | None:
        if not isinstance(value, dict) or depth <= 0:
            return None
        for child in value.values():
            if not isinstance(child, dict):
                continue
            if _is_profile_for(child, user_id, require_owner=True):
                return child
            found = search(child, depth - 1)
            if found is not None:
                return found
        return None

    return search(record, 3)


def _has_token(document: dict[str, Any], user_id: str) -> bool:
    """Whether a credential is stored for ``user_id`` in the flat-key layout."""
    for key in ("accessToken", "refreshToken"):
        if _non_empty(document.get(user_state_key(user_id, TOKEN_STATE, key))):
            return True
    return False


def _flat_key_accounts(document: dict[str, Any]) -> tuple[list[tuple[str, str]], str | None]:
    """Accounts proven logged in by the stateVersion >= 60 flat-key layout.

    Returns ``([(user_id, email), ...], None)``.  An account is named by a
    non-empty ``global_account_activeAccountId`` or by a
    ``global_account_accounts`` entry with a non-empty email (the CLI's
    ``AccountService.clean()`` leaves a logged-out account in place with an
    empty email, so an entry alone proves nothing), and is proven by a
    non-empty access or refresh token under ``user_<userId>_token_*``.

    ``([], reason)`` comes back when the layout is present but proves nothing:
    ``account_invalid`` for a malformed record or a proven account without a
    usable email, ``unauthenticated`` when the named accounts hold no token.
    ``([], None)`` means the layout is absent altogether and the legacy
    ``authenticatedAccounts`` layout decides.
    """
    accounts = document.get(STATE_KEY_ACCOUNTS)
    active = document.get(STATE_KEY_ACTIVE_ACCOUNT)
    if accounts is None and active is None:
        return [], None
    if accounts is not None and not isinstance(accounts, dict):
        return [], "account_invalid"
    if active is not None and not isinstance(active, str):
        return [], "account_invalid"
    records = accounts if isinstance(accounts, dict) else {}
    named: list[str] = [active] if _non_empty(active) else []
    for user_id, info in records.items():
        if (
            isinstance(user_id, str)
            and user_id
            and isinstance(info, dict)
            and _non_empty(info.get("email"))
            and user_id not in named
        ):
            named.append(user_id)
    proven: list[tuple[str, str]] = []
    for user_id in named:
        record = records.get(user_id)
        if isinstance(record, dict) and isinstance(record.get("email"), str) and not record["email"].strip():
            continue  # a logged-out account: cleaned in place, its tokens are leftovers
        if not _has_token(document, user_id):
            continue
        if not (isinstance(record, dict) and _non_empty(record.get("email"))):
            return [], "account_invalid"
        proven.append((user_id, record["email"].strip()))
    if not proven:
        return [], "unauthenticated"
    return proven, None


def validate_profile_document(
    document: Any,
    *,
    expected_server_url: str | None = None,
    expected_account: str | None = None,
) -> str:
    """Return ``"ok"`` or a value-free reason code for one parsed ``data.json``.

    An authenticated Bitwarden CLI profile names its logged-in accounts with
    a stored credential.  In the stateVersion >= 60 layout that is a
    non-empty ``global_account_activeAccountId`` (or a
    ``global_account_accounts`` entry with a non-empty email) plus a token
    under ``user_<userId>_token_accessToken`` or ``..._refreshToken``; in the
    legacy layout a non-empty ``authenticatedAccounts`` list whose ids each
    have a record holding a profile with the account email.  A blank default
    (the file the CLI writes for a new or logged-out profile, including the
    one it reinitialises after finding corrupt JSON) proves no account in
    either layout, so it is never mistaken for a usable backup.  When a server
    URL or account is configured, a profile pointing elsewhere is rejected as
    well; the server check reads the active account's environment and fails
    closed when it does not name the configured origin.
    """
    if not isinstance(document, dict) or not document:
        return "invalid_json"
    flat_emails, flat_reason = _flat_key_accounts(document)
    if flat_reason == "account_invalid":
        return "account_invalid"
    accounts = document.get("authenticatedAccounts")
    legacy_named = (
        isinstance(accounts, list)
        and bool(accounts)
        and all(isinstance(account, str) and account for account in accounts)
    )
    if not legacy_named and not flat_emails:
        return "unauthenticated"
    emails: list[str] = [email for _user_id, email in flat_emails]
    if legacy_named:
        for user_id in accounts:
            profile = _account_profile(document.get(user_id), user_id)
            if profile is not None:
                emails.append(str(profile["email"]))
    if not emails:
        return "account_invalid"
    if expected_server_url is not None:
        active_user_id = flat_emails[0][0] if flat_emails else None
        environment = _active_environment(document, active_user_id)
        if _server_state(environment, _expected_origin(expected_server_url)) == "wrong_server":
            return "wrong_server"
    if expected_account is not None:
        wanted = expected_account.casefold()
        if not any(email.strip().casefold() == wanted for email in emails):
            return "wrong_account"
    return "ok"


def validate_profile_bytes(
    raw: bytes,
    *,
    expected_server_url: str | None = None,
    expected_account: str | None = None,
) -> str:
    """Validate one ``data.json`` document from its bytes; see :func:`validate_profile_document`."""
    if b"\x00" in raw:
        return "invalid_json"
    try:
        document = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        return "invalid_json"
    try:
        return validate_profile_document(
            document,
            expected_server_url=expected_server_url,
            expected_account=expected_account,
        )
    finally:
        del document


def validate_profile_file(
    path: Path,
    *,
    expected_server_url: str | None = None,
    expected_account: str | None = None,
    require_mode: int | None = None,
) -> ProfileVerdict:
    """Validate the ``data.json``-shaped file at ``path`` without retaining its content."""
    result = _read_private_regular_file(path, limit=MAX_PROFILE_BYTES, exact_mode=require_mode)
    if isinstance(result, str):
        return ProfileVerdict(result)
    raw, _st = result
    reason = validate_profile_bytes(
        raw,
        expected_server_url=expected_server_url,
        expected_account=expected_account,
    )
    return ProfileVerdict(reason, len(raw))


# --------------------------------------------------------------------------- #
# File access
# --------------------------------------------------------------------------- #


def _signature(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns), int(st.st_ctime_ns))


def _read_private_regular_file(
    path: Path, *, limit: int, exact_mode: int | None
) -> tuple[bytes, os.stat_result] | str:
    """Read a regular file owned by the effective UID without following symlinks.

    Returns the content and its ``fstat`` result, or a value-free reason code
    (``missing``, ``unsafe``, ``too_large``, ``unreadable``).  The read is
    bounded at ``limit`` bytes and never blocks on a non-regular file.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unsafe"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return "unsafe"
        if exact_mode is not None and stat.S_IMODE(st.st_mode) != exact_mode:
            return "unsafe"
        if st.st_size > limit:
            return "too_large"
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            return "too_large"
        return b"".join(chunks), st
    except OSError:
        return "unreadable"
    finally:
        os.close(fd)


def _unlink_quietly(path: Path) -> None:
    try:
        os.unlink(os.fspath(path))
    except OSError:
        pass


def _close_quietly(fd: int) -> None:
    try:
        os.close(fd)
    except BaseException:
        pass


def _writable_destination(st: os.stat_result) -> bool:
    """Whether an existing destination may be replaced: a regular file owned by the euid."""
    return stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()


def _fsync_directory(directory: Path) -> None:
    """Make a completed rename durable; the failure is typed once the file is in place."""
    try:
        dir_fd = os.open(os.fspath(directory), os.O_RDONLY)
    except OSError as exc:
        raise AtomicWritePostReplaceError("post_replace_dir_open_failed") from exc
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            raise AtomicWritePostReplaceError("post_replace_sync_failed") from exc
    finally:
        try:
            os.close(dir_fd)
        except OSError as exc:
            raise AtomicWritePostReplaceError("post_replace_dir_close_failed") from exc


def atomic_write_0600(path: Path, data: bytes, *, root: Path) -> None:
    """Replace ``path`` with ``data`` through a 0600 temp file, fsync, and rename.

    The same durable sequence as :func:`garak.security.atomic_write_private_file`
    (write, flush, ``fsync``, ``chmod 0600``, ``os.replace``, directory
    ``fsync``), except that the destination may be a Bitwarden CLI-owned file
    whose mode is not trusted: the replacement is always a freshly created
    0600 file, which also repairs a permissive mode.  The parent directory
    must be a private 0700 directory owned by the effective UID; a symlink at
    the destination is never written through, and an existing destination must
    be a regular file owned by the effective UID (a missing one is fine).  Any
    failure, before or after the rename, removes the temp file so no
    secret-bearing ``.tmp`` file is ever left behind.
    """
    validate_private_dir(path.parent, root=root)
    if path.is_symlink():
        raise SecurityPathError("path", "symlink")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise SecurityPathError("path", "unavailable") from exc
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise SecurityPathError("path", "not_regular")
        if st.st_uid != os.geteuid():
            raise SecurityPathError("path", "wrong_owner")
    tmp_path = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(os.fspath(tmp_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("short_write")
            written += count
        os.fsync(fd)
    except BaseException:
        _close_quietly(fd)
        _unlink_quietly(tmp_path)
        raise
    try:
        os.close(fd)
    except BaseException:
        _unlink_quietly(tmp_path)
        raise
    try:
        os.replace(tmp_path, path)
    except BaseException:
        _unlink_quietly(tmp_path)
        raise
    _fsync_directory(path.parent)


# --------------------------------------------------------------------------- #
# Guard
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class _CacheEntry:
    signature: tuple[int, int, int, int, int]
    verdict: ProfileVerdict
    digest: bytes | None


@dataclass(frozen=True)
class _Snapshot:
    verdict: ProfileVerdict
    digest: bytes | None
    data: bytes | None


@dataclass(frozen=True)
class _Outcome:
    """State of data.json after one protection pass."""

    valid: bool
    restored: bool


class ProfileGuard:
    """Disk floor, validation, last-known-good backup, and restore for one profile.

    ``before_bw`` and ``after_bw`` bracket every ``bw`` invocation.  Every
    method runs while the adapter holds its in-process lock and the
    cross-process profile flock; the guard adds no locking of its own.
    """

    def __init__(self, config: GarakConfig) -> None:
        self._profile_dir = config.bw_appdata_dir
        self._data_path = config.bw_appdata_dir / PROFILE_FILE_NAME
        self._lkg_path = config.bw_appdata_dir / LKG_FILE_NAME
        self._root = config.home_dir
        self._expected_server_url: str | None = config.vault_url
        self._expected_account: str | None = config.vault_account
        self._min_free_bytes = int(config.min_free_disk_bytes)
        self._sink: Callable[[dict[str, Any]], None] | None = None
        # Last validated data.json, keyed by its (dev, ino, size, mtime, ctime)
        # so an unchanged file is never re-read or re-parsed.
        self._cache: _CacheEntry | None = None
        self._lkg_digest: bytes | None = None
        # The backup file we last wrote or validated, by the same signature, so
        # an in-place rewrite (truncation, a blank default written over it) is
        # noticed even though owner, mode, and inode are unchanged.
        self._lkg_signature: tuple[int, int, int, int, int] | None = None
        self._lkg_known = False
        self._startup_done = False
        # Whether data.json was a valid profile when the current bw command
        # started, so a command that damages it is failed even without a
        # backup to restore from.  False until a pre-command check observed
        # a valid profile: no transition is claimed without that evidence.
        self._valid_before = False
        self.settle_seconds = RESTORE_SETTLE_SECONDS
        self.lkg_save_count = 0
        self.lkg_restore_count = 0
        self.low_disk_refusals = 0
        self._lkg_saved_reported = False
        self._no_backup_reported = False

    # -- wiring --------------------------------------------------------------- #

    def set_event_sink(self, sink: Callable[[dict[str, Any]], None] | None) -> None:
        """Set the audit sink for profile events (each event is a value-free dict)."""
        self._sink = sink

    @property
    def data_path(self) -> Path:
        return self._data_path

    @property
    def lkg_path(self) -> Path:
        return self._lkg_path

    @property
    def min_free_bytes(self) -> int:
        return self._min_free_bytes

    # -- entry points --------------------------------------------------------- #

    def startup(self) -> None:
        """Validate the on-disk profile once and restore it from the backup if damaged."""
        valid = self._protect("startup").valid
        self._valid_before = valid
        # Only a completed pass counts: a pass that raised is repeated by the
        # first command instead of being skipped as already done.
        self._startup_done = True

    def before_bw(self, command: str) -> None:
        """Run before ``bw <command>`` starts; raises ``VaultLowDiskError`` below the floor.

        The first call in a process is the startup check (labelled as such in
        its events); later calls protect this command.  A damaged profile is
        repaired before the free-space floor is consulted, so refusing a
        write never leaves a repair undone.  A file damaged moments ago may be
        an operator's manual ``bw`` mid-write, so it is given the settle
        window before it is treated as damaged.
        """
        if self._startup_done:
            self._valid_before = self._protect(command).valid
        else:
            self.startup()
        if command not in READ_ONLY_COMMANDS:
            self._enforce_disk_floor(command)

    def after_bw(self, command: str) -> bool:
        """Run after ``bw <command>`` finished or failed.

        Returns True when the command must not be trusted because bw damaged
        data.json: the file was restored from the backup, or it was valid when
        the command started and is not any more (no backup to restore from).
        A profile that was already unusable keeps the CLI's own answer.  The
        writer that just exited is garakd's own child, so a freshly modified
        damaged file is repaired at once rather than after the settle window.
        """
        outcome = self._protect(command, settle=False)
        return outcome.restored or (self._valid_before and not outcome.valid)

    # -- metrics -------------------------------------------------------------- #

    def backup_age_seconds(self) -> float | None:
        try:
            st = os.lstat(self._lkg_path)
        except OSError:
            return None
        return max(0.0, time.time() - st.st_mtime)

    def metrics(self) -> dict[str, Any]:
        return {
            "profile_backup_age_seconds": self.backup_age_seconds(),
            "profile_backup_saves": self.lkg_save_count,
            "profile_restores": self.lkg_restore_count,
            "low_disk_refusals": self.low_disk_refusals,
        }

    # -- internals ------------------------------------------------------------ #

    def _emit(self, reason: str, *, result: str = "ok", **extra: Any) -> None:
        if self._sink is None:
            return
        event: dict[str, Any] = {"result": result, "reason": reason}
        event.update(extra)
        try:
            self._sink(event)
        except Exception:
            # Profile protection must never fail a vault operation because an
            # audit consumer did.
            pass

    def _enforce_disk_floor(self, command: str) -> None:
        minimum = self._min_free_bytes
        if minimum <= 0:
            return
        try:
            free = free_disk_bytes(self._profile_dir)
        except OSError:
            self.low_disk_refusals += 1
            self._emit(
                "disk_unavailable",
                result="error",
                command=command,
                free_bytes=None,
                min_free_bytes=minimum,
            )
            raise VaultLowDiskError("disk_unavailable")
        if free < minimum:
            self.low_disk_refusals += 1
            self._emit(
                "low_disk",
                result="error",
                command=command,
                free_bytes=free,
                min_free_bytes=minimum,
            )
            raise VaultLowDiskError("low_disk")

    def _inspect_data(self, *, force: bool = False) -> _Snapshot:
        """Validate data.json; an unchanged file reuses the cached verdict.

        Content is returned only when the file was read in this call.  The
        cache is keyed by (dev, ino, size, mtime, ctime) so a file that did not
        change is neither re-read nor re-parsed.
        """
        path = self._data_path
        try:
            st = os.lstat(path)
        except OSError:
            return _Snapshot(ProfileVerdict("missing"), None, None)
        signature = _signature(st)
        cached = self._cache
        if cached is not None and cached.signature == signature and not force:
            return _Snapshot(cached.verdict, cached.digest, None)
        result = _read_private_regular_file(path, limit=MAX_PROFILE_BYTES, exact_mode=None)
        if isinstance(result, str):
            return _Snapshot(ProfileVerdict(result), None, None)
        raw, fst = result
        signature = _signature(fst)
        cached = self._cache
        if cached is not None and cached.signature == signature:
            # The file did not change between lstat and open.
            return _Snapshot(cached.verdict, cached.digest, raw if cached.verdict.valid else None)
        reason = validate_profile_bytes(
            raw,
            expected_server_url=self._expected_server_url,
            expected_account=self._expected_account,
        )
        digest = hashlib.sha256(raw).digest() if reason == "ok" else None
        self._cache = _CacheEntry(signature, ProfileVerdict(reason, len(raw)), digest)
        return _Snapshot(ProfileVerdict(reason, len(raw)), digest, raw if digest else None)

    def _inspect_lkg(self) -> _Snapshot:
        """Read and validate the backup; it must be a 0600 file owned by the euid."""
        self._lkg_signature = None
        result = _read_private_regular_file(
            self._lkg_path, limit=MAX_PROFILE_BYTES, exact_mode=0o600
        )
        if isinstance(result, str):
            return _Snapshot(ProfileVerdict(result), None, None)
        raw, st = result
        reason = validate_profile_bytes(
            raw,
            expected_server_url=self._expected_server_url,
            expected_account=self._expected_account,
        )
        if reason != "ok":
            return _Snapshot(ProfileVerdict(reason, len(raw)), None, None)
        self._lkg_signature = _signature(st)
        return _Snapshot(ProfileVerdict("ok", len(raw)), hashlib.sha256(raw).digest(), raw)

    def _protect(self, command: str, *, settle: bool = True) -> _Outcome:
        """Keep the backup current, or restore data.json from it."""
        snapshot = self._inspect_data()
        if not snapshot.verdict.valid:
            return self._restore(command, snapshot.verdict.reason, settle=settle)
        self._keep_backup_current(command, snapshot)
        return _Outcome(valid=True, restored=False)

    def _keep_backup_current(self, command: str, snapshot: _Snapshot) -> None:
        """Write the backup when it does not already hold this valid content."""
        if snapshot.digest is None or self._lkg_is_current(snapshot.digest):
            return
        if snapshot.data is None:
            snapshot = self._inspect_data(force=True)
        if (
            snapshot.verdict.valid
            and snapshot.data is not None
            and snapshot.digest is not None
        ):
            self._write_lkg(command, snapshot)

    def _lkg_is_current(self, digest: bytes) -> bool:
        """Whether the backup on disk already holds exactly this content."""
        if self._lkg_digest == digest and self._lkg_present():
            return True
        if not self._lkg_known:
            # First look in this process: do not rewrite an already-current backup.
            self._lkg_known = True
            backup = self._inspect_lkg()
            if backup.verdict.valid and backup.digest is not None:
                self._lkg_digest = backup.digest
                if backup.digest == digest:
                    return True
        return False

    def _lkg_present(self) -> bool:
        """Cheap check that the backup is still the 0600 regular file we wrote or validated.

        Owner, mode, and the (dev, ino, size, mtime, ctime) signature must all
        match what was last written or inspected, so a file rewritten in place
        (truncated, or overwritten with a blank default) is not mistaken for
        the backup merely because its inode and mode survived.
        """
        try:
            st = os.lstat(self._lkg_path)
        except OSError:
            self._lkg_known = False
            return False
        if (
            not stat.S_ISREG(st.st_mode)
            or stat.S_IMODE(st.st_mode) != 0o600
            or st.st_uid != os.geteuid()
            or self._lkg_signature is None
            or _signature(st) != self._lkg_signature
        ):
            self._lkg_known = False
            return False
        return True

    def _write_lkg(self, command: str, snapshot: _Snapshot) -> None:
        assert snapshot.data is not None and snapshot.digest is not None
        try:
            atomic_write_0600(self._lkg_path, snapshot.data, root=self._root)
            self._lkg_signature = _signature(os.lstat(self._lkg_path))
        except Exception:
            self._lkg_digest = None
            self._lkg_signature = None
            self._lkg_known = False
            self._emit(
                "lkg_save_failed",
                result="error",
                command=command,
                size_bytes=len(snapshot.data),
            )
            return
        self._lkg_digest = snapshot.digest
        self._lkg_known = True
        self.lkg_save_count += 1
        self._no_backup_reported = False
        if not self._lkg_saved_reported:
            # One durable marker per save stretch; freshness itself is a metric.
            self._lkg_saved_reported = True
            self._emit("lkg_saved", command=command, size_bytes=len(snapshot.data))

    def _freshly_modified(self) -> bool:
        """Whether data.json was modified moments ago (and not merely stamped in the future)."""
        try:
            st = os.lstat(self._data_path)
        except OSError:
            return False
        age = time.time() - st.st_mtime
        return 0 <= age < FRESH_MODIFICATION_SECONDS

    def _refuse_unsafe(self, command: str) -> _Outcome:
        """Never write over a data.json that is not a regular file of ours."""
        if not self._no_backup_reported:
            self._no_backup_reported = True
            self._emit(
                "lkg_restore_failed",
                result="error",
                command=command,
                profile_state="unsafe",
                backup_state="not_consulted",
            )
        return _Outcome(valid=False, restored=False)

    def _restore(self, command: str, reason: str, *, settle: bool) -> _Outcome:
        if reason == "unsafe":
            # Not a regular owner-owned file (symlink, device, foreign owner):
            # never write over whatever an operator put there.
            return self._refuse_unsafe(command)
        if reason != "missing" and settle and self.settle_seconds > 0 and self._freshly_modified():
            # Another writer may be mid-write; give it a moment before
            # treating the file as damaged.
            time.sleep(self.settle_seconds)
            snapshot = self._inspect_data()
            if snapshot.verdict.valid:
                self._keep_backup_current(command, snapshot)
                return _Outcome(valid=True, restored=False)
            reason = snapshot.verdict.reason
            if reason == "unsafe":
                # Swapped for a symlink, device, or foreign file while we waited.
                return self._refuse_unsafe(command)
        backup = self._inspect_lkg()
        if not backup.verdict.valid or backup.data is None or backup.digest is None:
            if reason != "missing" and not self._no_backup_reported:
                self._no_backup_reported = True
                self._emit(
                    "lkg_restore_failed",
                    result="error",
                    command=command,
                    profile_state=reason,
                    backup_state=backup.verdict.reason,
                )
            return _Outcome(valid=False, restored=False)
        try:
            atomic_write_0600(self._data_path, backup.data, root=self._root)
        except Exception:
            self._cache = None
            self._emit(
                "lkg_restore_failed",
                result="error",
                command=command,
                profile_state=reason,
                backup_state="ok",
            )
            return _Outcome(valid=False, restored=False)
        self._cache = None
        try:
            st = os.lstat(self._data_path)
        except OSError:
            pass
        else:
            self._cache = _CacheEntry(
                _signature(st), ProfileVerdict("ok", backup.verdict.size_bytes), backup.digest
            )
        self._lkg_digest = backup.digest
        self._lkg_known = True
        self._lkg_saved_reported = False
        self._no_backup_reported = False
        self.lkg_restore_count += 1
        self._emit(
            "lkg_restored",
            command=command,
            profile_state=reason,
            size_bytes=len(backup.data),
        )
        return _Outcome(valid=True, restored=True)


__all__ = [
    "CLOUD_REGION_API_URLS",
    "LKG_FILE_NAME",
    "MAX_PROFILE_BYTES",
    "PROFILE_FILE_NAME",
    "READ_ONLY_COMMANDS",
    "STATE_KEY_ACCOUNTS",
    "STATE_KEY_ACTIVE_ACCOUNT",
    "STATE_KEY_ENVIRONMENT",
    "ProfileGuard",
    "ProfileVerdict",
    "atomic_write_0600",
    "free_disk_bytes",
    "user_state_key",
    "validate_profile_bytes",
    "validate_profile_document",
    "validate_profile_file",
]
