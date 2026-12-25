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
environment under ``global.environment``.  A file is a valid profile when its
layout proves a logged-in account the way the CLI's own ``AuthService`` does
(see :func:`validate_profile_document`).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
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
# The earliest state version that keeps accounts and credentials under the
# flat keys (migration 60); every layout decision for such a file is made by
# the flat keys alone.
FLAT_KEY_LAYOUT_STATE_VERSION = 60
# A cloud region resolves to its own hosts whatever ``urls`` says: the CLI
# stores ``urls: null`` (or an all-null record) for a cloud account and derives
# every URL from the region at run time.  The region accepts the hosts the CLI
# itself uses for it: the bare domain (what ``bw config server
# https://bitwarden.com`` records as the region), the web vault, and the API.
CLOUD_REGION_URLS = {
    "US": ("https://bitwarden.com", "https://vault.bitwarden.com", "https://api.bitwarden.com"),
    "EU": ("https://bitwarden.eu", "https://vault.bitwarden.eu", "https://api.bitwarden.eu"),
}
# Keys of an environment block that are not the server's own URLs.
_ENVIRONMENT_NON_URL_KEYS = frozenset({"region", "urls", "selfHosted", "cloud"})


def user_state_key(user_id: str, state: str, key: str) -> str:
    """The CLI's per-account state-provider key, ``user_<userId>_<state>_<key>``."""
    return f"user_{user_id}_{state}_{key}"


# --------------------------------------------------------------------------- #
# Free space
# --------------------------------------------------------------------------- #


def _nearest_existing_directory(path: Path) -> tuple[Path, os.stat_result]:
    """The nearest existing ancestor of ``path`` with its ``lstat`` result.

    A symlink or a non-directory at that ancestor is refused rather than
    followed; a walk longer than ``_MAX_PARENT_WALK`` or no existing ancestor
    at all fails the same way.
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
        return candidate, st
    raise OSError("no existing directory")


def _reject_symlink_components(path: Path, *, root: Path | None) -> None:
    """Raise ``OSError`` when a component of ``path`` from ``root`` down is a symlink.

    ``lstat`` and ``O_NOFOLLOW`` inspect only the last component of a path, so
    a directory swapped in above the one being measured would otherwise be
    followed unnoticed.  With ``root`` every existing component from ``root``
    (inclusive) down to ``path`` must be a real directory, the same stretch
    :func:`garak.security.validate_private_dir` inspects; without it only
    ``path`` itself is checked.  Components that do not exist are skipped, as
    ``path`` may reach below its nearest existing ancestor.
    """
    components = [path]
    if root is not None:
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = None
        if relative is not None:
            parts = relative.parts
            components = [root, *(root / Path(*parts[:index]) for index in range(1, len(parts) + 1))]
    for component in components:
        try:
            st = os.lstat(component)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise OSError("symlink in path")


def _open_directory_nofollow(directory: Path, st: os.stat_result) -> int:
    """Open ``directory`` without following a symlink, proving it is the directory ``st`` describes.

    Returns the descriptor, which refers to the very directory that was
    inspected: a path swapped for a symlink is refused by ``O_NOFOLLOW`` and
    one swapped for another directory by the identity check.  ``O_DIRECTORY``
    makes a non-directory fail the open itself.
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(os.fspath(directory), flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISDIR(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            st.st_dev,
            st.st_ino,
        ):
            raise OSError("directory changed while it was opened")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return fd


def free_disk_bytes(path: Path, *, root: Path | None = None) -> int:
    """Bytes available to the current user on the filesystem holding ``path``.

    ``path`` need not exist yet (a fresh install has no ``bw-profile/``): the
    nearest existing ancestor is measured instead.  That ancestor is opened
    without following a symlink and measured through the descriptor
    (``fstatvfs``), so the figure describes the very directory that was
    inspected and a swap between the inspection and the measurement cannot
    redirect it; with ``root``, every component from ``root`` down must be a
    real directory as well.  Fails closed with ``OSError`` when the ancestor
    is not a directory or is a symlink, when it cannot be inspected, or when
    no ancestor exists at all.
    """
    directory, st = _nearest_existing_directory(path)
    _reject_symlink_components(path, root=root)
    fd = _open_directory_nofollow(directory, st)
    try:
        usage = os.fstatvfs(fd)
    finally:
        os.close(fd)
    return int(usage.f_bavail) * int(usage.f_frsize)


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
    """The origin a configured server URL names, or None when none is configured.

    Raises ``ValueError`` for a configured URL that is not a usable http(s)
    origin: a server that cannot be named cannot be matched either, so the
    caller fails closed instead of skipping the comparison.
    """
    if url is None or not url.strip():
        return None
    origin = _url_origin(url)
    if origin is None:
        raise ValueError("malformed_server_url")
    return origin


_CLOUD_REGION_ORIGINS = {
    region: frozenset(_url_origin(url) for url in urls)
    for region, urls in CLOUD_REGION_URLS.items()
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


def _base_origin(block: Any) -> tuple[bool, tuple[str, str, int] | None]:
    """``(stored, origin)`` for the ``base`` URL on ``block``.

    ``stored`` is True once a non-blank ``base`` string is stored: the CLI
    derives every other URL from it, so it is the server whether or not it
    parses, and one that does not (``origin`` None) is a server that cannot
    be the configured one.  Absent, null, or blank stores no base URL
    (``stored`` False).
    """
    if not isinstance(block, dict) or not isinstance(block.get("base"), str):
        return False, None
    if not block["base"].strip():
        return False, None
    return True, _url_origin(block["base"])


def _server_state(
    environment: Any,
    expected: tuple[str, str, int],
    legacy_urls: Any = None,
) -> str:
    """Compare the active environment's server with the configured origin.

    Returns ``"ok"`` or ``"wrong_server"``; the check fails closed.  The
    region decides first: ``US`` and ``EU`` resolve to their own cloud hosts
    even when ``urls`` is empty or all null, and any URLs stored beside such a
    region are stale leftovers that are ignored.  A self-hosted (or unnamed)
    region names its server by the ``base`` URL: whichever of ``urls.base``,
    the legacy ``selfHosted`` record, the legacy ``global.environmentUrls``
    record, or ``base`` directly on the block (as older CLIs stored it)
    holds one decides alone, since the CLI
    derives every other URL from it, so an auxiliary URL (``icons``,
    ``notifications``) can never vouch for a server the base URL points away
    from, nor excuse a ``base`` that is not a usable URL at all: that is
    ``wrong_server`` outright.  Only when no record stores a base URL (absent,
    null, or blank) do the remaining stored URLs count, taken from ``urls``,
    ``selfHosted``, URLs placed directly on the block, and the legacy
    ``global.environmentUrls`` record.  With no environment record at all, or
    none holding a usable URL, there is no match.  Origins are compared
    rather than exact strings because the CLI stores several path-suffixed
    URLs (``/api``, ``/identity``, ``/icons``) for one server.
    """
    block = environment if isinstance(environment, dict) else {}
    region = block.get("region")
    if isinstance(region, str):
        cloud = _CLOUD_REGION_ORIGINS.get(region.strip().upper())
        if cloud is not None:
            return "ok" if expected in cloud else "wrong_server"
    urls = block.get("urls")
    # Every record that may hold the server's own URLs, most specific first.
    for record in (urls, block.get("selfHosted"), legacy_urls, block):
        stored, base = _base_origin(record)
        if stored:
            return "ok" if base == expected else "wrong_server"
    origins = _named_origins(
        urls,
        block.get("selfHosted"),
        legacy_urls,
        *(value for key, value in block.items() if key not in _ENVIRONMENT_NON_URL_KEYS),
    )
    if not origins:
        return "wrong_server"
    return "ok" if expected in origins else "wrong_server"


def _active_environment(document: dict[str, Any], user_id: str | None) -> tuple[Any, Any]:
    """The environment block that governs the active account, and the legacy URL record.

    The state version decides the layout and the layout alone decides where
    the environment is read, exactly as it does for the account.  A
    stateVersion >= 60 document keeps it under
    ``user_<userId>_environment_environment`` and nowhere else: the CLI of
    that version consults no other record, so a
    ``global_environment_environment`` left beside a missing or empty
    per-account key never stands in for it (``bw status`` reports a null
    ``serverUrl`` for such a profile, which the broker and doctor both
    refuse).  A legacy document keeps it under ``global.environment``, with
    the server's URLs possibly in the sibling ``global.environmentUrls``.
    Nothing crosses over between the two.  The second item is that legacy
    record; it accompanies the legacy block only.
    """
    if _flat_layout_governs(document):
        if user_id is None:
            return None, None
        return document.get(user_state_key(user_id, ENVIRONMENT_STATE, "environment")), None
    global_state = document.get("global")
    if not isinstance(global_state, dict):
        return None, None
    return global_state.get("environment"), global_state.get("environmentUrls")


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


def _has_access_token(document: dict[str, Any], user_id: str) -> bool:
    """Whether the credential the CLI's ``AuthService`` requires is stored for ``user_id``.

    ``AuthService.authStatusFor$`` asks only for ``user_<userId>_token_accessToken``:
    a missing access token means logged out, and a lingering refresh token
    changes nothing.
    """
    return _non_empty(document.get(user_state_key(user_id, TOKEN_STATE, "accessToken")))


def _flat_layout_governs(document: dict[str, Any]) -> bool:
    """Whether the stateVersion >= 60 flat-key layout decides this document.

    From migration 60 on the CLI knows only the flat keys: it ignores
    ``authenticatedAccounts`` and, when migrating an older file, rebuilds the
    flat keys from it.  So a file that declares such a version is judged by
    the flat keys alone, and every other file by the legacy layout.
    """
    version = document.get("stateVersion")
    return (
        isinstance(version, int)
        and not isinstance(version, bool)
        and version >= FLAT_KEY_LAYOUT_STATE_VERSION
    )


def _active_flat_account(document: dict[str, Any]) -> tuple[str, str] | str:
    """The account the CLI would act on in the stateVersion >= 60 layout.

    Mirrors ``bw`` 2026.1.0 exactly.  The CLI acts on the account named by
    ``global_account_activeAccountId`` alone (``AccountService.activeAccount$``)
    and, without that id, reports ``unauthenticated`` whatever other account
    records or tokens are stored; with it, ``AuthService.authStatusFor$``
    reports logged out unless ``user_<id>_token_accessToken`` is stored.  No
    other account's record is consulted, so an inactive account's token or
    email never stands in for the active one's.

    Returns ``(user_id, email)``; ``account_invalid`` for a malformed record
    (or an active account without a usable email); ``unauthenticated`` when the
    active account is not logged in, including the record ``bw logout``
    leaves cleaned in place with an empty email.
    """
    accounts = document.get(STATE_KEY_ACCOUNTS)
    active = document.get(STATE_KEY_ACTIVE_ACCOUNT)
    if accounts is not None and not isinstance(accounts, dict):
        return "account_invalid"
    if active is not None and not isinstance(active, str):
        return "account_invalid"
    if not _non_empty(active):
        return "unauthenticated"
    if not _has_access_token(document, active):
        return "unauthenticated"
    record = accounts.get(active) if isinstance(accounts, dict) else None
    if isinstance(record, dict) and isinstance(record.get("email"), str) and not record["email"].strip():
        return "unauthenticated"  # logged out and cleaned in place: its token is a leftover
    if not (isinstance(record, dict) and _non_empty(record.get("email"))):
        return "account_invalid"
    return active, record["email"].strip()


def _legacy_named(document: dict[str, Any]) -> bool:
    """Whether the legacy layout names at least one account id."""
    accounts = document.get("authenticatedAccounts")
    return (
        isinstance(accounts, list)
        and bool(accounts)
        and all(isinstance(account, str) and account for account in accounts)
    )


def _legacy_emails(document: dict[str, Any]) -> list[str]:
    """Emails of the accounts the legacy layout names that have a profile record."""
    emails: list[str] = []
    for user_id in document["authenticatedAccounts"]:
        profile = _account_profile(document.get(user_id), user_id)
        if profile is not None:
            emails.append(str(profile["email"]))
    return emails


def validate_profile_document(
    document: Any,
    *,
    expected_server_url: str | None = None,
    expected_account: str | None = None,
) -> str:
    """Return ``"ok"`` or a value-free reason code for one parsed ``data.json``.

    An authenticated Bitwarden CLI profile proves a logged-in account the way
    the CLI itself decides.  In the stateVersion >= 60 layout that is a
    non-empty ``global_account_activeAccountId`` with a non-empty
    ``user_<id>_token_accessToken`` and an account record holding the email;
    no other account's record counts, and a refresh token alone proves
    nothing.  In the legacy layout it is a non-empty ``authenticatedAccounts``
    list whose ids each have a record holding a profile with the account
    email.  A blank default (the file the CLI writes for a new or logged-out
    profile, including the one it reinitialises after finding corrupt JSON)
    proves no account in either layout, so it is never mistaken for a usable
    backup.  When a server URL or account is configured, a profile pointing
    elsewhere is rejected as well; the server check reads the active account's
    environment and fails closed when it does not name the configured origin
    or when the configured URL itself is not a usable origin.
    """
    if not isinstance(document, dict) or not document:
        return "invalid_json"
    active_user_id: str | None = None
    if _flat_layout_governs(document):
        account = _active_flat_account(document)
        if isinstance(account, str):
            return account
        active_user_id, email = account
        emails = [email]
    else:
        if not _legacy_named(document):
            return "unauthenticated"
        emails = _legacy_emails(document)
        if not emails:
            return "account_invalid"
    if expected_server_url is not None and expected_server_url.strip():
        try:
            expected = _expected_origin(expected_server_url)
        except ValueError:
            return "wrong_server"  # a configured server that cannot be named is never matched
        environment, legacy_urls = _active_environment(document, active_user_id)
        if _server_state(environment, expected, legacy_urls) == "wrong_server":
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

# Identity of a file for the guard's caches: device, inode, mode, owner, size,
# and both timestamps.
_Signature = tuple[int, ...]


def _signature(st: os.stat_result) -> _Signature:
    """What a cached verdict or backup is keyed by.

    Mode and owner are carried explicitly, not left to ``st_ctime_ns`` to
    reveal: a ``chmod`` or ``chown`` is then noticed even on a filesystem
    whose timestamp granularity would hide it in the same tick as the read
    that cached the verdict, at no extra syscall.
    """
    return (
        int(st.st_dev),
        int(st.st_ino),
        int(st.st_mode),
        int(st.st_uid),
        int(st.st_size),
        int(st.st_mtime_ns),
        int(st.st_ctime_ns),
    )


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


def _replacement_refusal(st: os.stat_result | None) -> str | None:
    """Why an existing destination may not be replaced, or None when it may.

    Only a regular file owned by the effective UID is replaced; a missing
    destination (``st`` is None) is fine.  The reason is a
    ``SecurityPathError`` reason code.
    """
    if st is None:
        return None
    if not stat.S_ISREG(st.st_mode):
        return "not_regular"
    if st.st_uid != os.geteuid():
        return "wrong_owner"
    return None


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
        refusal = _replacement_refusal(st)
        if refusal is not None:
            raise SecurityPathError("path", refusal)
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
    signature: _Signature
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
    #: data.json is not a regular file of ours (a symlink, a FIFO or device, a
    #: directory, a foreign-owned file) or cannot be inspected at all.  The
    #: backup was not written over it, and no ``bw`` command may be started
    #: against it: the CLI would read or rewrite whatever the path leads to.
    unsafe: bool = False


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
        # Last validated data.json, keyed by its (dev, ino, mode, uid, size,
        # mtime, ctime) signature so an unchanged file is never re-read or
        # re-parsed.
        self._cache: _CacheEntry | None = None
        self._lkg_digest: bytes | None = None
        # The backup file we last wrote or validated, by the same signature, so
        # an in-place rewrite (truncation, a blank default written over it) is
        # noticed even though owner, mode, and inode are unchanged.
        self._lkg_signature: _Signature | None = None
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
        """Validate the on-disk profile once and restore it from the backup if damaged.

        Raises ``SecurityPathError`` for an unsafe profile directory or
        data.json (see :meth:`before_bw`).  Only a completed pass counts as
        done: one that raised is repeated by the first ``bw`` command instead
        of being skipped as already done.
        """
        self._protect_pass("startup")
        self._startup_done = True

    def before_bw(self, command: str) -> None:
        """Run before ``bw <command>`` starts.

        Raises ``VaultLowDiskError`` below the floor, and
        ``SecurityPathError("path", "unsafe")`` when data.json is unsafe:
        not a regular file owned by the effective UID (a symlink, a FIFO or
        device, a directory, a foreign-owned file) or not inspectable at all.
        Such a file is never written over (the backup is not consulted) and
        the refusal is audited once as ``lkg_restore_failed``; nor is ``bw``
        started against it, since the CLI would read or rewrite whatever the
        path leads to (it follows symlinks and blocks on a FIFO), where
        doctor and this guard both refuse to.  Read-only commands and a
        disabled floor included.

        The first call in a process is the startup check (labelled as such in
        its events); later calls protect this command.  A damaged profile is
        repaired before the free-space floor is consulted, so refusing a
        write never leaves a repair undone.  A file damaged moments ago may be
        an operator's manual ``bw`` mid-write, so it is given the settle
        window before it is treated as damaged.
        """
        if self._startup_done:
            self._protect_pass(command)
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
        file's state never raises here: an unsafe data.json is left exactly
        as bw or an operator left it, reported True when the profile was
        valid before the command, and the next ``before_bw`` refuses to run
        bw against it.  The writer that just exited is garakd's own child, so
        a freshly modified damaged file is repaired at once rather than after
        the settle window.
        """
        outcome = self._protect(command, settle=False)
        return outcome.restored or (self._valid_before and not outcome.valid)

    # -- metrics -------------------------------------------------------------- #

    def backup_age_seconds(self) -> float | None:
        """Age of the backup, or None unless it is a 0600 regular file of ours in a private directory.

        A symlink, a directory, a permissive or foreign-owned file, or an
        unsafe profile directory is no backup: it reports no age, exactly as
        it is never restored from.
        """
        try:
            validate_private_dir(self._profile_dir, root=self._root)
            st = os.lstat(self._lkg_path)
        except (OSError, SecurityPathError):
            return None
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600
        ):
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
            free = free_disk_bytes(self._profile_dir, root=self._root)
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

        The profile directory is validated first, on every path: a
        ``bw-profile/`` swapped for a symlink, opened up, or replaced after
        startup is refused before anything is read through it, read-only
        commands and a disabled disk floor included.  A file that cannot be
        inspected is ``missing`` only when it is truly absent; a stat failure
        such as ``EACCES``, ``ENOTDIR``, ``ELOOP``, or ``EIO`` is ``unsafe``
        like any other file that must not be written over.  Content is
        returned only when the file was read in this call.  The cache is keyed
        by the (dev, ino, mode, uid, size, mtime, ctime) signature so a file
        that did not change is neither re-read nor re-parsed, and it is
        dropped whenever the file is not usable so no earlier verdict
        outlives the state it described.
        """
        self._validate_profile_dir()
        path = self._data_path
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return self._unusable("missing")
        except OSError:
            return self._unusable("unsafe")
        signature = _signature(st)
        cached = self._cache
        if cached is not None and cached.signature == signature and not force:
            return _Snapshot(cached.verdict, cached.digest, None)
        result = _read_private_regular_file(path, limit=MAX_PROFILE_BYTES, exact_mode=None)
        if isinstance(result, str):
            return self._unusable(result)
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

    def _validate_profile_dir(self) -> None:
        """Refuse a profile directory that is not the private directory of ours.

        Raises ``SecurityPathError`` for a ``bw-profile/`` that is a symlink, a
        non-directory, permissive, or foreign-owned, on every path.  Only a
        directory that does not exist yet is let through: that is a missing
        profile, which the floor's walk-up and the restore handle like a
        missing file.  ``validate_private_dir`` inspects every component from
        the home down for symlinks before it stats the directory, so its
        ``unavailable`` raised from ``FileNotFoundError`` means the home and
        every existing component are real directories and only ``bw-profile/``
        itself is missing.  Nothing else passes for absent: a home swapped for
        a symlink (even one leading somewhere without a ``bw-profile/``) is
        ``symlink`` and is refused like any other unsafe directory.
        """
        try:
            validate_private_dir(self._profile_dir, root=self._root)
        except SecurityPathError as exc:
            if exc.reason_code == "unavailable" and isinstance(exc.__cause__, FileNotFoundError):
                return
            raise

    def _unusable(self, reason: str) -> _Snapshot:
        """Snapshot for a data.json that cannot be used; its cached verdict, if any, is dropped."""
        self._cache = None
        return _Snapshot(ProfileVerdict(reason), None, None)

    def _inspect_lkg(self) -> _Snapshot:
        """Read and validate the backup; it must be a 0600 file owned by the euid.

        The profile directory is validated again first: the backup is only
        trusted inside the private directory it was written to.
        """
        self._lkg_signature = None
        self._validate_profile_dir()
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

    def _protect_pass(self, command: str) -> None:
        """One protection pass before a command runs, ending in a refusal when data.json is unsafe."""
        outcome = self._protect(command)
        self._valid_before = outcome.valid
        if outcome.unsafe:
            raise SecurityPathError("path", "unsafe")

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

        Owner, mode, and the (dev, ino, mode, uid, size, mtime, ctime)
        signature must all match what was last written or inspected, so a
        file rewritten in place (truncated, or overwritten with a blank
        default) is not mistaken for the backup merely because its inode and
        mode survived, nor one whose mode or owner changed within the same
        timestamp tick as the last look.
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
        """Never write over a data.json that is not a regular file of ours; report it once."""
        if not self._no_backup_reported:
            self._no_backup_reported = True
            self._emit(
                "lkg_restore_failed",
                result="error",
                command=command,
                profile_state="unsafe",
                backup_state="not_consulted",
            )
        return _Outcome(valid=False, restored=False, unsafe=True)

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
    "CLOUD_REGION_URLS",
    "FLAT_KEY_LAYOUT_STATE_VERSION",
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
