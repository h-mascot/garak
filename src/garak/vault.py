"""Vault adapters: isolated Bitwarden CLI adapter and test FakeVaultAdapter."""

from __future__ import annotations

import base64
import copy
import errno
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Protocol

from garak import DEFAULT_VAULT_ACCOUNT, DEFAULT_VAULT_URL
from garak.bw_profile import ProfileGuard
from garak.clock import Clock, SystemClock
from garak.config import GarakConfig
from garak.errors import (
    AmbiguousMatchError,
    ItemNotFoundError,
    MasterUnavailableError,
    RequestCancelledError,
    SecurityPathError,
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
from garak.security import (
    AtomicWritePostReplaceError,
    atomic_write_private_file,
    ensure_private_dir,
    validate_private_dir,
    validate_private_file,
)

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

AGENT_FOLDER_RESERVATION_KEY = "__agent_folder__"
MAX_LEDGER_BYTES = 1024 * 1024
LEDGER_HEADROOM_BYTES = 64 * 1024
MAX_LEDGER_RESERVATION_BYTES = MAX_LEDGER_BYTES - LEDGER_HEADROOM_BYTES
MAX_LEDGER_REQUEST_RECORDS = 256
_LEDGER_ENTRY_KEYS = frozenset(
    {"vault_scope", "kind", "key", "request_id", "phase", "status", "updated_at"}
)
_LEDGER_OPTIONAL_KEYS = frozenset({"target_id", "source_key"})
_LEDGER_ALL_KEYS = _LEDGER_ENTRY_KEYS | _LEDGER_OPTIONAL_KEYS
_LEDGER_KINDS = frozenset({"item", "folder", "rename"})
_LEDGER_STATUSES = frozenset(
    {"unresolved", "in_progress", "committed", "reconciled", "aborted"}
)
_LEDGER_ACTIVE_RESERVATION_STATUSES = frozenset({"unresolved", "committed"})
_STRICT_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_ISO_DELETED_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[Tt](?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})(?:\.\d{1,9})?"
    r"(?:[Zz]|[+-](?P<tz_hour>\d{2}):(?P<tz_minute>\d{2}))?)?\Z"
)
_JSON_WHITESPACE = " \t\r\n"
_FORBIDDEN_LINE_CHAR_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]"
)


def _is_strict_uuid(value: Any) -> bool:
    return isinstance(value, str) and _STRICT_UUID_RE.fullmatch(value) is not None


def _classify_deleted_date(value: Any) -> Literal["live", "trashed", "malformed"]:
    """Classify a Bitwarden ``deletedDate`` field strictly.

    Only ``None`` (live) or a valid ISO-8601 date/timestamp string (trashed)
    is accepted.  Any other value (e.g. ``"false"``, ``False``, empty string,
    non-string, unparseable string, out-of-range time/timezone offset, or
    invalid calendar date) is ``"malformed"``.
    """
    if value is None:
        return "live"
    if not isinstance(value, str):
        return "malformed"
    match = _ISO_DELETED_DATE_RE.fullmatch(value)
    if match is None:
        return "malformed"
    hour_s = match.group("hour")
    if hour_s is not None:
        if (
            int(hour_s) > 23
            or int(match.group("minute")) > 59
            or int(match.group("second")) > 59
        ):
            return "malformed"
    tz_hour_s = match.group("tz_hour")
    if tz_hour_s is not None:
        if int(tz_hour_s) > 23 or int(match.group("tz_minute")) > 59:
            return "malformed"
    normalized = value
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    if "." in normalized:
        head, tail = normalized.split(".", 1)
        frac_end = 0
        while frac_end < len(tail) and tail[frac_end].isdigit():
            frac_end += 1
        normalized = f"{head}.{tail[:min(frac_end, 6)]}{tail[frac_end:]}"
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return "malformed"
    return "trashed"


class _LedgerPostReplaceError(VaultUnavailableError):
    """Pending-mutation ledger file was replaced, then post-replace directory sync failed."""

    post_replace: bool = True

    def __init__(self) -> None:
        super().__init__("pending_mutation_ledger_failed")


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
    if not isinstance(item_id, str) or not item_id.strip() or not isinstance(name, str):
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
        if (
            not isinstance(entry, dict)
            or _classify_deleted_date(entry.get("deletedDate")) != "live"
        ):
            continue
        summary = summarize_item(entry)
        if summary is not None:
            summaries.append(summary)
    return summaries


def idless_live_names(entries: list[Any]) -> list[str]:
    """Names of non-deleted entries lacking a usable non-empty string ID."""
    names: list[str] = []
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or _classify_deleted_date(entry.get("deletedDate")) != "live"
            or not isinstance(entry.get("name"), str)
        ):
            continue
        raw_id = entry.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            names.append(entry["name"])
    return names


def malformed_deleted_date_names(entries: list[Any]) -> list[str]:
    """Names of entries carrying a malformed ``deletedDate`` value."""
    names: list[str] = []
    for entry in entries:
        if (
            isinstance(entry, dict)
            and _classify_deleted_date(entry.get("deletedDate")) == "malformed"
            and isinstance(entry.get("name"), str)
        ):
            names.append(entry["name"])
    return names


def _check_no_idless_match(
    summaries: list[ItemSummary], idless_names: list[str], *, name: str
) -> None:
    """Reject any matching set for ``name`` that includes an ID-less live row."""
    idless_count = sum(1 for existing in idless_names if existing == name)
    if idless_count == 0:
        return
    valid_count = sum(1 for summary in summaries if summary.name == name)
    if valid_count + idless_count > 1:
        raise AmbiguousMatchError("ambiguous")
    raise VaultMalformedResponseError()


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


def _iter_lf_lines(text: str) -> list[str]:
    """Split text strictly on LF (`\\n`), preserving offsets without splitting on control bytes."""
    if not text:
        return []
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _starts_with_json_value_token(stripped: str) -> bool:
    if not stripped:
        return False
    ch = stripped[0]
    if ch in ("{", "[", '"', "-") or ("0" <= ch <= "9"):
        return True
    return stripped.startswith(("true", "false", "null", "NaN", "Infinity"))


def parse_bw_json(
    raw: bytes, *, expected_start: str, decode_errors: str = "replace"
) -> Any:
    """Parse one unambiguous JSON value from bw CLI stdout.

    Skips explicitly non-JSON leading/trailing CLI warning lines, rejects
    malformed or truncated JSON documents without scanning inside them for
    nested arrays/objects, rejects non-RFC-8259 whitespace or control bytes
    (such as ``0x1e`` or ``0x0b``), duplicate object keys, non-finite JSON
    constants or float overflows, and any extra leading/trailing JSON document
    (including JSON scalars such as ``null``, booleans, numbers, or strings).
    """
    text: str | None = None
    try:
        text = raw.decode("utf-8", errors=decode_errors)
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise ValueError("bw_json_invalid_utf8") from None
    decoder = json.JSONDecoder(
        object_pairs_hook=_no_duplicate_json_keys,
        parse_constant=_reject_nonfinite_json_constant,
        parse_float=_parse_finite_json_float,
    )
    offset = 0
    found = False
    found_value: Any = None
    found_end = 0
    for line in _iter_lf_lines(text):
        stripped = line.lstrip(_JSON_WHITESPACE)
        if stripped and stripped[0] in ("}", "]", ","):
            if _FORBIDDEN_LINE_CHAR_RE.search(line) is not None:
                raise ValueError("bw_json_invalid_whitespace_or_control")
            raise ValueError("bw_json_malformed")
        if _starts_with_json_value_token(stripped):
            lead = len(line) - len(stripped)
            decode_failed = False
            try:
                candidate, candidate_end = decoder.raw_decode(text, offset + lead)
            except json.JSONDecodeError:
                decode_failed = True
            if decode_failed:
                if _FORBIDDEN_LINE_CHAR_RE.search(line) is not None:
                    raise ValueError("bw_json_invalid_whitespace_or_control") from None
                raise ValueError("bw_json_malformed") from None
            if stripped.startswith(expected_start):
                found_value = candidate
                found_end = candidate_end
                found = True
                break
            raise ValueError("bw_json_ambiguous_multi_document")
        elif _FORBIDDEN_LINE_CHAR_RE.search(line) is not None:
            raise ValueError("bw_json_invalid_whitespace_or_control")
        offset += len(line)

    if not found:
        raise ValueError("bw_json_not_found")

    rest = text[found_end:]
    if rest.strip(_JSON_WHITESPACE):
        first_nl = rest.find("\n")
        same_line_tail = (rest if first_nl == -1 else rest[:first_nl]).strip(
            _JSON_WHITESPACE
        )
        if same_line_tail:
            raise ValueError("bw_json_ambiguous_multi_document")
        tail = rest[first_nl + 1 :]
        for tail_line in _iter_lf_lines(tail):
            if _FORBIDDEN_LINE_CHAR_RE.search(tail_line) is not None:
                raise ValueError("bw_json_invalid_whitespace_or_control")
            tail_stripped = tail_line.lstrip(_JSON_WHITESPACE)
            if not tail_stripped:
                continue
            if _starts_with_json_value_token(tail_stripped) or tail_stripped[0] in (
                "}",
                "]",
                ",",
            ):
                raise ValueError("bw_json_ambiguous_multi_document")

    return found_value


def _no_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate_json_key")
        obj[key] = value
    return obj


def _reject_nonfinite_json_constant(_token: str) -> Any:
    raise ValueError("non_finite_json_constant")


def _parse_finite_json_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non_finite_json_float")
    return value


def _parse_strict_json_object(raw: bytes) -> dict[str, Any]:
    """Decode raw bytes as strict UTF-8 and parse ONE unambiguous JSON object.

    Rejects invalid UTF-8 bytes, leading warnings, trailing garbage,
    non-RFC-8259 whitespace or control bytes (such as ``0x1e`` or ``0x0b``),
    multi-object streams, non-object JSON values, non-finite constants or
    overflow floats, and duplicate keys at any nesting depth.
    """
    text: str | None = None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise ValueError("bw_json_invalid_utf8") from None
    trimmed = text.strip(_JSON_WHITESPACE)
    if not trimmed.startswith("{") or not trimmed.endswith("}"):
        raise ValueError("bw_not_single_json_object")
    doc_failed = False
    try:
        doc = json.loads(
            text,
            object_pairs_hook=_no_duplicate_json_keys,
            parse_constant=_reject_nonfinite_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except json.JSONDecodeError:
        doc_failed = True
    if doc_failed:
        raise ValueError("bw_json_malformed") from None
    if not isinstance(doc, dict):
        raise ValueError("bw_not_json_object")
    return doc


def _parse_strict_bw_create_object(
    raw: bytes,
    *,
    expected_name: str,
    expected_item_type: int | None = None,
    expected_object: str | None = None,
) -> str:
    """Strictly validate stdout of ``bw create folder`` or ``bw create item``.

    Parses the entire stripped stdout as a single UTF-8 JSON object (rejecting
    leading warnings, trailing noise, multi-object streams, and duplicate keys),
    requires ``id`` to be a canonical 36-char UUID, requires ``name`` to match
    ``expected_name`` exactly, and checks ``object``/``type`` attribution when
    present.  Clears the parsed dict before returning so echoed fields do not
    linger in memory.
    """
    doc = _parse_strict_json_object(raw)
    try:
        if expected_object is not None and "object" in doc:
            if doc["object"] != expected_object:
                raise ValueError("bw_create_object_mismatch")
        raw_id = doc.get("id")
        if not isinstance(raw_id, str) or _STRICT_UUID_RE.fullmatch(raw_id) is None:
            raise ValueError("bw_create_invalid_uuid")
        doc_name = doc.get("name")
        if not isinstance(doc_name, str) or doc_name != expected_name:
            raise ValueError("bw_create_name_mismatch")
        if expected_item_type is not None and "type" in doc:
            raw_type = doc["type"]
            if (
                isinstance(raw_type, bool)
                or not isinstance(raw_type, int)
                or raw_type != expected_item_type
            ):
                raise ValueError("bw_create_type_mismatch")
        return raw_id
    finally:
        doc.clear()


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
    def create_item(
        self,
        item: dict[str, Any],
        *,
        timeout_seconds: float,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
        request_id: str | None = None,
    ) -> str | None: ...
    def rename_item(
        self,
        *,
        name: str,
        new_name: str,
        timeout_seconds: float,
        match_username: str | None = None,
        item_id: str | None = None,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
        request_id: str | None = None,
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
        json.dumps(
            value,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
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


@dataclass
class _HealthProbeFlight:
    gen: int
    event: threading.Event
    result: tuple[bool, str] | None = None
    basis: str | None = None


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

    _accepts_request_id: bool = True
    _synced_since_last_mutation: bool = False
    _active_rename_dest_key: str | None = None
    _active_rename_source_key: str | None = None
    _state_dir_sync_needed: bool = False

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
        self._sync_timed_out: bool = False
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
        self._sync_in_progress: bool = False
        self._synced_since_last_mutation = False
        self._op_deadline: float | None = None
        self._op_cancel_event: threading.Event | None = None
        self._op_cancel_reason: str | None = None
        self._on_before_spawn: Callable[[], None] | None = None
        self._op_spawn_entered: bool = False
        self._active_rename_dest_key = None
        self._active_rename_source_key = None
        self._state_dir_sync_needed = False
        self._pending_never_launched_cleanups: dict[
            tuple[str, str, str, str], dict[str, str] | None
        ] = {}
        self._bg_stop = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self.background_sync_count: int = 0
        self.background_sync_failures: int = 0

        # Singleflight + short result cache for check_health() so /health cannot
        # serialize or starve fetches.
        self._health_sf_lock = threading.Lock()
        self._health_in_flight: _HealthProbeFlight | None = None
        self._health_probe_gen: int = 0
        self._health_cached_result: tuple[bool, str] | None = None
        self._health_cached_basis: str | None = None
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

    def _invalidate_vault_caches_locked(self) -> None:
        self._index = None
        self._index_built_at = None

    def _invalidate_session_and_caches_locked(self) -> None:
        self._session = None
        self._sync_ok = False
        self._sync_timed_out = False
        self._synced_since_last_mutation = False
        self._invalidate_vault_caches_locked()

    def _on_terminal_vault_locked(self, exc: VaultLockedError) -> None:
        self._invalidate_session_and_caches_locked()
        if exc.reason != "recovery_backoff":
            self._last_health_state = exc.health_state

    def _check_op_liveness_locked(self) -> float | None:
        cancel_event = getattr(self, "_op_cancel_event", None)
        if cancel_event is not None and cancel_event.is_set():
            reason = getattr(self, "_op_cancel_reason", None) or "cancelled_before_write"
            raise RequestCancelledError(reason)
        op_deadline = getattr(self, "_op_deadline", None)
        if op_deadline is not None:
            rem = op_deadline - self._clock.monotonic()
            if rem <= 0:
                raise VaultUnavailableError("read_timeout")
            return rem
        return None

    def _vault_scope(self) -> str:
        raw = (
            f"{_normalize_url(self._config.vault_url)}\x00"
            f"{self._config.vault_account.strip().lower()}"
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _ledger_utc_iso(self) -> str:
        return (
            self._clock.utc_now()
            .astimezone(timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        )

    def _validate_ledger_entries(
        self, raw_entries: Any, *, is_reservation: bool = False
    ) -> list[dict[str, str]]:
        if not isinstance(raw_entries, list):
            raise ValueError("invalid_ledger_list")
        validated: list[dict[str, str]] = []
        for entry in raw_entries:
            if not isinstance(entry, dict):
                raise ValueError("invalid_ledger_entry")
            keys = set(entry.keys())
            if (
                not (_LEDGER_ENTRY_KEYS <= keys <= _LEDGER_ALL_KEYS)
                or entry.get("kind") not in _LEDGER_KINDS
                or entry.get("status") not in _LEDGER_STATUSES
                or not all(isinstance(v, str) and v for v in entry.values())
            ):
                raise ValueError("invalid_ledger_entry")
            target_id = entry.get("target_id")
            if target_id is not None and not _is_strict_uuid(target_id):
                raise ValueError("invalid_ledger_target_uuid")
            source_key = entry.get("source_key")
            if source_key is not None and (
                entry["kind"] != "rename" or not is_reservation
            ):
                raise ValueError("invalid_ledger_source_key")
            if entry["kind"] == "rename":
                if is_reservation:
                    if target_id is None:
                        raise ValueError("missing_rename_reservation_target_uuid")
                elif not _is_strict_uuid(entry["key"]):
                    raise ValueError("invalid_rename_request_uuid")
            if is_reservation and entry["status"] not in _LEDGER_ACTIVE_RESERVATION_STATUSES:
                raise ValueError("invalid_reservation_status")
            clean: dict[str, str] = {
                "vault_scope": entry["vault_scope"],
                "kind": entry["kind"],
                "key": entry["key"],
                "request_id": entry["request_id"],
                "phase": entry["phase"],
                "status": entry["status"],
                "updated_at": entry["updated_at"],
            }
            if target_id is not None:
                clean["target_id"] = target_id
            if source_key is not None:
                clean["source_key"] = source_key
            validated.append(clean)
        return validated

    def _load_mutation_ledger_locked(
        self, *, create_dirs: bool = False
    ) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
        path = self._config.pending_mutations_path
        try:
            if create_dirs:
                ensure_private_dir(self._config.home_dir)
                ensure_private_dir(self._config.state_dir, root=self._config.home_dir)
            else:
                if self._config.home_dir.is_symlink() or self._config.state_dir.is_symlink():
                    raise SecurityPathError("path", "symlink")
                if not self._config.state_dir.exists():
                    return [], []
                validate_private_dir(self._config.state_dir, root=self._config.home_dir)
            try:
                os.lstat(path)
            except FileNotFoundError:
                return [], []
            validate_private_file(path, root=self._config.home_dir)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(path), flags)
            try:
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != os.geteuid()
                    or (stat.S_IMODE(st.st_mode) & 0o077)
                    or st.st_size > MAX_LEDGER_BYTES
                ):
                    raise ValueError("unsafe_or_oversized_ledger")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_LEDGER_BYTES:
                        raise ValueError("oversized_ledger")
                    chunks.append(chunk)
                raw = b"".join(chunks)
            finally:
                os.close(fd)
            doc = json.loads(
                raw.decode("utf-8", errors="strict"),
                object_pairs_hook=_no_duplicate_json_keys,
                parse_constant=_reject_nonfinite_json_constant,
                parse_float=_parse_finite_json_float,
            )
            if not isinstance(doc, dict) or set(doc.keys()) != {
                "reservations",
                "requests",
            }:
                raise ValueError("invalid_ledger_shape")
            reservations = self._validate_ledger_entries(
                doc["reservations"], is_reservation=True
            )
            requests = self._validate_ledger_entries(
                doc["requests"], is_reservation=False
            )
            return reservations, requests
        except (OSError, SecurityPathError, UnicodeError, ValueError, TypeError):
            raise VaultUnavailableError("pending_mutation_ledger_failed") from None

    def _new_reservation_max_bytes(self) -> int:
        if MAX_LEDGER_BYTES <= LEDGER_HEADROOM_BYTES:
            return max(1, MAX_LEDGER_BYTES // 2)
        return min(MAX_LEDGER_RESERVATION_BYTES, MAX_LEDGER_BYTES - LEDGER_HEADROOM_BYTES)

    def _save_mutation_ledger_locked(
        self,
        reservations: list[dict[str, str]],
        requests: list[dict[str, str]],
        *,
        for_new_reservation: bool = False,
    ) -> None:
        path = self._config.pending_mutations_path
        bounded_requests = requests[-MAX_LEDGER_REQUEST_RECORDS:]
        try:
            validated_reservations = self._validate_ledger_entries(
                reservations, is_reservation=True
            )
            validated_requests = self._validate_ledger_entries(
                bounded_requests, is_reservation=False
            )
        except (ValueError, TypeError):
            raise VaultUnavailableError("pending_mutation_ledger_failed") from None
        payload = (
            json.dumps(
                {
                    "reservations": validated_reservations,
                    "requests": validated_requests,
                },
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
            + b"\n"
        )
        byte_ceiling = (
            self._new_reservation_max_bytes()
            if for_new_reservation
            else MAX_LEDGER_BYTES
        )
        if len(payload) > byte_ceiling or len(payload) > MAX_LEDGER_BYTES:
            raise VaultUnavailableError("pending_mutation_ledger_full")
        try:
            ensure_private_dir(self._config.home_dir)
            ensure_private_dir(self._config.state_dir, root=self._config.home_dir)
            atomic_write_private_file(path, payload, root=self._config.home_dir)
            self._state_dir_sync_needed = False
        except AtomicWritePostReplaceError:
            self._state_dir_sync_needed = True
            raise _LedgerPostReplaceError() from None
        except (OSError, SecurityPathError):
            raise VaultUnavailableError("pending_mutation_ledger_failed") from None

    def _sync_state_dir_if_needed_locked(self, *, strict: bool = False) -> None:
        if not self._state_dir_sync_needed:
            return
        try:
            if not self._config.state_dir.exists():
                self._state_dir_sync_needed = False
                return
            validate_private_dir(self._config.state_dir, root=self._config.home_dir)
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            dir_fd = os.open(str(self._config.state_dir), dir_flags)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            self._state_dir_sync_needed = False
        except (OSError, SecurityPathError):
            if strict:
                raise VaultUnavailableError("pending_mutation_ledger_failed") from None

    def _never_launched_cleanups_dict(
        self,
    ) -> dict[tuple[str, str, str, str], dict[str, str] | None]:
        cleanups = getattr(self, "_pending_never_launched_cleanups", None)
        if cleanups is None:
            cleanups = {}
            self._pending_never_launched_cleanups = cleanups
        return cleanups

    def _make_ledger_entry(
        self,
        *,
        kind: Literal["item", "folder", "rename"],
        key: str,
        request_id: str,
        phase: str,
        status: str,
        target_id: str | None = None,
        source_key: str | None = None,
    ) -> dict[str, str]:
        if target_id is not None and not _is_strict_uuid(target_id):
            raise VaultMalformedResponseError()
        entry: dict[str, str] = {
            "vault_scope": self._vault_scope(),
            "kind": kind,
            "key": key,
            "request_id": request_id,
            "phase": phase,
            "status": status,
            "updated_at": self._ledger_utc_iso(),
        }
        if target_id is not None:
            entry["target_id"] = target_id
        if source_key is not None:
            entry["source_key"] = source_key
        return entry

    @staticmethod
    def _upsert_request_entry(
        requests: list[dict[str, str]], entry: dict[str, str]
    ) -> list[dict[str, str]]:
        filtered = [r for r in requests if r["request_id"] != entry["request_id"]]
        filtered.append(entry)
        return filtered[-MAX_LEDGER_REQUEST_RECORDS:]

    def _apply_pending_never_launched_cleanups_to_loaded(
        self,
        reservations: list[dict[str, str]],
        requests: list[dict[str, str]],
    ) -> tuple[list[dict[str, str]], list[dict[str, str]], bool]:
        pending = self._never_launched_cleanups_dict()
        if not pending:
            return reservations, requests, False
        changed = False
        cleaned_reservations: list[dict[str, str]] = []
        for entry in reservations:
            cleanup_key = (
                entry["vault_scope"],
                entry["kind"],
                entry["key"],
                entry["request_id"],
            )
            if cleanup_key in pending and entry["status"] == "unresolved":
                changed = True
                continue
            cleaned_reservations.append(entry)
        updated_requests = list(requests)
        for (_scope, _kind, _key, req_id), abort_entry in pending.items():
            if abort_entry is None:
                continue
            existing_req = next(
                (r for r in updated_requests if r["request_id"] == req_id), None
            )
            if existing_req is None or existing_req["status"] == "unresolved":
                updated_requests = self._upsert_request_entry(
                    updated_requests, dict(abort_entry)
                )
                changed = True
        return cleaned_reservations, updated_requests, changed

    def _flush_never_launched_cleanups_locked(
        self, *, strict: bool = False
    ) -> None:
        pending = self._never_launched_cleanups_dict()
        if not pending:
            self._sync_state_dir_if_needed_locked(strict=strict)
            return
        try:
            reservations, requests = self._load_mutation_ledger_locked(create_dirs=False)
        except VaultUnavailableError:
            if strict:
                raise
            return
        reservations, requests, changed = (
            self._apply_pending_never_launched_cleanups_to_loaded(
                reservations, requests
            )
        )
        if not changed:
            self._sync_state_dir_if_needed_locked(strict=strict)
            if not self._state_dir_sync_needed:
                pending.clear()
            return
        try:
            self._save_mutation_ledger_locked(reservations, requests)
        except VaultUnavailableError:
            if strict:
                raise
            return
        pending.clear()

    def _record_spawn_reservation_locked(
        self,
        *,
        kind: Literal["item", "folder"],
        key: str,
        request_id: str,
        phase: str,
    ) -> None:
        reservations, requests = self._load_mutation_ledger_locked(create_dirs=True)
        reservations, requests, _ = (
            self._apply_pending_never_launched_cleanups_to_loaded(
                reservations, requests
            )
        )
        entry = self._make_ledger_entry(
            kind=kind,
            key=key,
            request_id=request_id,
            phase=phase,
            status="unresolved",
        )
        scope = entry["vault_scope"]
        reservations = [
            r
            for r in reservations
            if not (
                r["vault_scope"] == scope and r["kind"] == kind and r["key"] == key
            )
        ]
        reservations.append(dict(entry))
        requests = self._upsert_request_entry(requests, dict(entry))
        self._save_mutation_ledger_locked(
            reservations,
            requests,
            for_new_reservation=True,
        )
        self._never_launched_cleanups_dict().clear()

    def _confirm_reservation_locked(
        self,
        *,
        kind: Literal["item", "folder"],
        key: str,
        request_id: str,
        phase: str,
        target_id: str,
        request_entry: dict[str, str],
    ) -> None:
        if not _is_strict_uuid(target_id):
            raise VaultMalformedResponseError()
        reservations, requests = self._load_mutation_ledger_locked(create_dirs=True)
        reservations, requests, _ = (
            self._apply_pending_never_launched_cleanups_to_loaded(
                reservations, requests
            )
        )
        guard_entry = self._make_ledger_entry(
            kind=kind,
            key=key,
            request_id=request_id,
            phase=phase,
            status="committed",
            target_id=target_id,
        )
        scope = guard_entry["vault_scope"]
        reservations = [
            r
            for r in reservations
            if not (
                r["vault_scope"] == scope and r["kind"] == kind and r["key"] == key
            )
        ]
        reservations.append(guard_entry)
        requests = self._upsert_request_entry(requests, request_entry)
        self._save_mutation_ledger_locked(reservations, requests)
        self._never_launched_cleanups_dict().clear()

    def _resolve_reservation_locked(
        self,
        *,
        kind: Literal["item", "folder", "rename"],
        key: str,
        request_id: str | None = None,
        request_entry: dict[str, str] | None = None,
    ) -> None:
        scope = self._vault_scope()
        pending = self._never_launched_cleanups_dict()
        if request_id is not None:
            pending[(scope, kind, key, request_id)] = (
                dict(request_entry) if request_entry is not None else None
            )
        reservations, requests = self._load_mutation_ledger_locked(create_dirs=True)
        reservations, requests, _ = (
            self._apply_pending_never_launched_cleanups_to_loaded(
                reservations, requests
            )
        )
        reservations = [
            r
            for r in reservations
            if not (
                r["vault_scope"] == scope
                and r["kind"] == kind
                and r["key"] == key
                and (request_id is None or r["request_id"] == request_id)
            )
        ]
        if request_entry is not None:
            requests = self._upsert_request_entry(requests, request_entry)
        self._save_mutation_ledger_locked(reservations, requests)
        pending.clear()

    def _record_request_phase_locked(
        self,
        *,
        kind: Literal["item", "folder", "rename"],
        key: str,
        request_id: str,
        phase: str,
        status: str,
    ) -> None:
        if kind == "rename" and not _is_strict_uuid(key):
            raise VaultMalformedResponseError()
        dest_key = self._active_rename_dest_key if kind == "rename" else None
        source_key = self._active_rename_source_key if kind == "rename" else None
        scope = self._vault_scope()
        entry = self._make_ledger_entry(
            kind=kind,
            key=key,
            request_id=request_id,
            phase=phase,
            status=status,
        )
        pending = self._never_launched_cleanups_dict()
        if dest_key is not None and status == "aborted":
            pending[(scope, "rename", dest_key, request_id)] = dict(entry)
        reservations, requests = self._load_mutation_ledger_locked(create_dirs=True)
        reservations, requests, _ = (
            self._apply_pending_never_launched_cleanups_to_loaded(
                reservations, requests
            )
        )
        for_new_reservation = False
        if dest_key is not None:
            if phase == "edit_spawned" and status == "unresolved":
                res_entry = self._make_ledger_entry(
                    kind="rename",
                    key=dest_key,
                    request_id=request_id,
                    phase="edit_spawned",
                    status="unresolved",
                    target_id=key,
                    source_key=source_key,
                )
                reservations = [
                    r
                    for r in reservations
                    if not (
                        r["vault_scope"] == scope
                        and r["kind"] == "rename"
                        and r["key"] == dest_key
                    )
                ]
                reservations.append(res_entry)
                for_new_reservation = True
            elif status == "aborted":
                reservations = [
                    r
                    for r in reservations
                    if not (
                        r["vault_scope"] == scope
                        and r["kind"] == "rename"
                        and r["key"] == dest_key
                        and r["request_id"] == request_id
                    )
                ]
            elif phase == "edit_committed" and status == "committed":
                res_entry = self._make_ledger_entry(
                    kind="rename",
                    key=dest_key,
                    request_id=request_id,
                    phase="edit_committed",
                    status="committed",
                    target_id=key,
                    source_key=source_key,
                )
                reservations = [
                    r
                    for r in reservations
                    if not (
                        r["vault_scope"] == scope
                        and r["kind"] == "rename"
                        and r["key"] == dest_key
                    )
                ]
                reservations.append(res_entry)
        requests = self._upsert_request_entry(requests, entry)
        self._save_mutation_ledger_locked(
            reservations,
            requests,
            for_new_reservation=for_new_reservation,
        )
        pending.clear()

    def _has_unresolved_reservation_locked(
        self, *, kind: Literal["item", "folder", "rename"], key: str
    ) -> bool:
        reservations, _requests = self._load_mutation_ledger_locked(create_dirs=False)
        scope = self._vault_scope()
        return any(
            r["vault_scope"] == scope
            and r["kind"] == kind
            and r["key"] == key
            and r["status"] in _LEDGER_ACTIVE_RESERVATION_STATUSES
            for r in reservations
        )

    def _has_blocking_name_reservation_locked(self, key: str) -> bool:
        reservations, _requests = self._load_mutation_ledger_locked(create_dirs=False)
        scope = self._vault_scope()
        return any(
            r["vault_scope"] == scope
            and r["kind"] in ("item", "rename")
            and r["key"] == key
            and r["status"] in _LEDGER_ACTIVE_RESERVATION_STATUSES
            for r in reservations
        )

    def _has_blocking_rename_target_locked(self, target_id: str) -> bool:
        reservations, _requests = self._load_mutation_ledger_locked(create_dirs=False)
        scope = self._vault_scope()
        wanted_id = target_id.lower()
        return any(
            r["vault_scope"] == scope
            and r["kind"] == "rename"
            and r.get("target_id", "").lower() == wanted_id
            and r["status"] in _LEDGER_ACTIVE_RESERVATION_STATUSES
            for r in reservations
        )

    def _reconcile_live_items_locked(
        self,
        *,
        live_norm_name_by_uuid: dict[str, str],
        trashed_uuids: set[str],
        strict: bool = False,
    ) -> None:
        self._flush_never_launched_cleanups_locked(strict=strict)
        live_by_uuid = {
            k.lower(): v
            for k, v in live_norm_name_by_uuid.items()
            if _is_strict_uuid(k) and isinstance(v, str) and v
        }
        trashed = {u.lower() for u in trashed_uuids if _is_strict_uuid(u)}
        verified_live_norm_names = set(live_by_uuid.values())
        if not live_by_uuid and not trashed:
            return
        try:
            reservations, requests = self._load_mutation_ledger_locked(create_dirs=False)
        except VaultUnavailableError:
            if strict:
                raise
            return
        if not reservations:
            return
        scope = self._vault_scope()
        reconciled_item_req_ids: set[str] = set()
        reconciled_rename_req_ids: set[str] = set()
        remaining: list[dict[str, str]] = []
        for entry in reservations:
            if entry["vault_scope"] != scope:
                remaining.append(entry)
                continue
            kind = entry["kind"]
            target_id = entry.get("target_id")
            if kind == "item":
                if target_id is not None:
                    tid = target_id.lower()
                    if tid in live_by_uuid or tid in trashed:
                        if entry["status"] == "unresolved":
                            reconciled_item_req_ids.add(entry["request_id"])
                        continue
                elif entry["key"] in verified_live_norm_names:
                    if entry["status"] == "unresolved":
                        reconciled_item_req_ids.add(entry["request_id"])
                    continue
            elif kind == "rename" and target_id is not None:
                tid = target_id.lower()
                observed_name = live_by_uuid.get(tid)
                if observed_name == entry["key"]:
                    if entry["status"] == "unresolved":
                        reconciled_rename_req_ids.add(entry["request_id"])
                    continue
                if entry["status"] == "committed":
                    if tid in trashed:
                        continue
                    source_key = entry.get("source_key")
                    if (
                        isinstance(source_key, str)
                        and bool(source_key.strip())
                        and observed_name is not None
                        and observed_name != source_key
                        and observed_name != entry["key"]
                    ):
                        continue
            remaining.append(entry)
        if len(remaining) == len(reservations):
            return
        ts = self._ledger_utc_iso()
        updated_requests: list[dict[str, str]] = []
        for req in requests:
            if req["status"] == "unresolved":
                if req["request_id"] in reconciled_item_req_ids:
                    req = dict(
                        req, phase="item_reconciled", status="reconciled", updated_at=ts
                    )
                elif req["request_id"] in reconciled_rename_req_ids:
                    req = dict(
                        req, phase="edit_reconciled", status="reconciled", updated_at=ts
                    )
            updated_requests.append(req)
        try:
            self._save_mutation_ledger_locked(remaining, updated_requests)
        except VaultUnavailableError:
            if strict:
                raise

    def _reconcile_live_folder_locked(
        self,
        *,
        observed_folder_id: str | None = None,
        strict: bool = False,
    ) -> None:
        self._flush_never_launched_cleanups_locked(strict=strict)
        try:
            reservations, requests = self._load_mutation_ledger_locked(create_dirs=False)
        except VaultUnavailableError:
            if strict:
                raise
            return
        if not reservations:
            return
        scope = self._vault_scope()
        matched_req_ids: set[str] = set()
        remaining: list[dict[str, str]] = []
        obs_lower = (
            observed_folder_id.lower() if _is_strict_uuid(observed_folder_id) else None
        )
        if obs_lower is None:
            return
        for entry in reservations:
            if (
                entry["vault_scope"] == scope
                and entry["kind"] == "folder"
                and entry["key"] == AGENT_FOLDER_RESERVATION_KEY
            ):
                target_id = entry.get("target_id")
                if target_id is not None:
                    if obs_lower == target_id.lower():
                        if entry["status"] == "unresolved":
                            matched_req_ids.add(entry["request_id"])
                        continue
                else:
                    if entry["status"] == "unresolved":
                        matched_req_ids.add(entry["request_id"])
                    continue
            remaining.append(entry)
        if len(remaining) == len(reservations):
            return
        ts = self._ledger_utc_iso()
        updated_requests: list[dict[str, str]] = []
        for req in requests:
            if req["request_id"] in matched_req_ids and req["status"] == "unresolved":
                req = dict(
                    req, phase="folder_reconciled", status="reconciled", updated_at=ts
                )
            updated_requests.append(req)
        try:
            self._save_mutation_ledger_locked(remaining, updated_requests)
        except VaultUnavailableError:
            if strict:
                raise

    def _run_bw_mutation_locked(
        self,
        args: list[str],
        *,
        timeout: float,
        session: str | None,
        input_bytes: bytes,
        on_before_spawn: Callable[[], None],
        on_never_spawned: Callable[[], None],
    ) -> tuple[int, bytes, bytes]:
        spawn_hook_ran = False
        self._op_spawn_entered = False
        prev_synced_since_mutation = self._synced_since_last_mutation

        def _safe_never_spawned() -> None:
            self._synced_since_last_mutation = prev_synced_since_mutation
            try:
                on_never_spawned()
            except VaultUnavailableError:
                pass

        def _hook() -> None:
            nonlocal spawn_hook_ran
            if not spawn_hook_ran:
                try:
                    on_before_spawn()
                except VaultUnavailableError as exc:
                    if getattr(exc, "post_replace", False):
                        _safe_never_spawned()
                    raise
                spawn_hook_ran = True
                self._synced_since_last_mutation = False

        custom_run_bw = "_run_bw" in self.__dict__
        if custom_run_bw and getattr(self, "_profile", None) is None:
            self._check_op_liveness_locked()
            _hook()
            try:
                rem = self._check_op_liveness_locked()
            except (RequestCancelledError, VaultUnavailableError):
                _safe_never_spawned()
                raise
            if rem is not None and rem < timeout:
                timeout = rem
            self._op_spawn_entered = True
        else:
            self._on_before_spawn = _hook
        try:
            rc, out, err = self._run_bw(
                args,
                timeout=timeout,
                session=session,
                input_bytes=input_bytes,
            )
            if not spawn_hook_ran:
                _hook()
            return rc, out, err
        except RequestCancelledError:
            if spawn_hook_ran and not self._op_spawn_entered:
                _safe_never_spawned()
            raise
        except VaultUnavailableError as exc:
            if spawn_hook_ran and (
                not self._op_spawn_entered or exc.reason == "bw_exec_failed"
            ):
                _safe_never_spawned()
            raise
        finally:
            self._on_before_spawn = None
            self._op_spawn_entered = False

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
        rem = self._check_op_liveness_locked()
        if rem is not None and rem < timeout:
            timeout = rem
        hook = getattr(self, "_on_before_spawn", None)
        self._on_before_spawn = None
        if hook is not None:
            hook()
            rem = self._check_op_liveness_locked()
            if rem is not None and rem < timeout:
                timeout = rem
        if "_spawn_bw" in self.__dict__:
            self._op_spawn_entered = True
        spawn_err: VaultError | None = None
        try:
            rc, stdout, stderr = self._spawn_bw(
                args, timeout=timeout, session=session, master=master, input_bytes=input_bytes
            )
        except VaultError as exc:
            spawn_err = exc
        if self._profile_after_bw(command):
            # bw damaged data.json (and the backup restored it, when one was
            # usable): clear sync freshness and caches, and give profile damage
            # precedence over a child timeout/output error.
            self._sync_ok = False
            self._sync_timed_out = False
            self._synced_since_last_mutation = False
            self._invalidate_vault_caches_locked()
            if spawn_err is not None:
                self._session = None
            raise VaultLockedError("profile_repaired")
        if spawn_err is not None:
            raise spawn_err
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
        self._sync_timed_out = False
        self._synced_since_last_mutation = False
        self._invalidate_vault_caches_locked()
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
        rem = self._check_op_liveness_locked()
        if rem is not None and rem < timeout:
            timeout = rem
        if timeout <= 0:
            raise VaultUnavailableError("read_timeout")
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
        self._op_spawn_entered = True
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

    def _acquire_op_lock_until(
        self, deadline: float, *, cancel_event: threading.Event | None = None
    ) -> None:
        """Acquire the in-process lock without crossing the request deadline."""
        if cancel_event is not None and cancel_event.is_set():
            raise RequestCancelledError("cancelled_before_write")
        remaining = self._step_timeout(deadline, float("inf"))
        wall_deadline = time.monotonic() + remaining
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise RequestCancelledError("cancelled_before_write")
            if self._op_lock.acquire(blocking=False):
                if cancel_event is not None and cancel_event.is_set():
                    self._op_lock.release()
                    raise RequestCancelledError("cancelled_before_write")
                if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                    self._op_lock.release()
                    raise VaultUnavailableError("read_timeout")
                return
            if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                raise VaultUnavailableError("read_timeout")
            time.sleep(min(LOCK_WAIT_SECONDS, max(0.0, wall_deadline - time.monotonic())))

    def _acquire_profile_flock(
        self,
        *,
        blocking: bool = True,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> int:
        if cancel_event is not None and cancel_event.is_set():
            raise RequestCancelledError("cancelled_before_write")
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
                    if cancel_event is not None and cancel_event.is_set():
                        raise RequestCancelledError("cancelled_before_write")
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        if cancel_event is not None and cancel_event.is_set():
                            fcntl.flock(fd, fcntl.LOCK_UN)
                            raise RequestCancelledError("cancelled_before_write")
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
            self._sync_ok = False
            self._sync_timed_out = False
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
        self._invalidate_vault_caches_locked()
        self._sync_in_progress = True
        try:
            rc, stdout, stderr = self._run_bw(
                ["sync", "--nointeraction"],
                timeout=self._step_timeout(deadline, BW_SYNC_TIMEOUT),
                session=self._session,
            )
        except (VaultLowDiskError, RequestCancelledError):
            raise
        except VaultUnavailableError as exc:
            if exc.reason in ("bw_timeout", "read_timeout"):
                self._sync_timed_out = True
            else:
                self._sync_ok = False
                self._sync_timed_out = False
            raise
        except VaultError:
            self._sync_ok = False
            self._sync_timed_out = False
            raise
        finally:
            self._sync_in_progress = False
            self._invalidate_vault_caches_locked()
        if rc != 0:
            self._sync_ok = False
            self._sync_timed_out = False
            if _is_session_invalidated_output(stderr, stdout):
                raise VaultLockedError("session_invalidated")
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("sync_failed")
        self._last_sync_started_at = sync_started
        self._last_sync_completed_at = self._clock.monotonic()
        self._sync_ok = True
        self._sync_timed_out = False
        self._synced_since_last_mutation = True
        self._last_health_state = "ready"

    def _recover_once_locked(self, deadline: float) -> None:
        self._invalidate_session_and_caches_locked()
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
        if (
            ttl <= 0
            or not self._sync_ok
            or not self._synced_since_last_mutation
            or self._index is None
            or self._index_built_at is None
            or (self._clock.monotonic() - self._index_built_at) >= ttl
        ):
            return False
        if (
            self._last_sync_completed_at is not None
            and self._index_built_at < self._last_sync_completed_at
        ):
            return False
        return True

    def _list_items_locked(
        self, deadline: float, *, strict_reconcile: bool = False
    ) -> tuple[list[ItemSummary], list[str], list[str], list[str]]:
        """List value-free live item summaries, collision names, ID-less live names,
        and malformed live/ambiguous-deletion names.

        Confirmed trashed items (valid ISO-8601 ``deletedDate``) are excluded.
        Malformed rows (invalid ``deletedDate`` or non-UUID ``id``) never enter
        the usable index and never retire reservations, while remaining
        collision blockers.  Raw records are dropped promptly.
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
            raw_items = parse_bw_json(
                stdout, expected_start="[", decode_errors="strict"
            )
        except Exception:
            raise VaultUnavailableError("list_items_invalid_json") from None
        finally:
            del stdout
        if not isinstance(raw_items, list):
            raise VaultUnavailableError("list_items_invalid_shape")

        summaries: list[ItemSummary] = []
        collision_names: list[str] = []
        idless_names: list[str] = []
        malformed_names: list[str] = []
        live_norm_name_by_uuid: dict[str, str] = {}
        trashed_uuids: set[str] = set()
        malformed_uuids: set[str] = set()
        for entry in raw_items:
            if not isinstance(entry, dict):
                continue
            raw_id = entry.get("id")
            valid_uuid = raw_id.lower() if _is_strict_uuid(raw_id) else None
            del_state = _classify_deleted_date(entry.get("deletedDate"))
            if del_state == "trashed":
                if valid_uuid is not None:
                    trashed_uuids.add(valid_uuid)
                continue
            raw_name = entry.get("name")
            if del_state == "malformed":
                if valid_uuid is not None:
                    malformed_uuids.add(valid_uuid)
                if isinstance(raw_name, str):
                    collision_names.append(raw_name)
                    malformed_names.append(raw_name)
                continue
            if not isinstance(raw_name, str):
                if valid_uuid is not None:
                    malformed_uuids.add(valid_uuid)
                continue
            collision_names.append(raw_name)
            if valid_uuid is not None:
                summary = summarize_item(entry)
                if summary is not None:
                    summaries.append(summary)
                norm_name = raw_name.strip().casefold()
                prev_norm = live_norm_name_by_uuid.get(valid_uuid)
                if prev_norm is not None and prev_norm != norm_name:
                    malformed_uuids.add(valid_uuid)
                else:
                    live_norm_name_by_uuid[valid_uuid] = norm_name
            elif not isinstance(raw_id, str) or not raw_id.strip():
                idless_names.append(raw_name)
            else:
                malformed_names.append(raw_name)

        conflicting_uuids = malformed_uuids | (
            set(live_norm_name_by_uuid) & trashed_uuids
        )
        for bad_uuid in conflicting_uuids:
            live_norm_name_by_uuid.pop(bad_uuid, None)
            trashed_uuids.discard(bad_uuid)

        del raw_items

        if self._config.item_index_ttl_seconds > 0:
            by_name: dict[str, list[str]] = {}
            for summary in summaries:
                if _is_strict_uuid(summary.item_id):
                    by_name.setdefault(summary.name, []).append(summary.item_id)
                else:
                    by_name.setdefault(summary.name, []).append("")
            for missing_id_name in idless_names:
                by_name.setdefault(missing_id_name, []).append("")
            for bad_name in malformed_names:
                by_name.setdefault(bad_name, []).append("")
            self._index = by_name
            self._index_built_at = self._clock.monotonic()
        if strict_reconcile or (self._sync_ok and self._synced_since_last_mutation):
            self._reconcile_live_items_locked(
                live_norm_name_by_uuid=live_norm_name_by_uuid,
                trashed_uuids=trashed_uuids,
                strict=strict_reconcile,
            )
        return summaries, collision_names, idless_names, malformed_names

    def _list_summaries_locked(self, deadline: float) -> list[ItemSummary]:
        summaries, _collision_names, _idless_names, _malformed_names = (
            self._list_items_locked(deadline)
        )
        return summaries

    def _list_live_names_locked(self, deadline: float) -> list[str]:
        _summaries, collision_names, _idless_names, _malformed_names = (
            self._list_items_locked(deadline)
        )
        return collision_names

    def _get_item_by_id_locked(self, item_id: str, deadline: float) -> dict[str, Any]:
        """Fetch one full item by id; the caller drops it as soon as possible."""
        if not _is_strict_uuid(item_id):
            self._invalidate_vault_caches_locked()
            raise VaultMalformedResponseError()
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
        if getattr(self, "_strict_get_item", False):
            try:
                item = _parse_strict_json_object(item_stdout)
            except Exception:
                self._invalidate_vault_caches_locked()
                raise VaultMalformedResponseError() from None
            finally:
                del item_stdout
        else:
            try:
                item = parse_bw_json(
                    item_stdout, expected_start="{", decode_errors="strict"
                )
            except Exception:
                self._invalidate_vault_caches_locked()
                raise VaultUnavailableError("get_item_invalid_json") from None
            finally:
                del item_stdout
            if not isinstance(item, dict):
                self._invalidate_vault_caches_locked()
                raise VaultUnavailableError("get_item_invalid_json")
        returned_id = item.get("id")
        if not _is_strict_uuid(returned_id) or returned_id.lower() != item_id.lower():
            self._release_item(item)
            self._invalidate_vault_caches_locked()
            raise VaultMalformedResponseError()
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
            del_state = _classify_deleted_date(item.get("deletedDate"))
            if del_state == "malformed":
                self._release_item(item)
                raise VaultMalformedResponseError()
            if item.get("name") != name or del_state != "live":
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
            if len(ids) != 1 or not ids[0]:
                raise _StaleIndex()
            cached_id = ids[0]
            if not _is_strict_uuid(cached_id):
                self._invalidate_vault_caches_locked()
                raise VaultMalformedResponseError()
            rc, item_stdout, item_stderr = self._run_bw(
                ["get", "item", cached_id, "--nointeraction"],
                timeout=self._step_timeout(deadline, BW_GET_TIMEOUT),
                session=self._session,
            )
            if rc != 0:
                if _is_session_invalidated_output(item_stderr, item_stdout):
                    raise VaultLockedError("session_invalidated")
                raise _StaleIndex()
            try:
                item = parse_bw_json(
                    item_stdout, expected_start="{", decode_errors="strict"
                )
            except Exception:
                self._invalidate_vault_caches_locked()
                raise VaultUnavailableError("get_item_invalid_json") from None
            finally:
                del item_stdout
            if not isinstance(item, dict):
                self._invalidate_vault_caches_locked()
                raise VaultMalformedResponseError()
            returned_id = item.get("id")
            if (
                not _is_strict_uuid(returned_id)
                or returned_id.lower() != cached_id.lower()
            ):
                self._release_item(item)
                self._invalidate_vault_caches_locked()
                raise VaultMalformedResponseError()
            del_state = _classify_deleted_date(item.get("deletedDate"))
            if del_state == "malformed":
                self._release_item(item)
                self._invalidate_vault_caches_locked()
                raise VaultMalformedResponseError()
            if item.get("name") != name or del_state != "live":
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

        summaries, _collision_names, idless_names, malformed_names = (
            self._list_items_locked(deadline)
        )
        try:
            if name in malformed_names:
                raise VaultMalformedResponseError()
            _check_no_idless_match(summaries, idless_names, name=name)
            target = select_named_item(
                summaries, name=name, match_username=match_username
            )
            target_id = target.item_id
        finally:
            del summaries
            del idless_names
            del malformed_names

        if not _is_strict_uuid(target_id):
            raise VaultMalformedResponseError()
        item = self._get_item_by_id_locked(target_id, deadline)
        del_state = _classify_deleted_date(item.get("deletedDate"))
        if del_state == "malformed":
            self._release_item(item)
            raise VaultMalformedResponseError()
        if del_state != "live":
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
            self._health_cached_basis = None
            self._health_cached_at = None

    def _warmer_running(self) -> bool:
        thread = self._bg_thread
        return (
            float(self._config.background_sync_interval_seconds) > 0
            and not self._bg_stop.is_set()
            and thread is not None
            and thread.is_alive()
        )

    def _sync_live_probe_still_valid(self) -> bool:
        """Whether vault state still reflects a healthy completed sync (ignoring max-age)."""
        return (
            self._last_health_state != "low_disk"
            and self._session is not None
            and self._sync_ok
            and not getattr(self, "_sync_timed_out", False)
            and self._last_sync_completed_at is not None
        )

    def _sync_fresh_for_health(self, now: float) -> bool:
        """Whether the last successful sync is young enough to answer /health ``ready`` without probing.

        Strictly honors ``sync_health_max_age_seconds`` and never answers
        ``ready`` while low-disk, after a profile-guard refusal, or after a
        sync timeout degraded freshness.
        """
        return (
            self._sync_live_probe_still_valid()
            and self._last_sync_completed_at is not None
            and (now - self._last_sync_completed_at)
            < float(self._config.sync_health_max_age_seconds)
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

    def _sync_covered_by_warmer_for_health(self, now: float) -> bool:
        """Whether an active, non-degraded background warmer covers /health as ``ready_stale_sync``.

        Avoids doomed 10 s health probes between background syncs ONLY when
        ``garak-bg-sync`` is actually running, ``health_slow_sync_grace_seconds > 0``,
        and the most recent sync succeeded without timing out.
        """
        if (
            not self._warmer_running()
            or getattr(self, "_sync_timed_out", False)
            or not self._sync_within_slow_grace(now)
        ):
            return False
        assert self._last_sync_completed_at is not None
        warmer_window = max(
            float(self._config.fetch_sync_max_age_seconds),
            float(self._config.background_sync_interval_seconds)
            + min(BW_SYNC_TIMEOUT, float(self._config.read_timeout_seconds)),
        )
        return (now - self._last_sync_completed_at) < warmer_window

    def _health_positive_valid(
        self,
        state: str,
        basis: str | None,
        now: float,
        *,
        from_inflight: bool = False,
    ) -> bool:
        if state == "ready":
            if from_inflight and basis == "probed":
                return self._sync_live_probe_still_valid()
            return self._sync_fresh_for_health(now)
        if state == "ready_stale_sync":
            if basis == "warmer":
                return self._sync_covered_by_warmer_for_health(now)
            if basis == "active_sync":
                return (
                    getattr(self, "_sync_in_progress", False)
                    and self._sync_within_slow_grace(now)
                ) or self._sync_covered_by_warmer_for_health(now)
            if basis == "probe_timeout":
                return (
                    getattr(self, "_sync_timed_out", False)
                    and self._sync_within_slow_grace(now)
                )
        return False

    def _cached_health_valid_locked(self, now: float) -> tuple[bool, str] | None:
        if (
            self._health_cached_result is None
            or self._health_cached_at is None
            or (now - self._health_cached_at) >= self._config.health_cache_ttl_seconds
        ):
            return None
        cached_ok, cached_state = self._health_cached_result
        if not cached_ok:
            return cached_ok, cached_state
        if self._health_positive_valid(cached_state, self._health_cached_basis, now):
            return cached_ok, cached_state
        return None

    def _run_health_probe_with_basis_locked(
        self, deadline: float | None = None
    ) -> tuple[tuple[bool, str], str | None]:
        now = self._clock.monotonic()
        if now < self._recovery_backoff_until:
            return (False, self._last_health_state), None
        if self._sync_fresh_for_health(now):
            return (True, "ready"), "fresh"
        if self._sync_covered_by_warmer_for_health(now):
            return (True, "ready_stale_sync"), "warmer"

        # Short health budget (<= 10s), never the full 105s fetch budget.
        effective_deadline = (
            (now + self._config.health_check_timeout_seconds)
            if deadline is None
            else deadline
        )
        try:
            self._ensure_session_locked(effective_deadline)
            try:
                self._sync_locked(effective_deadline)
            except VaultLockedError:
                self._recover_once_locked(effective_deadline)
                self._sync_locked(effective_deadline)
            return (True, "ready"), "probed"
        except VaultLockedError as exc:
            self._on_terminal_vault_locked(exc)
            return (False, exc.health_state), None
        except VaultError as exc:
            if getattr(exc, "reason", "") in ("bw_timeout", "read_timeout"):
                self._sync_timed_out = True
                if self._sync_within_slow_grace(self._clock.monotonic()):
                    return (True, "ready_stale_sync"), "probe_timeout"
            self._last_health_state = exc.health_state
            return (False, exc.health_state), None

    def _run_health_probe_locked(
        self, deadline: float | None = None
    ) -> tuple[bool, str]:
        result, _basis = self._run_health_probe_with_basis_locked(deadline)
        return result

    def last_sync_age_seconds(self) -> float | None:
        last = self._last_sync_completed_at
        if last is None:
            return None
        return max(0.0, self._clock.monotonic() - last)

    def check_health(self) -> tuple[bool, str]:
        """Bounded, singleflight health check that never starves in-flight fetches."""
        call_started = self._clock.monotonic()
        budget = float(self._config.health_check_timeout_seconds)
        probe_deadline = call_started + budget
        wall_deadline = time.monotonic() + budget
        inflight: _HealthProbeFlight | None = None
        wait_gen: int = 0
        my_flight: _HealthProbeFlight | None = None

        with self._health_sf_lock:
            cached = self._cached_health_valid_locked(call_started)
            if cached is not None:
                return cached

            if self._health_in_flight is not None:
                inflight = self._health_in_flight
                wait_gen = inflight.gen
            else:
                self._health_probe_gen += 1
                my_flight = _HealthProbeFlight(
                    gen=self._health_probe_gen,
                    event=threading.Event(),
                )
                self._health_in_flight = my_flight
                self._health_cached_result = None
                self._health_cached_basis = None
                self._health_cached_at = None

        if inflight is not None:
            remaining = min(
                max(0.0, probe_deadline - self._clock.monotonic()),
                max(0.0, wall_deadline - time.monotonic()),
            )
            if not inflight.event.wait(timeout=remaining):
                return False, "vault_unavailable"
            with self._health_sf_lock:
                if inflight.gen == wait_gen and inflight.result is not None:
                    res_ok, res_state = inflight.result
                    if not res_ok:
                        return res_ok, res_state
                    now = self._clock.monotonic()
                    if self._health_positive_valid(
                        res_state, inflight.basis, now, from_inflight=True
                    ):
                        return res_ok, res_state
                    if self._last_health_state in (
                        "unauthenticated",
                        "wrong_server",
                        "master_unavailable",
                        "low_disk",
                        "locked",
                    ):
                        return False, self._last_health_state
            return False, "vault_unavailable"

        assert my_flight is not None
        produced: tuple[bool, str] | None = None
        produced_basis: str | None = None
        try:
            lock_wait = min(
                HEALTH_LOCK_WAIT_SECONDS,
                max(0.0, probe_deadline - self._clock.monotonic()),
                max(0.0, wall_deadline - time.monotonic()),
            )
            acquired = self._op_lock.acquire(timeout=lock_wait)
            if not acquired:
                now = self._clock.monotonic()
                if self._sync_fresh_for_health(now):
                    produced = (True, "ready")
                    produced_basis = "fresh"
                elif (
                    getattr(self, "_sync_in_progress", False)
                    and self._sync_within_slow_grace(now)
                ):
                    produced = (True, "ready_stale_sync")
                    produced_basis = "active_sync"
                elif self._sync_covered_by_warmer_for_health(now):
                    produced = (True, "ready_stale_sync")
                    produced_basis = "warmer"
                elif self._last_health_state in (
                    "unauthenticated",
                    "wrong_server",
                    "master_unavailable",
                    "low_disk",
                ):
                    produced = (False, self._last_health_state)
                else:
                    produced = (False, "busy")
            else:
                try:
                    try:
                        flock_fd = self._acquire_profile_flock(blocking=False)
                    except BlockingIOError:
                        produced = (False, "busy")
                    else:
                        self._op_deadline = probe_deadline
                        try:
                            produced, produced_basis = (
                                self._run_health_probe_with_basis_locked(probe_deadline)
                            )
                        finally:
                            self._op_deadline = None
                            self._release_profile_flock(flock_fd)
                finally:
                    self._op_lock.release()
            return produced
        finally:
            with self._health_sf_lock:
                if produced is not None:
                    my_flight.result = produced
                    my_flight.basis = produced_basis
                    self._health_cached_result = produced
                    self._health_cached_basis = produced_basis
                    self._health_cached_at = self._clock.monotonic()
                self._health_in_flight = None
                my_flight.event.set()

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
                            self._index_built_at = None
                            if skipped_sync:
                                self._sync_locked(deadline)
                            return lookup()
                        raise AssertionError("unreachable")
                    except VaultLockedError:
                        # Single serialized recovery under the same lock, then sync + lookup.
                        self._recover_once_locked(deadline)
                        self._sync_locked(deadline)
                        return lookup()
                except VaultLockedError as exc:
                    self._on_terminal_vault_locked(exc)
                    raise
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
            and self._synced_since_last_mutation
            and self._last_sync_started_at is not None
            and self._last_sync_started_at >= arrival_monotonic
        )
        max_age = self._config.fetch_sync_max_age_seconds
        if (
            needs_sync
            and max_age > 0
            and self._sync_ok
            and self._synced_since_last_mutation
            and self._last_sync_completed_at is not None
            and (self._clock.monotonic() - self._last_sync_completed_at) < max_age
        ):
            return True  # reuse a recent successful sync (opt-in)
        if needs_sync:
            self._sync_locked(deadline)
        return False

    def create_item(
        self,
        item: dict[str, Any],
        *,
        timeout_seconds: float,
        deadline: float | None = None,
        arrival_monotonic: float | None = None,
        cancel_event: threading.Event | None = None,
        request_id: str | None = None,
    ) -> str:
        req_id = (
            request_id
            if isinstance(request_id, str) and request_id
            else f"req_{secrets.token_hex(12)}"
        )
        raw_name = item.get("name")
        wanted = raw_name.strip().casefold() if isinstance(raw_name, str) else ""
        if not wanted:
            raise ValueError("invalid_name")
        if deadline is not None:
            effective_deadline = deadline
        else:
            now = self._clock.monotonic()
            effective_deadline = (
                now if arrival_monotonic is None else arrival_monotonic
            ) + timeout_seconds
        self._acquire_op_lock_until(effective_deadline, cancel_event=cancel_event)
        flock_fd: int | None = None
        phase_state: dict[str, Any] = {
            "phase": "pre_spawn",
            "folder_resolved": False,
        }
        try:
            flock_fd = self._acquire_profile_flock(
                deadline=effective_deadline, cancel_event=cancel_event
            )
            self._op_deadline = effective_deadline
            self._op_cancel_event = cancel_event
            self._op_cancel_reason = "cancelled_before_write"
            try:
                try:
                    self._guard_before_bw_locked("create")
                    self._check_op_liveness_locked()
                    self._ensure_session_locked(effective_deadline)
                    try:
                        # Always run a fresh sync, live duplicate check, and live
                        # folder lookup before any write mutation spawns.
                        self._sync_locked(effective_deadline)
                        existing_folder_id = self._prepare_create_item_locked(
                            item, deadline=effective_deadline
                        )
                    except VaultLockedError:
                        self._recover_once_locked(effective_deadline)
                        self._sync_locked(effective_deadline)
                        existing_folder_id = self._prepare_create_item_locked(
                            item, deadline=effective_deadline
                        )
                    # Mutation phase: once bw create folder or bw create item spawns,
                    # NEVER auto-replay it on any error.
                    folder_created = existing_folder_id is None
                    folder_id = self._resolve_agent_folder_id_locked(
                        effective_deadline,
                        prelisted_folder_id=existing_folder_id,
                        prelisted=True,
                        request_id=req_id,
                        item_key=wanted,
                        phase_state=phase_state,
                    )
                    return self._spawn_create_item_locked(
                        item,
                        folder_id=folder_id,
                        deadline=effective_deadline,
                        folder_created=folder_created,
                        request_id=req_id,
                        item_key=wanted,
                        phase_state=phase_state,
                    )
                except RequestCancelledError as exc:
                    cancel_phase = (
                        "cancelled_after_folder_create"
                        if phase_state["phase"] == "folder_created"
                        or exc.reason == "cancelled_after_folder_create"
                        else "cancelled_before_write"
                    )
                    try:
                        self._record_request_phase_locked(
                            kind="item",
                            key=wanted,
                            request_id=req_id,
                            phase=cancel_phase,
                            status="aborted",
                        )
                    except VaultUnavailableError:
                        pass
                    if exc.reason != cancel_phase:
                        raise RequestCancelledError(cancel_phase) from None
                    raise
                except VaultLockedError as exc:
                    self._on_terminal_vault_locked(exc)
                    if phase_state["phase"] == "item_created":
                        exc.mutation_phase = "item_created"  # type: ignore[attr-defined]
                    elif phase_state["phase"] == "folder_created":
                        if not phase_state.get("folder_resolved"):
                            exc.mutation_phase = "folder_created"  # type: ignore[attr-defined]
                        else:
                            exc.mutation_phase = "aborted_after_folder_create"  # type: ignore[attr-defined]
                            try:
                                self._record_request_phase_locked(
                                    kind="item",
                                    key=wanted,
                                    request_id=req_id,
                                    phase="aborted_after_folder_create",
                                    status="aborted",
                                )
                            except VaultUnavailableError:
                                pass
                    elif phase_state["phase"] in ("folder_spawned", "item_spawned"):
                        exc.mutation_phase = phase_state["phase"]  # type: ignore[attr-defined]
                    raise
                except VaultError as exc:
                    if phase_state["phase"] == "item_created":
                        exc.mutation_phase = "item_created"  # type: ignore[attr-defined]
                    elif phase_state["phase"] == "folder_created":
                        if not phase_state.get("folder_resolved"):
                            exc.mutation_phase = "folder_created"  # type: ignore[attr-defined]
                        else:
                            exc.mutation_phase = "aborted_after_folder_create"  # type: ignore[attr-defined]
                            if (
                                not isinstance(exc, VaultLowDiskError)
                                and exc.reason
                                not in (
                                    "pending_mutation_ledger_failed",
                                    "pending_mutation_ledger_full",
                                    "profile_guard_failed",
                                )
                            ):
                                try:
                                    self._record_request_phase_locked(
                                        kind="item",
                                        key=wanted,
                                        request_id=req_id,
                                        phase="aborted_after_folder_create",
                                        status="aborted",
                                    )
                                except VaultUnavailableError:
                                    pass
                    elif phase_state["phase"] in ("folder_spawned", "item_spawned"):
                        exc.mutation_phase = phase_state["phase"]  # type: ignore[attr-defined]
                    elif (
                        phase_state["phase"] == "pre_spawn"
                        and not isinstance(exc, VaultLowDiskError)
                        and exc.reason
                        not in (
                            "pending_mutation_ledger_failed",
                            "pending_mutation_ledger_full",
                            "profile_guard_failed",
                        )
                    ):
                        pre_phase = (
                            "blocked_pending_mutation"
                            if exc.reason == "pending_mutation_unreconciled"
                            else "pre_spawn"
                        )
                        try:
                            self._record_request_phase_locked(
                                kind="item",
                                key=wanted,
                                request_id=req_id,
                                phase=pre_phase,
                                status="aborted",
                            )
                        except VaultUnavailableError:
                            pass
                    raise
            finally:
                self._op_deadline = None
                self._op_cancel_event = None
                self._op_cancel_reason = None
                self._on_before_spawn = None
                self._invalidate_health_cache()
                assert flock_fd is not None
                self._release_profile_flock(flock_fd)
        finally:
            self._op_lock.release()

    def _prepare_create_item_locked(
        self, item: dict[str, Any], *, deadline: float
    ) -> str | None:
        raw_name = item.get("name")
        wanted = raw_name.strip().casefold() if isinstance(raw_name, str) else ""
        if not wanted:
            raise ValueError("invalid_name")
        _summaries, collision_names, _idless_names, _malformed_names = (
            self._list_items_locked(deadline, strict_reconcile=True)
        )
        del _summaries, _idless_names, _malformed_names
        try:
            collision_norm_names = {
                existing.strip().casefold() for existing in collision_names
            }
        finally:
            del collision_names
        if wanted in collision_norm_names:
            raise FileExistsError("duplicate_item")
        if self._has_blocking_name_reservation_locked(wanted):
            raise VaultUnavailableError("pending_mutation_unreconciled")
        existing_folder_id = self._find_agent_folder_id_locked(
            deadline, strict_reconcile=True
        )
        if self._has_unresolved_reservation_locked(
            kind="folder", key=AGENT_FOLDER_RESERVATION_KEY
        ):
            raise VaultUnavailableError("pending_mutation_unreconciled")
        return existing_folder_id

    def _find_agent_folder_id_locked(
        self, deadline: float, *, strict_reconcile: bool = False
    ) -> str | None:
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
            folders = parse_bw_json(out, expected_start="[", decode_errors="strict")
        except Exception:
            raise VaultUnavailableError("invalid_folders") from None
        finally:
            del out
        if not isinstance(folders, list):
            raise VaultUnavailableError("invalid_folders")
        matches = [
            f for f in folders if isinstance(f, dict) and f.get("name") == "agent-created"
        ]
        if len(matches) > 1:
            raise VaultUnavailableError("ambiguous_folder")
        if not matches:
            if strict_reconcile or (self._sync_ok and self._synced_since_last_mutation):
                self._flush_never_launched_cleanups_locked(strict=strict_reconcile)
            return None
        folder = matches[0]
        folder_id = folder.get("id")
        if not isinstance(folder_id, str) or not folder_id.strip():
            raise VaultUnavailableError("invalid_folder")
        if strict_reconcile or (self._sync_ok and self._synced_since_last_mutation):
            self._reconcile_live_folder_locked(
                observed_folder_id=folder_id,
                strict=strict_reconcile,
            )
        return folder_id

    def _create_agent_folder_locked(
        self,
        deadline: float,
        *,
        request_id: str,
        item_key: str,
        phase_state: dict[str, Any],
    ) -> str:
        self._invalidate_vault_caches_locked()

        def _before_spawn() -> None:
            self._record_spawn_reservation_locked(
                kind="folder",
                key=AGENT_FOLDER_RESERVATION_KEY,
                request_id=request_id,
                phase="folder_spawned",
            )
            phase_state["phase"] = "folder_spawned"

        def _never_spawned() -> None:
            cancelled = (
                self._op_cancel_event is not None and self._op_cancel_event.is_set()
            )
            revert_phase = "cancelled_before_write" if cancelled else "pre_spawn"
            phase_state["phase"] = "pre_spawn"
            self._resolve_reservation_locked(
                kind="folder",
                key=AGENT_FOLDER_RESERVATION_KEY,
                request_id=request_id,
                request_entry=self._make_ledger_entry(
                    kind="folder",
                    key=AGENT_FOLDER_RESERVATION_KEY,
                    request_id=request_id,
                    phase=revert_phase,
                    status="aborted",
                ),
            )

        try:
            rc, folder_out, folder_err = self._run_bw_mutation_locked(
                ["create", "folder", "--nointeraction"],
                timeout=self._step_timeout(deadline, BW_EDIT_TIMEOUT),
                session=self._session,
                input_bytes=_encode_bw_payload({"name": "agent-created"}),
                on_before_spawn=_before_spawn,
                on_never_spawned=_never_spawned,
            )
        except (VaultLowDiskError, RequestCancelledError):
            raise
        except Exception:
            self._sync_ok = False
            self._sync_timed_out = False
            self._invalidate_vault_caches_locked()
            raise

        if rc != 0:
            is_locked = _is_session_invalidated_output(folder_err, folder_out)
            del folder_out, folder_err
            self._sync_ok = False
            self._sync_timed_out = False
            self._invalidate_vault_caches_locked()
            if is_locked:
                raise VaultLockedError("session_invalidated")
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("create_operation_failed")

        try:
            folder_id = _parse_strict_bw_create_object(
                folder_out,
                expected_name="agent-created",
                expected_object="folder",
            )
        except Exception:
            self._sync_ok = False
            self._sync_timed_out = False
            self._invalidate_vault_caches_locked()
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("create_malformed_response") from None
        finally:
            del folder_out, folder_err

        phase_state["phase"] = "folder_created"
        phase_state["folder_resolved"] = False
        self._op_cancel_reason = "cancelled_after_folder_create"
        try:
            self._confirm_reservation_locked(
                kind="folder",
                key=AGENT_FOLDER_RESERVATION_KEY,
                request_id=request_id,
                phase="folder_created",
                target_id=folder_id,
                request_entry=self._make_ledger_entry(
                    kind="item",
                    key=item_key,
                    request_id=request_id,
                    phase="folder_created",
                    status="in_progress",
                ),
            )
        except VaultError:
            self._sync_ok = False
            self._sync_timed_out = False
            self._synced_since_last_mutation = False
            self._invalidate_vault_caches_locked()
            raise
        phase_state["folder_resolved"] = True
        return folder_id

    def _resolve_agent_folder_id_locked(
        self,
        deadline: float,
        *,
        prelisted_folder_id: str | None = None,
        prelisted: bool = False,
        request_id: str,
        item_key: str,
        phase_state: dict[str, Any],
    ) -> str:
        existing = (
            prelisted_folder_id
            if prelisted
            else self._find_agent_folder_id_locked(deadline, strict_reconcile=True)
        )
        if not prelisted and self._has_unresolved_reservation_locked(
            kind="folder", key=AGENT_FOLDER_RESERVATION_KEY
        ):
            raise VaultUnavailableError("pending_mutation_unreconciled")
        if existing is not None:
            return existing
        return self._create_agent_folder_locked(
            deadline,
            request_id=request_id,
            item_key=item_key,
            phase_state=phase_state,
        )

    def _spawn_create_item_locked(
        self,
        item: dict[str, Any],
        *,
        folder_id: str,
        deadline: float,
        folder_created: bool = False,
        request_id: str,
        item_key: str,
        phase_state: dict[str, Any],
    ) -> str:
        payload = dict(item, folderId=folder_id)
        try:
            encoded = _encode_bw_payload(payload)
        except (UnicodeError, ValueError, TypeError):
            raise VaultMalformedResponseError() from None
        finally:
            del payload
        # Always drop the name->UUID index across and after bw create item so no
        # caller can resolve through an unverified in-place entry.
        self._invalidate_vault_caches_locked()

        def _before_spawn() -> None:
            self._record_spawn_reservation_locked(
                kind="item",
                key=item_key,
                request_id=request_id,
                phase="item_spawned",
            )
            phase_state["phase"] = "item_spawned"

        def _never_spawned() -> None:
            cancelled = (
                self._op_cancel_event is not None and self._op_cancel_event.is_set()
            )
            if folder_created:
                revert_phase = (
                    "cancelled_after_folder_create"
                    if cancelled
                    else "aborted_after_folder_create"
                )
            else:
                revert_phase = "cancelled_before_write" if cancelled else "pre_spawn"
            phase_state["phase"] = (
                "folder_created" if folder_created else "pre_spawn"
            )
            self._resolve_reservation_locked(
                kind="item",
                key=item_key,
                request_id=request_id,
                request_entry=self._make_ledger_entry(
                    kind="item",
                    key=item_key,
                    request_id=request_id,
                    phase=revert_phase,
                    status="aborted",
                ),
            )

        try:
            rc, create_out, create_err = self._run_bw_mutation_locked(
                ["create", "item", "--nointeraction"],
                timeout=self._step_timeout(deadline, BW_EDIT_TIMEOUT),
                session=self._session,
                input_bytes=encoded,
                on_before_spawn=_before_spawn,
                on_never_spawned=_never_spawned,
            )
        except (VaultLowDiskError, RequestCancelledError):
            if folder_created:
                self._sync_ok = False
                self._sync_timed_out = False
                self._invalidate_vault_caches_locked()
            raise
        except Exception:
            self._sync_ok = False
            self._sync_timed_out = False
            self._invalidate_vault_caches_locked()
            raise
        finally:
            del encoded

        if rc != 0:
            is_locked = _is_session_invalidated_output(create_err, create_out)
            del create_out, create_err
            self._sync_ok = False
            self._sync_timed_out = False
            self._invalidate_vault_caches_locked()
            if is_locked:
                raise VaultLockedError("session_invalidated")
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("create_operation_failed")

        expected_type = item.get("type") if isinstance(item.get("type"), int) else None
        try:
            created_id = _parse_strict_bw_create_object(
                create_out,
                expected_name=item["name"],
                expected_item_type=expected_type,
                expected_object="item",
            )
        except Exception:
            self._sync_ok = False
            self._sync_timed_out = False
            self._invalidate_vault_caches_locked()
            self._last_health_state = "vault_unavailable"
            raise VaultUnavailableError("create_malformed_response") from None
        finally:
            del create_out, create_err

        phase_state["phase"] = "item_created"
        self._op_cancel_event = None
        try:
            self._confirm_reservation_locked(
                kind="item",
                key=item_key,
                request_id=request_id,
                phase="item_created",
                target_id=created_id,
                request_entry=self._make_ledger_entry(
                    kind="item",
                    key=item_key,
                    request_id=request_id,
                    phase="item_created",
                    status="committed",
                ),
            )
        except VaultError:
            self._sync_ok = False
            self._sync_timed_out = False
            self._synced_since_last_mutation = False
            self._invalidate_vault_caches_locked()
            raise
        return created_id

    def rename_item(
        self,
        *,
        name: str,
        new_name: str,
        timeout_seconds: float,
        match_username: str | None = None,
        item_id: str | None = None,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
        request_id: str | None = None,
    ) -> dict[str, str]:
        """Rename exactly one live item, changing nothing but its name.

        The full item is fetched, only ``name`` is replaced, and the encoded
        item is piped to ``bw edit item <id>`` over stdin (never argv).
        Pre-edit selection/edit is completely separated from post-edit refresh:
        once ``bw edit item`` succeeds, sync freshness and the name index are
        immediately invalidated before post-edit reconciliation runs, and the
        edit is never retried.
        """
        req_id = (
            request_id
            if isinstance(request_id, str) and request_id
            else f"req_{secrets.token_hex(12)}"
        )
        wanted = new_name.strip().casefold() if isinstance(new_name, str) else ""
        if not wanted:
            raise ValueError("invalid_name")
        effective_deadline = (
            (self._clock.monotonic() + timeout_seconds) if deadline is None else deadline
        )
        self._acquire_op_lock_until(effective_deadline, cancel_event=cancel_event)
        flock_fd: int | None = None
        pinned_state: dict[str, Any] = {
            "target_id": item_id,
            "edit_spawned": False,
            "edit_committed": False,
        }
        try:
            flock_fd = self._acquire_profile_flock(
                deadline=effective_deadline, cancel_event=cancel_event
            )
            self._op_deadline = effective_deadline
            self._op_cancel_event = cancel_event
            self._op_cancel_reason = "cancelled_before_write"
            try:
                try:
                    self._ensure_session_locked(effective_deadline)
                    try:
                        # ``bw edit`` rewrites the whole item.  Always sync first so
                        # the edit can never overwrite a newer upstream change with
                        # stale content.
                        self._sync_locked(effective_deadline)
                        target_id = self._prepare_and_edit_rename_locked(
                            effective_deadline,
                            name=name,
                            new_name=new_name,
                            match_username=match_username,
                            item_id=item_id,
                            pinned_state=pinned_state,
                            request_id=req_id,
                        )
                    except VaultLockedError:
                        if pinned_state["edit_spawned"]:
                            raise
                        self._recover_once_locked(effective_deadline)
                        self._sync_locked(effective_deadline)
                        target_id = self._prepare_and_edit_rename_locked(
                            effective_deadline,
                            name=name,
                            new_name=new_name,
                            match_username=match_username,
                            item_id=item_id,
                            pinned_state=pinned_state,
                            request_id=req_id,
                        )

                    # Edit succeeded: immediately invalidate pre-edit freshness and
                    # caches before running read-only post-edit reconciliation, and
                    # never abort post-edit reconciliation as cancelled_before_write.
                    self._sync_ok = False
                    self._sync_timed_out = False
                    self._invalidate_vault_caches_locked()
                    self._op_cancel_event = None
                    try:
                        try:
                            self._sync_locked(effective_deadline)
                        except VaultLockedError:
                            self._recover_once_locked(effective_deadline)
                            self._sync_locked(effective_deadline)
                    except VaultError as exc:
                        exc.mutation_phase = "edit_committed_refresh_failed"  # type: ignore[attr-defined]
                        if not isinstance(exc, VaultLowDiskError):
                            try:
                                self._record_request_phase_locked(
                                    kind="rename",
                                    key=target_id,
                                    request_id=req_id,
                                    phase="edit_committed_refresh_failed",
                                    status="committed",
                                )
                            except VaultUnavailableError:
                                pass
                        raise
                    # Post-edit sync does not verify the listing, so record the
                    # request phase without retiring the committed rename
                    # reservation; listing reconciliation retires it once the
                    # destination name, a confirmed subsequent rename, or
                    # deletion is observed.
                    try:
                        self._record_request_phase_locked(
                            kind="rename",
                            key=target_id,
                            request_id=req_id,
                            phase="edit_reconciled",
                            status="committed",
                        )
                    except VaultError as exc:
                        exc.mutation_phase = "edit_committed_ledger_failed"  # type: ignore[attr-defined]
                        raise
                    return {"item_id": target_id, "old_name": name, "new_name": new_name}
                except VaultLockedError as exc:
                    self._on_terminal_vault_locked(exc)
                    if not getattr(exc, "mutation_phase", None):
                        if pinned_state["edit_committed"]:
                            exc.mutation_phase = "edit_committed"  # type: ignore[attr-defined]
                        elif pinned_state["edit_spawned"]:
                            exc.mutation_phase = "edit_spawned"  # type: ignore[attr-defined]
                    raise
                except VaultError as exc:
                    if not getattr(exc, "mutation_phase", None):
                        if pinned_state["edit_committed"]:
                            exc.mutation_phase = "edit_committed"  # type: ignore[attr-defined]
                        elif pinned_state["edit_spawned"]:
                            exc.mutation_phase = "edit_spawned"  # type: ignore[attr-defined]
                    raise
            finally:
                self._op_deadline = None
                self._op_cancel_event = None
                self._op_cancel_reason = None
                self._on_before_spawn = None
                self._invalidate_health_cache()
                assert flock_fd is not None
                self._release_profile_flock(flock_fd)
        finally:
            self._op_lock.release()

    def _prepare_and_edit_rename_locked(
        self,
        deadline: float,
        *,
        name: str,
        new_name: str,
        match_username: str | None,
        item_id: str | None,
        pinned_state: dict[str, Any],
        request_id: str,
    ) -> str:
        wanted = new_name.strip().casefold() if isinstance(new_name, str) else ""
        if not wanted:
            raise ValueError("invalid_name")
        if item_id is not None and not _is_strict_uuid(item_id):
            raise VaultMalformedResponseError()
        summaries, _collision_names, idless_names, malformed_names = (
            self._list_items_locked(deadline, strict_reconcile=True)
        )
        del _collision_names
        try:
            if item_id is None:
                if name in malformed_names:
                    raise VaultMalformedResponseError()
                _check_no_idless_match(summaries, idless_names, name=name)
                if any(
                    summary.name == name and not _is_strict_uuid(summary.item_id)
                    for summary in summaries
                ):
                    raise VaultMalformedResponseError()
                target = select_named_item(
                    summaries, name=name, match_username=match_username
                )
                if not _is_strict_uuid(target.item_id):
                    raise VaultMalformedResponseError()
                pinned_id = pinned_state.get("target_id")
                if pinned_id is None:
                    target_id = target.item_id
                    pinned_state["target_id"] = target_id
                else:
                    if not _is_strict_uuid(pinned_id):
                        raise VaultMalformedResponseError()
                    if target.item_id != pinned_id:
                        raise ItemNotFoundError("item_not_found")
                    target_id = pinned_id
            else:
                target_id = item_id

            if not _is_strict_uuid(target_id):
                raise VaultMalformedResponseError()

            if (
                any(
                    summary.item_id.lower() != target_id.lower()
                    and summary.name.strip().casefold() == wanted
                    for summary in summaries
                )
                or any(
                    existing.strip().casefold() == wanted for existing in idless_names
                )
                or any(
                    existing.strip().casefold() == wanted
                    for existing in malformed_names
                )
            ):
                raise TargetNameExistsError("target_name_exists")
            if self._has_blocking_name_reservation_locked(
                wanted
            ) or self._has_blocking_rename_target_locked(target_id):
                raise VaultUnavailableError("pending_mutation_unreconciled")
        finally:
            del summaries
            del idless_names
            del malformed_names

        self._strict_get_item = True
        try:
            item = self._get_item_by_id_locked(target_id, deadline)
        finally:
            self._strict_get_item = False
        fetched_id = item.get("id")
        if (
            not _is_strict_uuid(fetched_id)
            or fetched_id.lower() != target_id.lower()
        ):
            self._release_item(item)
            raise VaultMalformedResponseError()
        del_state = _classify_deleted_date(item.get("deletedDate"))
        if del_state == "malformed":
            self._release_item(item)
            raise VaultMalformedResponseError()
        if item.get("name") != name or del_state != "live":
            self._release_item(item)
            raise ItemNotFoundError(
                "item_name_mismatch" if item_id is not None else "item_not_found"
            )
        if item_id is None and match_username is not None:
            login = item.get("login") if item.get("type") == BW_ITEM_LOGIN else None
            uname = login.get("username") if isinstance(login, dict) else None
            if not isinstance(uname, str) or uname.casefold() != match_username.casefold():
                self._release_item(item)
                raise ItemNotFoundError("username_not_found")
        item["name"] = new_name  # the only field this operation ever changes
        try:
            encoded = _encode_bw_payload(item)
        except (UnicodeError, ValueError, TypeError):
            raise VaultMalformedResponseError() from None
        finally:
            self._release_item(item)
        # A mutation is about to be attempted: the name->UUID index must not
        # outlive it, whether the edit succeeds, fails, or the session drops.
        self._invalidate_vault_caches_locked()

        def _before_spawn() -> None:
            self._record_request_phase_locked(
                kind="rename",
                key=target_id,
                request_id=request_id,
                phase="edit_spawned",
                status="unresolved",
            )
            pinned_state["edit_spawned"] = True

        def _never_spawned() -> None:
            cancelled = (
                self._op_cancel_event is not None and self._op_cancel_event.is_set()
            )
            revert_phase = "cancelled_before_write" if cancelled else "pre_spawn"
            pinned_state["edit_spawned"] = False
            self._record_request_phase_locked(
                kind="rename",
                key=target_id,
                request_id=request_id,
                phase=revert_phase,
                status="aborted",
            )

        self._active_rename_dest_key = wanted
        self._active_rename_source_key = name.strip().casefold() or None
        try:
            try:
                rc, edit_stdout, edit_stderr = self._run_bw_mutation_locked(
                    ["edit", "item", target_id, "--nointeraction"],
                    timeout=self._step_timeout(deadline, BW_EDIT_TIMEOUT),
                    session=self._session,
                    input_bytes=encoded,
                    on_before_spawn=_before_spawn,
                    on_never_spawned=_never_spawned,
                )
            except (VaultLowDiskError, RequestCancelledError):
                raise
            except Exception:
                self._sync_ok = False
                self._sync_timed_out = False
                self._synced_since_last_mutation = False
                self._invalidate_vault_caches_locked()
                raise
            finally:
                del encoded
            if rc != 0:
                is_locked = _is_session_invalidated_output(edit_stderr, edit_stdout)
                del edit_stdout, edit_stderr
                self._sync_ok = False
                self._sync_timed_out = False
                self._synced_since_last_mutation = False
                self._invalidate_vault_caches_locked()
                if is_locked:
                    raise VaultLockedError("session_invalidated")
                self._last_health_state = "vault_unavailable"
                raise VaultUnavailableError("edit_operation_failed")
            del edit_stdout, edit_stderr
            pinned_state["edit_committed"] = True
            # Clear pre-edit sync freshness, read caches, and pre-write cancellation
            # IMMEDIATELY upon confirmed edit BEFORE any fallible ledger write.
            self._sync_ok = False
            self._sync_timed_out = False
            self._synced_since_last_mutation = False
            self._invalidate_vault_caches_locked()
            self._invalidate_health_cache()
            self._op_cancel_event = None
            try:
                self._record_request_phase_locked(
                    kind="rename",
                    key=target_id,
                    request_id=request_id,
                    phase="edit_committed",
                    status="committed",
                )
            except VaultError as exc:
                exc.mutation_phase = "edit_committed_ledger_failed"  # type: ignore[attr-defined]
                raise
            return target_id
        finally:
            self._active_rename_dest_key = None
            self._active_rename_source_key = None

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
                try:
                    self._ensure_session_locked(deadline)
                    try:
                        self._sync_for_read_locked(deadline, arrival_monotonic)
                        return self._catalog_locked(deadline, include_collections)
                    except VaultLockedError:
                        self._recover_once_locked(deadline)
                        self._sync_locked(deadline)
                        return self._catalog_locked(deadline, include_collections)
                except VaultLockedError as exc:
                    self._on_terminal_vault_locked(exc)
                    raise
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
            raw = parse_bw_json(stdout, expected_start="[", decode_errors="strict")
        except Exception:
            raise VaultUnavailableError(f"list_{kind}_invalid_json") from None
        finally:
            del stdout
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
        if kind == "folders" and self._sync_ok and self._synced_since_last_mutation:
            agent_matches = [
                fid
                for fid, fname in names.items()
                if fname == "agent-created" and fid.strip()
            ]
            if len(agent_matches) == 1:
                self._reconcile_live_folder_locked(
                    observed_folder_id=agent_matches[0],
                    strict=False,
                )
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
                and self._synced_since_last_mutation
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
                if exc.reason in ("bw_timeout", "read_timeout"):
                    self._sync_timed_out = True
                else:
                    self._sync_ok = False
                    self._sync_timed_out = False
                self.background_sync_failures += 1
            except VaultLockedError:
                self._sync_ok = False
                self._sync_timed_out = False
                self._invalidate_vault_caches_locked()
                self.background_sync_failures += 1
            except Exception:
                self._sync_ok = False
                self._sync_timed_out = False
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
        bg_thread = self._bg_thread
        if bg_thread is not None and bg_thread is not threading.current_thread():
            bg_thread.join(timeout=2.0)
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
                    self._invalidate_session_and_caches_locked()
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

    _accepts_request_id: bool = True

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
        self._health_in_flight: _HealthProbeFlight | None = None
        self._health_probe_gen: int = 0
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
                (it for it in self._cached_items if it.get("id") == item_id), None
            )
            if target_item is None:
                raise ItemNotFoundError("item_not_found")
            del_state = _classify_deleted_date(target_item.get("deletedDate"))
            if del_state == "malformed":
                raise VaultMalformedResponseError()
            if target_item.get("name") != name or del_state != "live":
                raise ItemNotFoundError("item_name_mismatch")
        else:
            malformed_del_names = malformed_deleted_date_names(self._cached_items)
            if name in malformed_del_names:
                raise VaultMalformedResponseError()
            summaries = summarize_live_items(self._cached_items)
            idless_names = idless_live_names(self._cached_items)
            _check_no_idless_match(summaries, idless_names, name=name)
            target = select_named_item(
                summaries, name=name, match_username=match_username
            )
            target_item = next(
                (it for it in self._cached_items if it.get("id") == target.item_id),
                None,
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
        call_started = self._clock.monotonic()
        budget = float(self._health_check_timeout)
        probe_deadline = call_started + budget
        wall_deadline = time.monotonic() + budget
        inflight: _HealthProbeFlight | None = None
        wait_gen: int = 0
        my_flight: _HealthProbeFlight | None = None

        with self._health_sf_lock:
            now = call_started
            if (
                self._health_cached_result is not None
                and self._health_cached_at is not None
                and (now - self._health_cached_at) < self._health_cache_ttl
            ):
                cached_ok, cached_state = self._health_cached_result
                if not cached_ok:
                    return cached_ok, cached_state
                if (
                    self._session is not None
                    and not self._session_invalidated
                    and self._sync_ok
                    and self._last_sync_completed_at is not None
                    and (now - self._last_sync_completed_at) < self._sync_health_max_age
                ):
                    return cached_ok, cached_state
            if self._health_in_flight is not None:
                inflight = self._health_in_flight
                wait_gen = inflight.gen
            else:
                self._health_probe_gen += 1
                my_flight = _HealthProbeFlight(
                    gen=self._health_probe_gen,
                    event=threading.Event(),
                )
                self._health_in_flight = my_flight
                self._health_cached_result = None
                self._health_cached_at = None

        if inflight is not None:
            remaining = min(
                max(0.0, probe_deadline - self._clock.monotonic()),
                max(0.0, wall_deadline - time.monotonic()),
            )
            if not inflight.event.wait(timeout=remaining):
                return False, "vault_unavailable"
            with self._health_sf_lock:
                if inflight.gen == wait_gen and inflight.result is not None:
                    res_ok, res_state = inflight.result
                    if not res_ok:
                        return res_ok, res_state
                    now = self._clock.monotonic()
                    if (
                        self._session is not None
                        and not self._session_invalidated
                        and self._sync_ok
                        and self._last_sync_completed_at is not None
                        and (
                            inflight.basis == "probed"
                            or (now - self._last_sync_completed_at)
                            < self._sync_health_max_age
                        )
                    ):
                        return res_ok, res_state
            return False, "vault_unavailable"

        assert my_flight is not None
        produced: tuple[bool, str] | None = None
        produced_basis: str | None = None
        try:
            lock_wait = min(
                HEALTH_LOCK_WAIT_SECONDS,
                max(0.0, probe_deadline - self._clock.monotonic()),
                max(0.0, wall_deadline - time.monotonic()),
            )
            acquired = self._op_lock.acquire(timeout=lock_wait)
            if not acquired:
                now = self._clock.monotonic()
                if (
                    self._session is not None
                    and not self._session_invalidated
                    and self._sync_ok
                    and self._last_sync_completed_at is not None
                    and (now - self._last_sync_completed_at) < self._sync_health_max_age
                ):
                    produced = (True, "ready")
                    produced_basis = "fresh"
                elif self._last_health_state in (
                    "unauthenticated",
                    "wrong_server",
                    "master_unavailable",
                ):
                    produced = (False, self._last_health_state)
                else:
                    produced = (False, "busy")
            else:
                try:
                    now = self._clock.monotonic()
                    if now < self._recovery_backoff_until:
                        produced = (False, self._last_health_state)
                    elif (
                        self._session is not None
                        and not self._session_invalidated
                        and self._sync_ok
                        and self._last_sync_completed_at is not None
                        and (now - self._last_sync_completed_at)
                        < self._sync_health_max_age
                    ):
                        produced = (True, "ready")
                        produced_basis = "fresh"
                    else:
                        self.health_probe_count += 1
                        try:
                            health_deadline = probe_deadline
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
                            produced = (True, "ready")
                            produced_basis = "probed"
                        except VaultError as exc:
                            self._last_health_state = exc.health_state
                            produced = (False, exc.health_state)
                finally:
                    self._op_lock.release()
            return produced
        finally:
            with self._health_sf_lock:
                if produced is not None:
                    my_flight.result = produced
                    my_flight.basis = produced_basis
                    self._health_cached_result = produced
                    self._health_cached_at = self._clock.monotonic()
                self._health_in_flight = None
                my_flight.event.set()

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

    def _acquire_until(
        self, deadline: float, *, cancel_event: threading.Event | None = None
    ) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise RequestCancelledError("cancelled_before_write")
        initial_remaining = deadline - self._clock.monotonic()
        if initial_remaining <= 0:
            raise VaultUnavailableError("read_timeout")
        wall_deadline = time.monotonic() + initial_remaining
        while not self._op_lock.acquire(blocking=False):
            if cancel_event is not None and cancel_event.is_set():
                raise RequestCancelledError("cancelled_before_write")
            if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
                raise VaultUnavailableError("read_timeout")
            time.sleep(min(LOCK_WAIT_SECONDS, max(0.0, wall_deadline - time.monotonic())))
        if cancel_event is not None and cancel_event.is_set():
            self._op_lock.release()
            raise RequestCancelledError("cancelled_before_write")
        if self._clock.monotonic() >= deadline or time.monotonic() >= wall_deadline:
            self._op_lock.release()
            raise VaultUnavailableError("read_timeout")

    def rename_item(
        self,
        *,
        name: str,
        new_name: str,
        timeout_seconds: float,
        match_username: str | None = None,
        item_id: str | None = None,
        deadline: float | None = None,
        cancel_event: threading.Event | None = None,
        request_id: str | None = None,
    ) -> dict[str, str]:
        effective_deadline = (
            (self._clock.monotonic() + timeout_seconds) if deadline is None else deadline
        )

        def remaining() -> float:
            if cancel_event is not None and cancel_event.is_set():
                raise RequestCancelledError("cancelled_before_write")
            rem = effective_deadline - self._clock.monotonic()
            if rem <= 0:
                raise VaultUnavailableError("read_timeout")
            return rem

        self._acquire_until(effective_deadline, cancel_event=cancel_event)
        try:
            try:
                self._ensure_session_locked(effective_deadline)
                try:
                    self._sync_locked(remaining())
                    remaining()
                    return self._rename_locked(
                        name=name,
                        new_name=new_name,
                        match_username=match_username,
                        item_id=item_id,
                    )
                except VaultLockedError:
                    self._recover_once_locked(effective_deadline)
                    self._sync_locked(remaining())
                    remaining()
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
        if item_id is not None and not _is_strict_uuid(item_id):
            raise VaultMalformedResponseError()
        summaries = summarize_live_items(self._cached_items)
        idless_names = idless_live_names(self._cached_items)
        malformed_del_names = malformed_deleted_date_names(self._cached_items)
        if item_id is None:
            if name in malformed_del_names:
                raise VaultMalformedResponseError()
            _check_no_idless_match(summaries, idless_names, name=name)
            if any(
                summary.name == name and not _is_strict_uuid(summary.item_id)
                for summary in summaries
            ):
                raise VaultMalformedResponseError()
            target = select_named_item(
                summaries, name=name, match_username=match_username
            )
            if not _is_strict_uuid(target.item_id):
                raise VaultMalformedResponseError()
            target_id = target.item_id
        else:
            target_id = item_id
        wanted = new_name.strip().casefold()
        if (
            any(
                summary.item_id.lower() != target_id.lower()
                and summary.name.strip().casefold() == wanted
                for summary in summaries
            )
            or any(existing.strip().casefold() == wanted for existing in idless_names)
            or any(
                existing.strip().casefold() == wanted
                for existing in malformed_del_names
            )
        ):
            raise TargetNameExistsError("target_name_exists")
        target_item = next(
            (it for it in self._cached_items if it.get("id") == target_id), None
        )
        if target_item is None:
            raise ItemNotFoundError("item_not_found")
        fetched_id = target_item.get("id")
        if not _is_strict_uuid(fetched_id) or fetched_id.lower() != target_id.lower():
            raise VaultMalformedResponseError()
        del_state = _classify_deleted_date(target_item.get("deletedDate"))
        if del_state == "malformed":
            raise VaultMalformedResponseError()
        if target_item.get("name") != name or del_state != "live":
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
