"""Pure, value-free projections shared by search, list, inventory, and 409 candidates.

Everything here operates on :class:`garak.vault.ItemSummary` metadata only.
No function in this module ever sees a password, note, URI, or custom field
value, so none of them can leak one.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from garak.vault import (
    CANDIDATES_CAP,
    BW_ITEM_LOGIN,
    ItemSummary,
    VaultCatalog,
    item_is_readable,
    item_readable_fields,
    item_type_label,
    item_unreadable_reason,
)

LIST_FILTERS = ("all", "readable", "unreadable", "duplicates")
INVENTORY_GROUP_CAP = 200

AMBIGUOUS_ITEM_MESSAGE = (
    "Multiple vault items share this name; retry with match_username or item_id"
)
AMBIGUOUS_ITEM_TRUNCATED_MESSAGE = AMBIGUOUS_ITEM_MESSAGE + " (candidate list truncated)"


def sort_items(items: list[ItemSummary]) -> list[ItemSummary]:
    """Deterministic order by casefolded name, then item id."""
    return sorted(items, key=lambda summary: (summary.name.casefold(), summary.item_id))


def duplicate_names(items: list[ItemSummary]) -> set[str]:
    counts = Counter(summary.name for summary in items)
    return {name for name, count in counts.items() if count > 1}


def inventory_summary(
    items: list[ItemSummary], *, vault_total: int | None
) -> dict[str, int | None]:
    """Counts over the visible (already scope-filtered) items.

    ``vault_total`` is supplied by the caller only for an unscoped view; a
    scoped key receives ``None`` so the total vault size stays undisclosed.
    """
    duplicates = duplicate_names(items)
    return {
        "visible_total": len(items),
        "readable_by_garak": sum(1 for summary in items if item_is_readable(summary)),
        "readable_unambiguous": sum(
            1
            for summary in items
            if item_is_readable(summary) and summary.name not in duplicates
        ),
        "login_with_username": sum(
            1
            for summary in items
            if summary.item_type == BW_ITEM_LOGIN and summary.username
        ),
        "duplicate_name_groups": len(duplicates),
        "duplicate_items_total": sum(1 for summary in items if summary.name in duplicates),
        "vault_total": vault_total,
    }


def item_list_dict(summary: ItemSummary, *, duplicate: bool) -> dict[str, Any]:
    return {
        "item_id": summary.item_id,
        "name": summary.name,
        "item_type": item_type_label(summary.item_type),
        "username": summary.username,
        "readable_by_garak": item_is_readable(summary),
        "readable_fields": item_readable_fields(summary),
        "duplicate_name": duplicate,
        "unreadable_reason": item_unreadable_reason(summary),
    }


def item_search_dict(
    summary: ItemSummary, catalog: VaultCatalog, *, duplicate: bool
) -> dict[str, Any]:
    folder = (
        catalog.folder_names.get(summary.folder_id) if summary.folder_id else None
    )
    return {
        "item_id": summary.item_id,
        "name": summary.name,
        "item_type": item_type_label(summary.item_type),
        "username": summary.username,
        "folder": folder,
        "tags": list(summary.tags),
        "duplicate_name": duplicate,
    }


def duplicate_name_groups(
    items: list[ItemSummary], *, cap: int = INVENTORY_GROUP_CAP
) -> tuple[list[dict[str, Any]], bool]:
    """Group duplicate names for the admin inventory (ids and types only)."""
    counts = Counter(summary.name for summary in items)
    by_name: dict[str, list[ItemSummary]] = {}
    for summary in items:
        if counts[summary.name] > 1:
            by_name.setdefault(summary.name, []).append(summary)
    ordered = sorted(by_name.items(), key=lambda pair: (pair[0].casefold(), pair[0]))
    truncated = len(ordered) > cap
    groups = []
    for name, members in ordered[:cap]:
        groups.append(
            {
                "name": name,
                "count": counts[name],
                "items": [
                    {
                        "item_id": member.item_id,
                        "item_type": item_type_label(member.item_type),
                    }
                    for member in sort_items(members)
                ],
            }
        )
    return groups, truncated


def public_candidates(candidates: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Re-project vault candidates onto the three fields a 409 may carry."""
    public: list[dict[str, Any]] = []
    for candidate in candidates or []:
        if not isinstance(candidate, dict):
            continue
        item_id = candidate.get("item_id")
        if not isinstance(item_id, str) or not item_id:
            continue
        username = candidate.get("username")
        item_type = candidate.get("item_type")
        public.append(
            {
                "item_id": item_id,
                "username": username if isinstance(username, str) and username else None,
                "item_type": item_type
                if isinstance(item_type, str)
                else item_type_label(0),
            }
        )
    return public


def ambiguous_item_body(
    request_id: str, candidates: list[dict[str, Any]] | None
) -> tuple[dict[str, Any], int]:
    """Build the structured 409 body and the full (uncapped) candidate count."""
    public = public_candidates(candidates)
    truncated = len(public) > CANDIDATES_CAP
    body = {
        "error": "ambiguous_item",
        "message": AMBIGUOUS_ITEM_TRUNCATED_MESSAGE
        if truncated
        else AMBIGUOUS_ITEM_MESSAGE,
        "request_id": request_id,
        "candidates": public[:CANDIDATES_CAP],
        "truncated": truncated,
    }
    return body, len(public)
