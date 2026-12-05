"""Value-free labels and credential redaction shared by alerts and reports."""

from __future__ import annotations

import re
from typing import Any


_LABEL_ALLOWED = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:@/=- "
)
_BEARER_RE = re.compile(r"gk_[0-9a-f]{16}\.[A-Za-z0-9_-]{20,}")
AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def redact_credentials(value: Any) -> str:
    """Replace every supported bearer form in *value*, in sequence."""
    if not isinstance(value, str):
        return ""
    # Apply both recognizers instead of making them mutually exclusive. This
    # matters when a legacy label contains a composed marker such as
    # ``Bearer <token>`` alongside another token-shaped value.
    value = re.sub(r"Bearer\s+[^\s,;]+", "Bearer_", value, flags=re.IGNORECASE)
    value = _BEARER_RE.sub("redacted", value)
    return value


def credential_shaped(value: Any) -> bool:
    """Return whether a label contains a supported bearer-shaped value."""
    return isinstance(value, str) and redact_credentials(value) != value


def sanitize_label(value: Any, *, max_length: int = 96) -> str:
    """Drop characters outside the printable label allowlist and cap length."""
    if not isinstance(value, str):
        return "unknown"
    clean = "".join(char for char in redact_credentials(value) if char in _LABEL_ALLOWED)
    return clean[:max_length] or "unknown"


def valid_agent_id(value: Any) -> bool:
    if not isinstance(value, str) or AGENT_ID_RE.fullmatch(value) is None:
        return False
    # Agent identifiers are operator metadata, never bearer credentials.  A
    # broker token is deliberately rejected even though its alphabet happens
    # to fit the historical label grammar.  Check for the shape anywhere in
    # the value so a prefixed/truncated legacy label cannot echo a secret.
    return not credential_shaped(value)


def valid_agent_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 96
        and bool(value.strip())
        and value.isprintable()
        and not credential_shaped(value)
    )


def public_agent_projection(agent_id: Any, agent_name: Any) -> dict[str, str]:
    """Project private agent metadata into one value-free public shape."""
    if credential_shaped(agent_name):
        public_name = "redacted"
    elif valid_agent_name(agent_name):
        # Preserve the accepted display-name contract, including Unicode and
        # punctuation.  Only legacy malformed values need normalization.
        public_name = agent_name
    else:
        public_name = sanitize_label(agent_name)
    return {
        "agent_id": agent_id.strip() if valid_agent_id(agent_id) else "unknown",
        "agent_name": public_name,
    }


def public_scope_projection(value: Any) -> str:
    """Project a stored scope without exposing a credential-shaped legacy value."""
    if credential_shaped(value):
        return "redacted"
    if isinstance(value, str):
        # Scope matching deliberately uses the private record.  Ordinary item
        # names must retain their exact public spelling for admin callers.
        return value
    return "unknown"
