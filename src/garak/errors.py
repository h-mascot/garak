"""Domain error hierarchy and public API error codes for Garak."""

from __future__ import annotations


_UNSET = object()

CONFIG_ERROR_HINT = "Check the configuration and try again."


class GarakError(Exception):
    """Base error for Garak."""


class ConfigError(GarakError):
    """Invalid configuration, bind address, or unsafe filesystem path."""

    _DEFAULT_HINT = CONFIG_ERROR_HINT

    def __init__(
        self,
        field: str | object = "configuration",
        reason_code: str | object = _UNSET,
        hint: str | object = _UNSET,
    ) -> None:
        # A historical one-message call may contain a secret or path.  Never
        # retain that value in the public exception or its string rendering.
        if reason_code is _UNSET:
            self.field = "configuration"
            self.reason_code = "invalid"
            self.hint = self._DEFAULT_HINT
        else:
            self.field = field if isinstance(field, str) else "configuration"
            self.reason_code = reason_code if isinstance(reason_code, str) else "invalid"
            self.hint = hint if isinstance(hint, str) else self._DEFAULT_HINT
        super().__init__(f"{self.field}: {self.reason_code}")


def render_config_error(exc: ConfigError) -> str:
    """Render a fixed, value-free two-line configuration diagnostic."""

    return (
        f"garak: config error: {exc.field}: {exc.reason_code}\n"
        f"hint: {CONFIG_ERROR_HINT}\n"
    )


class SecurityPathError(ConfigError):
    """Filesystem path failed ownership, permission, or symlink validation."""


class StateUnavailableError(GarakError):
    """Key verifier database or verifier key is missing, corrupt, or incompatible."""


class AuditUnavailableError(GarakError):
    """Audit storage failed; broker must fail closed."""


class KeyNotFoundError(GarakError):
    """Requested public key ID does not exist."""


class VaultError(GarakError):
    """Base error for upstream vault operations."""

    def __init__(self, health_state: str, reason: str) -> None:
        super().__init__(f"{health_state}: {reason}")
        self.health_state = health_state
        self.reason = reason


class VaultUnauthenticatedError(VaultError):
    def __init__(self, reason: str = "unauthenticated") -> None:
        super().__init__("unauthenticated", reason)


class VaultWrongServerError(VaultError):
    def __init__(self, reason: str = "wrong_server") -> None:
        super().__init__("wrong_server", reason)


class MasterUnavailableError(VaultError):
    def __init__(self, reason: str = "master_unavailable") -> None:
        super().__init__("master_unavailable", reason)


class VaultLockedError(VaultError):
    def __init__(self, reason: str = "locked") -> None:
        super().__init__("locked", reason)


class VaultUnavailableError(VaultError):
    def __init__(self, reason: str = "vault_unavailable") -> None:
        super().__init__("vault_unavailable", reason)


class VaultLowDiskError(VaultError):
    """Free space on the profile filesystem is below ``min_free_disk_bytes``.

    Raised before a ``bw`` command that can rewrite ``bw-profile/data.json`` is
    started, so a full disk can never truncate the authenticated profile.
    Read-only ``bw`` commands and an already-unlocked session are unaffected.
    """

    def __init__(self, reason: str = "low_disk") -> None:
        super().__init__("low_disk", reason)


class VaultMalformedResponseError(VaultUnavailableError):
    """The vault CLI returned malformed or wrongly typed output."""

    def __init__(self) -> None:
        super().__init__("bw_output_invalid")


class ItemNotFoundError(GarakError):
    """Requested item or field does not exist or is unsupported."""

    def __init__(self, reason: str = "item_not_found") -> None:
        super().__init__(reason)
        self.reason = reason


class AmbiguousMatchError(GarakError):
    """Multiple exact items or custom fields matched.

    ``candidates`` is optional value-free item metadata (id, username, type)
    for an item-level ambiguity.  It is projected into a structured 409 only
    after the caller's scope was checked, and is never part of the exception
    message.
    """

    def __init__(
        self,
        reason: str = "ambiguous",
        candidates: list[dict[str, object]] | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.candidates = candidates


class TargetNameExistsError(GarakError):
    """A rename target name is already held by another live item."""

    def __init__(self, reason: str = "target_name_exists") -> None:
        super().__init__(reason)
        self.reason = reason


class UnsupportedValueError(GarakError):
    """Selected value exceeds size limits or is unsupported."""

    def __init__(self, reason: str = "unsupported_value") -> None:
        super().__init__(reason)
        self.reason = reason


class RequestCancelledError(GarakError):
    """The caller disconnected or cancelled before a vault mutation began."""

    def __init__(self, reason: str = "cancelled_before_write") -> None:
        super().__init__(reason)
        self.reason = reason
