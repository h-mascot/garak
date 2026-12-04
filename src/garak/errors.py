"""Domain error hierarchy and public API error codes for Garak."""

from __future__ import annotations


class GarakError(Exception):
    """Base error for Garak."""


class ConfigError(GarakError):
    """Invalid configuration, bind address, or unsafe filesystem path."""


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


class ItemNotFoundError(GarakError):
    """Requested item or field does not exist or is unsupported."""

    def __init__(self, reason: str = "item_not_found") -> None:
        super().__init__(reason)
        self.reason = reason


class AmbiguousMatchError(GarakError):
    """Multiple exact items or custom fields matched."""

    def __init__(self, reason: str = "ambiguous") -> None:
        super().__init__(reason)
        self.reason = reason


class UnsupportedValueError(GarakError):
    """Selected value exceeds size limits or is unsupported."""

    def __init__(self, reason: str = "unsupported_value") -> None:
        super().__init__(reason)
        self.reason = reason
