"""Garak v1: local read-only secrets broker for agent runtimes."""

__version__ = "1.2.3"
SCHEMA_VERSION = 1

import os as _os


def _default_bind_port() -> int:
    raw = _os.environ.get("GARAK_BIND_PORT", "18110")
    try:
        port = int(raw)
    except (TypeError, ValueError):
        return 18110
    return port if 1 <= port <= 65535 else 18110


def _default_min_free_disk_bytes() -> int:
    """Free-space floor for the filesystem holding the Bitwarden profile.

    Below it garakd refuses to run any ``bw`` command that can rewrite
    ``bw-profile/data.json`` (10 GiB unless ``GARAK_MIN_FREE_DISK_BYTES``
    says otherwise; 0 disables the floor).
    """
    raw = _os.environ.get("GARAK_MIN_FREE_DISK_BYTES", str(10 * 1024**3))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 10 * 1024**3
    return value if 0 <= value <= 1 << 62 else 10 * 1024**3


# Deployment-neutral defaults. Explicit JSON configuration remains the source of
# truth for a deployment; these environment overrides keep the package useful
# on any host without editing code.
DEFAULT_LISTENERS = (
    ("127.0.0.1", _default_bind_port()),
)
DEFAULT_VAULT_URL = _os.environ.get("GARAK_VAULT_URL", "https://127.0.0.1:8443")
DEFAULT_VAULT_ACCOUNT = _os.environ.get("GARAK_VAULT_ACCOUNT", "you@example.com")
DEFAULT_BW_BINARY = _os.environ.get("GARAK_BW_BINARY", "bw")
DEFAULT_CA_CERT = _os.environ.get("GARAK_CA_CERT", "")
DEFAULT_MIN_FREE_DISK_BYTES = _default_min_free_disk_bytes()
DEFAULT_KEYCHAIN_SERVICE = _os.environ.get("GARAK_KEYCHAIN_SERVICE", "garak")
DEFAULT_KEYCHAIN_ACCOUNT = _os.environ.get("GARAK_KEYCHAIN_ACCOUNT", "you@example.com")
DEFAULT_KEYCHAIN_HELPER = _os.environ.get("GARAK_KEYCHAIN_HELPER", "")

# Shared timeout invariant: server read deadline must stay strictly below client wait
# so a cold bw timeout returns a clean 503 before the client drops the connection.
DEFAULT_CLIENT_TIMEOUT_SECONDS = 120.0
DEFAULT_SERVER_READ_TIMEOUT_SECONDS = 105.0
DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS = 10.0
DEFAULT_HEALTH_CACHE_TTL_SECONDS = 5.0
