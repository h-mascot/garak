"""Garak v1: local read-only secrets broker for agent runtimes."""

__version__ = "1.1.6"
SCHEMA_VERSION = 1

import os as _os


def _default_bind_port() -> int:
    raw = _os.environ.get("GARAK_BIND_PORT", "18110")
    try:
        port = int(raw)
    except (TypeError, ValueError):
        return 18110
    return port if 1 <= port <= 65535 else 18110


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
DEFAULT_KEYCHAIN_SERVICE = _os.environ.get("GARAK_KEYCHAIN_SERVICE", "garak")
DEFAULT_KEYCHAIN_ACCOUNT = _os.environ.get("GARAK_KEYCHAIN_ACCOUNT", "you@example.com")
DEFAULT_KEYCHAIN_HELPER = _os.environ.get("GARAK_KEYCHAIN_HELPER", "")

# Shared timeout invariant: server read deadline must stay strictly below client wait
# so a cold bw timeout returns a clean 503 before the client drops the connection.
DEFAULT_CLIENT_TIMEOUT_SECONDS = 120.0
DEFAULT_SERVER_READ_TIMEOUT_SECONDS = 105.0
DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS = 10.0
DEFAULT_HEALTH_CACHE_TTL_SECONDS = 5.0
