"""Garak v1: local read-only secrets broker for agent runtimes."""

__version__ = "1.0.0"
SCHEMA_VERSION = 1

import os as _os

# Deployment-neutral defaults. Every value can be overridden via environment
# variables (prefix GARAK_) or the JSON config file; nothing personal is baked in.
DEFAULT_LISTENERS = (
    ("127.0.0.1", int(_os.environ.get("GARAK_BIND_PORT", "18110"))),
)
DEFAULT_VAULT_URL = _os.environ.get("GARAK_VAULT_URL", "https://127.0.0.1:18223")
DEFAULT_VAULT_ACCOUNT = _os.environ.get("GARAK_VAULT_ACCOUNT", "")
DEFAULT_BW_BINARY = _os.environ.get("GARAK_BW_BINARY", "bw")
DEFAULT_CA_CERT = _os.environ.get("GARAK_CA_CERT", "")
DEFAULT_KEYCHAIN_SERVICE = _os.environ.get("GARAK_KEYCHAIN_SERVICE", "garak")
DEFAULT_KEYCHAIN_ACCOUNT = _os.environ.get("GARAK_KEYCHAIN_ACCOUNT", "")
DEFAULT_KEYCHAIN_HELPER = _os.environ.get("GARAK_KEYCHAIN_HELPER", "")

# Shared timeout invariant: server read deadline must stay strictly below client wait
# so a cold bw timeout returns a clean 503 before the client drops the connection.
DEFAULT_CLIENT_TIMEOUT_SECONDS = 120.0
DEFAULT_SERVER_READ_TIMEOUT_SECONDS = 105.0
DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS = 10.0
DEFAULT_HEALTH_CACHE_TTL_SECONDS = 5.0
