"""Configuration loading and strict security validation for Garak."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from garak import (
    DEFAULT_BW_BINARY,
    DEFAULT_CA_CERT,
    DEFAULT_CLIENT_TIMEOUT_SECONDS,
    DEFAULT_HEALTH_CACHE_TTL_SECONDS,
    DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS,
    DEFAULT_KEYCHAIN_ACCOUNT,
    DEFAULT_KEYCHAIN_HELPER,
    DEFAULT_KEYCHAIN_SERVICE,
    DEFAULT_LISTENERS,
    DEFAULT_SERVER_READ_TIMEOUT_SECONDS,
    DEFAULT_VAULT_ACCOUNT,
    DEFAULT_VAULT_URL,
)
from garak.errors import ConfigError


def _validate_ipv4_host(host: str, *, label: str) -> str:
    if not isinstance(host, str) or not host.strip():
        raise ConfigError(f"{label} must be a non-empty IPv4 address")
    if host in ("0.0.0.0", "::", "*", "localhost"):
        raise ConfigError(f"{label} forbids wildcard or hostname bind: {host!r}")
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError as exc:
        raise ConfigError(f"{label} must be an explicit IPv4 literal: {host!r}") from exc
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        raise ConfigError(f"{label} is not a permitted bind address: {host!r}")
    # Only loopback (127.0.0.0/8) or Tailscale CGNAT (100.64.0.0/10) allowed
    tailnet_net = ipaddress.IPv4Network("100.64.0.0/10")
    if not (addr.is_loopback or addr in tailnet_net):
        raise ConfigError(
            f"{label} must be loopback or tailnet (100.64.0.0/10), got {host!r}"
        )
    return str(addr)


def _validate_port(port: Any) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ConfigError(f"Listener port must be an integer, got {port!r}")
    if port <= 0 or port > 65535:
        raise ConfigError(f"Listener port must be 1..65535 (no port 0), got {port}")
    return port


def _validate_peer_ip(ip_str: str) -> str:
    if not isinstance(ip_str, str) or "/" in ip_str:
        raise ConfigError(
            f"Allowed peer must be an individual IPv4 address (no CIDR): {ip_str!r}"
        )
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError as exc:
        raise ConfigError(f"Invalid peer IPv4 address: {ip_str!r}") from exc
    if addr.is_unspecified or addr.is_multicast:
        raise ConfigError(f"Disallowed peer IPv4 address: {ip_str!r}")
    return str(addr)


def _validate_vault_url(url: str) -> str:
    """Require an explicit loopback IPv4 http(s)://127.x.x.x:<port> URL without userinfo or query."""
    if not isinstance(url, str) or not url or any(c.isspace() or ord(c) < 0x20 for c in url):
        raise ConfigError(f"Invalid vault_url: {url!r}")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ConfigError(
            f"vault_url scheme must be http or https, got {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("vault_url must not contain userinfo")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ConfigError(
            f"vault_url must be a bare origin without path/query/fragment, got {url!r}"
        )
    if not parsed.hostname:
        raise ConfigError(f"vault_url missing host: {url!r}")
    try:
        addr = ipaddress.IPv4Address(parsed.hostname)
    except ValueError as exc:
        raise ConfigError(
            f"vault_url host must be an explicit loopback IPv4 literal, got {parsed.hostname!r}"
        ) from exc
    if not addr.is_loopback:
        raise ConfigError(
            f"vault_url host must be loopback (127.0.0.0/8), got {parsed.hostname!r}"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"vault_url has invalid port: {url!r}") from exc
    if port is None or port <= 0 or port > 65535:
        raise ConfigError(f"vault_url must specify an explicit valid port, got {url!r}")
    return url


@dataclass(frozen=True)
class ListenerAddress:
    host: str
    port: int


@dataclass(frozen=True)
class GarakConfig:
    home_dir: Path = field(default_factory=lambda: Path.home() / ".garak")
    listeners: tuple[ListenerAddress, ...] = field(
        default_factory=lambda: tuple(
            ListenerAddress(h, p) for h, p in DEFAULT_LISTENERS
        )
    )
    allowed_peers: frozenset[str] = field(
        default_factory=lambda: frozenset({"127.0.0.1"})
    )
    vault_url: str = DEFAULT_VAULT_URL
    vault_account: str = DEFAULT_VAULT_ACCOUNT
    vault_ca_cert: Path | None = field(
        default_factory=lambda: Path(DEFAULT_CA_CERT) if DEFAULT_CA_CERT else None
    )
    bw_binary: str = DEFAULT_BW_BINARY
    master_source: str = "keychain"  # "keychain" or explicit opt-in "file"
    keychain_service: str = DEFAULT_KEYCHAIN_SERVICE
    keychain_account: str = DEFAULT_KEYCHAIN_ACCOUNT
    keychain_helper: Path | None = field(
        default_factory=lambda: Path(DEFAULT_KEYCHAIN_HELPER) if DEFAULT_KEYCHAIN_HELPER else None
    )
    master_file: Path | None = None
    # Limits & thresholds (server 105s < client 120s)
    max_body_bytes: int = 4096
    max_item_name_bytes: int = 512
    max_field_name_bytes: int = 128
    max_value_bytes: int = 65536
    max_queued_reads: int = 8
    read_timeout_seconds: float = DEFAULT_SERVER_READ_TIMEOUT_SECONDS
    health_check_timeout_seconds: float = DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS
    health_cache_ttl_seconds: float = DEFAULT_HEALTH_CACHE_TTL_SECONDS
    sync_health_max_age_seconds: float = 60.0
    recovery_backoff_seconds: float = 30.0
    rate_limit_max_requests: int = 60
    rate_limit_window_seconds: float = 60.0
    audit_max_bytes: int = 10 * 1024 * 1024
    alert_window_seconds: float = 60.0
    alert_coalesce_seconds: float = 60.0
    rapid_reads_threshold: int = 10
    repeated_denials_threshold: int = 5
    allow_ephemeral_ports: bool = False  # Only for test harness with explicit opt-in

    @property
    def state_dir(self) -> Path:
        return self.home_dir / "state"

    @property
    def audit_dir(self) -> Path:
        return self.home_dir / "audit"

    @property
    def alerts_dir(self) -> Path:
        return self.home_dir / "alerts"

    @property
    def logs_dir(self) -> Path:
        return self.home_dir / "logs"

    @property
    def bw_appdata_dir(self) -> Path:
        return self.home_dir / "bw-profile"

    @property
    def admin_socket_path(self) -> Path:
        return self.home_dir / "admin.sock"

    @property
    def db_path(self) -> Path:
        return self.state_dir / "keys.db"

    @property
    def verifier_key_path(self) -> Path:
        return self.state_dir / "verifier.key"

    @property
    def bw_lock_path(self) -> Path:
        return self.state_dir / "bw-profile.lock"

    def validate(self) -> None:
        if not self.listeners:
            raise ConfigError("At least one listener must be configured")
        seen: set[tuple[str, int]] = set()
        for listener in self.listeners:
            host = _validate_ipv4_host(listener.host, label="Listener host")
            if self.allow_ephemeral_ports and listener.port == 0:
                port = 0
            else:
                port = _validate_port(listener.port)
            if port != 0 and (host, port) in seen:
                raise ConfigError(f"Duplicate listener configured: {host}:{port}")
            seen.add((host, port))

        if not self.allowed_peers:
            raise ConfigError("allowed_peers must contain at least one IPv4 address")
        for peer in self.allowed_peers:
            _validate_peer_ip(peer)

        _validate_vault_url(self.vault_url)
        if not self.vault_account or "@" not in self.vault_account:
            raise ConfigError(f"Invalid vault_account: {self.vault_account!r}")
        if self.master_source not in ("keychain", "file"):
            raise ConfigError(
                f"master_source must be 'keychain' or 'file', got {self.master_source!r}"
            )
        if self.master_source == "file" and self.master_file is None:
            raise ConfigError("master_file must be set when master_source == 'file'")
        if self.keychain_helper is not None and not self.keychain_helper.is_absolute():
            raise ConfigError(
                f"keychain_helper must be an absolute path, got {str(self.keychain_helper)!r}"
            )
        if self.max_queued_reads < 1:
            raise ConfigError("max_queued_reads must be >= 1")
        if (
            self.read_timeout_seconds <= 0
            or self.read_timeout_seconds >= DEFAULT_CLIENT_TIMEOUT_SECONDS
        ):
            raise ConfigError(
                f"read_timeout_seconds must be > 0 and < {DEFAULT_CLIENT_TIMEOUT_SECONDS:g} "
                f"(client timeout), got {self.read_timeout_seconds}"
            )
        if (
            self.health_check_timeout_seconds <= 0
            or self.health_check_timeout_seconds > DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS
        ):
            raise ConfigError(
                f"health_check_timeout_seconds must be in (0, {DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS:g}], "
                f"got {self.health_check_timeout_seconds}"
            )
        if self.health_cache_ttl_seconds < 0:
            raise ConfigError("health_cache_ttl_seconds must be >= 0")
        if self.audit_max_bytes < 256:
            raise ConfigError("audit_max_bytes must be >= 256")

    @classmethod
    def from_file(cls, path: Path) -> GarakConfig:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ConfigError("Configuration file must contain a JSON object")
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GarakConfig:
        allowed_keys = {
            "home_dir",
            "listeners",
            "allowed_peers",
            "vault_url",
            "vault_account",
            "vault_ca_cert",
            "bw_binary",
            "master_source",
            "keychain_service",
            "keychain_account",
            "keychain_helper",
            "master_file",
            "max_queued_reads",
            "read_timeout_seconds",
            "health_check_timeout_seconds",
            "health_cache_ttl_seconds",
            "sync_health_max_age_seconds",
            "recovery_backoff_seconds",
            "rate_limit_max_requests",
            "rate_limit_window_seconds",
            "audit_max_bytes",
            "alert_window_seconds",
            "alert_coalesce_seconds",
            "rapid_reads_threshold",
            "repeated_denials_threshold",
        }
        unknown = set(data.keys()) - allowed_keys
        if unknown:
            raise ConfigError(f"Unknown configuration keys: {sorted(unknown)}")

        kwargs: dict[str, Any] = {}
        if "home_dir" in data:
            kwargs["home_dir"] = Path(data["home_dir"]).expanduser()
        if "listeners" in data:
            listeners_raw = data["listeners"]
            if not isinstance(listeners_raw, list) or not listeners_raw:
                raise ConfigError("listeners must be a non-empty list")
            parsed_listeners: list[ListenerAddress] = []
            for entry in listeners_raw:
                if isinstance(entry, str):
                    if ":" not in entry:
                        raise ConfigError(f"Invalid listener string: {entry!r}")
                    h, p_str = entry.rsplit(":", 1)
                    try:
                        p = int(p_str)
                    except ValueError as exc:
                        raise ConfigError(f"Invalid listener port: {entry!r}") from exc
                    parsed_listeners.append(ListenerAddress(h, p))
                elif isinstance(entry, dict):
                    if set(entry.keys()) != {"host", "port"}:
                        raise ConfigError(f"Listener object needs host and port: {entry!r}")
                    parsed_listeners.append(ListenerAddress(entry["host"], entry["port"]))
                else:
                    raise ConfigError(f"Invalid listener entry: {entry!r}")
            kwargs["listeners"] = tuple(parsed_listeners)
        if "allowed_peers" in data:
            peers = data["allowed_peers"]
            if not isinstance(peers, list) or not peers:
                raise ConfigError("allowed_peers must be a non-empty list")
            kwargs["allowed_peers"] = frozenset(_validate_peer_ip(p) for p in peers)
        if "master_file" in data and data["master_file"] is not None:
            kwargs["master_file"] = Path(data["master_file"]).expanduser()
        if "vault_ca_cert" in data:
            kwargs["vault_ca_cert"] = (
                Path(data["vault_ca_cert"]).expanduser()
                if data["vault_ca_cert"] is not None
                else None
            )
        if "keychain_helper" in data:
            kwargs["keychain_helper"] = (
                Path(data["keychain_helper"])
                if data["keychain_helper"] is not None
                else None
            )

        for scalar in (
            "vault_url",
            "vault_account",
            "bw_binary",
            "master_source",
            "keychain_service",
            "keychain_account",
            "max_queued_reads",
            "read_timeout_seconds",
            "health_check_timeout_seconds",
            "health_cache_ttl_seconds",
            "sync_health_max_age_seconds",
            "recovery_backoff_seconds",
            "rate_limit_max_requests",
            "rate_limit_window_seconds",
            "audit_max_bytes",
            "alert_window_seconds",
            "alert_coalesce_seconds",
            "rapid_reads_threshold",
            "repeated_denials_threshold",
        ):
            if scalar in data:
                kwargs[scalar] = data[scalar]

        cfg = cls(**kwargs)
        cfg.validate()
        return cfg
