"""Configuration loading and strict security validation for Garak."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import stat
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
    DEFAULT_MIN_FREE_DISK_BYTES,
    DEFAULT_SERVER_READ_TIMEOUT_SECONDS,
    DEFAULT_VAULT_ACCOUNT,
    DEFAULT_VAULT_URL,
)
from garak.errors import ConfigError


# All configuration entry points use these same bounds.  Keep the cap below
# the larger persisted-state limits: configuration is operator-authored and
# should never require an unbounded read or recursive JSON walk.
CONFIG_MAX_BYTES = 1024 * 1024
CONFIG_MAX_DEPTH = 64
_DEFAULT_KEYCHAIN_HELPER = object()


def default_home_dir() -> Path:
    """Return the deployment-neutral Garak state directory.

    ``GARAK_HOME`` is intentionally resolved at call time rather than import
    time so callers and tests can select an isolated state root without
    reloading the package.
    """

    configured = os.environ.get("GARAK_HOME")
    if configured:
        try:
            return Path(configured).expanduser()
        except (TypeError, ValueError, RuntimeError) as exc:
            raise ConfigError("home_dir", "invalid_path") from exc
    return Path.home() / ".garak"


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError("configuration", "duplicate_key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    raise ConfigError("configuration", "non_finite_number")


def _check_json_depth(text: str, *, limit: int = CONFIG_MAX_DEPTH) -> None:
    """Reject excessively nested JSON before the decoder recurses."""

    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > limit:
                raise ConfigError("configuration", "too_deep")
        elif character in "]}":
            depth -= 1


def parse_config_bytes(payload: bytes, *, strict: bool = False) -> dict[str, Any]:
    """Decode and validate one bounded, strict UTF-8 JSON configuration."""

    if not isinstance(payload, bytes):
        raise ConfigError("configuration", "invalid_encoding")
    if len(payload) > CONFIG_MAX_BYTES:
        raise ConfigError("configuration", "too_large")
    # UTF-16/32 input may be technically decodable as UTF-8 with embedded NUL
    # bytes.  It is not a valid UTF-8 JSON configuration and must report the
    # encoding failure consistently at every reader.
    if payload.startswith(
        (b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")
    ) or b"\x00" in payload:
        raise ConfigError("configuration", "invalid_encoding")
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ConfigError("configuration", "invalid_encoding") from exc
    if text.startswith("\ufeff"):
        raise ConfigError("configuration", "invalid_encoding")
    _check_json_depth(text)
    try:
        raw = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except ConfigError:
        raise
    except RecursionError as exc:
        # Defensive fallback if the decoder's implementation recurses more
        # deeply than the structural scan above on a future Python runtime.
        raise ConfigError("configuration", "too_deep") from exc
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ConfigError("configuration", "invalid_json") from exc
    GarakConfig._validate_raw_dict(raw, strict=False)
    if strict:
        # Strict parsing includes materialized range/path validation so common
        # configuration errors are reported before semantic notifier errors.
        GarakConfig._from_validated_dict(raw, strict=True)
    return raw


def _reject_nonfinite(value: Any, *, path: tuple[str, ...] = ()) -> None:
    """Reject NaN/Infinity even when ``from_dict`` is called directly."""

    if isinstance(value, float) and not math.isfinite(value):
        # A notifier's timeout is semantic delivery configuration.  Keep it in
        # the parsed document so the daemon can enter its documented degraded
        # mode; strict consumers classify it through build_notifier below.
        if path[:2] == ("alerts", "delivery"):
            return
        raise ConfigError("configuration", "non_finite_number")
    if isinstance(value, dict):
        for key, child in value.items():
            _reject_nonfinite(child, path=path + (key,))
    elif isinstance(value, (list, tuple)):
        for child in value:
            _reject_nonfinite(child, path=path)


def _require_string(value: Any, *, label: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise ConfigError(label, "invalid_string")
    if "\x00" in value:
        raise ConfigError(label, "nul_byte")
    return value


def validate_account(value: Any, *, label: str = "vault_account") -> str:
    """Validate an account identifier without retaining or exposing its value."""

    if not isinstance(value, str) or value.count("@") != 1:
        raise ConfigError(label, "invalid_account")
    local, domain = value.split("@")
    if not local or not domain:
        raise ConfigError(label, "invalid_account")
    labels = domain.split(".")
    if any(not item for item in labels):
        raise ConfigError(label, "invalid_account")
    if any(
        any(character.isspace() or ord(character) < 0x20 for character in item)
        for item in (local, *labels)
    ):
        raise ConfigError(label, "invalid_account")
    return value


def _require_path(value: Any, *, label: str, allow_none: bool = False) -> Path | None:
    if value is None and allow_none:
        return None
    if isinstance(value, Path):
        if "\x00" in str(value):
            raise ConfigError(label, "nul_byte")
        try:
            return value.expanduser()
        except (TypeError, ValueError, RuntimeError) as exc:
            raise ConfigError(label, "invalid_path") from exc
    raw = _require_string(value, label=label)
    try:
        return Path(raw).expanduser()
    except (TypeError, ValueError, RuntimeError) as exc:
        raise ConfigError(label, "invalid_path") from exc


def _require_int(value: Any, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(label, "invalid_integer")
    return value


def _require_number(value: Any, *, label: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(label, "invalid_number")
    try:
        finite = math.isfinite(float(value))
    except OverflowError as exc:
        raise ConfigError(label, "out_of_range") from exc
    if not finite:
        raise ConfigError("configuration", "non_finite_number")
    return value


def _validate_alerts_shape(value: Any) -> None:
    """Validate alert settings except the deliberately degraded notifier."""

    if not isinstance(value, dict):
        raise ConfigError("alerts", "invalid_object")
    if any(not isinstance(key, str) for key in value):
        raise ConfigError("alerts", "invalid_key")
    unknown = set(value) - {"health_not_ready_seconds", "delivery"}
    if unknown:
        raise ConfigError("alerts", "unknown_key")
    if "health_not_ready_seconds" in value:
        raw_age = _require_number(
            value["health_not_ready_seconds"], label="alerts.health_not_ready_seconds"
        )
        if float(raw_age) < 0:
            raise ConfigError("alerts.health_not_ready_seconds", "out_of_range")


def _validate_alerts_strict(value: Any) -> None:
    """Validate nested delivery settings for strict config consumers.

    Non-strict materialization leaves delivery validation fail-closed to
    :mod:`garak.alert_delivery`; daemon startup keeps the broker available in
    explicit degraded mode, while install and doctor opt into this check.
    """

    _validate_alerts_shape(value)

    # Import lazily to keep config's dependency direction simple and to reuse
    # the exact runtime delivery validator used by GarakDaemon.
    from garak.alert_delivery import build_notifier

    _notifier, diagnostic = build_notifier(value.get("delivery", {"type": "none"}))
    if diagnostic is not None:
        raise ConfigError("alerts.delivery", "invalid_delivery")


def _validate_ipv4_host(host: str, *, label: str) -> str:
    if not isinstance(host, str) or not host.strip():
        raise ConfigError(label, "invalid_address")
    if host in ("0.0.0.0", "::", "*", "localhost"):
        raise ConfigError(label, "wildcard_or_hostname")
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError as exc:
        raise ConfigError(label, "invalid_address") from exc
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        raise ConfigError(label, "disallowed_address")
    # Only loopback (127.0.0.0/8) or Tailscale CGNAT (100.64.0.0/10) allowed
    tailnet_net = ipaddress.IPv4Network("100.64.0.0/10")
    if not (addr.is_loopback or addr in tailnet_net):
        raise ConfigError(label, "disallowed_address")
    return str(addr)


def _validate_port(port: Any) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ConfigError("listeners", "invalid_integer")
    if port <= 0 or port > 65535:
        raise ConfigError("listeners", "invalid_port")
    return port


def _validate_peer_ip(ip_str: str) -> str:
    if not isinstance(ip_str, str) or "/" in ip_str:
        raise ConfigError("allowed_peers", "invalid_address")
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError as exc:
        raise ConfigError("allowed_peers", "invalid_address") from exc
    if addr.is_unspecified or addr.is_multicast:
        raise ConfigError("allowed_peers", "disallowed_address")
    return str(addr)


def _validate_vault_url(url: str) -> str:
    """Require an explicit loopback IPv4 http(s)://127.x.x.x:<port> URL without userinfo or query."""
    if not isinstance(url, str) or not url or any(c.isspace() or ord(c) < 0x20 for c in url):
        raise ConfigError("vault_url", "invalid_url")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
    except ValueError as exc:
        raise ConfigError("vault_url", "invalid_url") from exc
    if parsed.scheme not in ("http", "https"):
        raise ConfigError("vault_url", "invalid_scheme")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("vault_url", "userinfo_forbidden")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ConfigError("vault_url", "origin_required")
    if not hostname:
        raise ConfigError("vault_url", "missing_host")
    try:
        addr = ipaddress.IPv4Address(hostname)
    except ValueError as exc:
        raise ConfigError("vault_url", "invalid_host") from exc
    if not addr.is_loopback:
        raise ConfigError("vault_url", "disallowed_host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError("vault_url", "invalid_port") from exc
    if port is None or port <= 0 or port > 65535:
        raise ConfigError("vault_url", "invalid_port")
    return url


@dataclass(frozen=True)
class ListenerAddress:
    host: str
    port: int


@dataclass(frozen=True)
class GarakConfig:
    home_dir: Path = field(default_factory=default_home_dir)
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
        default_factory=lambda: _require_path(
            DEFAULT_CA_CERT or None,
            label="vault_ca_cert",
            allow_none=True,
        )
    )
    bw_binary: str = DEFAULT_BW_BINARY
    master_source: str = "keychain"  # "keychain" or explicit opt-in "file"
    keychain_service: str = DEFAULT_KEYCHAIN_SERVICE
    keychain_account: str = DEFAULT_KEYCHAIN_ACCOUNT
    keychain_helper: Path | None | object = field(
        default_factory=lambda: _DEFAULT_KEYCHAIN_HELPER
    )
    master_file: Path | None = None
    # Limits and thresholds. The server read deadline stays below the client wait.
    max_body_bytes: int = 4096
    max_item_name_bytes: int = 512
    max_field_name_bytes: int = 128
    max_value_bytes: int = 65536
    max_queued_reads: int = 8
    read_timeout_seconds: float = DEFAULT_SERVER_READ_TIMEOUT_SECONDS
    health_check_timeout_seconds: float = DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS
    health_cache_ttl_seconds: float = DEFAULT_HEALTH_CACHE_TTL_SECONDS
    sync_health_max_age_seconds: float = 60.0
    # 0 = original behaviour (sync on every fetch, full `bw list items` on every
    # fetch). >0 = reuse a successful sync younger than this, and
    # reuse an in-memory name->UUID index (metadata only) younger than item_index_ttl_seconds.
    fetch_sync_max_age_seconds: float = 0.0
    item_index_ttl_seconds: float = 0.0
    # >0 = a daemon thread re-syncs the warm session this often while idle, so fetches skip sync.
    # Must be below fetch_sync_max_age_seconds to have effect.
    background_sync_interval_seconds: float = 0.0
    # >0 = if a /health probe sync is merely slow (timed out inside the 10 s health budget) and the
    # last successful sync is younger than this, report 200 "ready_stale_sync" with its age instead
    # of 503. Fetches are unaffected: they still sync with the full budget once the sync is stale.
    health_slow_sync_grace_seconds: float = 0.0
    recovery_backoff_seconds: float = 30.0
    # Free-space floor (bytes) on the filesystem holding bw-profile/data.json.
    # Below it garakd runs no `bw` command that can rewrite the profile, so a
    # full disk cannot truncate the authenticated profile. 0 disables the floor.
    min_free_disk_bytes: int = DEFAULT_MIN_FREE_DISK_BYTES
    rate_limit_max_requests: int = 60
    rate_limit_window_seconds: float = 60.0
    audit_max_bytes: int = 10 * 1024 * 1024
    alert_window_seconds: float = 60.0
    alert_coalesce_seconds: float = 60.0
    rapid_reads_threshold: int = 10
    repeated_denials_threshold: int = 5
    # Alert options stay nested in the external JSON config.  Deliberately do
    # not reject malformed delivery values here: the daemon must start with
    # local alert persistence and expose a sanitized fail-closed status.
    alerts: Any = field(
        default_factory=lambda: {
            "health_not_ready_seconds": 300.0,
            "delivery": {"type": "none"},
        }
    )
    allow_ephemeral_ports: bool = False  # Only for test harness with explicit opt-in

    def __post_init__(self) -> None:
        """Materialize only the active Keychain helper default.

        File-master configurations deliberately ignore Keychain settings.  In
        particular, an invalid ``~user`` in the process environment must not
        be expanded merely because the dataclass has a Keychain field.
        """

        if self.keychain_helper is not _DEFAULT_KEYCHAIN_HELPER:
            return
        if self.master_source == "file":
            object.__setattr__(self, "keychain_helper", None)
        elif self.master_source == "keychain":
            object.__setattr__(
                self,
                "keychain_helper",
                _require_path(
                    DEFAULT_KEYCHAIN_HELPER or None,
                    label="keychain_helper",
                    allow_none=True,
                ),
            )
        else:
            # Let validate() report the unsupported master source without
            # leaking the internal default sentinel through the dataclass.
            object.__setattr__(self, "keychain_helper", None)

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

    @property
    def pending_mutations_path(self) -> Path:
        return self.state_dir / "pending_mutations.json"

    def validate(self, *, strict: bool = False) -> None:
        """Validate the fully materialized runtime configuration."""

        if not isinstance(self.home_dir, Path):
            raise ConfigError("home_dir", "invalid_path")
        if "\x00" in str(self.home_dir):
            raise ConfigError("home_dir", "nul_byte")
        if not isinstance(self.listeners, (tuple, list)) or not self.listeners:
            raise ConfigError("listeners", "required")
        if not isinstance(self.allowed_peers, (frozenset, set, tuple, list)):
            raise ConfigError("allowed_peers", "invalid_collection")

        seen: set[tuple[str, int]] = set()
        for listener in self.listeners:
            if not isinstance(listener, ListenerAddress):
                raise ConfigError("listeners", "invalid_entry")
            host = _validate_ipv4_host(listener.host, label="listeners")
            if self.allow_ephemeral_ports and listener.port == 0:
                port = 0
            else:
                port = _validate_port(listener.port)
            if port != 0 and (host, port) in seen:
                raise ConfigError("listeners", "duplicate_entry")
            seen.add((host, port))

        if not self.allowed_peers:
            raise ConfigError("allowed_peers", "required")
        for peer in self.allowed_peers:
            _validate_peer_ip(peer)

        _validate_vault_url(self.vault_url)
        validate_account(self.vault_account)
        _require_string(self.bw_binary, label="bw_binary")
        _require_string(self.master_source, label="master_source")
        if self.master_source not in ("keychain", "file"):
            raise ConfigError("master_source", "unsupported_value")
        if self.master_source == "file" and self.master_file is None:
            raise ConfigError("master_file", "required")
        if self.master_source == "keychain":
            _require_string(self.keychain_service, label="keychain_service")
            _require_string(self.keychain_account, label="keychain_account")
        for value, label in (
            (self.vault_ca_cert, "vault_ca_cert"),
            (self.master_file, "master_file"),
        ):
            if value is not None and not isinstance(value, Path):
                raise ConfigError(label, "invalid_path")
            if value is not None and "\x00" in str(value):
                raise ConfigError(label, "nul_byte")
        if self.master_source == "keychain":
            if self.keychain_helper is not None and not isinstance(self.keychain_helper, Path):
                raise ConfigError("keychain_helper", "invalid_path")
            if self.keychain_helper is not None and "\x00" in str(self.keychain_helper):
                raise ConfigError("keychain_helper", "nul_byte")
            if self.keychain_helper is not None and not self.keychain_helper.is_absolute():
                raise ConfigError("keychain_helper", "absolute_path_required")

        int_values = (
            (self.max_body_bytes, "max_body_bytes", 1),
            (self.max_item_name_bytes, "max_item_name_bytes", 1),
            (self.max_field_name_bytes, "max_field_name_bytes", 1),
            (self.max_value_bytes, "max_value_bytes", 1),
            (self.max_queued_reads, "max_queued_reads", 1),
            (self.rate_limit_max_requests, "rate_limit_max_requests", 1),
            (self.audit_max_bytes, "audit_max_bytes", 256),
            (self.rapid_reads_threshold, "rapid_reads_threshold", 1),
            (self.repeated_denials_threshold, "repeated_denials_threshold", 1),
            (self.min_free_disk_bytes, "min_free_disk_bytes", 0),
        )
        for value, label, minimum in int_values:
            number = _require_int(value, label=label)
            if number < minimum:
                raise ConfigError(label, "out_of_range")

        float_values = (
            (self.read_timeout_seconds, "read_timeout_seconds"),
            (self.health_check_timeout_seconds, "health_check_timeout_seconds"),
            (self.health_cache_ttl_seconds, "health_cache_ttl_seconds"),
            (self.sync_health_max_age_seconds, "sync_health_max_age_seconds"),
            (self.fetch_sync_max_age_seconds, "fetch_sync_max_age_seconds"),
            (self.item_index_ttl_seconds, "item_index_ttl_seconds"),
            (self.background_sync_interval_seconds, "background_sync_interval_seconds"),
            (self.health_slow_sync_grace_seconds, "health_slow_sync_grace_seconds"),
            (self.recovery_backoff_seconds, "recovery_backoff_seconds"),
            (self.rate_limit_window_seconds, "rate_limit_window_seconds"),
            (self.alert_window_seconds, "alert_window_seconds"),
            (self.alert_coalesce_seconds, "alert_coalesce_seconds"),
        )
        for value, label in float_values:
            _require_number(value, label=label)

        if not (0.0 <= float(self.fetch_sync_max_age_seconds) <= 300.0):
            raise ConfigError("fetch_sync_max_age_seconds", "out_of_range")
        if not (0.0 <= float(self.item_index_ttl_seconds) <= 3600.0):
            raise ConfigError("item_index_ttl_seconds", "out_of_range")
        if not (0.0 <= float(self.health_slow_sync_grace_seconds) <= 600.0):
            raise ConfigError("health_slow_sync_grace_seconds", "out_of_range")
        if float(self.background_sync_interval_seconds) != 0.0 and not (
            15.0 <= float(self.background_sync_interval_seconds) <= 3600.0
        ):
            raise ConfigError("background_sync_interval_seconds", "out_of_range")
        if float(self.read_timeout_seconds) <= 0 or float(self.read_timeout_seconds) >= DEFAULT_CLIENT_TIMEOUT_SECONDS:
            raise ConfigError("read_timeout_seconds", "out_of_range")
        if float(self.health_check_timeout_seconds) <= 0 or float(self.health_check_timeout_seconds) > DEFAULT_HEALTH_CHECK_TIMEOUT_SECONDS:
            raise ConfigError("health_check_timeout_seconds", "out_of_range")
        if float(self.health_cache_ttl_seconds) < 0:
            raise ConfigError("health_cache_ttl_seconds", "out_of_range")
        if float(self.sync_health_max_age_seconds) < 0:
            raise ConfigError("sync_health_max_age_seconds", "out_of_range")
        if float(self.recovery_backoff_seconds) < 0:
            raise ConfigError("recovery_backoff_seconds", "out_of_range")
        if float(self.rate_limit_window_seconds) <= 0:
            raise ConfigError("rate_limit_window_seconds", "out_of_range")
        if float(self.alert_window_seconds) <= 0:
            raise ConfigError("alert_window_seconds", "out_of_range")
        if float(self.alert_coalesce_seconds) < 0:
            raise ConfigError("alert_coalesce_seconds", "out_of_range")
        if not isinstance(self.allow_ephemeral_ports, bool):
            raise ConfigError("allow_ephemeral_ports", "invalid_boolean")
        if self.min_free_disk_bytes > 1 << 62:
            raise ConfigError("min_free_disk_bytes", "out_of_range")
        _validate_alerts_shape(self.alerts)
        if strict:
            _validate_alerts_strict(self.alerts)

    @property
    def health_not_ready_seconds(self) -> float:
        if isinstance(self.alerts, dict):
            raw = self.alerts.get("health_not_ready_seconds", 300.0)
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                try:
                    value = float(raw)
                except (OverflowError, ValueError):
                    value = -1.0
                if math.isfinite(value) and value >= 0:
                    return value
        return 300.0

    @classmethod
    def read_file(cls, path: Path, *, strict: bool = False) -> dict[str, Any]:
        """Read and structurally validate a JSON config without materializing it.

        The raw mapping is intentionally returned so installers can preserve
        authored settings while changing only host-local values such as
        ``home_dir``.  Duplicate keys and JSON non-finite constants are
        rejected before any caller can act on the data.
        """

        try:
            source = Path(path)
        except (TypeError, ValueError) as exc:
            raise ConfigError("configuration", "invalid_path") from exc
        # Keep filesystem failures typed like parse failures, while never
        # reading an unbounded file or following a replaced final symlink.
        fd = -1
        try:
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(os.fspath(source), flags)
            descriptor_status = os.fstat(fd)
            if not stat.S_ISREG(descriptor_status.st_mode):
                raise ConfigError("configuration", "unreadable")
            chunks: list[bytes] = []
            total = 0
            while total <= CONFIG_MAX_BYTES:
                chunk = os.read(fd, min(65536, CONFIG_MAX_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            payload = b"".join(chunks)
        except ConfigError:
            raise
        except FileNotFoundError as exc:
            raise ConfigError("configuration", "not_found") from exc
        except OSError as exc:
            raise ConfigError("configuration", "unreadable") from exc
        finally:
            if fd >= 0:
                os.close(fd)
        return parse_config_bytes(payload, strict=strict)

    @classmethod
    def from_file(
        cls, path: Path, *, strict: bool = False
    ) -> GarakConfig:
        raw = cls.read_file(path, strict=strict)
        return cls._from_validated_dict(raw, strict=strict)

    @classmethod
    def _validate_raw_dict(cls, data: Any, *, strict: bool = False) -> None:
        if not isinstance(data, dict):
            raise ConfigError("configuration", "invalid_object")
        if any(not isinstance(key, str) for key in data):
            raise ConfigError("configuration", "invalid_key")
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
            "fetch_sync_max_age_seconds",
            "item_index_ttl_seconds",
            "background_sync_interval_seconds",
            "health_slow_sync_grace_seconds",
            "recovery_backoff_seconds",
            "min_free_disk_bytes",
            "rate_limit_max_requests",
            "rate_limit_window_seconds",
            "audit_max_bytes",
            "alert_window_seconds",
            "alert_coalesce_seconds",
            "rapid_reads_threshold",
            "repeated_denials_threshold",
            "alerts",
        }
        unknown = set(data.keys()) - allowed_keys
        if unknown:
            raise ConfigError("configuration", "unknown_key")

        if "home_dir" in data:
            _require_path(data["home_dir"], label="home_dir")
        if "listeners" in data:
            listeners_raw = data["listeners"]
            if not isinstance(listeners_raw, list) or not listeners_raw:
                raise ConfigError("listeners", "invalid_collection")
            for entry in listeners_raw:
                if isinstance(entry, str):
                    if ":" not in entry:
                        raise ConfigError("listeners", "invalid_entry")
                    host, port_text = entry.rsplit(":", 1)
                    _require_string(host, label="Listener host")
                    try:
                        port = int(port_text)
                    except (TypeError, ValueError) as exc:
                        raise ConfigError("listeners", "invalid_port") from exc
                    _validate_port(port)
                elif isinstance(entry, dict):
                    if set(entry.keys()) != {"host", "port"}:
                        raise ConfigError("listeners", "invalid_entry")
                    _require_string(entry["host"], label="listeners")
                    _validate_port(_require_int(entry["port"], label="listeners"))
                else:
                    raise ConfigError("listeners", "invalid_entry")
        if "allowed_peers" in data:
            peers = data["allowed_peers"]
            if not isinstance(peers, list) or not peers:
                raise ConfigError("allowed_peers", "invalid_collection")
            for peer in peers:
                _validate_peer_ip(peer)

        master_source = data.get("master_source", "keychain")
        keychain_active = master_source != "file"
        for key in (
            "vault_url",
            "vault_account",
            "bw_binary",
            "master_source",
        ):
            if key in data:
                _require_string(data[key], label=key)
        if "vault_account" in data:
            validate_account(data["vault_account"])
        if keychain_active:
            for key in ("keychain_service", "keychain_account"):
                if key in data:
                    _require_string(data[key], label=key)
        path_keys = ["vault_ca_cert", "master_file"]
        if keychain_active:
            path_keys.append("keychain_helper")
        for key in path_keys:
            if key in data:
                _require_path(data[key], label=key, allow_none=True)

        integer_keys = (
            "max_queued_reads",
            "rate_limit_max_requests",
            "audit_max_bytes",
            "rapid_reads_threshold",
            "repeated_denials_threshold",
            "min_free_disk_bytes",
        )
        for key in integer_keys:
            if key in data:
                _require_int(data[key], label=key)
        if "min_free_disk_bytes" in data and (
            data["min_free_disk_bytes"] < 0 or data["min_free_disk_bytes"] > 1 << 62
        ):
            raise ConfigError("min_free_disk_bytes", "out_of_range")
        number_keys = (
            "read_timeout_seconds",
            "health_check_timeout_seconds",
            "health_cache_ttl_seconds",
            "sync_health_max_age_seconds",
            "fetch_sync_max_age_seconds",
            "item_index_ttl_seconds",
            "background_sync_interval_seconds",
            "health_slow_sync_grace_seconds",
            "recovery_backoff_seconds",
            "rate_limit_window_seconds",
            "alert_window_seconds",
            "alert_coalesce_seconds",
        )
        for key in number_keys:
            if key in data:
                _require_number(data[key], label=key)
        if "alerts" in data:
            _validate_alerts_shape(data["alerts"])
        # Run the recursive representation check after fixed field/type
        # validation so a regular configuration error wins over a semantic
        # notifier value when both are present.
        _reject_nonfinite(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, strict: bool = False) -> GarakConfig:
        cls._validate_raw_dict(data, strict=strict)

        return cls._from_validated_dict(data, strict=strict)

    @classmethod
    def _from_validated_dict(
        cls, data: dict[str, Any], *, strict: bool = False
    ) -> GarakConfig:

        kwargs: dict[str, Any] = {}
        if "alerts" in data:
            kwargs["alerts"] = data["alerts"]
        if "home_dir" in data:
            kwargs["home_dir"] = _require_path(data["home_dir"], label="home_dir")
        if "listeners" in data:
            parsed_listeners: list[ListenerAddress] = []
            for entry in data["listeners"]:
                if isinstance(entry, str):
                    host, port_text = entry.rsplit(":", 1)
                    parsed_listeners.append(ListenerAddress(host, int(port_text)))
                else:
                    parsed_listeners.append(ListenerAddress(entry["host"], entry["port"]))
            kwargs["listeners"] = tuple(parsed_listeners)
        if "allowed_peers" in data:
            kwargs["allowed_peers"] = frozenset(
                _validate_peer_ip(peer) for peer in data["allowed_peers"]
            )
        master_source = data.get("master_source", "keychain")
        path_keys = ["master_file", "vault_ca_cert"]
        if master_source != "file":
            path_keys.append("keychain_helper")
        for key in path_keys:
            if key in data:
                kwargs[key] = _require_path(data[key], label=key, allow_none=True)

        scalar_keys = (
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
            "fetch_sync_max_age_seconds",
            "item_index_ttl_seconds",
            "background_sync_interval_seconds",
            "health_slow_sync_grace_seconds",
            "recovery_backoff_seconds",
            "min_free_disk_bytes",
            "rate_limit_max_requests",
            "rate_limit_window_seconds",
            "audit_max_bytes",
            "alert_window_seconds",
            "alert_coalesce_seconds",
            "rapid_reads_threshold",
            "repeated_denials_threshold",
        )
        for key in scalar_keys:
            if key in data:
                kwargs[key] = data[key]

        cfg = cls(**kwargs)
        cfg.validate(strict=strict)
        return cfg
