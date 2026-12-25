"""Garak daemon (garakd): runtime wiring, private paths, and orderly signal shutdown."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from pathlib import Path

from garak.admin_socket import AdminSocketServer
from garak.alert_delivery import build_notifier
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import Clock, SystemClock
from garak.config import GarakConfig
from garak.errors import ConfigError, SecurityPathError, render_config_error
from garak.http_server import MultiListenerHTTPServer
from garak.keystore import KeyStore
from garak.master import (
    KeychainHelperMasterProvider,
    KeychainMasterProvider,
    MasterProvider,
    PasswordFileMasterProvider,
)
from garak.security import (
    apply_private_umask,
    atomic_write_private_file,
    ensure_private_dir,
)
from garak.service import GarakService
from garak.vault import BitwardenCLIAdapter, VaultAdapter


def build_master_provider(config: GarakConfig) -> MasterProvider:
    if config.master_source == "keychain":
        if config.keychain_helper is not None:
            return KeychainHelperMasterProvider(
                helper_path=config.keychain_helper,
                service=config.keychain_service,
                account=config.keychain_account,
            )
        return KeychainMasterProvider(
            service=config.keychain_service,
            account=config.keychain_account,
        )
    if config.master_source == "file":
        assert config.master_file is not None
        return PasswordFileMasterProvider(config.master_file)
    raise ConfigError("master_source", "unsupported_value")


class GarakDaemon:
    """Complete Garak server runtime (HTTP listeners + Unix admin socket + service)."""

    def __init__(
        self,
        config: GarakConfig,
        *,
        vault: VaultAdapter | None = None,
        clock: Clock | None = None,
    ) -> None:
        apply_private_umask()
        # A malformed notifier is an explicit degraded mode: the secrets
        # broker remains available while alerts persist pending and status
        # exposes the fixed delivery configuration error. Other config shape
        # and value errors are still rejected by the normal validation.
        config.validate(strict=False)
        self.config = config
        self.clock = clock or SystemClock()

        ensure_private_dir(config.home_dir)
        ensure_private_dir(config.state_dir, root=config.home_dir)
        ensure_private_dir(config.audit_dir, root=config.home_dir)
        ensure_private_dir(config.alerts_dir, root=config.home_dir)
        ensure_private_dir(config.logs_dir, root=config.home_dir)
        ensure_private_dir(config.bw_appdata_dir, root=config.home_dir)
        self._listener_status_dir = config.home_dir / "run"
        self._listener_status_path = self._listener_status_dir / "listeners.json"

        self.keystore = KeyStore(
            config.db_path, config.verifier_key_path, root=config.home_dir
        )
        self.audit = AuditWriter(
            config.audit_dir,
            config.state_dir,
            root=config.home_dir,
            max_bytes=config.audit_max_bytes,
            clock=self.clock,
        )
        raw_delivery = (
            config.alerts.get("delivery", {"type": "none"})
            if isinstance(config.alerts, dict)
            else config.alerts
        )
        notifier, delivery_error = build_notifier(raw_delivery)
        self.alerts = AlertManager(
            config.alerts_dir,
            root=config.home_dir,
            clock=self.clock,
            window_seconds=config.alert_window_seconds,
            coalesce_seconds=config.alert_coalesce_seconds,
            rapid_reads_threshold=config.rapid_reads_threshold,
            repeated_denials_threshold=config.repeated_denials_threshold,
            notifier=notifier,
            delivery_config_error=delivery_error,
            registration_checker=self.keystore.resolve_alert_identity,
        )

        if vault is None:
            master_provider = build_master_provider(config)
            vault = BitwardenCLIAdapter(config, master_provider, clock=self.clock)
        self.vault = vault

        self.service = GarakService(
            config,
            vault=self.vault,
            keystore=self.keystore,
            audit=self.audit,
            alerts=self.alerts,
            clock=self.clock,
        )
        self.http_server = MultiListenerHTTPServer(config.listeners, self.service)
        self.admin_server = AdminSocketServer(
            config.admin_socket_path,
            self.service,
            root=config.home_dir,
        )

    def start(self) -> None:
        if isinstance(self.vault, BitwardenCLIAdapter):
            # Repair a damaged on-disk profile from its last-known-good copy
            # before anything can observe the broker.
            try:
                self.vault.recover_profile_on_startup()
            except Exception:
                # The daemon still starts fail-closed: the first bw call
                # repeats the check and health reports the profile state.
                pass
            self.vault.start_background_sync()
        self.http_server.start()
        try:
            self.admin_server.start()
        except Exception:
            self.http_server.stop()
            raise
        try:
            self._publish_listener_status()
        except (OSError, SecurityPathError):
            # Diagnostics are best-effort; a snapshot failure must not turn a
            # successfully bound daemon into a startup failure.
            pass
        # This is intentionally after both listener sets are live.  Audit
        # outage remains a degraded ready-state rather than preventing the
        # daemon from starting; the audit recovery gap records the outage.
        self.service.record_broker_start()
        self.service.start_health_monitor()

    def stop(self) -> None:
        self.service.stop_admissions()
        self.http_server.stop()
        self.admin_server.stop()
        self._remove_listener_status()
        self.service.shutdown()

    def _publish_listener_status(self) -> None:
        """Publish a private, local-only snapshot for read-only diagnostics."""
        ensure_private_dir(self._listener_status_dir, root=self.config.home_dir)
        payload = {
            "pid": os.getpid(),
            "running": True,
            "listeners": [
                {"host": host, "port": port}
                for host, port in self.http_server.bound_addresses
            ],
        }
        atomic_write_private_file(
            self._listener_status_path,
            (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode(
                "utf-8"
            ),
            root=self.config.home_dir,
        )

    def _remove_listener_status(self) -> None:
        try:
            if self._listener_status_dir.is_symlink():
                return
            if self._listener_status_path.is_symlink():
                return
            if self._listener_status_path.exists():
                self._listener_status_path.unlink()
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="garakd", description="Garak secrets broker daemon")
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to non-secret JSON configuration file",
    )
    args = parser.parse_args(argv)

    try:
        if args.config is not None:
            config = GarakConfig.from_file(args.config, strict=False)
        else:
            config = GarakConfig()
            config.validate(strict=False)
    except ConfigError as exc:
        sys.stderr.write(render_config_error(exc))
        return 2
    except Exception:  # noqa: BLE001 - CLI startup diagnostics stay fixed and secret-free
        sys.stderr.write(render_config_error(ConfigError("configuration", "invalid")))
        return 2

    try:
        daemon = GarakDaemon(config)
        daemon.start()
    except ConfigError as exc:
        sys.stderr.write(render_config_error(exc))
        return 2
    except Exception:  # noqa: BLE001 - daemon startup diagnostics stay fixed and secret-free
        sys.stderr.write("garak: startup failed\n")
        return 1

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    try:
        while not stop_event.is_set():
            stop_event.wait(timeout=0.5)
    finally:
        daemon.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
