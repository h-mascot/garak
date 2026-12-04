"""Garak daemon (garakd): runtime wiring, private paths, and orderly signal shutdown."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

from garak.admin_socket import AdminSocketServer
from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import Clock, SystemClock
from garak.config import GarakConfig
from garak.errors import ConfigError
from garak.http_server import MultiListenerHTTPServer
from garak.keystore import KeyStore
from garak.master import (
    KeychainHelperMasterProvider,
    KeychainMasterProvider,
    MasterProvider,
    PasswordFileMasterProvider,
)
from garak.security import apply_private_umask, ensure_private_dir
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
    raise ConfigError(f"Unsupported master_source: {config.master_source!r}")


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
        config.validate()
        self.config = config
        self.clock = clock or SystemClock()

        ensure_private_dir(config.home_dir)
        ensure_private_dir(config.state_dir, root=config.home_dir)
        ensure_private_dir(config.audit_dir, root=config.home_dir)
        ensure_private_dir(config.alerts_dir, root=config.home_dir)
        ensure_private_dir(config.logs_dir, root=config.home_dir)
        ensure_private_dir(config.bw_appdata_dir, root=config.home_dir)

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
        self.alerts = AlertManager(
            config.alerts_dir,
            root=config.home_dir,
            clock=self.clock,
            window_seconds=config.alert_window_seconds,
            coalesce_seconds=config.alert_coalesce_seconds,
            rapid_reads_threshold=config.rapid_reads_threshold,
            repeated_denials_threshold=config.repeated_denials_threshold,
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
        self.http_server.start()
        try:
            self.admin_server.start()
        except Exception:
            self.http_server.stop()
            raise

    def stop(self) -> None:
        self.service.stop_admissions()
        self.http_server.stop()
        self.admin_server.stop()
        self.service.shutdown()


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
            config = GarakConfig.from_file(args.config)
        else:
            config = GarakConfig()
            config.validate()
    except Exception as exc:
        sys.stderr.write(f"garakd: configuration error: {exc}\n")
        return 2

    try:
        daemon = GarakDaemon(config)
        daemon.start()
    except Exception as exc:
        sys.stderr.write(f"garakd: startup failed: {exc}\n")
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
