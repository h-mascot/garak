"""Shared pytest fixtures, disposable secret generator, and leak scanner."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

# Garak reads environment-backed defaults while modules are imported.  Keep
# that import-time read out of the caller's home, even before fixtures run.
_IMPORT_TEMP = tempfile.TemporaryDirectory(
    prefix="garak-tests-", dir=os.environ.get("TMPDIR") or None
)
_IMPORT_ROOT = Path(_IMPORT_TEMP.name)
_IMPORT_HOME = _IMPORT_ROOT / "home"
_IMPORT_HOME.mkdir()
for _name in tuple(os.environ):
    if _name.startswith("GARAK_"):
        os.environ.pop(_name, None)
os.environ.update(
    {
        "HOME": str(_IMPORT_HOME),
        "GARAK_HOME": str(_IMPORT_HOME / ".garak"),
        "XDG_CONFIG_HOME": str(_IMPORT_HOME / "config"),
        "XDG_DATA_HOME": str(_IMPORT_HOME / "data"),
        "XDG_STATE_HOME": str(_IMPORT_HOME / "state"),
        "XDG_CACHE_HOME": str(_IMPORT_HOME / "cache"),
    }
)

from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak import bw_profile
from garak.http_server import _POST_ROUTES
from garak.clock import FakeClock
from garak.config import GarakConfig, ListenerAddress
from garak.keystore import KeyStore
from garak.master import FakeMasterProvider
from garak.service import GarakService
from garak.vault import FakeVaultAdapter


def gen_disposable(label: str) -> str:
    """Generate a clearly synthetic, non-production per-run fixture value."""
    return f"fixture-{label}-{secrets.token_hex(12)}"


@dataclass
class LeakScanner:
    """Scan files, directories, strings, and bytes for forbidden fixture material."""

    sentinels: list[str]

    def assert_no_leaks_in_bytes(self, blob: bytes, *, surface: str) -> None:
        for sentinel in self.sentinels:
            if sentinel:
                assert sentinel.encode("utf-8") not in blob, (
                    f"LEAK DETECTED on {surface}: sentinel prefix {sentinel[:16]!r}"
                )

    def assert_no_leaks_in_text(self, text: str, *, surface: str) -> None:
        self.assert_no_leaks_in_bytes(text.encode("utf-8", errors="replace"), surface=surface)

    def scan_tree(self, root: Path, *, exclude_names: set[str] | None = None) -> list[str]:
        scanned: list[str] = []
        excludes = exclude_names or set()
        for dirpath, _dirnames, filenames in os.walk(root):
            for filename in filenames:
                if filename in excludes:
                    continue
                path = Path(dirpath) / filename
                if path.is_symlink() or not path.is_file():
                    continue
                self.assert_no_leaks_in_bytes(path.read_bytes(), surface=str(path))
                scanned.append(str(path))
        return scanned


@dataclass
class TestHarness:
    __test__ = False

    home_dir: Path
    config: GarakConfig
    clock: FakeClock
    master_provider: FakeMasterProvider
    vault: FakeVaultAdapter
    keystore: KeyStore
    audit: AuditWriter
    alerts: AlertManager
    service: GarakService
    host: str
    port: int
    master_value: str
    smoke_value: str

    @property
    def base_url(self) -> str:
        # Synthetic origin for pure client argument tests. No test opens it.
        return "http://127.0.0.1:18443"

    def http_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        """Dispatch the HTTP contract directly to the service without a socket."""
        request_headers = {key.lower(): value for key, value in (headers or {}).items()}
        peer_ip = self.host
        if path == "/health":
            response = (
                self.service.handle_health(peer_ip)
                if method == "GET"
                else self.service.handle_unknown_route(peer_ip, method_not_allowed=True)
            )
        elif path in _POST_ROUTES:
            if method != "POST":
                response = self.service.handle_unknown_route(peer_ip, method_not_allowed=True)
            else:
                response = getattr(self.service, _POST_ROUTES[path])(
                    peer_ip=peer_ip,
                    auth_header=request_headers.get("authorization"),
                    content_type=request_headers.get("content-type"),
                    raw_body=body or b"",
                )
        else:
            response = self.service.handle_unknown_route(peer_ip, method_not_allowed=False)
        response_headers = {key.lower(): value for key, value in response.headers.items()}
        response_headers.setdefault("content-type", "application/json; charset=utf-8")
        return response.status, response_headers, response.body

    def read_all_audit_records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for segment in sorted(self.config.audit_dir.glob("audit-*.jsonl")):
            for line in segment.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return records

    def close(self) -> None:
        self.service.shutdown()


def make_short_tmpdir(prefix: str = "garak-t-") -> Path:
    """Create an isolated temporary root suitable for Unix socket paths."""
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=os.environ.get("TMPDIR") or None))
    os.chmod(path, 0o700)
    return path


@pytest.fixture(autouse=True)
def isolated_process_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Keep every default state lookup inside pytest's disposable directory."""
    home = tmp_path / "home"
    home.mkdir()
    values = {
        "HOME": str(home),
        "GARAK_HOME": str(home / ".garak"),
        "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_DATA_HOME": str(home / "data"),
        "XDG_STATE_HOME": str(home / "state"),
        "XDG_CACHE_HOME": str(home / "cache"),
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    yield home


@pytest.fixture(autouse=True)
def deny_inet_sockets(monkeypatch: pytest.MonkeyPatch):
    """Prevent tests from accidentally contacting external or loopback TCP."""
    original_socket = socket.socket

    def guarded_socket(family=socket.AF_INET, *args, **kwargs):
        if family in (socket.AF_INET, socket.AF_INET6):
            raise AssertionError("public tests must not open IPv4/IPv6 sockets")
        return original_socket(family, *args, **kwargs)

    monkeypatch.setattr(socket, "socket", guarded_socket)
    def deny_getaddrinfo(*_args, **_kwargs):
        raise AssertionError("public tests must not resolve network endpoints")

    monkeypatch.setattr(socket, "getaddrinfo", deny_getaddrinfo)


@pytest.fixture(autouse=True)
def ample_free_disk(monkeypatch: pytest.MonkeyPatch):
    """Keep the profile-write disk floor independent of the host's real free space.

    The floor guards ``bw`` commands that rewrite the Bitwarden profile; every
    adapter test runs with a nominal 1 TiB free unless a test lowers it.
    The real probe (the walk-up to an existing directory and its fail-closed
    cases) is exercised by the tests that restore it from
    ``tests.test_bw_profile_guard.REAL_FREE_DISK_BYTES``.
    """
    monkeypatch.setattr(bw_profile, "free_disk_bytes", lambda path, **_kwargs: 1 << 40)


@pytest.fixture
def short_home() -> Path:
    root = make_short_tmpdir()
    home = root / ".garak"
    yield home
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def harness(short_home: Path) -> TestHarness:
    clock = FakeClock()
    master_value = gen_disposable("master")
    smoke_value = gen_disposable("smoke")
    config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress("127.0.0.1", 18443),),
        allowed_peers=frozenset({"127.0.0.1"}),
        vault_url="https://127.0.0.1:18444",
        vault_account="fixture@example.invalid",
        vault_ca_cert=None,
        bw_binary="bw-fixture",
        master_source="keychain",
        keychain_service="fixture-master",
        keychain_account="fixture-account",
        keychain_helper=None,
    )
    config.validate()

    master_provider = FakeMasterProvider(master=master_value)
    vault = FakeVaultAdapter(
        master_provider=master_provider,
        expected_master=master_value,
        clock=clock,
    )
    vault.add_login_item("fixture-smoke", "sample/credential", smoke_value)

    keystore = KeyStore(config.db_path, config.verifier_key_path, root=config.home_dir)
    audit = AuditWriter(config.audit_dir, config.state_dir, root=config.home_dir, clock=clock)
    alerts = AlertManager(config.alerts_dir, root=config.home_dir, clock=clock)
    service = GarakService(
        config,
        vault=vault,
        keystore=keystore,
        audit=audit,
        alerts=alerts,
        clock=clock,
    )
    harness_obj = TestHarness(
        home_dir=short_home,
        config=config,
        clock=clock,
        master_provider=master_provider,
        vault=vault,
        keystore=keystore,
        audit=audit,
        alerts=alerts,
        service=service,
        host="127.0.0.1",
        port=18443,
        master_value=master_value,
        smoke_value=smoke_value,
    )
    yield harness_obj
    harness_obj.close()
