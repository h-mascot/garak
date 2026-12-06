"""Synthetic, local-only coverage for the portable install and doctor commands.

These tests deliberately exercise the public CLI with a temporary HOME and a
fake Bitwarden executable. They must never consult a remote vault, Keychain,
deployment tree, or network.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import garak.server as garak_server
from garak.admin_client import AdminClient
from garak.cli import main
from garak import config as config_module
from garak import doctor as doctor_module
from garak import install as install_module
from garak.config import GarakConfig
from garak.errors import ConfigError


@pytest.fixture
def tmp_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Use the filesystem spelling of the temporary root, not a macOS alias."""
    return tmp_path_factory.mktemp("install-doctor").resolve()


def _chmod(path: Path, mode: int) -> Path:
    os.chmod(path, mode)
    return path


def _write_fake_bw(root: Path) -> tuple[Path, Path]:
    """Return a fake local-only ``bw`` and its invocation log.

    The fake deliberately does not initialize a profile.  Real ``bw status``
    may create ``data.json`` on an uninitialized profile; install/doctor tests
    should prove that a fresh doctor run does not do so.
    """

    script = root / "fake-bw"
    log = root / "bw-calls.jsonl"
    script.write_text(
        """#!/bin/sh
set -eu
profile=${BITWARDENCLI_APPDATA_DIR:?missing profile}
log=${FAKE_BW_LOG:-__LOG__}
printf 'profile=%s args=%s\\n' "$profile" "$*" >> "$log"
if [ "${FAKE_BW_MODE:-locked}" = "error" ] || [ -f "__ERROR__" ]; then
  printf 'child-secret-fixture-should-not-escape\\n' >&2
  exit 17
fi
if [ -f "__LARGE__" ]; then
  dd if=/dev/zero bs=1048577 count=1 2>/dev/null
  exit 0
fi
if [ "${1:-}" != status ]; then
  printf '{\"status\":\"locked\"}\\n'
  exit 0
fi
if [ -f "__MUTATE__" ]; then
  printf '{\"status\":\"locked\",\"serverUrl\":\"https://127.0.0.1:18223\",\"userEmail\":\"fixture@example.invalid\",\"mutation\":\"child-only\"}\\n' > "$profile/data.json"
  chmod 600 "$profile/data.json"
fi
if [ ! -f "$profile/data.json" ]; then
  printf '{\"serverUrl\":null,\"lastSync\":null,\"status\":\"unauthenticated\"}\\n'
  exit 0
fi
cat "$profile/data.json"
""".replace("__LOG__", os.fspath(log)).replace(
            "__MUTATE__", os.fspath(root / "mutate-profile")
        ).replace("__ERROR__", os.fspath(root / "fake-bw-error")).replace(
            "__LARGE__", os.fspath(root / "fake-bw-large")
        ),
        encoding="utf-8",
    )
    _chmod(script, 0o700)
    return script, log


def _write_helper(root: Path, *, exits: int = 0) -> Path:
    helper = root / "fake-helper"
    helper.write_text(
        f"#!/bin/sh\nprintf 'helper-child-secret-fixture\\n' >&2\nexit {exits}\n",
        encoding="utf-8",
    )
    _chmod(helper, 0o700)
    return helper


def _write_config(
    path: Path,
    *,
    home: Path,
    bw: Path,
    mode: str = "file",
    helper: Path | None = None,
    master_file: Path | None = None,
    ca_cert: Path | None = None,
    extra: dict[str, Any] | None = None,
) -> Path:
    data: dict[str, Any] = {
        # The install --home and GARAK_HOME tests prove this source value is
        # overridden; keeping it synthetic also catches accidental path fallback.
        "home_dir": str(home),
        "listeners": [{"host": "127.0.0.1", "port": 18110}],
        "allowed_peers": ["127.0.0.1"],
        "vault_url": "https://127.0.0.1:18223",
        "vault_account": "fixture@example.invalid",
        "vault_ca_cert": str(ca_cert) if ca_cert is not None else None,
        "bw_binary": str(bw),
        "master_source": mode,
        "alerts": {"health_not_ready_seconds": 300, "delivery": {"type": "none"}},
    }
    if helper is not None:
        data["keychain_helper"] = str(helper)
    if mode == "file":
        data["master_file"] = str(master_file or (path.parent / "master.txt"))
    if extra:
        data.update(extra)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    _chmod(path, 0o600)
    return path


def _invoke(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    rc = main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _tree_snapshot(root: Path) -> dict[str, tuple[str, int, int]]:
    """Capture bytes, mode, and kind without following symlinks."""

    if not root.exists():
        return {}
    snapshot: dict[str, tuple[str, int, int]] = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if path.is_symlink():
            snapshot[rel] = ("symlink:" + os.readlink(path), mode, 0)
        elif path.is_file():
            snapshot[rel] = ("file", mode, hash(path.read_bytes()))
        else:
            snapshot[rel] = ("dir", mode, 0)
    return snapshot


def _doctor_json(output: str) -> dict[str, Any]:
    parsed = json.loads(output)
    assert isinstance(parsed, dict)
    return parsed


def _check_rows(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = report.get("checks")
    assert isinstance(rows, list), report
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        assert isinstance(row, dict), row
        name = row.get("name")
        assert isinstance(name, str), row
        result[name] = row
    return result


def _assert_path_redacted_from_check_details(
    report: dict[str, Any], path: Path
) -> None:
    """Requested paths stay out of diagnostics, except the explicit plan hint."""
    path_text = str(path)
    for row in _check_rows(report).values():
        if row["name"] == "deploy_plist":
            # The portable doctor intentionally prints a synthetic launch-agent
            # command here so an operator can reproduce the requested plan.
            continue
        assert path_text not in str(row.get("detail", ""))


def _prepare_doctor_fixture(
    tmp_path: Path,
    *,
    status: str | None = "locked",
    mode: str = "file",
    helper: Path | None = None,
    extra: dict[str, Any] | None = None,
) -> tuple[Path, Path, Path, Path]:
    fake_bw, bw_log = _write_fake_bw(tmp_path)
    home = tmp_path / "doctor-home"
    home.mkdir(mode=0o700)
    for directory_name in ("state", "audit", "alerts", "logs", "run"):
        directory = home / directory_name
        directory.mkdir(mode=0o700)
        _chmod(directory, 0o700)
    profile_lock = home / "state" / "bw-profile.lock"
    profile_lock.write_bytes(b"")
    _chmod(profile_lock, 0o600)
    profile = home / "bw-profile"
    profile.mkdir(mode=0o700)
    master_file = tmp_path / "master.txt"
    master_file.write_text("synthetic-master-only\n", encoding="utf-8")
    _chmod(master_file, 0o600)
    if status is not None:
        (profile / "data.json").write_text(
            json.dumps(
                {
                    "status": status,
                    "serverUrl": "https://127.0.0.1:18223",
                    "userEmail": "fixture@example.invalid",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        _chmod(profile / "data.json", 0o600)
    doctor_extra = {"vault_ca_cert": None}
    if extra:
        doctor_extra.update(extra)
    config = _write_config(
        tmp_path / "config.json",
        home=home,
        bw=fake_bw,
        mode=mode,
        helper=helper,
        master_file=master_file,
        extra=doctor_extra,
    )
    return config, home, profile, bw_log


def test_install_fresh_creates_private_tree_and_rewrites_config_for_file_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    source_home = tmp_path / "source-home"
    target_home = tmp_path / "installed-home"
    master = tmp_path / "master.txt"
    master.write_text("synthetic-master\n", encoding="utf-8")
    _chmod(master, 0o600)
    config = _write_config(
        tmp_path / "source.json",
        home=source_home,
        bw=fake_bw,
        mode="file",
        master_file=master,
        extra={"vault_ca_cert": None},
    )
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))

    rc, out, err = _invoke(
        ["install", "--config", str(config), "--home", str(target_home)], capsys
    )

    assert rc == 1, err
    assert "doctor" in (out + err).lower()
    assert target_home.is_dir()
    for name in ("state", "audit", "alerts", "logs", "bw-profile"):
        child = target_home / name
        assert child.is_dir(), child
        assert stat.S_IMODE(child.stat().st_mode) == 0o700
    profile_lock = target_home / "state" / "bw-profile.lock"
    assert profile_lock.is_file()
    assert stat.S_IMODE(profile_lock.stat().st_mode) == 0o600
    assert not (target_home / "bw-profile" / "data.json").exists()
    assert "vault_profile" in out
    assert "profile lock is not initialized" not in out
    installed = target_home / "config.json"
    assert installed.is_file()
    assert stat.S_IMODE(installed.stat().st_mode) == 0o600
    installed_data = json.loads(installed.read_text(encoding="utf-8"))
    assert installed_data["home_dir"] == str(target_home)
    assert installed_data["master_source"] == "file"
    assert installed_data["master_file"] == str(master)
    assert not (tmp_path / "user-home" / ".garak").exists()


@pytest.mark.parametrize("mode", ["file", "keychain"])
def test_install_accepts_each_supported_master_mode_without_live_vault(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mode: str,
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    helper = _write_helper(tmp_path)
    target_home = tmp_path / mode / ".garak"
    config = _write_config(
        tmp_path / f"{mode}.json",
        home=tmp_path / "wrong-source-home",
        bw=fake_bw,
        mode=mode,
        helper=helper,
        extra={"vault_ca_cert": None},
    )
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))

    rc, _out, err = _invoke(
        ["install", "--config", str(config), "--home", str(target_home)], capsys
    )

    assert rc == 1, err
    installed = json.loads((target_home / "config.json").read_text(encoding="utf-8"))
    assert installed["master_source"] == mode


def test_install_uses_garak_home_when_home_flag_is_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    env_home = tmp_path / "env-home"
    config = _write_config(
        tmp_path / "source.json",
        home=tmp_path / "wrong-source-home",
        bw=fake_bw,
    )
    monkeypatch.setenv("GARAK_HOME", str(env_home))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))

    rc, _out, err = _invoke(["install", "--config", str(config)], capsys)

    assert rc == 1, err
    assert (env_home / "config.json").is_file()
    assert not (tmp_path / "wrong-source-home").exists()
    assert not (tmp_path / "user-home" / ".garak").exists()


def test_install_repeat_preserves_state_and_atomically_replaces_complete_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    home = tmp_path / "installed-home"
    source = tmp_path / "source.json"
    _write_config(source, home=tmp_path / "unused", bw=fake_bw)
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))

    first_rc, _out, first_err = _invoke(
        ["install", "--config", str(source), "--home", str(home)], capsys
    )
    assert first_rc == 1, first_err
    marker = home / "state" / "operator-marker"
    marker.write_text("preserve-me\n", encoding="utf-8")
    _chmod(marker, 0o600)
    profile = home / "bw-profile"
    (profile / "data.json").write_text(
        json.dumps(
            {
                "status": "locked",
                "serverUrl": "https://127.0.0.1:18223",
                "userEmail": "fixture@example.invalid",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _chmod(profile / "data.json", 0o600)

    source_data = json.loads(source.read_text(encoding="utf-8"))
    source_data["listeners"] = [{"host": "127.0.0.1", "port": 18111}]
    source.write_text(json.dumps(source_data, indent=2) + "\n", encoding="utf-8")
    _chmod(source, 0o600)

    second_rc, _out, second_err = _invoke(
        ["install", "--config", str(source), "--home", str(home)], capsys
    )
    assert second_rc == 0, second_err
    result = json.loads((home / "config.json").read_text(encoding="utf-8"))
    assert result["listeners"] == [{"host": "127.0.0.1", "port": 18111}]
    assert marker.read_text(encoding="utf-8") == "preserve-me\n"
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    assert not list(home.glob("config.json.*"))
    assert not list(home.glob(".*config*"))


@pytest.mark.parametrize(
    "bad_data",
    [
        {"unknown_key": True},
        {"listeners": "127.0.0.1:18110"},
        {"master_source": 17},
    ],
)
def test_install_rejects_unknown_or_bad_types_before_creating_any_target(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bad_data: dict[str, Any],
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    source = _write_config(
        tmp_path / "invalid.json",
        home=tmp_path / "unused",
        bw=fake_bw,
        extra=bad_data,
    )
    target = tmp_path / "must-not-exist"

    rc, _out, _err = _invoke(
        ["install", "--config", str(source), "--home", str(target)], capsys
    )

    assert rc != 0
    assert not target.exists()


def test_install_dry_run_is_read_only_and_does_not_execute_bw_or_service_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    fake_bw, bw_log = _write_fake_bw(tmp_path)
    target = tmp_path / "dry-run-home"
    source = _write_config(tmp_path / "source.json", home=target, bw=fake_bw)
    calls: list[tuple[Any, ...]] = []

    def unexpected_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        raise AssertionError(f"dry-run executed a child command: {args!r}")

    monkeypatch.setattr(subprocess, "run", unexpected_run)
    monkeypatch.setattr(subprocess, "Popen", unexpected_run)

    rc, out, err = _invoke(
        [
            "install",
            "--config",
            str(source),
            "--home",
            str(target),
            "--dry-run",
        ],
        capsys,
    )

    assert rc == 0, err
    assert str(target) in (out + err)
    assert not target.exists()
    assert not bw_log.exists()
    assert calls == []


def test_install_rejects_a_symlinked_install_home_ancestor_before_planning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(real_parent, target_is_directory=True)
    target = linked_parent / "installed-home"
    config = _write_config(tmp_path / "source.json", home=target, bw=fake_bw)

    rc, out, err = _invoke(
        ["install", "--config", str(config), "--home", str(target), "--dry-run"], capsys
    )

    assert rc == 2
    assert out == ""
    assert "invalid install configuration" in err
    assert not (real_parent / "installed-home").exists()


def test_install_rejects_an_ancestor_owned_by_neither_user_nor_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    target = tmp_path / "installed-home"
    original_uid = os.geteuid()
    synthetic_uid = 1 if original_uid != 1 else 2
    ancestor = target.parent
    real_lstat = install_module.os.lstat

    def fake_lstat(path: str | os.PathLike[str]) -> os.stat_result:
        result = real_lstat(path)
        if Path(path) != ancestor:
            return result
        fields = tuple(result)
        return os.stat_result(fields[:4] + (synthetic_uid,) + fields[5:])

    monkeypatch.setattr(install_module.os, "lstat", fake_lstat)

    with pytest.raises(install_module.InstallError, match="unsafe owner"):
        install_module._validate_home_ancestors(target)


def test_install_apply_rejects_untrusted_owner_from_open_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    parent = tmp_path / "destination"
    parent.mkdir(mode=0o700)
    config = _write_config(tmp_path / "source.json", home=tmp_path / "unused", bw=fake_bw)
    target = parent / "installed-home"
    plan = install_module.build_install_plan(config, home=target)

    original_fstat = install_module.os.fstat
    parent_inode = parent.stat().st_ino
    synthetic_uid = 1 if os.geteuid() != 1 else 2
    seen_parent = 0

    def fake_fstat(fd: int) -> os.stat_result:
        nonlocal seen_parent
        result = original_fstat(fd)
        if result.st_ino == parent_inode and stat.S_ISDIR(result.st_mode):
            seen_parent += 1
            if seen_parent >= 3:
                fields = tuple(result)
                return os.stat_result(fields[:4] + (synthetic_uid,) + fields[5:])
        return result

    monkeypatch.setattr(install_module.os, "fstat", fake_fstat)
    with pytest.raises(install_module.InstallError, match="unsafe owner"):
        install_module.apply_install_plan(plan)
    assert not target.exists()


def test_install_home_alias_rejects_foreign_owner_from_descriptor_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    actual_home = tmp_path / "alias-target"
    actual_home.mkdir(mode=0o700)
    alias_home = tmp_path / "HOME"
    config = _write_config(tmp_path / "source.json", home=actual_home, bw=fake_bw)
    target = actual_home / "install-home"
    real_stat = install_module.os.stat
    real_fstat = install_module.os.fstat
    home_inode = actual_home.stat().st_ino
    synthetic_uid = 1 if os.geteuid() != 1 else 2

    def aliased_stat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == alias_home:
            return real_stat(actual_home)
        return real_stat(path, *args, **kwargs)

    def foreign_home_fstat(fd: int) -> os.stat_result:
        result = real_fstat(fd)
        if result.st_ino == home_inode and stat.S_ISDIR(result.st_mode):
            fields = tuple(result)
            return os.stat_result(fields[:4] + (synthetic_uid,) + fields[5:])
        return result

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: alias_home))
    monkeypatch.setattr(install_module.os, "stat", aliased_stat)
    plan = install_module.build_install_plan(config, home=target)
    monkeypatch.setattr(install_module.os, "fstat", foreign_home_fstat)
    with pytest.raises(install_module.InstallError, match="unsafe owner"):
        install_module.apply_install_plan(plan)
    assert not target.exists()


def test_install_home_identity_alias_protects_source_inside_home_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """HOME identity is checked even when the destination is outside HOME."""
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    actual_home = tmp_path / "actual-home"
    source_parent = actual_home / "source"
    source_parent.mkdir(mode=0o700, parents=True)
    _chmod(actual_home, 0o700)
    source = _write_config(source_parent / "source.json", home=tmp_path / "unused", bw=fake_bw)
    home_alias = tmp_path / "home-alias"
    home_alias.symlink_to(actual_home, target_is_directory=True)
    target = tmp_path / "outside-install"
    home_inode = actual_home.stat().st_ino
    synthetic_uid = 1 if os.geteuid() != 1 else 2
    real_fstat = install_module.os.fstat

    def foreign_home_fstat(fd: int) -> os.stat_result:
        result = real_fstat(fd)
        if result.st_ino == home_inode and stat.S_ISDIR(result.st_mode):
            fields = tuple(result)
            return os.stat_result(fields[:4] + (synthetic_uid,) + fields[5:])
        return result

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home_alias))
    monkeypatch.setattr(install_module.os, "fstat", foreign_home_fstat)
    with pytest.raises(install_module.InstallError, match="unsafe owner"):
        install_module.build_install_plan(source, home=target)
    assert not target.exists()


def test_install_materializes_compact_config_within_shared_bound(
    tmp_path: Path,
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    source = tmp_path / "compact-large.json"
    target = tmp_path / "installed-home"
    payload = {
        "home_dir": str(tmp_path / "source-home"),
        "listeners": [{"host": "127.0.0.1", "port": 18110}],
        "allowed_peers": ["127.0.0.1"],
        "vault_url": "https://127.0.0.1:18223",
        "vault_account": "fixture@example.invalid",
        "vault_ca_cert": None,
        "bw_binary": str(fake_bw),
        "master_source": "file",
        "master_file": str(tmp_path / "master.txt"),
        "alerts": {
            "delivery": {
                "type": "command",
                "command": ["xxxxxxxx"] * 75000,
            }
        },
    }
    source.write_bytes((json.dumps(payload, separators=(",", ":")) + "\n").encode())
    _chmod(source, 0o600)
    plan = install_module.build_install_plan(source, home=target)
    assert len(plan.config_bytes) <= 1024 * 1024
    assert json.loads(plan.config_bytes)
    assert not target.exists()


def test_install_applies_bounded_config_accepted_by_doctor_and_daemon(
    tmp_path: Path,
    short_home: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    source = tmp_path / "compact-large.json"
    # The installer refuses symbolic links in the install home's ancestors. A
    # system temporary directory can sit behind one (macOS `/var`), so hand it
    # the fully resolved path; the unresolved fixture is fine for sockets only.
    target = short_home.resolve()
    payload = {
        "home_dir": str(tmp_path / "source-home"),
        "listeners": [{"host": "127.0.0.1", "port": 18110}],
        "allowed_peers": ["127.0.0.1"],
        "vault_url": "https://127.0.0.1:18223",
        "vault_account": "fixture@example.invalid",
        "vault_ca_cert": None,
        "bw_binary": str(fake_bw),
        "master_source": "file",
        "master_file": str(tmp_path / "master.txt"),
        "alerts": {
            "delivery": {
                "type": "command",
                "command": ["xxxxxxxx"] * 75000,
            }
        },
    }
    source.write_bytes((json.dumps(payload, separators=(",", ":")) + "\n").encode())
    _chmod(source, 0o600)
    plan = install_module.build_install_plan(source, home=target)
    install_module.apply_install_plan(plan)
    installed = target / "config.json"
    config = GarakConfig.from_file(installed, strict=True)
    assert len(installed.read_bytes()) <= 1024 * 1024

    loaded, checks = doctor_module._load_config(target, installed)
    assert loaded is not None
    assert checks[-1].name == "config"
    assert checks[-1].status == "ok"

    class ConfigProbeVault:
        def check_health(self) -> tuple[bool, str]:
            return True, "ready"

        def fetch_field(self, *_args: Any, **_kwargs: Any) -> str:
            return "synthetic-value"

        def lock_on_shutdown(self) -> None:
            return None

        def last_sync_age_seconds(self) -> float | None:
            return None

        def metrics(self) -> dict[str, Any]:
            return {"last_sync_age_seconds": None}

    class HTTPStub:
        def __init__(self, listeners: tuple[object, ...], service: object):
            self._service = service
            self.bound_addresses = [
                (listener.host, listener.port) for listener in listeners
            ]

        def start(self) -> None:
            self._service.set_bound_listeners(self.bound_addresses)

        def stop(self) -> None:
            return None

    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", HTTPStub)
    from garak.server import GarakDaemon

    daemon = GarakDaemon(config, vault=ConfigProbeVault())
    try:
        daemon.start()
        status = AdminClient(config.admin_socket_path).status()
        assert status["metrics"]["alert_delivery_config_error"] is None
    finally:
        daemon.stop()


def test_install_missing_source_uses_typed_two_line_configuration_error(
    tmp_path: Path,
):
    from io import StringIO

    out = StringIO()
    err = StringIO()
    rc = install_module.run_install(
        tmp_path / "missing-source.json", dry_run=True, stdout=out, stderr=err
    )
    assert rc == 2
    assert out.getvalue() == ""
    assert err.getvalue().splitlines() == [
        "garak: config error: configuration: not_found",
        "hint: Check the configuration and try again.",
    ]


def test_file_master_does_not_expand_inactive_keychain_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    monkeypatch.setattr(config_module, "DEFAULT_KEYCHAIN_HELPER", "~missing-synthetic-user/helper")
    loaded = GarakConfig.from_file(config, strict=True)
    assert loaded.master_source == "file"
    assert loaded.keychain_helper is None
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 0, (out, err)
    assert "Traceback" not in out + err


def test_active_keychain_default_path_failure_is_typed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    config = _write_config(
        tmp_path / "keychain.json",
        home=tmp_path / "unused",
        bw=fake_bw,
        mode="keychain",
    )
    monkeypatch.setattr(config_module, "DEFAULT_KEYCHAIN_HELPER", "~missing-synthetic-user/helper")
    with pytest.raises(ConfigError) as raised:
        GarakConfig.from_file(config, strict=True)
    assert raised.value.field == "keychain_helper"
    assert raised.value.reason_code == "invalid_path"


def test_doctor_uses_persisted_custom_supervisor_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    user_home = tmp_path / "synthetic-user-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")
    plan = install_module.build_install_plan(
        config,
        home=home,
        launch_agent=True,
        service_path="/synthetic/custom/bin:/usr/bin",
    )
    install_module.apply_install_plan(plan)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(home / "config.json"), "--json"],
        capsys,
    )
    assert rc == 0, (out, err)
    assert _check_rows(_doctor_json(out))["deploy_plist"]["status"] == "ok"


@pytest.mark.parametrize("delivery_status", ["mystery", None])
def test_doctor_rejects_malformed_persisted_delivery_status(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    delivery_status: str | None,
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    pending = home / "alerts" / "state.json"
    event: dict[str, Any] = {"event_id": "alrt_0123456789abcdef"}
    if delivery_status is not None:
        event["delivery_status"] = delivery_status
    pending.write_text(
        json.dumps({"events": [event]})
        + "\n",
        encoding="utf-8",
    )
    _chmod(pending, 0o600)
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 1, err
    assert _check_rows(_doctor_json(out))["pending_alerts"]["detail"] == (
        "alert state contains a malformed delivery status"
    )


def test_install_lock_and_destination_fifo_checks_do_not_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    home = tmp_path / "private"
    state = home / "state"
    state.mkdir(mode=0o700, parents=True)
    _chmod(home, 0o700)
    _chmod(state, 0o700)
    lock = state / "bw-profile.lock"
    os.mkfifo(lock, 0o600)
    config_fifo = home / "config.json"
    os.mkfifo(config_fifo, 0o600)
    real_open = install_module.os.open
    observed_flags: dict[str, int] = {}

    def guarded_open(path: str | os.PathLike[str], flags: int, *args: Any, **kwargs: Any) -> int:
        if path in {lock.name, config_fifo.name}:
            observed_flags[os.fspath(path)] = flags
            assert flags & getattr(os, "O_NONBLOCK", 0)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(install_module.os, "open", guarded_open)
    started = time.monotonic()

    with pytest.raises(install_module.InstallError, match="profile lock"):
        install_module._check_existing_lock(lock)
    with pytest.raises(install_module.InstallError, match="unsafe"):
        install_module._write_atomic_restricted(config_fifo, b"{}\n")
    assert observed_flags[lock.name] & getattr(os, "O_NONBLOCK", 0)
    assert observed_flags[config_fifo.name] & getattr(os, "O_NONBLOCK", 0)
    assert time.monotonic() - started < 1.0


def test_darwin_launch_agent_renders_portable_plist_without_running_launchctl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    user_home = tmp_path / "synthetic-user-home"
    target = user_home / ".garak"
    config = _write_config(tmp_path / "source.json", home=target, bw=fake_bw)
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")

    def unexpected_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise AssertionError(f"launchctl must not run without --apply: {args!r}")

    monkeypatch.setattr(subprocess, "run", unexpected_run)
    monkeypatch.setattr(subprocess, "Popen", unexpected_run)

    rc, out, err = _invoke(
        [
            "install",
            "--config",
            str(config),
            "--home",
            str(target),
            "--launch-agent",
            "--service-label",
            "garak.synthetic",
            "--release-dir",
            str(tmp_path / "main-release"),
            "--python",
            str(tmp_path / "python"),
            "--service-path",
            "/synthetic/bin:/usr/bin:/bin",
        ],
        capsys,
    )

    assert rc == 1, err
    plist_path = user_home / "Library" / "LaunchAgents" / "garak.synthetic.plist"
    assert plist_path.is_file()
    # Check the rendered launch-agent contract directly rather than relying on
    # any checkout-local deployment template.
    import plistlib

    actual = plistlib.loads(plist_path.read_bytes())
    release = tmp_path / "main-release"
    assert actual["Label"] == "garak.synthetic"
    assert actual["ProgramArguments"] == [
        str(tmp_path / "python"),
        str(release / "bin" / "garakd"),
        "--config",
        str(target / "config.json"),
    ]
    assert actual["WorkingDirectory"] == str(release)
    assert actual["RunAtLoad"] is True
    assert actual["KeepAlive"] == {"SuccessfulExit": False}
    assert actual["ThrottleInterval"] == 10
    assert actual["Umask"] == 0o077
    assert actual["EnvironmentVariables"]["PATH"] == "/synthetic/bin:/usr/bin:/bin"
    assert actual["StandardOutPath"] == str(target / "logs" / "stdout.log")
    assert actual["StandardErrorPath"] == str(target / "logs" / "stderr.log")
    launchctl = f"launchctl bootstrap gui/{os.getuid()} {plist_path}"
    assert launchctl in out
    assert "launchctl" not in err


def test_non_darwin_launch_agent_emits_systemd_user_unit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    user_home = tmp_path / "synthetic-user-home"
    target = user_home / ".garak"
    config = _write_config(tmp_path / "source.json", home=target, bw=fake_bw)
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "linux")

    rc, out, err = _invoke(
        ["install", "--config", str(config), "--home", str(target), "--launch-agent"],
        capsys,
    )

    assert rc == 1, err
    unit_path = user_home / ".config" / "systemd" / "user" / "garak.service"
    assert not unit_path.exists()
    unit = out
    assert "[Unit]" in unit
    assert "[Service]" in unit
    assert "ExecStart=" in unit
    assert str(target / "config.json") in unit


def test_darwin_launch_agent_apply_runs_only_the_stubbed_exact_launchctl_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    user_home = tmp_path / "synthetic-user-home"
    target = user_home / ".garak"
    config = _write_config(tmp_path / "source.json", home=target, bw=fake_bw)
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")
    calls: list[tuple[Any, ...]] = []

    def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(tuple(args[0]))
        return subprocess.CompletedProcess(args[0], 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    rc, _out, err = _invoke(
        [
            "install",
            "--config",
            str(config),
            "--home",
            str(target),
            "--launch-agent",
            "--apply",
            "--service-label",
            "garak.synthetic",
        ],
        capsys,
    )

    # Install is complete, but the new profile still needs human vault login.
    assert rc == 1, err
    plist_path = user_home / "Library" / "LaunchAgents" / "garak.synthetic.plist"
    assert calls == [("launchctl", "bootstrap", f"gui/{os.getuid()}", str(plist_path))]


def test_darwin_launch_agent_reapply_accepts_already_loaded_service(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    config, target, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    user_home = tmp_path / "synthetic-user-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")

    def already_loaded(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args[0], 37, stderr=b"service already loaded")

    monkeypatch.setattr(subprocess, "run", already_loaded)
    monkeypatch.setattr("garak.doctor.run_doctor", lambda *args, **kwargs: 0)
    rc, out, err = _invoke(
        [
            "install",
            "--config",
            str(config),
            "--home",
            str(target),
            "--launch-agent",
            "--apply",
            "--service-label",
            "garak.synthetic",
        ],
        capsys,
    )

    assert rc == 0, (out, err)
    assert "launchctl: exit status" not in err


def test_post_write_launchctl_failure_returns_one_and_keeps_install(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    config, target, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    user_home = tmp_path / "synthetic-user-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")

    def failed_launchctl(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args[0], 9, stderr=b"fixed launch failure")

    monkeypatch.setattr(subprocess, "run", failed_launchctl)
    rc, _out, err = _invoke(
        [
            "install",
            "--config",
            str(config),
            "--home",
            str(target),
            "--launch-agent",
            "--apply",
            "--service-label",
            "garak.synthetic",
        ],
        capsys,
    )

    assert rc == 1
    assert "launchctl: exit status 1" in err
    assert (target / "config.json").is_file()



def test_doctor_healthy_locked_profile_exits_zero_with_stable_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, home, profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    first_rc, first_out, first_err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    second_rc, second_out, second_err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert first_rc == second_rc == 0, (first_err, second_err)
    assert _doctor_json(first_out) == _doctor_json(second_out)
    report = _doctor_json(first_out)
    rows = _check_rows(report)
    assert rows["config"]["status"] == "ok"
    assert rows["vault_profile"]["status"] == "ok"
    assert "authenticated and locked" in rows["vault_profile"]["detail"]
    assert home.is_dir() and profile.is_dir()


def test_doctor_accepts_a_private_daemon_published_listener_snapshot(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    snapshot = home / "run" / "listeners.json"
    snapshot.write_text(
        json.dumps(
            {
                "listeners": [{"host": "127.0.0.1", "port": 18110}],
                "pid": os.getpid(),
                "running": True,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _chmod(snapshot, 0o600)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 0, err
    assert _check_rows(_doctor_json(out))["listeners"]["status"] == "ok"


def test_doctor_fifo_config_fails_as_json_without_opening_or_reading_fifo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    fifo = tmp_path / "config.pipe"
    os.mkfifo(fifo, 0o600)
    home = tmp_path / "doctor-home"
    started = time.monotonic()

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(fifo), "--json"], capsys
    )

    # Explicit non-regular config paths now use the shared configuration-error contract.
    assert rc == 2
    assert out == ""
    assert err.splitlines() == [
        "garak: config error: configuration: unsafe_file",
        "hint: Check the configuration and try again.",
    ]
    assert time.monotonic() - started < 1.0


def test_doctor_invalid_home_still_returns_machine_readable_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    invalid_home = tmp_path / "home-file"
    invalid_home.write_text("not a directory\n", encoding="utf-8")
    _chmod(invalid_home, 0o600)

    rc, out, err = _invoke(
        ["doctor", "--home", str(invalid_home), "--json"], capsys
    )

    assert rc == 1
    report = _doctor_json(out)
    rows = _check_rows(report)
    assert rows["home"]["status"] == "fail"
    _assert_path_redacted_from_check_details(report, invalid_home)


def test_doctor_status_uses_disposable_profile_and_preserves_existing_profile_tree(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, home, profile, bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    mutation_marker = tmp_path / "mutate-profile"
    mutation_marker.write_bytes(b"")
    _chmod(mutation_marker, 0o600)
    profile_before = _tree_snapshot(profile)
    home_before = _tree_snapshot(home)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 0, err
    assert _check_rows(_doctor_json(out))["vault_profile"]["status"] == "ok"
    assert _tree_snapshot(profile) == profile_before
    assert _tree_snapshot(home) == home_before
    assert not list((home / "run").glob(".doctor-bw-*"))
    calls = bw_log.read_text(encoding="utf-8")
    assert "args=status --nointeraction" in calls
    assert str(profile) not in calls


def _write_status_only_bw(root: Path) -> tuple[Path, Path]:
    """Return a fake ``bw`` that reports a small status for any profile.

    The shared fake echoes the whole profile file as its status output. The
    real ``bw status`` prints a few hundred bytes however large the vault is,
    so it is the right stand-in for a large-profile test.
    """
    script = root / "fake-bw-status"
    log = root / "bw-status-calls.jsonl"
    script.write_text(
        r"""#!/bin/sh
set -eu
profile=${BITWARDENCLI_APPDATA_DIR:?missing profile}
printf 'profile=%s args=%s bytes=%s\n' "$profile" "$*" "$(wc -c < "$profile/data.json" | tr -d ' ')" >> "__LOG__"
printf '{"status":"locked","serverUrl":"https://127.0.0.1:18223","userEmail":"fixture@example.invalid"}\n'
""".replace(
            "__LOG__", os.fspath(log)
        ),
        encoding="utf-8",
    )
    _chmod(script, 0o700)
    return script, log


def _large_profile_bytes(item_count: int) -> bytes:
    """Build a profile shaped like a real one: one encrypted item per entry."""
    items = {
        f"{index:08d}-0000-4000-8000-00000000000{index % 10}": {
            "id": f"{index:08d}-0000-4000-8000-00000000000{index % 10}",
            "organizationId": None,
            "folderId": None,
            "type": 1,
            "name": "2." + "A" * 180,
            "notes": None,
            "login": {
                "username": "2." + "B" * 120,
                "password": "***" + "C" * 200,
                "totp": None,
            },
            "fields": [
                {"name": "2." + "D" * 80, "value": "2." + "E" * 120, "type": 0}
            ],
            "favorite": False,
            "reprompt": 0,
            "revisionDate": "2026-01-01T00:00:00.000Z",
        }
        for index in range(item_count)
    }
    profile = {
        "__proto__": {},
        "global_account_accounts": {},
        "authenticatedAccounts": {},
        "user_user-acct-ciphers_ciphers": items,
        "user_user-acct_profile": {
            "userId": "user",
            "email": "fixture@example.invalid",
        },
    }
    return (json.dumps(profile, indent=2) + "\n").encode("utf-8")


def test_doctor_rejects_an_oversized_profile_without_running_bw(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    # The real ceiling is 64 MiB (_MAX_PROFILE_BYTES). Lower it here so the
    # refusal path runs without writing that much to a temporary disk.
    monkeypatch.setattr(doctor_module, "_MAX_PROFILE_BYTES", 4096)
    config, home, profile, bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    profile_path = profile / "data.json"
    profile_path.write_bytes(b"{" + (b"x" * 4096) + b"}")
    _chmod(profile_path, 0o600)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 1, err
    row = _check_rows(_doctor_json(out))["vault_profile"]
    assert row["status"] == "fail"
    assert "exceeds the read limit" in row["detail"]
    assert not bw_log.exists()
    assert not list((home / "run").glob(".doctor-bw-*"))


def test_doctor_accepts_a_vault_profile_larger_than_one_mebibyte(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    # A Bitwarden profile holds the whole encrypted vault, about 1.4 KB per
    # item. The 1 MiB ceiling shipped through 1.1.3 failed doctor for every
    # installation past roughly 750 items.
    status_bw, bw_log = _write_status_only_bw(tmp_path)
    _shared_config, home, profile, _shared_log = _prepare_doctor_fixture(
        tmp_path, status="locked"
    )
    profile_bytes = _large_profile_bytes(2000)
    assert len(profile_bytes) > 1024 * 1024
    profile_path = profile / "data.json"
    profile_path.write_bytes(profile_bytes)
    _chmod(profile_path, 0o600)
    config = _write_config(
        tmp_path / "config.json",
        home=home,
        bw=status_bw,
        master_file=tmp_path / "master.txt",
        extra={"vault_ca_cert": None},
    )

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 0, err
    row = _check_rows(_doctor_json(out))["vault_profile"]
    assert row["status"] == "ok"
    assert "authenticated and locked" in row["detail"]
    calls = bw_log.read_text(encoding="utf-8")
    staged = re.search(
        r"^profile=(\S+) args=status --nointeraction bytes=(\d+)$", calls, re.M
    )
    assert staged is not None, calls
    # bw saw a complete copy under the private run directory, never the profile.
    assert int(staged.group(2)) == len(profile_bytes)
    assert Path(staged.group(1)).parent == home / "run"
    assert str(profile) not in calls
    assert profile_path.read_bytes() == profile_bytes
    assert not list((home / "run").glob(".doctor-bw-*"))


def test_doctor_rejects_oversized_bw_status_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    large_marker = tmp_path / "fake-bw-large"
    large_marker.write_bytes(b"")
    _chmod(large_marker, 0o600)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 1, err
    row = _check_rows(_doctor_json(out))["vault_profile"]
    assert row["status"] == "fail"
    assert row["detail"] == "Bitwarden status output exceeds the read limit"


@pytest.mark.parametrize(
    "fixture_kind",
    ["bad_mode", "missing_config", "logged_out"],
)
def test_doctor_named_failures_exit_one_without_echoing_private_values(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fixture_kind: str,
):
    secret = "doctor-secret-child-output-fixture"
    if fixture_kind == "bad_mode":
        config, _home, _profile, _log = _prepare_doctor_fixture(
            tmp_path, status="locked", extra={"master_source": "invalid-mode"}
        )
        argv = ["doctor", "--home", str(_home), "--config", str(config), "--json"]
    elif fixture_kind == "logged_out":
        config, _home, profile, _log = _prepare_doctor_fixture(
            tmp_path, status="unauthenticated"
        )
        argv = ["doctor", "--home", str(_home), "--config", str(config), "--json"]
    else:
        config = tmp_path / "missing-config.json"
        argv = ["doctor", "--home", str(tmp_path / "missing-home"), "--config", str(config), "--json"]
        profile = None

    rc, out, err = _invoke(argv, capsys)
    # Corrected expectation: ConfigError is now a direct-runner usage failure.
    if fixture_kind == "bad_mode":
        assert rc == 2
        assert out == ""
        assert err.splitlines() == [
            "garak: config error: master_source: unsupported_value",
            "hint: Check the configuration and try again.",
        ]
        return
    # An explicitly requested missing config is a usage/configuration error.
    if fixture_kind == "missing_config":
        assert rc == 2
        assert out == ""
        assert err.splitlines() == [
            "garak: config error: configuration: not_found",
            "hint: Check the configuration and try again.",
        ]
        return
    assert rc == 1
    report = _doctor_json(out)
    rows = _check_rows(report)
    assert any(row.get("status") == "fail" for row in rows.values())
    _assert_path_redacted_from_check_details(report, config)
    combined = out + err
    assert secret not in combined
    if fixture_kind == "logged_out":
        assert "unauthenticated" in rows["vault_profile"]["detail"]
        assert profile is not None


def test_doctor_warns_for_optional_helper_but_returns_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, _home, _profile, _log = _prepare_doctor_fixture(
        tmp_path,
        status="locked",
        mode="file",
        # Missing optional paths must be warnings, not a failed local check.
        extra={
            "keychain_helper": str(tmp_path / "missing-helper"),
        },
    )

    rc, out, err = _invoke(
        ["doctor", "--home", str(_home), "--config", str(config), "--json"], capsys
    )

    assert rc == 0, err
    rows = _check_rows(_doctor_json(out))
    statuses = {row["name"]: row["status"] for row in rows.values()}
    assert "warn" in statuses.values()
    assert statuses["helper"] == "warn"
    assert all(status in {"ok", "warn"} for status in statuses.values())


def test_fresh_doctor_reports_login_needed_without_initializing_bw_profile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, _home, profile, _bw_log = _prepare_doctor_fixture(tmp_path, status=None)
    before = _tree_snapshot(profile)

    rc, out, err = _invoke(
        ["doctor", "--home", str(_home), "--config", str(config), "--json"], capsys
    )

    assert rc == 1, err
    rows = _check_rows(_doctor_json(out))
    assert "uninitialized" in rows["vault_profile"]["detail"]
    assert _tree_snapshot(profile) == before == {}
    assert not list(profile.parent.glob("fake-bw-calls.jsonl"))


def test_doctor_sanitizes_secret_from_bw_child_errors_and_makes_no_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    config, home, _profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    error_marker = tmp_path / "fake-bw-error"
    error_marker.write_bytes(b"")
    _chmod(error_marker, 0o600)
    before = _tree_snapshot(home)
    monkeypatch.setenv("FAKE_BW_MODE", "error")

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 1
    assert "child-secret-fixture-should-not-escape" not in out + err
    assert _tree_snapshot(home) == before


def test_install_rejects_a_symlinked_source_ancestor_before_planning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    real_parent = tmp_path / "source-real"
    real_parent.mkdir()
    config = _write_config(real_parent / "source.json", home=tmp_path / "unused", bw=fake_bw)
    linked_parent = tmp_path / "source-linked"
    linked_parent.symlink_to(real_parent, target_is_directory=True)
    linked_config = linked_parent / "source.json"
    target = tmp_path / "install-home"

    rc, out, err = _invoke(
        ["install", "--config", str(linked_config), "--home", str(target), "--dry-run"],
        capsys,
    )

    assert rc == 2
    assert out == ""
    assert "invalid install configuration" in err
    assert not target.exists()


def test_install_rejects_parent_components_before_lexical_symlink_normalization(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    real_parent = tmp_path / "source-real"
    real_parent.mkdir()
    _write_config(real_parent / "source.json", home=tmp_path / "unused", bw=fake_bw)
    linked_parent = tmp_path / "source-linked"
    linked_parent.symlink_to(real_parent, target_is_directory=True)
    spelled_path = linked_parent / ".." / "source.json"
    _write_config(tmp_path / "source.json", home=tmp_path / "unused", bw=fake_bw)

    rc, out, err = _invoke(
        ["install", "--config", str(spelled_path), "--home", str(tmp_path / "home"), "--dry-run"],
        capsys,
    )

    assert rc == 2
    assert out == ""
    assert "invalid install configuration" in err


def test_install_rechecks_source_ancestor_between_plan_and_apply(tmp_path: Path):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    source_parent = tmp_path / "source"
    source_parent.mkdir()
    config = _write_config(source_parent / "source.json", home=tmp_path / "unused", bw=fake_bw)
    target = tmp_path / "install-home"
    plan = install_module.build_install_plan(config, home=target)

    moved = tmp_path / "source-real"
    source_parent.rename(moved)
    source_parent.symlink_to(moved, target_is_directory=True)

    with pytest.raises(install_module.InstallError):
        install_module.apply_install_plan(plan)
    assert not target.exists()


def test_install_rechecks_destination_ancestor_between_plan_and_apply(tmp_path: Path):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    config = _write_config(tmp_path / "source.json", home=tmp_path / "unused", bw=fake_bw)
    destination_parent = tmp_path / "destination"
    destination_parent.mkdir()
    target = destination_parent / "install-home"
    plan = install_module.build_install_plan(config, home=target)

    moved = tmp_path / "destination-real"
    destination_parent.rename(moved)
    destination_parent.symlink_to(moved, target_is_directory=True)

    with pytest.raises(install_module.InstallError):
        install_module.apply_install_plan(plan)
    assert not (moved / "install-home").exists()


def test_install_launchagent_rechecks_launchagents_ancestor_between_plan_and_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    user_home = tmp_path / "synthetic-user-home"
    launch_agents = user_home / "Library" / "LaunchAgents"
    launch_agents.mkdir(mode=0o755, parents=True)
    config = _write_config(tmp_path / "source.json", home=tmp_path / "unused", bw=fake_bw)
    target = tmp_path / "install-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")
    plan = install_module.build_install_plan(
        config, home=target, launch_agent=True, service_label="garak.synthetic"
    )

    moved = user_home / "Library" / "LaunchAgents-real"
    launch_agents.rename(moved)
    launch_agents.symlink_to(moved, target_is_directory=True)

    with pytest.raises(install_module.InstallError):
        install_module.apply_install_plan(plan)
    assert not target.exists()


def test_install_preserves_non_sensitive_parent_mode(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    fake_bw, _bw_log = _write_fake_bw(tmp_path)
    parent = tmp_path / "public-parent"
    parent.mkdir(mode=0o755)
    _chmod(parent, 0o755)
    target = parent / "install-home"
    config = _write_config(tmp_path / "source.json", home=tmp_path / "unused", bw=fake_bw)

    rc, _out, err = _invoke(
        ["install", "--config", str(config), "--home", str(target)], capsys
    )

    assert rc == 1, err
    assert stat.S_IMODE(parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(target.stat().st_mode) == 0o700


@pytest.mark.parametrize("dry_run", [False, True])
def test_install_direct_config_error_has_exactly_two_stderr_lines(
    tmp_path: Path, dry_run: bool
):
    from io import StringIO

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{not-json}\n", encoding="utf-8")
    _chmod(invalid, 0o600)
    out = StringIO()
    err = StringIO()

    rc = install_module.run_install(
        invalid, dry_run=dry_run, stdout=out, stderr=err
    )

    assert rc == 2
    assert out.getvalue() == ""
    assert err.getvalue().splitlines() == [
        "garak: config error: configuration: invalid_json",
        "hint: Check the configuration and try again.",
    ]


def test_doctor_json_config_error_has_exactly_two_stderr_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{not-json}\n", encoding="utf-8")
    _chmod(invalid, 0o600)

    rc, out, err = _invoke(
        ["doctor", "--home", str(tmp_path / "home"), "--config", str(invalid), "--json"],
        capsys,
    )

    assert rc == 2
    assert out == ""
    assert err.splitlines() == [
        "garak: config error: configuration: invalid_json",
        "hint: Check the configuration and try again.",
    ]


def test_doctor_caps_config_ca_and_pending_reads_before_processing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    oversized_config = tmp_path / "oversized-config.json"
    oversized_config.write_text(json.dumps({"padding": "x" * (1024 * 1024 + 1)}), encoding="utf-8")
    _chmod(oversized_config, 0o600)
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(oversized_config), "--json"],
        capsys,
    )
    # The shared parser reports the source-size limit before capability checks.
    assert rc == 2
    assert out == ""
    assert err.splitlines() == [
        "garak: config error: configuration: too_large",
        "hint: Check the configuration and try again.",
    ]

    ca = tmp_path / "oversized-ca.pem"
    ca.write_bytes(b"x" * (1024 * 1024 + 1))
    _chmod(ca, 0o600)
    ca_config = json.loads(config.read_text(encoding="utf-8"))
    ca_config["vault_ca_cert"] = str(ca)
    config.write_text(json.dumps(ca_config) + "\n", encoding="utf-8")
    _chmod(config, 0o600)
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 1, err
    assert _check_rows(_doctor_json(out))["tls_certificate"]["detail"] == (
        "configured vault CA/certificate exceeds the read limit"
    )

    pending = home / "alerts" / "state.json"
    pending.write_bytes(b"{" + (b"x" * (1024 * 1024 + 1)) + b"}")
    _chmod(pending, 0o600)
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 1, err
    assert _check_rows(_doctor_json(out))["pending_alerts"]["detail"] == (
        "alert state file exceeds the read limit"
    )


def test_doctor_requires_a_valid_account_for_locked_profile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, home, profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    profile_data = json.loads((profile / "data.json").read_text(encoding="utf-8"))
    profile_data.pop("userEmail")
    (profile / "data.json").write_text(json.dumps(profile_data) + "\n", encoding="utf-8")
    _chmod(profile / "data.json", 0o600)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 1, err
    row = _check_rows(_doctor_json(out))["vault_profile"]
    assert row["status"] == "fail"
    assert row["detail"] == "Bitwarden profile account is missing"


def test_doctor_compares_actual_generated_launchagent_definition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    user_home = tmp_path / "synthetic-user-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")
    plan = install_module.build_install_plan(config, home=home, launch_agent=True)
    install_module.apply_install_plan(plan)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(home / "config.json"), "--json"],
        capsys,
    )

    assert rc == 0, err
    assert _check_rows(_doctor_json(out))["deploy_plist"]["status"] == "ok"


def test_doctor_cli_uses_selected_supervisor_label_and_rejects_full_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    user_home = tmp_path / "synthetic-user-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")
    label = "garak.synthetic"
    plan = install_module.build_install_plan(
        config, home=home, launch_agent=True, service_label=label
    )
    install_module.apply_install_plan(plan)

    rc, out, err = _invoke(
        [
            "doctor",
            "--home",
            str(home),
            "--config",
            str(home / "config.json"),
            "--service-label",
            label,
            "--json",
        ],
        capsys,
    )
    assert rc == 0, err
    assert _check_rows(_doctor_json(out))["deploy_plist"]["status"] == "ok"

    plist_path = user_home / "Library" / "LaunchAgents" / f"{label}.plist"
    definition = plistlib.loads(plist_path.read_bytes())
    assert isinstance(definition, dict)
    definition["KeepAlive"] = False
    plist_path.write_bytes(plistlib.dumps(definition, fmt=plistlib.FMT_XML, sort_keys=False))
    _chmod(plist_path, 0o600)
    rc, out, err = _invoke(
        [
            "doctor",
            "--home",
            str(home),
            "--config",
            str(home / "config.json"),
            "--service-label",
            label,
            "--json",
        ],
        capsys,
    )
    assert rc == 1, err
    assert _check_rows(_doctor_json(out))["deploy_plist"]["detail"] == (
        "platform supervisor definition differs from the install plan (KeepAlive); "
        "regenerate it with: garak install --config <home>/config.json "
        "--home <home> --launch-agent"
    )


def _install_launch_agent_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, label: str = "garak"
) -> tuple[Path, Path, Path]:
    """Install the synthetic fixture with a LaunchAgent; return config, home, plist path."""
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    user_home = tmp_path / "synthetic-user-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "darwin")
    plan = install_module.build_install_plan(
        config, home=home, launch_agent=True, service_label=label
    )
    install_module.apply_install_plan(plan)
    return config, home, user_home / "Library" / "LaunchAgents" / f"{label}.plist"


def _rewrite_plist(plist_path: Path, mutate: Any) -> None:
    definition = plistlib.loads(plist_path.read_bytes())
    assert isinstance(definition, dict)
    mutate(definition)
    plist_path.write_bytes(plistlib.dumps(definition, fmt=plistlib.FMT_XML, sort_keys=False))
    _chmod(plist_path, 0o600)


def _run_plist_doctor(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[int, Any, str]:
    """Run the doctor through the CLI; return its exit status, the supervisor row and stdout."""
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(home / "config.json"), "--json"],
        capsys,
    )
    return rc, _check_rows(_doctor_json(out))["deploy_plist"], out


@pytest.mark.parametrize(
    ("mode", "expected_status"),
    [
        (0o400, "ok"),
        (0o700, "ok"),
        (0o640, "fail"),
        (0o604, "fail"),
        (0o644, "fail"),
        (0o200, "fail"),
    ],
)
def test_doctor_holds_a_supervisor_definition_to_owner_only_access(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mode: int,
    expected_status: str,
):
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    _chmod(plist_path, mode)

    rc, row, out = _run_plist_doctor(home, capsys)

    assert row["status"] == expected_status, out
    assert (rc == 0) == (expected_status == "ok")
    # The fix names the file the way an operator types it, never a real path.
    assert str(tmp_path) not in out
    assert str(Path.home()) not in out


@pytest.mark.parametrize(
    ("mode", "expected_detail"),
    [
        (
            0o644,
            "platform supervisor definition is unsafe (mode 0644; expected 0600, owner-only); "
            "fix with: chmod 600 ~/Library/LaunchAgents/garak.plist",
        ),
        (
            0o200,
            "platform supervisor definition is unsafe (mode 0200; the owner cannot read it); "
            "fix with: chmod 600 ~/Library/LaunchAgents/garak.plist",
        ),
    ],
)
def test_doctor_names_the_mode_and_fix_for_an_unsafe_supervisor_definition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mode: int,
    expected_detail: str,
):
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    _chmod(plist_path, mode)

    rc, row, out = _run_plist_doctor(home, capsys)

    assert rc == 1
    assert row["status"] == "fail"
    assert row["detail"] == expected_detail
    assert str(tmp_path) not in out


def _interpreter_alias(tmp_path: Path) -> Path:
    """A second spelling of the interpreter running the tests."""
    alias = tmp_path / "python-alias"
    os.symlink(sys.executable, alias)
    return alias


def test_doctor_treats_an_interpreter_symlink_alias_as_the_install_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    alias = _interpreter_alias(tmp_path)
    _rewrite_plist(plist_path, lambda definition: definition["ProgramArguments"].__setitem__(0, str(alias)))

    rc, row, out = _run_plist_doctor(home, capsys)

    assert rc == 0, out
    assert row["status"] == "ok"


def test_doctor_still_rejects_a_different_interpreter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    _rewrite_plist(
        plist_path,
        lambda definition: definition["ProgramArguments"].__setitem__(0, "/synthetic/other/python3"),
    )

    rc, row, out = _run_plist_doctor(home, capsys)

    assert rc == 1
    assert row["status"] == "fail"
    assert row["detail"] == (
        "platform supervisor definition differs from the install plan (ProgramArguments); "
        "regenerate it with: garak install --config <home>/config.json "
        "--home <home> --launch-agent"
    )
    assert str(tmp_path) not in out


def test_doctor_names_a_missing_supervisor_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    _rewrite_plist(plist_path, lambda definition: definition.pop("KeepAlive"))

    rc, row, _out = _run_plist_doctor(home, capsys)

    assert rc == 1
    assert row["detail"] == (
        "platform supervisor definition differs from the install plan (KeepAlive missing); "
        "regenerate it with: garak install --config <home>/config.json "
        "--home <home> --launch-agent"
    )


def test_doctor_rejects_a_relative_interpreter_token_even_when_the_doctor_could_resolve_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    """launchd and systemd do not resolve a relative interpreter through the doctor's directory."""
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    (tmp_path / "python3").symlink_to(sys.executable)
    monkeypatch.chdir(tmp_path)
    _rewrite_plist(
        plist_path, lambda definition: definition["ProgramArguments"].__setitem__(0, "python3")
    )

    rc, row, _out = _run_plist_doctor(home, capsys)

    assert rc == 1
    assert row["detail"] == (
        "platform supervisor definition differs from the install plan (ProgramArguments); "
        "regenerate it with: garak install --config <home>/config.json "
        "--home <home> --launch-agent"
    )


@pytest.mark.parametrize("extra_count", [1, 2])
def test_doctor_does_not_echo_keys_the_installer_does_not_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra_count: int,
):
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    private_marker = str(tmp_path / "private-marker")

    def add_keys(definition: dict[str, Any]) -> None:
        for index in range(extra_count):
            definition[f"{private_marker}/{index}"] = "x"

    _rewrite_plist(plist_path, add_keys)

    rc, row, out = _run_plist_doctor(home, capsys)

    assert rc == 1
    listed = "1 unexpected key" if extra_count == 1 else "2 unexpected keys"
    assert row["detail"] == (
        "platform supervisor definition differs from the install plan "
        f"({listed}); regenerate it with: garak install --config <home>/config.json "
        "--home <home> --launch-agent"
    )
    assert "private-marker" not in out


@pytest.mark.parametrize("suffix", ["/", "/."])
def test_doctor_rejects_an_interpreter_token_that_resolves_to_the_file_but_cannot_be_executed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    suffix: str,
):
    """A trailing slash or dot still resolves to the file; exec fails on it."""
    _config, home, plist_path = _install_launch_agent_fixture(tmp_path, monkeypatch)
    _rewrite_plist(
        plist_path,
        lambda definition: definition["ProgramArguments"].__setitem__(0, sys.executable + suffix),
    )

    rc, row, _out = _run_plist_doctor(home, capsys)

    assert rc == 1
    assert row["detail"] == (
        "platform supervisor definition differs from the install plan (ProgramArguments); "
        "regenerate it with: garak install --config <home>/config.json "
        "--home <home> --launch-agent"
    )


def _install_systemd_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path, Path]:
    """Write the installer's systemd user unit for the synthetic fixture; return config, home, unit."""
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    user_home = tmp_path / "synthetic-user-home"
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setattr(sys, "platform", "linux")
    plan = install_module.build_install_plan(config, home=home, launch_agent=True)
    assert plan.systemd_unit is not None
    user_home.mkdir(mode=0o700)
    for directory in (
        user_home / ".config",
        user_home / ".config" / "systemd",
        user_home / ".config" / "systemd" / "user",
    ):
        directory.mkdir(mode=0o700)
        _chmod(directory, 0o700)
    unit_path = user_home / ".config" / "systemd" / "user" / "garak.service"
    unit_path.write_text(plan.systemd_unit, encoding="utf-8")
    _chmod(unit_path, 0o600)
    return config, home, unit_path


def _unit_interpreter(unit: str) -> str:
    match = re.search(r'^ExecStart="((?:[^"\\]|\\.)*)"', unit, flags=re.MULTILINE)
    assert match is not None, unit
    return match.group(1)


def _unit_doctor(config: Path, home: Path) -> Any:
    return doctor_module._plist_check(config, home, service_label="garak")


def test_doctor_systemd_unit_names_the_mode_and_fix_for_a_readable_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    config, home, unit_path = _install_systemd_fixture(tmp_path, monkeypatch)
    assert _unit_doctor(config, home).status == "ok"
    _chmod(unit_path, 0o644)

    row = _unit_doctor(config, home)

    assert row.status == "fail"
    assert row.detail == (
        "platform supervisor definition is unsafe (mode 0644; expected 0600, owner-only); "
        "fix with: chmod 600 ~/.config/systemd/user/garak.service"
    )


def test_doctor_systemd_unit_accepts_an_interpreter_symlink_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    config, home, unit_path = _install_systemd_fixture(tmp_path, monkeypatch)
    alias = _interpreter_alias(tmp_path)
    unit = unit_path.read_text(encoding="utf-8")
    interpreter = _unit_interpreter(unit)
    assert f'ExecStart="{interpreter}"' in unit
    unit_path.write_text(unit.replace(f'ExecStart="{interpreter}"', f'ExecStart="{alias}"', 1), encoding="utf-8")
    _chmod(unit_path, 0o600)

    row = _unit_doctor(config, home)

    assert row.status == "ok", row
    assert row.detail == "platform supervisor definition is valid"


def test_doctor_systemd_unit_names_the_key_that_differs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    config, home, unit_path = _install_systemd_fixture(tmp_path, monkeypatch)
    unit = unit_path.read_text(encoding="utf-8")
    assert "Restart=on-failure\n" in unit
    unit_path.write_text(unit.replace("Restart=on-failure\n", "Restart=no\n", 1), encoding="utf-8")
    _chmod(unit_path, 0o600)

    row = _unit_doctor(config, home)

    assert row.status == "fail"
    assert row.detail == (
        "platform supervisor definition differs from the install plan (Restart); "
        "regenerate it with: garak install --config <path> --home <home> --launch-agent"
    )


def test_doctor_systemd_unit_does_not_echo_keys_the_installer_does_not_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    config, home, unit_path = _install_systemd_fixture(tmp_path, monkeypatch)
    unit_path.write_text(unit_path.read_text(encoding="utf-8") + f"{tmp_path}/private-marker=1\n", encoding="utf-8")
    _chmod(unit_path, 0o600)

    row = _unit_doctor(config, home)

    assert row.status == "fail"
    assert row.detail == (
        "platform supervisor definition differs from the install plan (1 unexpected key); "
        "regenerate it with: garak install --config <path> --home <home> --launch-agent"
    )


def test_doctor_systemd_unit_names_a_duplicated_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    config, home, unit_path = _install_systemd_fixture(tmp_path, monkeypatch)
    unit_path.write_text(unit_path.read_text(encoding="utf-8") + "Restart=no\n", encoding="utf-8")
    _chmod(unit_path, 0o600)

    row = _unit_doctor(config, home)

    assert row.status == "fail"
    assert row.detail == (
        "platform supervisor definition differs from the install plan (Restart); "
        "regenerate it with: garak install --config <path> --home <home> --launch-agent"
    )


def test_doctor_systemd_unit_rejects_a_relative_interpreter_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    config, home, unit_path = _install_systemd_fixture(tmp_path, monkeypatch)
    (tmp_path / "python3").symlink_to(sys.executable)
    monkeypatch.chdir(tmp_path)
    unit = unit_path.read_text(encoding="utf-8")
    interpreter = _unit_interpreter(unit)
    unit_path.write_text(unit.replace(f'ExecStart="{interpreter}"', 'ExecStart="python3"', 1), encoding="utf-8")
    _chmod(unit_path, 0o600)

    row = _unit_doctor(config, home)

    assert row.status == "fail"
    assert row.detail == (
        "platform supervisor definition differs from the install plan (ExecStart); "
        "regenerate it with: garak install --config <path> --home <home> --launch-agent"
    )


def test_doctor_systemd_unit_rejects_an_interpreter_token_that_cannot_be_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    config, home, unit_path = _install_systemd_fixture(tmp_path, monkeypatch)
    unit = unit_path.read_text(encoding="utf-8")
    interpreter = _unit_interpreter(unit)
    unit_path.write_text(unit.replace(f'ExecStart="{interpreter}"', f'ExecStart="{interpreter}/"', 1), encoding="utf-8")
    _chmod(unit_path, 0o600)

    row = _unit_doctor(config, home)

    assert row.status == "fail"
    assert row.detail == (
        "platform supervisor definition differs from the install plan (ExecStart); "
        "regenerate it with: garak install --config <path> --home <home> --launch-agent"
    )


@pytest.mark.parametrize(
    "status_payload, expected_detail",
    [
        (
            b'{"status":["locked"],"serverUrl":"https://127.0.0.1:18223",'
            b'"userEmail":"fixture@example.invalid"}\n',
            "Bitwarden status returned an invalid status",
        ),
        (
            b'{"status":"locked","serverUrl":"https://127.0.0.1:18223",'
            b'"userEmail":"fixture@example.invalid"}\xff\n',
            "Bitwarden status returned invalid JSON",
        ),
    ],
)
def test_doctor_reports_malformed_or_non_utf8_child_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    status_payload: bytes,
    expected_detail: str,
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")

    def fake_status(*_args: Any, **_kwargs: Any) -> tuple[subprocess.CompletedProcess[bytes], str]:
        return subprocess.CompletedProcess(["bw", "status"], 0, stdout=status_payload), "ok"

    monkeypatch.setattr(doctor_module, "_run_bounded_status", fake_status)
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 1, err
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == expected_detail


def test_doctor_reports_malformed_pending_event(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    pending = home / "alerts" / "state.json"
    pending.write_text(json.dumps({"events": ["not-an-event"]}) + "\n", encoding="utf-8")
    _chmod(pending, 0o600)
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 1, err
    assert _check_rows(_doctor_json(out))["pending_alerts"]["detail"] == (
        "alert state contains a malformed event"
    )


def test_doctor_drains_child_status_bytes_after_exit(tmp_path: Path):
    read_fd, write_fd = os.pipe()
    payload = b'{"status":"locked"}\n'
    os.write(write_fd, payload)
    os.close(write_fd)
    stdout = os.fdopen(read_fd, "rb", closefd=True)

    class ExitedChild:
        def __init__(self) -> None:
            self.stdout = stdout

        def poll(self) -> int:
            return 0

        def wait(self, *, timeout: float) -> int:
            return 0

        def kill(self) -> None:
            return None

    class EmptySelector:
        def register(self, *_args: Any, **_kwargs: Any) -> None:
            return None

        def select(self, _timeout: float) -> list[Any]:
            # Force the exit-observed branch before any readability event.
            return []

        def close(self) -> None:
            return None

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(doctor_module.subprocess, "Popen", lambda *args, **kwargs: ExitedChild())
    monkeypatch.setattr(doctor_module.selectors, "DefaultSelector", EmptySelector)
    try:
        process, result = doctor_module._run_bounded_status(
            tmp_path / "status-child", os.environ.copy()
        )
    finally:
        monkeypatch.undo()
    assert result == "ok"
    assert process is not None
    assert process.returncode == 0
    assert process.stdout == payload


def test_doctor_uses_leaf_only_home_paths_and_fixed_supervisor_hint(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
):
    config, home, _profile, _bw_log = _prepare_doctor_fixture(tmp_path, status="locked")
    nested_config = home / "nested" / "marker.json"
    nested_config.parent.mkdir(mode=0o700)
    _chmod(nested_config.parent, 0o700)
    nested_config.write_bytes(config.read_bytes())
    _chmod(nested_config, 0o600)

    rc, human, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(nested_config)], capsys
    )
    assert rc == 0, err
    assert "--config <home>/marker.json --home <home> --launch-agent" in human
    assert str(nested_config) not in human
    assert "<home>/nested/marker.json" not in human

    rc, machine, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(nested_config), "--json"], capsys
    )
    assert rc == 0, err
    assert "<home>/marker.json" in machine
    assert str(nested_config) not in machine


def test_doctor_names_logged_out_profile_for_the_real_cli_shape(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """A logged-out CLI profile has a null serverUrl and no account (captured 2026-12-05).

    Doctor used to check the server URL first and reported this state as a wrong server, which sends the operator
    to reconfigure the URL instead of logging the profile in.
    """
    config, home, profile, _log = _prepare_doctor_fixture(
        tmp_path, status="unauthenticated"
    )
    (profile / "data.json").write_text(
        json.dumps({"serverUrl": None, "lastSync": None, "status": "unauthenticated"})
        + "\n",
        encoding="utf-8",
    )
    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 1
    rows = _check_rows(_doctor_json(out))
    assert rows["vault_profile"]["status"] == "fail"
    assert "unauthenticated" in rows["vault_profile"]["detail"]
    assert "wrong server" not in rows["vault_profile"]["detail"]


def test_doctor_still_reports_a_logged_in_profile_on_the_wrong_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """The logged-out shortcut must not relabel a logged-in profile that points at another server."""
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    (profile / "data.json").write_text(
        json.dumps(
            {
                "serverUrl": "https://127.0.0.1:19999",
                "status": "locked",
                "userEmail": "fixture@example.invalid",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    rc, out, _err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )
    assert rc == 1
    rows = _check_rows(_doctor_json(out))
    assert rows["vault_profile"]["status"] == "fail"
    assert "wrong server" in rows["vault_profile"]["detail"]


_NO_ALERT_ROUTE = (
    "no alert route is configured, so alerts are recorded and stay pending; "
    "set alerts.delivery to command or webhook, then run garak alert retry"
)
_ROUTE_OK = "alert delivery configuration is valid; no delivery attempted"


def _rewrite_alerts(config: Path, alerts: Any) -> None:
    """Replace the configuration's alerts document and keep it owner-only."""
    data = json.loads(config.read_text(encoding="utf-8"))
    data["alerts"] = alerts
    config.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    _chmod(config, 0o600)


@pytest.mark.parametrize(
    "alerts",
    [
        pytest.param({"health_not_ready_seconds": 300}, id="delivery-absent"),
        pytest.param(
            {"health_not_ready_seconds": 300, "delivery": None}, id="delivery-null"
        ),
        pytest.param(
            {"health_not_ready_seconds": 300, "delivery": {"type": "none"}},
            id="delivery-none",
        ),
    ],
)
def test_doctor_warns_that_no_alert_route_is_configured(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], alerts: dict[str, Any]
):
    """Without an alert route, recorded alerts never leave the install.

    1.1.2 answered `alert_delivery: ok` for this configuration, so the doctor
    called valid an install that can never send an alert: the daemon records
    alerts and they stay pending. A disabled route is a legitimate choice, so
    this is a warning and the exit status stays 0.
    """
    config, home, _profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    _rewrite_alerts(config, alerts)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 0, err
    rows = _check_rows(_doctor_json(out))
    assert rows["alert_delivery"]["status"] == "warn"
    assert rows["alert_delivery"]["detail"] == _NO_ALERT_ROUTE

    rc, human, _err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config)], capsys
    )
    assert rc == 0
    assert f"alert_delivery: warn — {_NO_ALERT_ROUTE}\n" in human


@pytest.mark.parametrize(
    "route",
    [
        pytest.param("command", id="command"),
        pytest.param("webhook", id="webhook"),
    ],
)
def test_doctor_accepts_a_configured_alert_route_without_delivering(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    route: str,
):
    """A valid route is still `ok`, and doctor never calls the notifier it builds."""
    marker = tmp_path / "receiver-ran"
    receiver = tmp_path / "synthetic-receiver"
    receiver.write_text('#!/bin/sh\ntouch "$1"\n', encoding="utf-8")
    _chmod(receiver, 0o700)
    # Prove the receiver works, so its silence below is the doctor's doing.
    subprocess.run([str(receiver), str(marker)], check=True)
    assert marker.is_file()
    marker.unlink()
    delivery: dict[str, Any]
    if route == "command":
        delivery = {"type": "command", "command": [str(receiver), str(marker)]}
    else:
        delivery = {"type": "webhook", "webhook_url": "https://example.invalid/hook"}
    config, home, _profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    _rewrite_alerts(config, {"health_not_ready_seconds": 300, "delivery": delivery})

    delivered: list[dict[str, Any]] = []
    real_build = doctor_module.build_notifier

    def recording_build(raw_delivery: Any) -> Any:
        notifier, error = real_build(raw_delivery)
        if notifier is None:
            return None, error

        def recording_notifier(payload: dict[str, Any]) -> None:
            delivered.append(payload)
            # Only the local command receiver runs, so the marker file is an
            # independent second observation. A regression must not reach the
            # network from a test.
            if route == "command":
                notifier(payload)

        return recording_notifier, error

    monkeypatch.setattr(doctor_module, "build_notifier", recording_build)

    rc, out, err = _invoke(
        ["doctor", "--home", str(home), "--config", str(config), "--json"], capsys
    )

    assert rc == 0, err
    rows = _check_rows(_doctor_json(out))
    assert rows["alert_delivery"]["status"] == "ok"
    assert rows["alert_delivery"]["detail"] == _ROUTE_OK
    assert delivered == []
    assert not marker.exists()


@pytest.mark.parametrize(
    ("alerts", "status", "detail"),
    [
        pytest.param(
            {"delivery": 5},
            "fail",
            "alert delivery configuration is invalid",
            id="invalid",
        ),
        pytest.param({"delivery": {"type": "none"}}, "warn", _NO_ALERT_ROUTE, id="none"),
        pytest.param({}, "warn", _NO_ALERT_ROUTE, id="absent"),
        pytest.param(
            {"delivery": {"type": "webhook", "webhook_url": "https://example.invalid/hook"}},
            "ok",
            _ROUTE_OK,
            id="webhook",
        ),
    ],
)
def test_delivery_check_reports_each_status(
    alerts: dict[str, Any], status: str, detail: str
):
    config = GarakConfig.from_dict({"alerts": alerts}, strict=False)
    check = doctor_module._delivery_check(config)
    assert (check.name, check.status, check.detail) == (
        "alert_delivery",
        status,
        detail,
    )
