"""Read-only local installation diagnostics for ``garak doctor``.

The doctor deliberately does not use the admin ``status`` operation.  That
operation is a useful operator command, but it performs a health poll and
appends an audit record.  Diagnostics must be safe to run from an installer,
including before a daemon has ever started.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import plistlib
import re
import selectors
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from garak import __version__
from garak.alert_delivery import build_notifier
from garak.alerts import DELIVERY_STATUSES
from garak.bw_profile import LKG_FILE_NAME, validate_profile_file
from garak.config import CONFIG_MAX_BYTES, GarakConfig, validate_account
from garak.errors import ConfigError, render_config_error
from garak.vault import parse_bw_json

_CHECK_STATUSES = frozenset({"ok", "warn", "fail"})
_PRIVATE_DIRS = ("state", "audit", "alerts", "logs", "bw-profile")
_OPTIONAL_PRIVATE_DIRS = ("run", "data")
_LISTENER_SNAPSHOT_NAME = "listeners.json"
_HELPER_SELFTEST_TIMEOUT_SECONDS = 5.0
_BW_STATUS_TIMEOUT_SECONDS = 5.0
# The Bitwarden CLI stores the whole encrypted vault in the profile's data.json,
# about 1.4 KB per vault item. The earlier 1 MiB ceiling rejected every profile
# past roughly 750 items, so doctor failed healthy installations with a large
# vault. 64 MiB admits roughly 45,000 items and still bounds the read, the
# parse, and the staged copy. Status output and every other read keep their
# 1 MiB limits because none of them scales with the vault.
_MAX_PROFILE_BYTES = 64 * 1024 * 1024
_MAX_STATUS_BYTES = 1024 * 1024
_MAX_CONFIG_BYTES = CONFIG_MAX_BYTES
_MAX_CA_BYTES = 1024 * 1024
_MAX_PENDING_BYTES = 1024 * 1024


class _ReadLimitExceeded(ValueError):
    """A local diagnostic input exceeded its fixed read budget."""


def _read_bounded(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(os.fspath(path), flags)
    try:
        descriptor_status = os.fstat(fd)
        if not stat.S_ISREG(descriptor_status.st_mode):
            raise OSError(errno.EINVAL, "diagnostic input is not a regular file")
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise _ReadLimitExceeded
        return b"".join(chunks)
    finally:
        os.close(fd)


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    try:
        process.kill()
    except OSError:
        pass
    try:
        process.wait(timeout=1)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_bounded_status(
    binary: Path,
    env: dict[str, str],
) -> tuple[subprocess.CompletedProcess[bytes] | None, str]:
    """Run ``bw status`` while bounding both elapsed time and stdout bytes."""
    deadline = time.monotonic() + _BW_STATUS_TIMEOUT_SECONDS
    try:
        process = subprocess.Popen(
            [str(binary), "status", "--nointeraction"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            shell=False,
            start_new_session=True,
        )
    except (OSError, OverflowError):
        return None, "unavailable"

    assert process.stdout is not None
    selector: selectors.BaseSelector | None = None
    chunks: list[bytes] = []
    total = 0
    try:
        # A child can exit between selector.select() and process.poll().  Keep
        # draining the closed pipe until EOF so bytes written just before exit
        # cannot be lost (or make a valid status look empty).
        os.set_blocking(process.stdout.fileno(), False)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop_process(process)
                return None, "timeout"
            events = selector.select(min(remaining, 0.1))
            if events:
                try:
                    chunk = os.read(
                        process.stdout.fileno(),
                        min(65536, _MAX_STATUS_BYTES - total + 1),
                    )
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > _MAX_STATUS_BYTES:
                    _stop_process(process)
                    return None, "too_large"
            elif process.poll() is not None:
                # Some selector implementations report child exit before the
                # final pipe readability event.  Attempt a non-blocking drain;
                # the next iteration will observe EOF or the deadline.
                try:
                    chunk = os.read(
                        process.stdout.fileno(),
                        min(65536, _MAX_STATUS_BYTES - total + 1),
                    )
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > _MAX_STATUS_BYTES:
                    _stop_process(process)
                    return None, "too_large"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _stop_process(process)
            return None, "timeout"
        try:
            return subprocess.CompletedProcess(
                [str(binary), "status", "--nointeraction"],
                process.wait(timeout=remaining),
                b"".join(chunks),
            ), "ok"
        except subprocess.TimeoutExpired:
            _stop_process(process)
            return None, "timeout"
    except (OSError, ValueError):
        _stop_process(process)
        return None, "unavailable"
    finally:
        if selector is not None:
            selector.close()
        process.stdout.close()


@dataclass(frozen=True)
class DoctorCheck:
    """One stable, secret-free diagnostic result."""

    name: str
    status: str
    detail: str

    def as_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def _check(name: str, status: str, detail: str) -> DoctorCheck:
    if status not in _CHECK_STATUSES:
        status = "fail"
    # Details are authored by this module, not copied from subprocess output,
    # config exceptions, paths, or other potentially sensitive diagnostics.
    return DoctorCheck(name=name, status=status, detail=detail)


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _private_dir_status(path: Path, *, required: bool = True) -> str:
    """Return a fixed diagnostic label without exposing filesystem errors."""
    st = _lstat(path)
    if st is None:
        return "missing" if required else "absent"
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if not stat.S_ISDIR(st.st_mode):
        return "not_directory"
    if st.st_uid != os.geteuid():
        return "wrong_owner"
    if stat.S_IMODE(st.st_mode) != 0o700:
        return "permissive_mode"
    return "ok"


def _private_file_status(path: Path, *, exact_mode: int | None = None) -> str:
    st = _lstat(path)
    if st is None:
        return "missing"
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if not stat.S_ISREG(st.st_mode):
        return "not_regular"
    if st.st_uid != os.geteuid():
        return "wrong_owner"
    mode = stat.S_IMODE(st.st_mode)
    if exact_mode is not None and mode != exact_mode:
        return "wrong_mode"
    if mode & 0o077:
        return "permissive_mode"
    return "ok"


def _config_path(home: Path, config_path: Path | None) -> Path:
    return (config_path if config_path is not None else home / "config.json").expanduser()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError("configuration", "duplicate_key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    raise ConfigError("configuration", "non_finite_number")


def _load_config(
    home: Path,
    path: Path,
    *,
    default_missing_capability: bool = False,
) -> tuple[GarakConfig | None, list[DoctorCheck]]:
    checks: list[DoctorCheck] = []
    file_status = _private_file_status(path, exact_mode=0o600)
    if file_status == "missing":
        if default_missing_capability:
            checks.append(_check("config_file", "fail", "configuration file is missing"))
            checks.append(_check("config", "fail", "configuration could not be loaded"))
            return None, checks
        raise ConfigError("configuration", "not_found")
    if file_status != "ok":
        raise ConfigError("configuration", "unsafe_file")
    checks.append(_check("config_file", "ok", "configuration file is owner-only"))

    try:
        raw = GarakConfig.read_file(path, strict=True)
        config = GarakConfig.from_dict(raw, strict=True)
        if "home_dir" not in raw:
            config = replace(config, home_dir=home)
    except ConfigError:
        raise
    except OSError as exc:
        raise ConfigError("configuration", "unreadable") from exc

    if config.home_dir != home:
        checks.append(_check("config", "warn", "configuration loaded; state home differs from requested home"))
    else:
        checks.append(_check("config", "ok", "configuration loaded and strictly validated"))
    return config, checks


def _layout_checks(home: Path) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    home_status = _private_dir_status(home)
    if home_status == "ok":
        checks.append(_check("home", "ok", "install home is owner-only"))
    else:
        checks.append(_check("home", "fail", "install home is not a private owner directory"))

    if home_status != "ok":
        for name in _PRIVATE_DIRS:
            checks.append(_check(f"{name}_dir", "fail", "parent install home is unsafe"))
        for name in _OPTIONAL_PRIVATE_DIRS:
            checks.append(_check(f"{name}_dir", "warn", "skipped because parent install home is unsafe"))
        return checks

    for name in _PRIVATE_DIRS:
        status = _private_dir_status(home / name)
        if status == "ok":
            checks.append(_check(f"{name}_dir", "ok", f"{name} directory is owner-only"))
        else:
            checks.append(_check(f"{name}_dir", "fail", f"{name} directory is not a private owner directory"))

    # These directories are introduced by newer portable installs. Keep an old
    # install diagnosable while still flagging an unsafe directory if present.
    for name in _OPTIONAL_PRIVATE_DIRS:
        status = _private_dir_status(home / name, required=False)
        if status in {"absent", "missing"}:
            checks.append(_check(f"{name}_dir", "warn", f"{name} directory is not present; install or start may create it"))
        elif status == "ok":
            checks.append(_check(f"{name}_dir", "ok", f"{name} directory is owner-only"))
        else:
            checks.append(_check(f"{name}_dir", "fail", f"{name} directory is unsafe"))
    return checks


def _audit_writable(home: Path) -> DoctorCheck:
    if _private_dir_status(home) != "ok":
        return _check("audit_writable", "fail", "audit directory is unavailable")
    path = home / "audit"
    if _private_dir_status(path) != "ok":
        return _check("audit_writable", "fail", "audit directory is unavailable")
    try:
        writable = os.access(path, os.W_OK)
    except OSError:
        writable = False
    if not writable:
        return _check("audit_writable", "fail", "audit directory is not writable by the owner")
    # Do not create a probe file: this check is intentionally nonmutating.
    return _check("audit_writable", "ok", "audit directory is writable without a probe write")


def _normalize_listener(value: Any) -> tuple[str, int] | None:
    if isinstance(value, str):
        if ":" not in value:
            return None
        host, port = value.rsplit(":", 1)
        try:
            return host, int(port)
        except (TypeError, ValueError):
            return None
    if isinstance(value, dict):
        host = value.get("host")
        port = value.get("port")
        if isinstance(host, str) and isinstance(port, int) and not isinstance(port, bool):
            return host, port
    return None


def _listener_snapshot(home: Path) -> tuple[dict[str, Any] | None, str]:
    run_dir = home / "run"
    if _private_dir_status(run_dir, required=False) != "ok":
        return None, "missing"
    path = run_dir / _LISTENER_SNAPSHOT_NAME
    if _private_file_status(path, exact_mode=0o600) != "ok":
        return None, "missing"
    try:
        value = json.loads(_read_bounded(path, _MAX_STATUS_BYTES))
    except _ReadLimitExceeded:
        return None, "too_large"
    except (OSError, UnicodeError, TypeError, ValueError):
        return None, "invalid"
    if isinstance(value, dict):
        return value, "ok"
    return None, "invalid"


def _pid_alive(pid: Any) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _listeners_check(home: Path, config: GarakConfig | None) -> DoctorCheck:
    if config is None:
        return _check("listeners", "warn", "skipped because configuration is unavailable")
    if _private_dir_status(home) != "ok":
        return _check("listeners", "fail", "install home is unsafe")
    snapshot, snapshot_status = _listener_snapshot(home)
    if snapshot_status == "too_large":
        return _check("listeners", "fail", "listener status snapshot exceeds the read limit")
    if snapshot_status == "invalid":
        return _check("listeners", "fail", "listener status snapshot is invalid")
    if snapshot is None:
        return _check("listeners", "warn", "daemon has not published listener status; install or start it to verify binds")

    raw_bound = snapshot.get("listeners")
    if raw_bound is None:
        raw_bound = snapshot.get("bound")
    if not isinstance(raw_bound, list):
        return _check("listeners", "fail", "listener status snapshot has no bound listener list")
    bound = {_normalize_listener(value) for value in raw_bound}
    if None in bound or len(bound) != len(raw_bound):
        return _check("listeners", "fail", "listener status snapshot contains an invalid binding")
    bound.discard(None)
    configured = {(entry.host, entry.port) for entry in config.listeners}
    pid = snapshot.get("pid")
    running = bool(snapshot.get("running", True)) and _pid_alive(pid)
    if not running:
        return _check("listeners", "warn", "listener snapshot is fresh but the daemon is not running")
    if bound != configured:
        return _check("listeners", "fail", "running listener bindings do not match configuration")
    return _check("listeners", "ok", "running listener bindings match configuration")


def _bw_env(config: GarakConfig) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(config.home_dir),
        "BITWARDENCLI_APPDATA_DIR": str(config.bw_appdata_dir),
        "NODE_NO_WARNINGS": "1",
    }
    if config.vault_ca_cert is not None:
        env["NODE_EXTRA_CA_CERTS"] = str(config.vault_ca_cert)
    return env


def _acquire_profile_lock(config: GarakConfig) -> tuple[int | None, str]:
    """Acquire the existing profile lock without creating or mutating it."""
    lock_path = config.bw_lock_path
    if _private_file_status(lock_path, exact_mode=0o600) != "ok":
        return None, "missing"
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(os.fspath(lock_path), flags)
    except OSError:
        return None, "unavailable"
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in {errno.EAGAIN, errno.EACCES}:
            return None, "busy"
        return None, "unavailable"
    return fd, "ok"


def _release_profile_lock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _stage_profile_data(config: GarakConfig, source: Path) -> tuple[Path | None, str]:
    """Copy only protected profile JSON into a private disposable profile."""
    run_dir = config.home_dir / "run"
    if _private_dir_status(run_dir, required=False) == "ok":
        staging_dir = run_dir
    elif _private_dir_status(config.home_dir) == "ok":
        # Older installed homes predate run/.  Keep the ephemeral profile under
        # the already validated Garak home rather than using OS temporary space.
        staging_dir = config.home_dir
    else:
        return None, "missing"
    scratch: Path | None = None
    try:
        raw = _read_bounded(source, _MAX_PROFILE_BYTES)
        scratch = Path(tempfile.mkdtemp(prefix=".doctor-bw-", dir=staging_dir))
        os.chmod(scratch, 0o700)
        target = scratch / "data.json"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(os.fspath(target), flags, 0o600)
        try:
            view = memoryview(raw)
            offset = 0
            while offset < len(view):
                offset += os.write(fd, view[offset:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(target, 0o600)
        return scratch, "ok"
    except _ReadLimitExceeded:
        return None, "too_large"
    except OSError:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)
        return None, "unavailable"


def _remove_staged_profile(scratch: Path | None) -> None:
    if scratch is not None:
        shutil.rmtree(scratch, ignore_errors=True)


def _vault_profile_check(config: GarakConfig | None) -> DoctorCheck:
    if config is None:
        return _check("vault_profile", "warn", "skipped because configuration is unavailable")
    if _private_dir_status(config.home_dir) != "ok":
        return _check("vault_profile", "fail", "install home is unsafe")
    profile_status = _private_dir_status(config.bw_appdata_dir)
    if profile_status != "ok":
        if profile_status in {"missing", "absent"}:
            return _check("vault_profile", "fail", "Bitwarden profile is absent; no status command was run")
        return _check("vault_profile", "fail", "Bitwarden profile is unsafe")

    lock_fd, lock_status = _acquire_profile_lock(config)
    if lock_status == "missing":
        return _check("vault_profile", "warn", "profile lock is not initialized; no status command was run")
    if lock_status == "busy":
        return _check("vault_profile", "warn", "Bitwarden profile is busy; status was not probed")
    if lock_status != "ok":
        return _check("vault_profile", "fail", "profile lock is unavailable; no status command was run")
    try:
        return _vault_profile_check_locked(config)
    finally:
        _release_profile_lock(lock_fd)


def _backup_detail(config: GarakConfig) -> str | None:
    """Operator-facing fragment about the last-known-good copy, or None when there is none.

    Read-only: doctor never restores or rewrites the profile or its backup.
    """
    status = _private_file_status(config.bw_appdata_dir / LKG_FILE_NAME, exact_mode=0o600)
    if status != "ok":
        return None
    verdict = validate_profile_file(
        config.bw_appdata_dir / LKG_FILE_NAME,
        expected_server_url=config.vault_url,
        expected_account=config.vault_account,
        require_mode=0o600,
    )
    if not verdict.valid:
        return None
    return "a valid backup is present and garakd restores it at its next start"


def _profile_problem(config: GarakConfig, problem: str, *, no_status: bool = True) -> str:
    """A ``vault_profile`` failure detail: the problem, the backup that will repair it, and whether `bw` ran."""
    parts = [problem]
    backup = _backup_detail(config)
    if backup is not None:
        parts.append(backup)
    if no_status:
        parts.append("no status command was run")
    return "; ".join(parts)


def _vault_profile_check_locked(config: GarakConfig) -> DoctorCheck:
    data_path = config.bw_appdata_dir / "data.json"
    data_status = _private_file_status(data_path, exact_mode=0o600)
    # `bw status` initializes an absent profile and newer versions can migrate
    # profile state. Never invoke it unless a safe existing data file is present.
    if data_status == "missing":
        return _check(
            "vault_profile",
            "fail",
            _profile_problem(config, "Bitwarden profile is uninitialized"),
        )
    if data_status != "ok":
        return _check("vault_profile", "fail", "Bitwarden profile data is unsafe")
    try:
        profile_data = json.loads(
            _read_bounded(data_path, _MAX_PROFILE_BYTES),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except _ReadLimitExceeded:
        return _check(
            "vault_profile",
            "fail",
            _profile_problem(config, "Bitwarden profile data exceeds the read limit"),
        )
    except (OSError, UnicodeError, TypeError, ValueError, OverflowError):
        # Bitwarden's CLI initializes/migrates its profile before status and
        # may replace corrupt JSON. Refuse to invoke it for a corrupt profile.
        return _check(
            "vault_profile",
            "fail",
            _profile_problem(config, "Bitwarden profile data is corrupt"),
        )
    if not isinstance(profile_data, dict):
        return _check(
            "vault_profile",
            "fail",
            _profile_problem(config, "Bitwarden profile data is invalid"),
        )
    del profile_data

    binary = Path(config.bw_binary).expanduser()
    if not binary.is_absolute():
        resolved = shutil.which(os.fspath(binary))
        binary = Path(resolved) if resolved else binary
    try:
        st = binary.stat()
    except OSError:
        st = None
    # A package-manager symlink is a normal executable deployment shape.  The
    # child is invoked only after stat'ing its resolved target.
    if st is None or not stat.S_ISREG(st.st_mode):
        return _check("vault_profile", "fail", "configured Bitwarden binary is unavailable")
    if not (st.st_mode & stat.S_IXUSR):
        return _check("vault_profile", "fail", "configured Bitwarden binary is not executable")

    scratch, scratch_status = _stage_profile_data(config, data_path)
    if scratch_status == "missing":
        return _check("vault_profile", "warn", "private staging directory is unavailable; no status command was run")
    if scratch_status == "too_large":
        return _check("vault_profile", "fail", "Bitwarden profile data exceeds the read limit")
    if scratch_status != "ok" or scratch is None:
        return _check("vault_profile", "fail", "temporary private profile could not be prepared")
    status_env = _bw_env(config)
    status_env["BITWARDENCLI_APPDATA_DIR"] = str(scratch)
    try:
        proc, status_result = _run_bounded_status(binary, status_env)
        if status_result == "timeout":
            return _check("vault_profile", "fail", "Bitwarden status timed out")
        if status_result == "too_large":
            return _check("vault_profile", "fail", "Bitwarden status output exceeds the read limit")
        if status_result != "ok" or proc is None:
            return _check("vault_profile", "fail", "Bitwarden status could not be executed")
    finally:
        _remove_staged_profile(scratch)

    if proc.returncode != 0:
        return _check("vault_profile", "fail", "Bitwarden status returned an error")
    try:
        data = parse_bw_json(
            proc.stdout,
            expected_start="{",
            decode_errors="strict",
        )
    except (ValueError, UnicodeError, TypeError, OverflowError):
        return _check("vault_profile", "fail", "Bitwarden status returned invalid JSON")
    if not isinstance(data, dict):
        return _check("vault_profile", "fail", "Bitwarden status returned an invalid shape")

    status = data.get("status")
    if not isinstance(status, str):
        return _check("vault_profile", "fail", "Bitwarden status returned an invalid status")
    # The CLI reports a logged-out profile with a null serverUrl and no account. Name that
    # state before the server check, which would otherwise send the operator to fix a URL
    # that is simply absent.
    if status == "unauthenticated":
        # The CLI's own verdict on the (staged) profile: a blank or logged-out
        # default.  Say whether garakd's backup will put the account back.
        return _check(
            "vault_profile",
            "fail",
            _profile_problem(config, "Bitwarden profile is unauthenticated", no_status=False),
        )

    expected_url = config.vault_url.rstrip("/")
    actual_url = data.get("serverUrl")
    if not isinstance(actual_url, str) or actual_url.rstrip("/") != expected_url:
        return _check("vault_profile", "fail", "Bitwarden profile points at the wrong server")
    if status in {"locked", "unlocked", "authenticated"}:
        account = data.get("userEmail")
        if not isinstance(account, str):
            return _check("vault_profile", "fail", "Bitwarden profile account is missing")
        try:
            validate_account(account)
        except ConfigError:
            return _check("vault_profile", "fail", "Bitwarden profile has an invalid account")
        if account.casefold() != config.vault_account.casefold():
            return _check("vault_profile", "fail", "Bitwarden profile has the wrong account")
    if status == "locked":
        return _check("vault_profile", "ok", "Bitwarden profile is authenticated and locked")
    if status == "authenticated":
        return _check("vault_profile", "ok", "Bitwarden profile is authenticated")
    if status == "unlocked":
        return _check("vault_profile", "warn", "Bitwarden profile is unlocked; lock it before unattended use")
    return _check("vault_profile", "fail", "Bitwarden profile returned an unknown status")


def _vault_backup_check(config: GarakConfig | None) -> DoctorCheck:
    """Report the last-known-good copy garakd keeps of data.json (read-only).

    A missing, stale, or unusable copy never fails doctor by itself: garakd
    (re)creates it from the next valid profile before the next profile write.
    Only an unsafe file (symlink, foreign owner, permissive mode) fails.
    """
    name = "vault_profile_backup"
    if config is None:
        return _check(name, "warn", "skipped because configuration is unavailable")
    if _private_dir_status(config.home_dir) != "ok" or _private_dir_status(config.bw_appdata_dir) != "ok":
        return _check(name, "warn", "skipped because the Bitwarden profile directory is unavailable")
    backup_path = config.bw_appdata_dir / LKG_FILE_NAME
    file_status = _private_file_status(backup_path, exact_mode=0o600)
    if file_status == "missing":
        return _check(name, "warn", "Bitwarden profile backup is not present yet; garakd creates it before the first profile write")
    if file_status != "ok":
        return _check(name, "fail", "Bitwarden profile backup is unsafe")
    verdict = validate_profile_file(
        backup_path,
        expected_server_url=config.vault_url,
        expected_account=config.vault_account,
        require_mode=0o600,
    )
    if verdict.reason == "ok":
        return _check(name, "ok", "Bitwarden profile backup is present and authenticated")
    if verdict.reason == "too_large":
        return _check(name, "fail", "Bitwarden profile backup exceeds the read limit")
    if verdict.reason in ("unsafe", "unreadable"):
        return _check(name, "fail", "Bitwarden profile backup is unsafe")
    if verdict.reason == "invalid_json":
        return _check(name, "warn", "Bitwarden profile backup is corrupt; garakd replaces it from the next valid profile")
    if verdict.reason == "unauthenticated":
        return _check(name, "warn", "Bitwarden profile backup holds an unauthenticated profile; garakd replaces it from the next valid profile")
    if verdict.reason == "wrong_server":
        return _check(name, "warn", "Bitwarden profile backup points at the wrong server; garakd replaces it from the next valid profile")
    if verdict.reason == "wrong_account":
        return _check(name, "warn", "Bitwarden profile backup has the wrong account; garakd replaces it from the next valid profile")
    return _check(name, "warn", "Bitwarden profile backup is unusable; garakd replaces it from the next valid profile")


def _helper_check(config: GarakConfig | None) -> DoctorCheck:
    if config is None:
        return _check("helper", "warn", "skipped because configuration is unavailable")
    if config.master_source != "keychain":
        return _check("helper", "warn", "Keychain helper is not required; helper self-test skipped")
    helper = config.keychain_helper
    if helper is None:
        return _check("helper", "warn", "Keychain helper is not configured; helper self-test unavailable")
    st = _lstat(helper)
    if st is None:
        return _check(
            "helper",
            "warn",
            "helper is missing; configure an executable helper before enabling Keychain mode",
        )
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return _check("helper", "fail", "Keychain helper is not a regular file")
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022 or not (st.st_mode & stat.S_IXUSR):
        return _check("helper", "fail", "Keychain helper ownership or permissions are unsafe")
    try:
        result = subprocess.run(
            [str(helper), "--selftest"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={"PATH": os.defpath},
            shell=False,
            timeout=_HELPER_SELFTEST_TIMEOUT_SECONDS,
            check=False,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        return _check("helper", "fail", "Keychain helper selftest timed out")
    except OSError:
        return _check("helper", "fail", "Keychain helper selftest could not be executed")
    if result.returncode != 0:
        return _check("helper", "fail", "Keychain helper selftest failed")
    return _check("helper", "ok", "Keychain helper selftest passed")


def _display_path(path: Path, home: Path) -> str:
    """Use stable placeholders for paths while retaining home-relative leaves."""
    try:
        # Resolve symlinks before classifying containment. A lexical
        # ``relative_to`` lets an in-home alias reveal the basename of a file
        # that actually lives outside the private install home.
        resolved_path = Path(path).expanduser().resolve(strict=True)
        resolved_home = Path(home).expanduser().resolve(strict=True)
        relative = resolved_path.relative_to(resolved_home)
    except (OSError, RuntimeError, ValueError):
        return "<path>"
    if not relative.parts:
        return "<home>"
    return "<home>/" + relative.name


def _install_command(config_path: Path, home: Path) -> str:
    """The installer command that writes the supervisor definition; no real paths."""
    config_arg = _display_path(config_path, home)
    return f"garak install --config {config_arg} --home <home> --launch-agent"


def _supervisor_hint(config_path: Path, home: Path) -> str:
    return f"generate one with: {_install_command(config_path, home)}"


def _supervisor_location(path: Path | None, home: Path, label: str) -> str:
    """Name the supervisor definition the way an operator types it, never as a real path."""
    if path is not None:
        return _display_path(path, home)
    if sys.platform == "darwin":
        return f"~/Library/LaunchAgents/{label}.plist"
    return f"~/.config/systemd/user/{label}.service"


def _supervisor_file_status(path: Path) -> str:
    """Classify the supervisor definition file.

    The definition holds no secret, but the installer writes it for the owner
    only and the doctor holds a hand-managed file to the same rule. The
    owner's own write and execute bits are theirs to choose; what fails is
    access for group or other, and a file the owner cannot read.
    """
    status = _private_file_status(path)
    if status != "ok":
        return status
    info = _lstat(path)
    if info is None:
        return "missing"
    if not stat.S_IMODE(info.st_mode) & stat.S_IREAD:
        return "owner_cannot_read"
    return "ok"


def _unsafe_supervisor_detail(path: Path, status: str, location: str) -> str:
    """Say what is unsafe about the definition and the command that repairs it."""
    prefix = "platform supervisor definition is unsafe"
    if status == "wrong_owner":
        return (
            f"{prefix} (owned by another user; expected uid {os.geteuid()}); "
            f"fix with: chown {os.geteuid()} {location}"
        )
    if status == "symlink":
        return f"{prefix} (it is a symbolic link; expected a regular file)"
    if status == "not_regular":
        return f"{prefix} (not a regular file)"
    info = _lstat(path)
    mode = stat.S_IMODE(info.st_mode) if info is not None else None
    shown = f"mode {mode:04o}" if mode is not None else "mode unknown"
    if status == "owner_cannot_read":
        return f"{prefix} ({shown}; the owner cannot read it); fix with: chmod 600 {location}"
    return f"{prefix} ({shown}; expected 0600, owner-only); fix with: chmod 600 {location}"


def _differs_detail(names: list[str], config_path: Path, home: Path) -> str:
    listed = ", ".join(names) if names else "content"
    return (
        "platform supervisor definition differs from the install plan "
        f"({listed}); regenerate it with: {_install_command(config_path, home)}"
    )


def _same_interpreter(actual: object, expected: object) -> bool:
    """True when two supervisor command lines differ only by an alias of the interpreter.

    An install may name the interpreter through a symlink (``python3`` beside
    ``python3.15``); that is the same program the installer records through
    ``sys.executable``. Every other token must match exactly. An alias counts
    only when both interpreter tokens are absolute, already in normal form and
    resolving to the same file: the supervisor does not resolve a relative path
    through the doctor's working directory, and a path with a trailing slash or
    dot resolves to the file but cannot be executed.
    """
    if not (
        isinstance(actual, list)
        and isinstance(expected, list)
        and actual
        and expected
        and all(isinstance(item, str) for item in (*actual, *expected))
        and actual[1:] == expected[1:]
    ):
        return False
    try:
        if any(
            not os.path.isabs(token) or os.path.normpath(token) != token
            for token in (actual[0], expected[0])
        ):
            return False
        return os.path.realpath(actual[0]) == os.path.realpath(expected[0])
    except (OSError, ValueError):
        return False


def _unexpected_keys(count: int) -> str:
    """How a supervisor definition's extra keys are reported: counted, never echoed."""
    return "1 unexpected key" if count == 1 else f"{count} unexpected keys"


def _plist_differences(actual: Any, expected: Any) -> list[str]:
    """Top-level keys of a property list that differ from the installer's definition.

    Only keys the installer writes are named. Any other key is text from the
    file under inspection, so it is counted and never echoed.
    """
    names: list[str] = []
    unexpected = 0
    for key in sorted(set(actual) | set(expected), key=str):
        if key not in actual:
            names.append(f"{key} missing")
        elif key not in expected:
            unexpected += 1
        elif actual[key] != expected[key] and not (
            key == "ProgramArguments" and _same_interpreter(actual[key], expected[key])
        ):
            names.append(str(key))
    if unexpected:
        names.append(_unexpected_keys(unexpected))
    return names


def _systemd_unescape(value: str) -> str:
    return (
        value.replace("%%", "%")
        .replace("$$", "$")
        .replace("\\\\", "\\")
        .replace('\\"', '"')
    )


_EXEC_START_INTERPRETER = re.compile(r'^ExecStart="((?:[^"\\]|\\.)*)"')


def _unit_interpreter(unit: str) -> tuple[str | None, str]:
    """The quoted interpreter of the ExecStart line, and the unit with it blanked."""
    found: str | None = None
    lines: list[str] = []
    for line in unit.splitlines():
        match = _EXEC_START_INTERPRETER.match(line) if found is None else None
        if match is not None:
            found = match.group(1)
            line = 'ExecStart=""' + line[match.end() :]
        lines.append(line)
    return found, "\n".join(lines)


def _same_unit_interpreter(actual_unit: str, expected_unit: str) -> bool:
    """True when two units differ only by an alias of the ExecStart interpreter."""
    actual_interpreter, actual_rest = _unit_interpreter(actual_unit)
    expected_interpreter, expected_rest = _unit_interpreter(expected_unit)
    if actual_interpreter is None or expected_interpreter is None:
        return False
    if actual_interpreter == expected_interpreter:
        return False
    return actual_rest == expected_rest and _same_interpreter(
        [_systemd_unescape(actual_interpreter)], [_systemd_unescape(expected_interpreter)]
    )


def _unit_differences(actual_unit: str, expected_unit: str) -> list[str]:
    """Keys of a systemd unit whose lines differ from the installer's definition.

    Only keys the installer writes are named; any other key is counted, never
    echoed. A key given twice is compared by all of its lines, so a second line
    that overrides the installer's first is still reported under that key.
    """
    def keyed(unit: str) -> dict[str, list[str]]:
        table: dict[str, list[str]] = {}
        for line in unit.splitlines():
            key, separator, _ = line.partition("=")
            if separator and not key.startswith(("#", "[")):
                table.setdefault(key, []).append(line)
        return table

    actual, expected = keyed(actual_unit), keyed(expected_unit)
    names: list[str] = []
    unexpected = 0
    for key in sorted(set(actual) | set(expected)):
        if key not in actual:
            names.append(f"{key} missing")
        elif key not in expected:
            unexpected += 1
        elif actual[key] != expected[key]:
            names.append(key)
    if unexpected:
        names.append(_unexpected_keys(unexpected))
    return names


def _supervisor_definition(
    config_path: Path,
    home: Path,
    *,
    service_label: str,
    service_path: str | None = None,
) -> bytes | str | None:
    """Render the selected install plan for exact supervisor comparison."""
    try:
        # Import lazily to keep the doctor usable as a standalone diagnostic
        # and avoid making install depend on doctor at module import time.
        from garak.install import InstallError, build_install_plan

        plan = build_install_plan(
            config_path,
            home=home,
            launch_agent=True,
            service_label=service_label,
            service_path=service_path,
        )
    except (
        ConfigError,
        InstallError,
        OSError,
        OverflowError,
        RuntimeError,
        TypeError,
        ValueError,
    ):
        return None
    return plan.plist_bytes if sys.platform == "darwin" else plan.systemd_unit


def _plist_check(
    config_path: Path,
    home: Path,
    *,
    supervisor_path: Path | None = None,
    supervisor_definition: bytes | str | None = None,
    service_label: str = "garak",
) -> DoctorCheck:
    """Compare the installed platform definition with the installer's output."""
    hint = _supervisor_hint(config_path, home)
    selected_label = service_label
    if supervisor_path is not None and supervisor_path.stem:
        selected_label = supervisor_path.stem
    location = _supervisor_location(supervisor_path, home, selected_label)
    if sys.platform == "darwin":
        path = supervisor_path or (
            Path.home() / "Library" / "LaunchAgents" / f"{selected_label}.plist"
        )
        status = _supervisor_file_status(path)
        if status == "missing":
            return _check("deploy_plist", "warn", f"platform supervisor definition is absent; {hint}")
        if status != "ok":
            return _check(
                "deploy_plist",
                "fail",
                _unsafe_supervisor_detail(path, status, location),
            )
        try:
            actual = _read_bounded(path, _MAX_STATUS_BYTES)
            definition = plistlib.loads(actual)
        except (_ReadLimitExceeded, OSError, ValueError, plistlib.InvalidFileException):
            return _check("deploy_plist", "fail", "platform supervisor definition is unreadable")
        expected = supervisor_definition
        if expected is None:
            effective_path: str | None = None
            if isinstance(definition, dict):
                environment = definition.get("EnvironmentVariables")
                if isinstance(environment, dict):
                    candidate = environment.get("PATH")
                    if isinstance(candidate, str):
                        effective_path = candidate
            # The supervisor is the persisted effective plan. Reusing its
            # supported PATH avoids rejecting a valid custom install merely
            # because standalone doctor runs under a different ambient PATH.
            expected = _supervisor_definition(
                config_path,
                home,
                service_label=selected_label,
                service_path=effective_path,
            )
        if expected is None:
            return _check(
                "deploy_plist",
                "fail",
                "platform supervisor definition differs from the install plan "
                "(the installer could not render a plan for this configuration and home)",
            )
        if not isinstance(definition, dict) or not isinstance(expected, bytes):
            return _check("deploy_plist", "fail", _differs_detail(["definition"], config_path, home))
        try:
            expected_definition = plistlib.loads(expected)
        except (ValueError, plistlib.InvalidFileException):
            return _check("deploy_plist", "fail", _differs_detail(["definition"], config_path, home))
        if not isinstance(expected_definition, dict):
            return _check("deploy_plist", "fail", _differs_detail(["definition"], config_path, home))
        differences = _plist_differences(definition, expected_definition)
        if differences:
            return _check("deploy_plist", "fail", _differs_detail(differences, config_path, home))
        return _check("deploy_plist", "ok", "platform supervisor definition is valid")

    unit_path = supervisor_path or (
        Path.home() / ".config" / "systemd" / "user" / f"{selected_label}.service"
    )
    status = _supervisor_file_status(unit_path)
    if status == "missing":
        return _check("deploy_plist", "warn", f"platform supervisor definition is absent; {hint}")
    if status != "ok":
        return _check(
            "deploy_plist",
            "fail",
            _unsafe_supervisor_detail(unit_path, status, location),
        )
    try:
        actual_unit = _read_bounded(unit_path, _MAX_STATUS_BYTES).decode("utf-8")
    except (_ReadLimitExceeded, OSError, UnicodeError):
        return _check("deploy_plist", "fail", "platform supervisor definition is unreadable")
    expected = supervisor_definition
    if expected is None:
        effective_path: str | None = None
        prefix = 'Environment="PATH='
        for line in actual_unit.splitlines():
            if line.startswith(prefix) and line.endswith('"'):
                effective_path = _systemd_unescape(line[len(prefix) : -1])
                break
        expected = _supervisor_definition(
            config_path,
            home,
            service_label=selected_label,
            service_path=effective_path,
        )
    if expected is None:
        return _check(
            "deploy_plist",
            "fail",
            "platform supervisor definition differs from the install plan "
            "(the installer could not render a plan for this configuration and home)",
        )
    if not isinstance(expected, str):
        return _check("deploy_plist", "fail", _differs_detail(["definition"], config_path, home))
    if actual_unit != expected and not _same_unit_interpreter(actual_unit, expected):
        return _check(
            "deploy_plist",
            "fail",
            _differs_detail(_unit_differences(actual_unit, expected), config_path, home),
        )
    return _check("deploy_plist", "ok", "platform supervisor definition is valid")


def _tls_check(config: GarakConfig | None) -> DoctorCheck:
    if config is None:
        return _check("tls_certificate", "warn", "skipped because configuration is unavailable")
    cert = config.vault_ca_cert
    if cert is None:
        return _check("tls_certificate", "warn", "no local vault CA/certificate is configured")
    try:
        st = cert.stat()
    except OSError:
        st = None
    if st is None or not stat.S_ISREG(st.st_mode):
        return _check("tls_certificate", "fail", "configured vault CA/certificate is unavailable")
    temporary_path: str | None = None
    try:
        certificate_bytes = _read_bounded(cert, _MAX_CA_BYTES)
        staging_dir = config.home_dir / "run"
        if _private_dir_status(staging_dir, required=False) != "ok":
            staging_dir = config.home_dir
        if _private_dir_status(staging_dir) != "ok":
            return _check(
                "tls_certificate",
                "fail",
                "private certificate staging directory is unavailable",
            )
        temp_fd, temporary_path = tempfile.mkstemp(
            prefix=".garak-doctor-ca-", dir=os.fspath(staging_dir)
        )
        os.fchmod(temp_fd, 0o600)
        try:
            view = memoryview(certificate_bytes)
            offset = 0
            while offset < len(view):
                offset += os.write(temp_fd, view[offset:])
            os.fsync(temp_fd)
        finally:
            os.close(temp_fd)
        decoded = ssl._ssl._test_decode_cert(temporary_path)
        raw_start = decoded.get("notBefore")
        raw_expiry = decoded.get("notAfter")
        if not isinstance(raw_start, str) or not isinstance(raw_expiry, str):
            return _check("tls_certificate", "fail", "configured vault CA/certificate is invalid")
        not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(raw_start), UTC)
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(raw_expiry), UTC)
        now = datetime.now(UTC)
        if now < not_before:
            return _check("tls_certificate", "fail", "configured vault CA/certificate is not yet valid")
        days = int((expiry - now).total_seconds() // 86400)
    except _ReadLimitExceeded:
        return _check("tls_certificate", "fail", "configured vault CA/certificate exceeds the read limit")
    except (OSError, ValueError, TypeError, OverflowError):
        return _check("tls_certificate", "fail", "configured vault CA/certificate is invalid")
    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
    if days < 0:
        return _check("tls_certificate", "fail", "configured vault CA/certificate is expired")
    if days <= 30:
        return _check("tls_certificate", "warn", f"configured vault CA/certificate expires in {days} days")
    return _check("tls_certificate", "ok", f"configured vault CA/certificate is valid for {days} days")


def _delivery_check(config: GarakConfig | None) -> DoctorCheck:
    if config is None:
        return _check("alert_delivery", "warn", "skipped because configuration is unavailable")
    raw = config.alerts.get("delivery", {"type": "none"}) if isinstance(config.alerts, dict) else config.alerts
    try:
        notifier, error = build_notifier(raw)
    except (TypeError, ValueError, OverflowError):
        notifier, error = None, "invalid_delivery_configuration"
    if error:
        return _check("alert_delivery", "fail", "alert delivery configuration is invalid")
    if notifier is None:
        return _check(
            "alert_delivery",
            "warn",
            "no alert route is configured, so alerts are recorded and stay pending; "
            "set alerts.delivery to command or webhook, then run garak alert retry",
        )
    return _check("alert_delivery", "ok", "alert delivery configuration is valid; no delivery attempted")


def _pending_alerts_check(home: Path) -> DoctorCheck:
    if _private_dir_status(home) != "ok":
        return _check("pending_alerts", "fail", "install home is unsafe")
    path = home / "alerts" / "state.json"
    status = _private_file_status(path, exact_mode=0o600)
    if status == "missing":
        return _check("pending_alerts", "ok", "no persisted alert backlog")
    if status != "ok":
        return _check("pending_alerts", "fail", "alert state file is unsafe")
    try:
        data = json.loads(
            _read_bounded(path, _MAX_PENDING_BYTES),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
        events = data.get("events") if isinstance(data, dict) else None
        if not isinstance(events, list):
            return _check("pending_alerts", "fail", "alert state file is unreadable")
        pending = 0
        for event in events:
            if not isinstance(event, dict):
                return _check("pending_alerts", "fail", "alert state contains a malformed event")
            delivery_status = event.get("delivery_status")
            if not isinstance(delivery_status, str) or delivery_status not in DELIVERY_STATUSES:
                return _check("pending_alerts", "fail", "alert state contains a malformed delivery status")
            if delivery_status == "pending":
                pending += 1
    except _ReadLimitExceeded:
        return _check("pending_alerts", "fail", "alert state file exceeds the read limit")
    except (OSError, UnicodeError, TypeError, ValueError, OverflowError):
        return _check("pending_alerts", "fail", "alert state file is unreadable")
    if pending:
        return _check("pending_alerts", "warn", f"{pending} pending alert(s) require operator attention")
    return _check("pending_alerts", "ok", "no pending alerts")


def _runtime_check() -> DoctorCheck:
    version = tuple(sys.version_info[:3])
    if version < (3, 11):
        return _check("runtime", "fail", "Python 3.11 or newer is required")
    return _check("runtime", "ok", f"garak {__version__}; Python {version[0]}.{version[1]}")


def _run_checks(
    home: Path,
    config_path: Path | None,
    supervisor_path: Path | None = None,
    supervisor_definition: bytes | str | None = None,
    service_label: str = "garak",
) -> list[DoctorCheck]:
    config_file = _config_path(home, config_path)
    if config_path is None and _private_dir_status(home) != "ok":
        config = None
        config_checks = [
            _check("config_file", "fail", "configuration file is unavailable"),
            _check("config", "fail", "configuration could not be loaded"),
        ]
    else:
        config, config_checks = _load_config(
            home,
            config_file,
            default_missing_capability=config_path is None,
        )
    checks = list(config_checks)
    checks.extend(_layout_checks(home))
    checks.append(_audit_writable(home))
    checks.append(_listeners_check(home, config))
    checks.append(_vault_profile_check(config))
    checks.append(_vault_backup_check(config))
    checks.append(_helper_check(config))
    checks.append(
        _plist_check(
            config_file,
            home,
            supervisor_path=supervisor_path,
            supervisor_definition=supervisor_definition,
            service_label=service_label,
        )
    )
    checks.append(_tls_check(config))
    checks.append(_delivery_check(config))
    checks.append(_runtime_check())
    checks.append(_pending_alerts_check(home))
    return checks


def run_doctor(
    home: Path,
    *,
    config_path: Path | None = None,
    json_output: bool = False,
    supervisor_path: Path | None = None,
    supervisor_definition: bytes | str | None = None,
    service_label: str = "garak",
) -> int:
    """Run bounded, local, read-only installation checks and return an exit code.

    ``home`` is supplied by the CLI/install layer so tests and portable
    installations never fall back to the operator's real ``~/.garak`` tree.
    The function prints either stable JSON or a concise human report and
    returns 1 iff at least one check failed, or 2 for a configuration error.
    """
    try:
        target_home = Path(home).expanduser()
        checks = _run_checks(
            target_home,
            config_path,
            supervisor_path,
            supervisor_definition,
            service_label,
        )
    except ConfigError as exc:
        rendered = render_config_error(exc)
        sys.stderr.write(rendered)
        if not rendered.endswith("\n"):
            sys.stderr.write("\n")
        sys.stderr.flush()
        return 2
    except Exception:  # noqa: BLE001 - preserve secret-free doctor output on unexpected local faults
        # A doctor must never expose an implementation traceback or a child
        # diagnostic. Preserve a stable failure shape even for an unexpected
        # local filesystem/runtime error.
        checks = [_check("doctor", "fail", "diagnostics could not be completed")]

    if json_output:
        sys.stdout.write(json.dumps({"checks": [item.as_dict() for item in checks]}, sort_keys=True) + "\n")
    else:
        for item in checks:
            sys.stdout.write(f"{item.name}: {item.status} — {item.detail}\n")
    sys.stdout.flush()
    return 1 if any(item.status == "fail" for item in checks) else 0


__all__ = ["DoctorCheck", "run_doctor"]
