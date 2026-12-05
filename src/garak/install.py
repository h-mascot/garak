"""Portable Garak installation planning and local service setup."""

from __future__ import annotations

import json
import os
import plistlib
import secrets
import shlex
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from garak.config import CONFIG_MAX_BYTES, GarakConfig, default_home_dir, parse_config_bytes
from garak.errors import ConfigError, render_config_error


class InstallError(Exception):
    """A non-sensitive installation planning or setup failure."""


class _InstallSourceLimitExceeded(InstallError):
    """The source config crossed the shared bounded parser cap."""


class _InstallSourceNotFound(InstallError):
    """The source config or one of its parent directories is absent."""


class _InstallSourceUnreadable(InstallError):
    """The source config could not be opened or read."""


@dataclass(frozen=True)
class InstallPlan:
    """All paths and service commands decided before an installation write."""

    config_path: Path
    config_bytes: bytes
    home_dir: Path
    runtime_dirs: tuple[Path, ...]
    plist_path: Path | None
    plist_bytes: bytes | None
    service_argv: tuple[str, ...]
    working_directory: Path
    launchctl_commands: tuple[tuple[str, ...], ...]
    systemd_unit: str | None
    source_paths: tuple[Path, ...] = ()


_RUNTIME_DIR_NAMES = ("state", "audit", "alerts", "logs", "bw-profile", "run", "data")
_MAX_SOURCE_BYTES = CONFIG_MAX_BYTES


def _absolute_without_resolving(path: Path) -> Path:
    """Make a path absolute while retaining symlink spelling."""
    expanded = path.expanduser()
    if not expanded.is_absolute():
        expanded = Path.cwd() / expanded
    return Path(os.path.abspath(os.fspath(expanded)))


def _path_arg(value: str | Path) -> Path:
    candidate = Path(value).expanduser()
    if ".." in candidate.parts:
        raise InstallError("parent path components are not allowed")
    return _absolute_without_resolving(candidate)


def _reject_symlink_components(path: Path, *, root: Path | None = None) -> None:
    """Reject symlinks in a sensitive path without resolving any component."""
    if root is None:
        paths = (path,)
    else:
        try:
            relative = path.relative_to(root)
        except ValueError:
            paths = (path,)
        else:
            current = root
            nested: list[Path] = []
            for part in relative.parts:
                current = current / part
                nested.append(current)
            paths = tuple(nested)
    for candidate in paths:
        try:
            mode = os.lstat(candidate).st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise InstallError("cannot inspect installation path") from exc
        if stat.S_ISLNK(mode):
            raise InstallError("symlink in sensitive installation path")


def _dir_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _file_flags(flags: int) -> int:
    return flags | getattr(os, "O_NOFOLLOW", 0)


def _path_parts(path: Path) -> tuple[str, ...]:
    return _absolute_without_resolving(path).parts[1:]


def _home_identity() -> tuple[int, int] | None:
    """Return HOME's filesystem identity, without trusting its spelling."""
    try:
        operator_home = _absolute_without_resolving(Path.home().expanduser())
        home_stat = os.stat(operator_home)
    except (OSError, RuntimeError):
        return None
    return home_stat.st_dev, home_stat.st_ino


def _check_directory_stat(
    st: os.stat_result,
    *,
    require_owner: bool = False,
    exact_owner: bool = False,
) -> None:
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise InstallError("installation path is not a directory")
    if require_owner and (
        st.st_uid != os.geteuid() if exact_owner else st.st_uid not in {os.geteuid(), 0}
    ):
        raise InstallError("installation directory has an unsafe owner")


def _open_existing_directory_with_home(
    path: Path, *, source: bool = False, require_owner: bool = False
) -> tuple[int, bool]:
    """Open anchored components and return the leaf fd plus HOME membership."""
    absolute = _absolute_without_resolving(path)
    fd = os.open(os.path.sep, _dir_flags())
    current = Path(os.path.sep)
    home_identity = _home_identity()
    inside_home = False
    try:
        for part in _path_parts(absolute):
            next_path = current / part
            next_fd = os.open(part, _dir_flags(), dir_fd=fd)
            try:
                descriptor_status = os.fstat(next_fd)
                if home_identity is not None and (
                    descriptor_status.st_dev,
                    descriptor_status.st_ino,
                ) == home_identity:
                    inside_home = True
                _check_directory_stat(
                    descriptor_status,
                    require_owner=require_owner or inside_home,
                    exact_owner=source,
                )
            except Exception:
                os.close(next_fd)
                raise
            os.close(fd)
            fd = next_fd
            current = next_path
        return fd, inside_home
    except OSError as exc:
        os.close(fd)
        raise InstallError("cannot inspect installation directory") from exc
    except Exception:
        os.close(fd)
        raise


def _open_existing_directory(
    path: Path, *, source: bool = False, require_owner: bool = False
) -> int:
    fd, _inside_home = _open_existing_directory_with_home(
        path, source=source, require_owner=require_owner
    )
    return fd


def _validate_existing_directory_chain(path: Path) -> None:
    fd = _open_existing_directory(path)
    os.close(fd)


def _validate_destination_chain(path: Path) -> None:
    """Validate every existing destination ancestor without following links."""
    absolute = _absolute_without_resolving(path)
    fd = os.open(os.path.sep, _dir_flags())
    current = Path(os.path.sep)
    home_identity = _home_identity()
    inside_home = False
    try:
        for part in _path_parts(absolute):
            next_path = current / part
            try:
                next_fd = os.open(part, _dir_flags(), dir_fd=fd)
            except FileNotFoundError:
                # Once a component is absent, all later components are absent
                # by definition.  Apply will create this suffix through the
                # same verified dir-fd walk.
                break
            try:
                descriptor_status = os.fstat(next_fd)
                if home_identity is not None and (
                    descriptor_status.st_dev,
                    descriptor_status.st_ino,
                ) == home_identity:
                    inside_home = True
                _check_directory_stat(descriptor_status, require_owner=True)
            except Exception:
                os.close(next_fd)
                raise
            os.close(fd)
            fd = next_fd
            current = next_path
    except OSError as exc:
        raise InstallError("cannot inspect destination directory") from exc
    finally:
        os.close(fd)


def _ensure_directory(path: Path, *, tighten_leaf: bool = False) -> None:
    """Create a destination directory chain only through verified dir FDs."""
    absolute = _absolute_without_resolving(path)
    fd = os.open(os.path.sep, _dir_flags())
    current = Path(os.path.sep)
    home_identity = _home_identity()
    inside_home = False
    try:
        for part in _path_parts(absolute):
            next_path = current / part
            try:
                next_fd = os.open(part, _dir_flags(), dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, _dir_flags(), dir_fd=fd)
            try:
                st = os.fstat(next_fd)
                if home_identity is not None and (st.st_dev, st.st_ino) == home_identity:
                    inside_home = True
                _check_directory_stat(st, require_owner=True)
                if tighten_leaf and next_path == absolute and stat.S_IMODE(st.st_mode) != 0o700:
                    os.fchmod(next_fd, 0o700)
            except Exception:
                os.close(next_fd)
                raise
            os.close(fd)
            fd = next_fd
            current = next_path
    except OSError as exc:
        raise InstallError("cannot create destination directory") from exc
    finally:
        os.close(fd)


def _read_verified_source(path: Path) -> bytes:
    """Read a source file only after walking every ancestor from '/'."""
    absolute = _absolute_without_resolving(path)
    parts = _path_parts(absolute)
    if not parts:
        raise InstallError("configuration path is unavailable")
    try:
        parent_fd, source_inside_home = _open_existing_directory_with_home(
            absolute.parent, source=True
        )
    except InstallError:
        # Distinguish a missing ancestor from permission or trust failures
        # without converting EACCES into a misleading not_found result.
        try:
            os.stat(absolute.parent)
        except FileNotFoundError as exc:
            raise _InstallSourceNotFound("configuration path is unavailable") from exc
        except OSError:
            pass
        raise
    fd = -1
    try:
        fd = os.open(
            parts[-1],
            _file_flags(os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)),
            dir_fd=parent_fd,
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallError("configuration path is not a regular file")
        if source_inside_home and st.st_uid != os.geteuid():
            raise InstallError("configuration file has an unsafe owner")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(1024 * 1024, _MAX_SOURCE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_SOURCE_BYTES:
                raise _InstallSourceLimitExceeded(
                    "configuration file exceeds the read limit"
                )
        return b"".join(chunks)
    except FileNotFoundError as exc:
        raise _InstallSourceNotFound("configuration file is unavailable") from exc
    except OSError as exc:
        raise _InstallSourceUnreadable("configuration file is unavailable") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(parent_fd)


def _validate_home_ancestors(path: Path) -> None:
    """Check existing install-home ancestors without following symlinks."""
    current = path.parent
    while True:
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            st = None
        except OSError as exc:
            raise InstallError("cannot inspect install home ancestor") from exc
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise InstallError("symlink in install home ancestor")
            if not stat.S_ISDIR(st.st_mode):
                raise InstallError("install home ancestor is not a directory")
            if st.st_uid not in {os.geteuid(), 0}:
                raise InstallError("install home ancestor has an unsafe owner")
        parent = current.parent
        if parent == current:
            break
        current = parent


def _validate_regular_source(path: Path) -> None:
    _read_verified_source(path)


def _default_home_dir() -> Path:
    try:
        return _path_arg(default_home_dir())
    except ConfigError:
        raise
    except (TypeError, ValueError, RuntimeError) as exc:
        raise ConfigError("home_dir", "invalid_path") from exc
    except Exception as exc:
        raise InstallError("cannot determine default home") from exc


def _effective_home(home: Path | None) -> Path:
    if home is not None:
        return _path_arg(home)
    return _default_home_dir()


def _read_config(path: Path) -> tuple[dict[str, Any], GarakConfig]:
    try:
        raw_bytes = _read_verified_source(path)
        raw = parse_config_bytes(raw_bytes, strict=True)
    except _InstallSourceLimitExceeded as exc:
        raise ConfigError("configuration", "too_large") from exc
    except _InstallSourceNotFound as exc:
        raise ConfigError("configuration", "not_found") from exc
    except _InstallSourceUnreadable as exc:
        raise ConfigError("configuration", "unreadable") from exc
    except ConfigError:
        raise
    try:
        config = GarakConfig.from_dict(raw, strict=True)
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError("configuration", "invalid_object") from exc
    return dict(raw), config


def _materialized_config(raw: dict[str, Any], config: GarakConfig, home: Path) -> bytes:
    """Freeze environment-backed defaults into the installed config."""
    normalized = dict(raw)
    normalized["home_dir"] = os.fspath(home)
    defaults: dict[str, Any] = {
        "listeners": [{"host": item.host, "port": item.port} for item in config.listeners],
        "vault_url": config.vault_url,
        "vault_account": config.vault_account,
        "bw_binary": config.bw_binary,
        "vault_ca_cert": os.fspath(config.vault_ca_cert) if config.vault_ca_cert is not None else None,
        "keychain_service": config.keychain_service,
        "keychain_account": config.keychain_account,
        "keychain_helper": os.fspath(config.keychain_helper) if config.keychain_helper is not None else None,
    }
    for key, value in defaults.items():
        normalized.setdefault(key, value)
    for key in ("vault_ca_cert", "master_file"):
        value = normalized.get(key)
        if isinstance(value, str) and value and not os.path.isabs(value):
            normalized[key] = os.fspath(_absolute_without_resolving(Path(value)))
    bw_binary = normalized.get("bw_binary")
    if (
        isinstance(bw_binary, str)
        and bw_binary
        and not os.path.isabs(bw_binary)
        and ("/" in bw_binary or "\\" in bw_binary or bw_binary in {".", ".."})
    ):
        normalized["bw_binary"] = os.fspath(
            _absolute_without_resolving(Path(bw_binary))
        )
    # Keep the installed representation compact.  The source can be close to
    # the shared cap while materializing defaults; pretty-printing that result
    # can create an unreadable destination even though the source was valid.
    return (
        json.dumps(
            normalized,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _service_python(value: str | Path | None) -> str:
    if value is None:
        return _absolute_without_resolving(Path(sys.executable)).as_posix()
    text = os.fspath(value)
    if not text:
        raise InstallError("python path is empty")
    if os.path.isabs(text):
        return _absolute_without_resolving(Path(text)).as_posix()
    return text


def _source_tree() -> tuple[Path, Path] | None:
    module_root = Path(__file__).absolute().parent.parent
    if (module_root / "garak").is_dir() and (module_root.parent / "bin").is_dir():
        return module_root.parent, module_root
    return None


def _service_details(
    *,
    config_path: Path,
    release_dir: Path | None,
    python: str | Path | None,
) -> tuple[tuple[str, ...], Path, dict[str, str]]:
    interpreter = _service_python(python)
    env: dict[str, str] = {"NODE_NO_WARNINGS": "1", "PYTHONUNBUFFERED": "1"}
    if release_dir is not None:
        release = _path_arg(release_dir)
        executable = release / "bin" / "garakd"
        return (
            (interpreter, os.fspath(executable), "--config", os.fspath(config_path)),
            release,
            env,
        )

    invocation = Path(sys.argv[0]) if sys.argv and sys.argv[0] else None
    candidates: list[Path] = []
    if invocation is not None:
        candidates.append(_absolute_without_resolving(invocation).with_name("garakd"))
    candidates.append(Path(interpreter).parent / "garakd")
    for candidate in candidates:
        try:
            if candidate.is_file():
                return (
                    (interpreter, os.fspath(candidate), "--config", os.fspath(config_path)),
                    _absolute_without_resolving(candidate.parent.parent),
                    env,
                )
        except OSError:
            continue

    source = _source_tree()
    if source is not None:
        project_root, _module_root = source
        executable = project_root / "bin" / "garakd"
        return (
            (interpreter, os.fspath(executable), "--config", os.fspath(config_path)),
            project_root,
            env,
        )

    return (
        (interpreter, "-m", "garak.server", "--config", os.fspath(config_path)),
        _absolute_without_resolving(Path.cwd()),
        env,
    )


def _render_plist(
    *,
    label: str,
    service_argv: tuple[str, ...],
    working_directory: Path,
    home_dir: Path,
    service_path: str,
    service_env: dict[str, str],
) -> bytes:
    environment = dict(service_env)
    environment["PATH"] = service_path
    data = {
        "Label": label,
        "ProgramArguments": list(service_argv),
        "WorkingDirectory": os.fspath(working_directory),
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 10,
        "Umask": 0o077,
        "EnvironmentVariables": environment,
        "StandardOutPath": os.fspath(home_dir / "logs" / "stdout.log"),
        "StandardErrorPath": os.fspath(home_dir / "logs" / "stderr.log"),
    }
    return plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=False)


def _render_systemd(
    *,
    label: str,
    service_argv: tuple[str, ...],
    working_directory: Path,
    service_path: str,
    service_env: dict[str, str],
) -> str:
    def _control_safe(value: str) -> str:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            raise InstallError("service value contains control characters")
        return value

    def _token(value: str) -> str:
        escaped = (
            _control_safe(value)
            .replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("%", "%%")
            .replace("$", "$$")
        )
        return f'"{escaped}"'

    working = _control_safe(os.fspath(working_directory)).replace("%", "%%")
    command = " ".join(_token(part) for part in service_argv)
    environment = dict(service_env)
    environment["PATH"] = service_path
    environment_lines = "".join(
        f"Environment={_token(key + '=' + value)}\n"
        for key, value in sorted(environment.items())
    )
    return (
        f"[Unit]\nDescription={label}\n\n"
        "[Service]\nType=simple\n"
        f"ExecStart={command}\n"
        f"WorkingDirectory={working}\n"
        f"{environment_lines}"
        "Restart=on-failure\nUMask=0077\n\n"
        "[Install]\nWantedBy=default.target\n"
    )


def _validate_label(label: str) -> str:
    if not label or "/" in label or "\\" in label or any(ch.isspace() for ch in label):
        raise InstallError("service label is invalid")
    return label


def build_install_plan(
    config_path: Path,
    *,
    home: Path | None = None,
    launch_agent: bool = False,
    service_label: str = "garak",
    release_dir: Path | None = None,
    python: str | Path | None = None,
    service_path: str | None = None,
) -> InstallPlan:
    """Validate configuration and calculate every install side effect."""
    source = _path_arg(config_path)
    raw, config = _read_config(source)
    effective_home = _effective_home(home)
    _validate_home_ancestors(effective_home)
    _validate_destination_chain(effective_home)
    _validate_label(service_label)

    source_paths: list[Path] = [source]

    config_destination = effective_home / "config.json"
    runtime_dirs = tuple(effective_home / name for name in _RUNTIME_DIR_NAMES)
    service_argv, working_directory, service_env = _service_details(
        config_path=config_destination,
        release_dir=release_dir,
        python=python,
    )
    path_value = service_path if service_path is not None else os.environ.get("PATH", os.defpath)
    if not path_value:
        raise InstallError("service PATH is empty")

    plist_path: Path | None = None
    plist_bytes: bytes | None = None
    launchctl_commands: tuple[tuple[str, ...], ...] = ()
    systemd_unit: str | None = None
    if launch_agent:
        if sys.platform == "darwin":
            plist_path = _path_arg(Path.home()) / "Library" / "LaunchAgents" / f"{service_label}.plist"
            _validate_destination_chain(plist_path.parent)
            plist_bytes = _render_plist(
                label=service_label,
                service_argv=service_argv,
                working_directory=working_directory,
                home_dir=effective_home,
                service_path=path_value,
                service_env=service_env,
            )
            domain = f"gui/{os.getuid()}"
            launchctl_commands = (("launchctl", "bootstrap", domain, os.fspath(plist_path)),)
        else:
            systemd_unit = _render_systemd(
                label=service_label,
                service_argv=service_argv,
                working_directory=working_directory,
                service_path=path_value,
                service_env=service_env,
            )

    config_bytes = _materialized_config(raw, config, effective_home)
    # Validate exactly what apply_install_plan would publish.  This preserves
    # the shared byte/depth/strict-field contract and fails before any target
    # directory or existing config can be modified.
    parse_config_bytes(config_bytes, strict=True)
    return InstallPlan(
        config_path=config_destination,
        config_bytes=config_bytes,
        home_dir=effective_home,
        runtime_dirs=runtime_dirs,
        plist_path=plist_path,
        plist_bytes=plist_bytes,
        service_argv=service_argv,
        working_directory=working_directory,
        launchctl_commands=launchctl_commands,
        systemd_unit=systemd_unit,
        source_paths=tuple(source_paths),
    )


def _ensure_sensitive_tree(plan: InstallPlan) -> None:
    _preflight_sensitive_tree(plan)
    _ensure_directory(plan.home_dir, tighten_leaf=True)
    for directory in plan.runtime_dirs:
        _ensure_directory(directory, tighten_leaf=True)


def _preflight_sensitive_tree(plan: InstallPlan) -> None:
    for source in plan.source_paths:
        _validate_regular_source(source) if source == plan.source_paths[0] else _validate_existing_directory_chain(source)
    _validate_destination_chain(plan.home_dir)
    _check_existing_dir_before_tighten(plan.home_dir)
    for directory in plan.runtime_dirs:
        _validate_destination_chain(directory)
        _check_existing_dir_before_tighten(directory)
    _check_existing_lock(plan.home_dir / "state" / "bw-profile.lock")
    _check_existing_file_target(plan.config_path)
    if plan.plist_path is not None:
        _validate_destination_chain(plan.plist_path.parent)
        _check_existing_file_target(plan.plist_path)


def _check_existing_dir_before_tighten(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise InstallError("cannot inspect private directory") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise InstallError("private directory is not a directory")
    if st.st_uid != os.geteuid():
        raise InstallError("private directory has the wrong owner")
    if stat.S_IMODE(st.st_mode) & 0o700 != 0o700:
        raise InstallError("private directory is too restrictive to install safely")


def _write_atomic_restricted(path: Path, data: bytes, *, root: Path | None = None) -> None:
    """Write through a verified parent fd and atomically replace its child."""
    del root  # Kept for compatibility with the previous private helper API.
    parent_fd = _open_existing_directory(path.parent, require_owner=True)
    temp_name = f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = -1
    try:
        existing_mode = 0o600
        try:
            existing_fd = os.open(
                path.name,
                _file_flags(os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)),
                dir_fd=parent_fd,
            )
        except FileNotFoundError:
            existing_fd = -1
        else:
            try:
                existing_st = os.fstat(existing_fd)
                if not stat.S_ISREG(existing_st.st_mode) or existing_st.st_uid != os.geteuid():
                    raise InstallError("sensitive installation file is unsafe")
                existing_mode = stat.S_IMODE(existing_st.st_mode) & 0o600
            finally:
                os.close(existing_fd)
        flags = _file_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
        os.fchmod(fd, existing_mode)
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            offset += os.write(fd, view[offset:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)
        installed_fd = os.open(path.name, _file_flags(os.O_RDONLY), dir_fd=parent_fd)
        try:
            installed_st = os.fstat(installed_fd)
            if (
                not stat.S_ISREG(installed_st.st_mode)
                or installed_st.st_uid != os.geteuid()
                or stat.S_IMODE(installed_st.st_mode) & 0o077
            ):
                raise InstallError("installed file failed private-mode validation")
        finally:
            os.close(installed_fd)
    except InstallError:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    except Exception as exc:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise InstallError("atomic installation write failed") from exc
    finally:
        os.close(parent_fd)


def _check_existing_file_target(
    path: Path, *, existing: os.stat_result | None = None
) -> None:
    if existing is None:
        try:
            existing = os.lstat(path)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise InstallError("cannot inspect installation file") from exc
    if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
        raise InstallError("sensitive installation file is not regular")
    if existing.st_uid != os.geteuid():
        raise InstallError("sensitive installation file has the wrong owner")


def _check_existing_lock(path: Path) -> None:
    try:
        parent_fd = _open_existing_directory(path.parent, require_owner=True)
    except InstallError:
        # A fresh install has no state directory yet.  Re-run the anchored
        # validation so this branch cannot turn a symlink/non-directory into
        # an accepted absence.
        _validate_destination_chain(path.parent)
        if not path.parent.exists():
            return
        raise
    fd = -1
    try:
        fd = os.open(
            path.name,
            _file_flags(os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)),
            dir_fd=parent_fd,
        )
    except FileNotFoundError:
        os.close(parent_fd)
        return
    except OSError as exc:
        os.close(parent_fd)
        raise InstallError("cannot inspect profile lock") from exc
    try:
        existing = os.fstat(fd)
        if not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.geteuid():
            raise InstallError("profile lock has an unsafe mode")
        if stat.S_IMODE(existing.st_mode) != 0o600:
            raise InstallError("profile lock has an unsafe mode")
    finally:
        os.close(fd)
        os.close(parent_fd)


def _create_profile_lock(path: Path) -> None:
    """Create the profile lock once; never replace a possibly-held inode."""
    parent_fd = _open_existing_directory(path.parent, require_owner=True)
    flags = _file_flags(os.O_RDWR | os.O_CREAT | os.O_EXCL)
    fd = -1
    try:
        fd = os.open(path.name, flags, 0o600, dir_fd=parent_fd)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    except FileExistsError:
        _check_existing_lock(path)
    except OSError as exc:
        raise InstallError("profile lock could not be created") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(parent_fd)


def apply_install_plan(plan: InstallPlan) -> None:
    """Create private state and atomically install config/service artifacts."""
    # Revalidate the exact bytes at the final write boundary too.  A caller
    # cannot turn a previously valid plan into an unreadable destination by
    # mutating its byte payload between planning and apply.
    parse_config_bytes(plan.config_bytes, strict=True)
    _ensure_sensitive_tree(plan)
    # Re-open every source chain after the destination tree has been prepared;
    # a caller may have swapped an ancestor between planning and apply.
    for source in plan.source_paths:
        if source == plan.source_paths[0]:
            _validate_regular_source(source)
        else:
            _validate_existing_directory_chain(source)
    _write_atomic_restricted(
        plan.config_path,
        plan.config_bytes,
        root=plan.home_dir,
    )
    _create_profile_lock(plan.home_dir / "state" / "bw-profile.lock")
    if plan.plist_path is not None and plan.plist_bytes is not None:
        _validate_destination_chain(plan.plist_path.parent)
        _ensure_directory(plan.plist_path.parent)
        _write_atomic_restricted(plan.plist_path, plan.plist_bytes)


def _write_line(stream: TextIO, value: str) -> None:
    stream.write(value)
    if not value.endswith("\n"):
        stream.write("\n")


def _write_config_error(stream: TextIO, exc: ConfigError) -> None:
    rendered = render_config_error(exc)
    stream.write(rendered)
    if not rendered.endswith("\n"):
        stream.write("\n")


def _print_plan(plan: InstallPlan, stream: TextIO) -> None:
    _write_line(stream, f"home: {plan.home_dir} (mode 0700)")
    _write_line(stream, f"config: {plan.config_path} (mode 0600)")
    for directory in plan.runtime_dirs:
        _write_line(stream, f"directory: {directory} (mode 0700)")
    _write_line(stream, f"profile lock: {plan.home_dir / 'state' / 'bw-profile.lock'} (mode 0600)")
    if plan.plist_path is not None:
        _write_line(stream, f"launch-agent: {plan.plist_path} (mode 0600)")
        for command in plan.launchctl_commands:
            _write_line(stream, shlex.join(command))
    if plan.systemd_unit is not None:
        _write_line(stream, "systemd user unit:")
        _write_line(stream, plan.systemd_unit)


def _run_launchctl(plan: InstallPlan) -> int:
    for command in plan.launchctl_commands:
        try:
            result = subprocess.run(
                command,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired):
            return 1
        if result.returncode != 0:
            diagnostic = result.stderr
            if isinstance(diagnostic, bytes):
                diagnostic = diagnostic.decode("utf-8", errors="replace")
            if isinstance(diagnostic, str) and "service already loaded" in diagnostic.casefold():
                continue
            return 1
    return 0


def run_install(
    config_path: Path,
    *,
    home: Path | None = None,
    launch_agent: bool = False,
    dry_run: bool = False,
    apply: bool = False,
    service_label: str = "garak",
    release_dir: Path | None = None,
    python: str | Path | None = None,
    service_path: str | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run an install while keeping diagnostics and failures non-sensitive."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    if dry_run and apply:
        _write_line(err, "error: --dry-run and --apply cannot be combined")
        return 2
    if apply and not launch_agent:
        _write_line(err, "error: --apply requires --launch-agent")
        return 2
    try:
        plan = build_install_plan(
            config_path,
            home=home,
            launch_agent=launch_agent,
            service_label=service_label,
            release_dir=release_dir,
            python=python,
            service_path=service_path,
        )
    except ConfigError as exc:
        _write_config_error(err, exc)
        return 2
    except Exception:  # noqa: BLE001 - sanitize all planning diagnostics
        _write_line(err, "error: invalid install configuration")
        return 2

    if dry_run:
        _write_line(out, "dry-run plan:")
        _print_plan(plan, out)
        return 0

    try:
        apply_install_plan(plan)
    except Exception:  # noqa: BLE001 - sanitize all filesystem diagnostics
        _write_line(err, "error: install failed")
        return 1

    if plan.plist_path is not None:
        _write_line(out, f"launch-agent: {plan.plist_path}")
        for command in plan.launchctl_commands:
            _write_line(out, shlex.join(command))
    if plan.systemd_unit is not None:
        _write_line(out, "systemd user unit:")
        _write_line(out, plan.systemd_unit)

    launch_status = 0
    if apply and plan.launchctl_commands:
        launch_status = _run_launchctl(plan)
        if launch_status != 0:
            _write_line(err, f"launchctl: exit status {launch_status}")

    doctor_status = 1
    try:
        from garak.doctor import run_doctor

        doctor_status = int(
            run_doctor(
                plan.home_dir,
                config_path=plan.config_path,
                json_output=False,
                supervisor_path=plan.plist_path,
                supervisor_definition=(plan.plist_bytes or plan.systemd_unit),
                service_label=service_label,
            )
        )
    except Exception:  # noqa: BLE001 - doctor must not leak implementation errors
        _write_line(err, "doctor: unavailable")
    _write_line(out, f"doctor: exit status {doctor_status}")
    if launch_status != 0:
        return 1
    return 0 if doctor_status == 0 else 1
