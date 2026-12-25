"""Master password providers: dedicated Keychain helper (default), opt-in file, and legacy ctypes fallback."""

from __future__ import annotations

import ctypes
import inspect
import math
import os
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Protocol

from garak.errors import MasterUnavailableError, SecurityPathError
from garak.security import validate_private_file

DEFAULT_HELPER_TIMEOUT_SECONDS = 10.0
HELPER_MAX_STDOUT_BYTES = 64 * 1024
HELPER_MAX_STDERR_BYTES = 64 * 1024


class _ChildOutputLimit(Exception):
    """The bounded child reader observed more output than its contract allows."""


def _communicate_bounded(
    process: subprocess.Popen[bytes],
    *,
    deadline: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    input_bytes: bytes | None = None,
) -> tuple[int | None, bytes, bytes]:
    """Read both child pipes incrementally until an absolute deadline.

    Capturing with ``communicate`` is unsafe for a noisy helper because output
    grows without bound while the child is running.  This reader caps each
    stream, kills the process group on timeout/overflow, and bounds reaping.
    """
    selector = selectors.DefaultSelector()
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_size = 0
    stderr_size = 0
    timed_out = False
    overflowed = False

    def stop_child() -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                process.kill()
            except OSError:
                pass
        try:
            # Reaping is cleanup, not a fresh grace period.  Allow a brief
            # bounded reap after SIGKILL so the kernel finishes collecting the
            # child before returning, without spending a full extra second.
            process.wait(timeout=max(0.05, deadline - time.monotonic()))
        except (OSError, subprocess.TimeoutExpired):
            pass

    try:
        assert process.stdout is not None
        assert process.stderr is not None
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        if input_bytes is not None:
            assert process.stdin is not None
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        input_offset = 0
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = selector.select(remaining)
            if not events:
                timed_out = True
                break
            for key, _ in events:
                if key.data == "stdin":
                    try:
                        input_offset += os.write(key.fileobj.fileno(), input_bytes[input_offset:input_offset + 65536])
                    except (BrokenPipeError, OSError):
                        input_offset = len(input_bytes)
                    if input_offset == len(input_bytes):
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                    continue
                try:
                    data = os.read(key.fileobj.fileno(), 65536)
                except (BlockingIOError, OSError):
                    data = b""
                if not data:
                    try:
                        selector.unregister(key.fileobj)
                    except (KeyError, ValueError):
                        pass
                    try:
                        key.fileobj.close()
                    except OSError:
                        pass
                    continue
                if key.data == "stdout":
                    stdout_size += len(data)
                    if stdout_size > max_stdout_bytes:
                        overflowed = True
                        break
                    stdout_chunks.append(data)
                else:
                    stderr_size += len(data)
                    if stderr_size > max_stderr_bytes:
                        overflowed = True
                        break
                    stderr_chunks.append(data)
            if timed_out or overflowed:
                break
    except (OSError, ValueError):
        timed_out = True
    finally:
        if timed_out or overflowed:
            stop_child()
        elif process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                stop_child()
            else:
                try:
                    process.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    stop_child()
        for key in list(selector.get_map().values()):
            try:
                selector.unregister(key.fileobj)
            except (KeyError, ValueError):
                pass
            try:
                key.fileobj.close()
            except OSError:
                pass
        selector.close()

    if overflowed:
        del stdout_chunks, stderr_chunks
        raise _ChildOutputLimit from None
    if timed_out:
        del stdout_chunks, stderr_chunks
        raise subprocess.TimeoutExpired(process.args, 0) from None
    return process.returncode, b"".join(stdout_chunks), b"".join(stderr_chunks)


class MasterProvider(Protocol):
    """Provides the vault master password without ever logging or searching alternates."""

    def get_master(self, *, timeout: float | None = None) -> str: ...


def _call_master_provider(
    provider: MasterProvider,
    timeout: float,
    *,
    getter_override: Any | None = None,
    release_gate: threading.Lock | None = None,
) -> str:
    """Run one provider call behind a bounded compatibility boundary."""
    if not math.isfinite(timeout) or timeout <= 0:
        if release_gate is not None:
            release_gate.release()
        raise MasterUnavailableError("master_provider_timeout")

    call_deadline = time.monotonic() + timeout
    getter = getter_override or getattr(provider, "get_master", None)
    if not callable(getter):
        if release_gate is not None:
            release_gate.release()
        raise MasterUnavailableError("master_provider_invalid")

    try:
        parameters = inspect.signature(getter).parameters.values()
    except (TypeError, ValueError):
        # Opaque/builtin callables cannot be inspected safely.  Calling the
        # legacy shape avoids a speculative first call and is still bounded.
        accepts_timeout = False
        timeout_positional = False
    else:
        timeout_parameter = next(
            (item for item in parameters if item.name == "timeout"), None
        )
        accepts_timeout = timeout_parameter is not None and (
            timeout_parameter.kind
            in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        )
        timeout_positional = timeout_parameter is not None and (
            timeout_parameter.kind == inspect.Parameter.POSITIONAL_ONLY
        )
        if not accepts_timeout and not timeout_positional:
            accepts_timeout = any(
                item.kind == inspect.Parameter.VAR_KEYWORD for item in parameters
            )

    result: list[str] = []
    failure: list[BaseException] = []
    done = threading.Event()

    def invoke() -> None:
        try:
            if timeout_positional:
                value = getter(timeout)
            elif accepts_timeout:
                value = getter(timeout=timeout)
            else:
                value = getter()
            if not isinstance(value, str) or not value:
                raise MasterUnavailableError("master_provider_invalid_result")
            result.append(value)
        except BaseException as exc:
            # The boundary must relay provider-specific VaultError reasons,
            # while still preserving unexpected failures for the caller.
            failure.append(exc)
        finally:
            if release_gate is not None:
                release_gate.release()
            done.set()

    thread = threading.Thread(target=invoke, name="garak-master-provider", daemon=True)
    try:
        thread.start()
    except BaseException:
        if release_gate is not None:
            release_gate.release()
        raise
    remaining = call_deadline - time.monotonic()
    if remaining <= 0 or not done.wait(remaining):
        raise MasterUnavailableError("master_provider_timeout")
    if failure:
        raise failure[0]
    if not result:
        raise MasterUnavailableError("master_provider_invalid_result")
    return result[0]


class BoundedMasterProvider:
    """Serialize bounded provider calls so timed-out calls cannot pile up."""

    def __init__(self, provider: MasterProvider) -> None:
        self._provider = provider
        self._inflight = threading.Lock()

    def get_master(self, *, timeout: float | None = None) -> str:
        effective_timeout = (
            DEFAULT_HELPER_TIMEOUT_SECONDS if timeout is None else timeout
        )
        if not math.isfinite(effective_timeout) or effective_timeout <= 0:
            raise MasterUnavailableError("master_provider_timeout")
        if not self._inflight.acquire(blocking=False):
            raise MasterUnavailableError("master_provider_busy")
        return _call_master_provider(
            self._provider,
            effective_timeout,
            release_gate=self._inflight,
        )


def validate_keychain_helper_path(helper_path: Path) -> None:
    """Validate dedicated Keychain helper binary path before execution.

    Requirements:
    - Absolute path
    - Regular file (no symlinks)
    - Owned by current effective UID
    - Not group-writable or world-writable
    - Owner-executable
    """
    if not isinstance(helper_path, Path) or not helper_path.is_absolute():
        raise MasterUnavailableError("keychain_helper_not_absolute")
    try:
        st = os.lstat(helper_path)
    except OSError as exc:
        raise MasterUnavailableError("keychain_helper_missing") from exc
    if stat.S_ISLNK(st.st_mode):
        raise MasterUnavailableError("keychain_helper_symlink_rejected")
    if not stat.S_ISREG(st.st_mode):
        raise MasterUnavailableError("keychain_helper_not_regular_file")
    if st.st_uid != os.geteuid():
        raise MasterUnavailableError("keychain_helper_wrong_owner")
    perms = stat.S_IMODE(st.st_mode)
    if perms & 0o022:
        raise MasterUnavailableError("keychain_helper_writable_by_group_or_other")
    if (perms & 0o100) == 0:
        raise MasterUnavailableError("keychain_helper_not_executable")


class KeychainHelperMasterProvider:
    """Default master provider: runs the dedicated signed native Keychain helper binary.

    Avoids granting the shared Homebrew Python interpreter Keychain ACL access.
    Runs the helper directly (no shell) with a minimal environment, captures raw
    password bytes via private pipe with a bounded timeout, never logs stdout/stderr,
    and explicitly zeroes temporary mutable buffers before returning.
    """

    def __init__(
        self,
        helper_path: Path,
        service: str,
        account: str,
        *,
        timeout: float = DEFAULT_HELPER_TIMEOUT_SECONDS,
    ) -> None:
        if not service or not account:
            raise ValueError("Keychain service and account must be non-empty")
        if timeout <= 0:
            raise ValueError("Helper timeout must be > 0")
        self._helper_path = helper_path
        self._service = service
        self._account = account
        self._timeout = timeout
        self._inflight = threading.Lock()

    def get_master(self, *, timeout: float | None = None) -> str:
        effective_timeout = self._timeout if timeout is None else timeout
        if not self._inflight.acquire(blocking=False):
            raise MasterUnavailableError("keychain_helper_busy")
        return _call_master_provider(
            self,
            effective_timeout,
            getter_override=self._get_master_unbounded,
            release_gate=self._inflight,
        )

    def _get_master_unbounded(self, timeout: float) -> str:
        validate_keychain_helper_path(self._helper_path)

        helper_timeout = min(self._timeout, timeout)
        if helper_timeout <= 0:
            raise MasterUnavailableError("keychain_helper_timeout")

        cmd = [
            str(self._helper_path),
            "--service",
            self._service,
            "--account",
            self._account,
        ]
        env = {"PATH": "/usr/bin:/bin"}
        helper_deadline = time.monotonic() + helper_timeout
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            raise MasterUnavailableError("keychain_helper_exec_failed") from exc

        try:
            _rc, stdout, stderr = _communicate_bounded(
                proc,
                deadline=helper_deadline,
                max_stdout_bytes=HELPER_MAX_STDOUT_BYTES,
                max_stderr_bytes=HELPER_MAX_STDERR_BYTES,
            )
        except subprocess.TimeoutExpired:
            raise MasterUnavailableError("keychain_helper_timeout") from None
        except _ChildOutputLimit:
            raise MasterUnavailableError("keychain_helper_output_too_large") from None

        # Discard stderr immediately (never log or include in exceptions).
        del stderr
        if proc.returncode != 0:
            del stdout
            raise MasterUnavailableError(f"keychain_helper_exit_{proc.returncode}")

        buf = bytearray(stdout)
        del stdout
        try:
            if len(buf) == 0:
                raise MasterUnavailableError("keychain_helper_empty_master")
            try:
                master = buf.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise MasterUnavailableError("keychain_helper_invalid_utf8") from exc
            if not master:
                raise MasterUnavailableError("keychain_helper_empty_master")
            return master
        finally:
            for idx in range(len(buf)):
                buf[idx] = 0


class KeychainMasterProvider:
    """Legacy in-process macOS Security.framework Keychain provider (NOT RECOMMENDED).

    Retained only as a non-default fallback when `keychain_helper` is explicitly set
    to null. Granting Keychain ACL access to a shared Python interpreter exposes the
    master to every same-user Python process and breaks on Homebrew upgrades. Use
    KeychainHelperMasterProvider (the default) instead.
    """

    def __init__(
        self,
        service: str,
        account: str,
        *,
        security_lib: Any | None = None,
    ) -> None:
        if not service or not account:
            raise ValueError("Keychain service and account must be non-empty")
        self._service = service
        self._account = account
        self._security_lib = security_lib
        self._inflight = threading.Lock()

    def _load_lib(self) -> Any:
        if self._security_lib is not None:
            return self._security_lib
        if sys.platform != "darwin":
            raise MasterUnavailableError("keychain_unsupported_platform")
        try:
            lib = ctypes.CDLL(
                "/System/Library/Frameworks/Security.framework/Security"
            )
        except OSError as exc:
            raise MasterUnavailableError("keychain_framework_unavailable") from exc

        lib.SecKeychainSetUserInteractionAllowed.argtypes = [ctypes.c_bool]
        lib.SecKeychainSetUserInteractionAllowed.restype = ctypes.c_int32

        lib.SecKeychainFindGenericPassword.argtypes = [
            ctypes.c_void_p,  # keychainOrArray (NULL = default)
            ctypes.c_uint32,  # serviceNameLength
            ctypes.c_char_p,  # serviceName
            ctypes.c_uint32,  # accountNameLength
            ctypes.c_char_p,  # accountName
            ctypes.POINTER(ctypes.c_uint32),  # passwordLength
            ctypes.POINTER(ctypes.c_void_p),  # passwordData
            ctypes.c_void_p,  # itemRef (NULL)
        ]
        lib.SecKeychainFindGenericPassword.restype = ctypes.c_int32

        lib.SecKeychainItemFreeContent.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.SecKeychainItemFreeContent.restype = ctypes.c_int32

        self._security_lib = lib
        return lib

    def get_master(self, *, timeout: float | None = None) -> str:
        effective_timeout = (
            DEFAULT_HELPER_TIMEOUT_SECONDS if timeout is None else timeout
        )
        if not self._inflight.acquire(blocking=False):
            raise MasterUnavailableError("keychain_busy")
        return _call_master_provider(
            self,
            effective_timeout,
            getter_override=self._get_master_unbounded,
            release_gate=self._inflight,
        )

    def _get_master_unbounded(self) -> str:
        lib = self._load_lib()
        # Prevent interactive Keychain prompts in unattended LaunchAgent runs.
        try:
            lib.SecKeychainSetUserInteractionAllowed(False)
        except Exception:
            pass

        service_b = self._service.encode("utf-8")
        account_b = self._account.encode("utf-8")
        pw_len = ctypes.c_uint32(0)
        pw_ptr = ctypes.c_void_p(0)

        status = lib.SecKeychainFindGenericPassword(
            None,
            len(service_b),
            service_b,
            len(account_b),
            account_b,
            ctypes.byref(pw_len),
            ctypes.byref(pw_ptr),
            None,
        )
        if status != 0:
            raise MasterUnavailableError(f"keychain_status_{status}")

        try:
            if not pw_ptr.value or pw_len.value == 0:
                raise MasterUnavailableError("keychain_empty_master")
            raw = ctypes.string_at(pw_ptr.value, pw_len.value)
        finally:
            if pw_ptr.value:
                lib.SecKeychainItemFreeContent(None, pw_ptr)

        try:
            master = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MasterUnavailableError("keychain_invalid_utf8") from exc
        if not master:
            raise MasterUnavailableError("keychain_empty_master")
        return master


class PasswordFileMasterProvider:
    """Explicit opt-in boot-volume 0600 file master provider.

    Validates ownership, 0600 permissions, non-symlink, and seekable regular file.
    """

    def __init__(self, path: Path, *, root: Path | None = None) -> None:
        self._path = path
        self._root = root
        self._inflight = threading.Lock()

    def get_master(self, *, timeout: float | None = None) -> str:
        effective_timeout = (
            DEFAULT_HELPER_TIMEOUT_SECONDS if timeout is None else timeout
        )
        if not self._inflight.acquire(blocking=False):
            raise MasterUnavailableError("master_file_busy")
        return _call_master_provider(
            self,
            effective_timeout,
            getter_override=self._get_master_unbounded,
            release_gate=self._inflight,
        )

    def _get_master_unbounded(self) -> str:
        try:
            validate_private_file(self._path, root=self._root)
        except SecurityPathError as exc:
            raise MasterUnavailableError("master_file_invalid") from exc

        try:
            with open(self._path, "rb") as fh:
                if not fh.seekable():
                    raise MasterUnavailableError("master_file_not_seekable")
                raw = fh.read(4096)
        except OSError as exc:
            raise MasterUnavailableError("master_file_unreadable") from exc

        # Strip a single trailing newline only (matching bw --passwordfile semantics).
        if raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]

        try:
            master = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MasterUnavailableError("master_file_invalid_utf8") from exc
        if not master:
            raise MasterUnavailableError("master_file_empty")
        return master


class FakeMasterProvider:
    """In-memory disposable master provider for unit and integration tests."""

    def __init__(
        self, master: str | None = None, *, fail_reason: str | None = None
    ) -> None:
        self.master = master
        self.fail_reason = fail_reason
        self.call_count = 0

    def get_master(self, *, timeout: float | None = None) -> str:
        if timeout is not None and timeout <= 0:
            raise MasterUnavailableError("master_timeout")
        self.call_count += 1
        if self.fail_reason is not None:
            raise MasterUnavailableError(self.fail_reason)
        if not self.master:
            raise MasterUnavailableError("missing_master")
        return self.master
