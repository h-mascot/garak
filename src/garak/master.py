"""Master password providers: dedicated Keychain helper (default), opt-in file, and legacy ctypes fallback."""

from __future__ import annotations

import ctypes
import os
import signal
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Protocol

from garak.errors import MasterUnavailableError, SecurityPathError
from garak.security import validate_private_file

DEFAULT_HELPER_TIMEOUT_SECONDS = 10.0


class MasterProvider(Protocol):
    """Provides the vault master password without ever logging or searching alternates."""

    def get_master(self) -> str: ...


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

    def get_master(self) -> str:
        validate_keychain_helper_path(self._helper_path)

        cmd = [
            str(self._helper_path),
            "--service",
            self._service,
            "--account",
            self._account,
        ]
        env = {"PATH": "/usr/bin:/bin"}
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
            stdout, stderr = proc.communicate(timeout=self._timeout)
        except subprocess.TimeoutExpired as exc:
            exc.output = None
            exc.stderr = None
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            while pipe.read(65536):
                                pass
                        except OSError:
                            pass
                        finally:
                            try:
                                pipe.close()
                            except OSError:
                                pass
            finally:
                try:
                    proc.wait(timeout=5.0)
                except Exception:
                    pass
            raise MasterUnavailableError("keychain_helper_timeout") from None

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

    def get_master(self) -> str:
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

    def get_master(self) -> str:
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

    def get_master(self) -> str:
        self.call_count += 1
        if self.fail_reason is not None:
            raise MasterUnavailableError(self.fail_reason)
        if not self.master:
            raise MasterUnavailableError("missing_master")
        return self.master
