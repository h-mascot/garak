"""Security primitives: path validation, HMAC verifiers, peer UID checks."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import os
import secrets
import socket
import stat
import struct
import sys
from pathlib import Path

from garak.errors import SecurityPathError

KEY_ID_PREFIX = "gk_"
KEY_SECRET_BYTES = 32  # 256-bit cryptographically random secret


def apply_private_umask() -> None:
    """Enforce umask 077 so newly created files/dirs are owner-only."""
    os.umask(0o077)


def _check_no_symlink_components(path: Path, stop_at: Path | None = None) -> None:
    """Reject symlinks at the target path (and within stop_at if provided)."""
    if path.is_symlink():
        raise SecurityPathError(f"Symlink rejected for sensitive path: {path}")
    if stop_at is not None:
        try:
            rel = path.relative_to(stop_at)
        except ValueError:
            return
        cur = stop_at
        if cur.is_symlink():
            raise SecurityPathError(f"Symlink rejected for sensitive root: {cur}")
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise SecurityPathError(f"Symlink rejected in sensitive path: {cur}")


def ensure_private_dir(path: Path, root: Path | None = None) -> Path:
    """Create or validate a private 0700 directory owned by the current UID."""
    _check_no_symlink_components(path, stop_at=root)
    if not path.exists():
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path, 0o700)
    validate_private_dir(path, root=root)
    return path


def validate_private_dir(path: Path, root: Path | None = None) -> None:
    """Validate that path is a real directory owned by euid with mode 0700."""
    _check_no_symlink_components(path, stop_at=root)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SecurityPathError(f"Cannot stat directory {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise SecurityPathError(f"Symlink rejected for directory: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise SecurityPathError(f"Expected directory at {path}")
    if st.st_uid != os.geteuid():
        raise SecurityPathError(
            f"Directory {path} owned by uid {st.st_uid}, expected {os.geteuid()}"
        )
    perms = stat.S_IMODE(st.st_mode)
    if perms & 0o077:
        raise SecurityPathError(
            f"Directory {path} has permissive mode {oct(perms)}, expected 0700"
        )


def validate_private_file(
    path: Path,
    root: Path | None = None,
    *,
    allow_socket: bool = False,
) -> None:
    """Validate that path is a real regular file (or socket), owned by euid, mode 0600."""
    _check_no_symlink_components(path, stop_at=root)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SecurityPathError(f"Cannot stat file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise SecurityPathError(f"Symlink rejected for file: {path}")
    if allow_socket:
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISSOCK(st.st_mode)):
            raise SecurityPathError(f"Expected regular file or socket at {path}")
    else:
        if not stat.S_ISREG(st.st_mode):
            raise SecurityPathError(f"Expected regular file at {path}")
    if st.st_uid != os.geteuid():
        raise SecurityPathError(
            f"File {path} owned by uid {st.st_uid}, expected {os.geteuid()}"
        )
    perms = stat.S_IMODE(st.st_mode)
    if perms & 0o077:
        raise SecurityPathError(
            f"File {path} has permissive mode {oct(perms)}, expected 0600"
        )


def open_private_append(path: Path, root: Path | None = None) -> int:
    """Open a regular 0600 file in append mode with O_NOFOLLOW."""
    _check_no_symlink_components(path, stop_at=root)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityPathError(f"Not a regular file: {path}")
        if st.st_uid != os.geteuid():
            raise SecurityPathError(f"Wrong owner for {path}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise SecurityPathError(f"Permissive mode on {path}")
    except Exception:
        os.close(fd)
        raise
    return fd


def atomic_write_private_file(path: Path, data: bytes, root: Path | None = None) -> None:
    """Atomically write data to a 0600 file using temp file + fsync + rename."""
    validate_private_dir(path.parent, root=root)
    if path.exists() or path.is_symlink():
        validate_private_file(path, root=root)
    tmp_name = f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    tmp_path = path.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_path, path)
    dir_fd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def generate_agent_key() -> tuple[str, bytes, str]:
    """Generate (key_id, raw_secret_bytes, full_bearer_token)."""
    key_id = f"{KEY_ID_PREFIX}{secrets.token_hex(8)}"
    secret_bytes = secrets.token_bytes(KEY_SECRET_BYTES)
    secret_b64 = base64.urlsafe_b64encode(secret_bytes).rstrip(b"=").decode("ascii")
    token = f"{key_id}.{secret_b64}"
    return key_id, secret_bytes, token


def parse_bearer_token(token: str) -> tuple[str, bytes] | None:
    """Parse '<key_id>.<base64url_secret>' into (key_id, secret_bytes) or None."""
    if not token or len(token) > 256:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    key_id, secret_b64 = parts
    if not key_id.startswith(KEY_ID_PREFIX) or len(key_id) != len(KEY_ID_PREFIX) + 16:
        return None
    try:
        int(key_id[len(KEY_ID_PREFIX) :], 16)
    except ValueError:
        return None
    if not secret_b64 or any(c.isspace() for c in secret_b64):
        return None
    pad = "=" * ((4 - len(secret_b64) % 4) % 4)
    try:
        secret_bytes = base64.urlsafe_b64decode((secret_b64 + pad).encode("ascii"))
    except Exception:
        return None
    if len(secret_bytes) != KEY_SECRET_BYTES:
        return None
    return key_id, secret_bytes


def compute_key_verifier(verifier_key: bytes, key_id: str, secret_bytes: bytes) -> str:
    """Compute HMAC-SHA-256 verifier with unambiguous length-prefixed encoding."""
    key_id_bytes = key_id.encode("ascii")
    msg = (
        b"garak-key-verifier-v1\x00"
        + struct.pack(">I", len(key_id_bytes))
        + key_id_bytes
        + struct.pack(">I", len(secret_bytes))
        + secret_bytes
    )
    return hmac.new(verifier_key, msg, hashlib.sha256).hexdigest()


def verify_key_verifier(
    verifier_key: bytes,
    key_id: str,
    secret_bytes: bytes,
    expected_hex: str,
) -> bool:
    """Constant-time verification of an agent key against its stored HMAC verifier."""
    computed = compute_key_verifier(verifier_key, key_id, secret_bytes)
    return hmac.compare_digest(computed, expected_hex)


def compute_name_digest(verifier_key: bytes, raw_name: str) -> str:
    """Keyed digest for correlating unverified/unpermitted names without storing verbatim."""
    raw_bytes = raw_name.encode("utf-8", errors="replace")
    msg = b"garak-name-digest-v1\x00" + struct.pack(">I", len(raw_bytes)) + raw_bytes
    return hmac.new(verifier_key, msg, hashlib.sha256).hexdigest()[:32]


def get_unix_peer_uid(conn: socket.socket) -> int:
    """Return the kernel peer effective UID for a connected Unix domain socket."""
    if sys.platform == "darwin":
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        uid = ctypes.c_uint32()
        gid = ctypes.c_uint32()
        rc = libc.getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid))
        if rc != 0:
            raise OSError(f"getpeereid failed with rc={rc}")
        return int(uid.value)
    if sys.platform.startswith("linux"):
        so_peercred = getattr(socket, "SO_PEERCRED", 17)
        creds = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return int(uid)
    raise OSError(f"Unsupported platform for Unix peer UID check: {sys.platform}")
