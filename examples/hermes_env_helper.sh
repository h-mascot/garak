#!/bin/sh
# Hermes `secrets.command` helper for Garak.
#
# Configuration is environment-only.  Set GARAK_HELPER_ITEM to select the item.
# GARAK_HELPER_KEY_FILE is required unless GARAK_HELPER_KEY supplies the key
# directly (a non-empty GARAK_HELPER_KEY takes precedence; empty injection
# falls back to the file).  A key file must be an owner-readable 0600 or 0400
# regular file owned by the current user; FIFOs, symlinks, and oversized files
# are rejected.  GARAK_HOME defaults to Garak's standard ~/.garak home and
# GARAK_CLIENT defaults to `garak` resolved through PATH.  With an empty
# HERMES_SECRET_KEY this returns the selected item's password (or the named
# GARAK_HELPER_BULK_FIELD, which defaults to the password when unset or blank)
# as a preformatted KEY=VALUE blob.  With a non-empty HERMES_SECRET_KEY it
# requests that exact custom field and returns its value.  GARAK_URL is the
# required broker origin passed through to Garak.
#
# Exit 0 means success.  Exit 3 means a usage or configuration error.
# Exit 4 means the fetch failed with no retry remaining.  Exit 5 means
# the total budget cannot fit the next complete attempt.
#
# The shipped defaults are GARAK_HELPER_ATTEMPTS=3, GARAK_HELPER_TIMEOUT=45,
# GARAK_HELPER_BACKOFF=5 and GARAK_HELPER_BUDGET=170.  Times are in seconds.
# The per-attempt timeout is above a typical cold-cache fetch and below the
# caller's overall budget.
# Three full attempts plus two delays fit below the configured caller cap.
# An active broker fetch may finish after a client disconnect and leave
#     reusable sync state.  Every retry starts its own lookup.  The 5-second
#     backoff gives active work time to finish.
#
# Only transient Garak exit 6 and a hard timeout are retried.  This avoids
# retrying configuration, authorization, missing-item, or rate-limit errors.
# Garak's `--timeout` is a per-socket operation timeout.  The Python subprocess
# timeout below is the hard wall for the whole attempt.
# A small Python 3 stdlib engine provides hard child termination and monotonic
# total/per-attempt deadlines; POSIX shell alone cannot guarantee those bounds
# portably.  Use a direct CLI child so it stays in Hermes' process group and
# can be terminated on cancellation or timeout.  The engine
# captures and discards all failed or partial child output, and only writes a
# successful value to stdout.  Captured stdout and stderr are capped at 64 KiB
# per stream; overflow returns helper_output_limit.  The configured budget
# bounds child attempts, not Python startup, child reaping, or final forwarding.

set -eu
set +x

if [ "$#" -ne 0 ]; then
  printf '%s\n' 'helper_usage_error' >&2
  exit 3
fi

exec python3 -I - <<'PY'
from __future__ import annotations

import math
import os
import selectors
import stat
import subprocess
import sys
import time
from pathlib import Path


DEFAULT_ATTEMPTS = 3
DEFAULT_TIMEOUT = 45.0
DEFAULT_BACKOFF = 5.0
DEFAULT_BUDGET = 170.0

EXIT_OK = 0
EXIT_CONFIG = 3
EXIT_EXHAUSTED = 4
EXIT_BUDGET = 5
TRANSIENT_CLIENT_EXIT = 6
MAX_CAPTURED_BYTES = 64 * 1024


def _diagnostic(label: str) -> None:
    """Write only a fixed, non-secret diagnostic."""
    sys.stderr.write(label + "\n")
    sys.stderr.flush()


def _read_key() -> str | None:
    """Resolve the API key without putting it in argv or diagnostics."""
    injected = os.environ.get("GARAK_HELPER_KEY")
    if injected:
        return injected

    filename = os.environ.get("GARAK_HELPER_KEY_FILE")
    if not filename:
        return None
    try:
        flags = os.O_RDONLY
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(filename, flags)
        try:
            metadata = os.fstat(fd)
            mode = stat.S_IMODE(metadata.st_mode)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_size > 4096
                or mode not in (0o400, 0o600)
                or hasattr(os, "geteuid") and metadata.st_uid != os.geteuid()
            ):
                return None
            with os.fdopen(fd, "rb", closefd=True) as stream:
                fd = -1
                raw = stream.read(4097)
        finally:
            if fd >= 0:
                os.close(fd)
    except (OSError, ValueError):
        return None
    if len(raw) > 4096:
        return None

    # `garak key create` writes the token without a newline, while a protected
    # file made by a shell redirect commonly has one.  Remove only one final
    # line ending to preserve the other key bytes.
    if raw.endswith(b"\n"):
        raw = raw[:-1]
        if raw.endswith(b"\r"):
            raw = raw[:-1]
    if not raw or b"\x00" in raw or b"\r" in raw or b"\n" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _run_once(
    client: str,
    item: str,
    field: str | None,
    key: str,
    home: str,
    timeout: float,
) -> tuple[int | None, bytes, bool, bool]:
    """Run one fresh lookup with bounded output; return exit, bytes, timeout, overflow."""
    argv = [client, "get", f"--timeout={timeout:g}"]
    if field is not None:
        # `--field=<value>` keeps a field beginning with '-' as data.
        argv.append(f"--field={field}")
    # `--` protects a configured item beginning with '-' from argparse.
    argv.extend(("--", item))

    child_env = dict(os.environ)
    child_env["GARAK_API_KEY"] = key
    child_env["GARAK_HOME"] = home
    child_env.pop("GARAK_HELPER_KEY", None)
    child_env.pop("GARAK_HELPER_KEY_FILE", None)

    deadline = time.monotonic() + timeout
    try:
        child = subprocess.Popen(
            argv,
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (OSError, ValueError):
        return None, b"", False, False

    captured = bytearray()
    stderr_size = 0
    timed_out = False
    overflowed = False
    selector = selectors.DefaultSelector()

    def stop_child() -> None:
        if child.poll() is None:
            try:
                child.kill()
            except OSError:
                pass
        try:
            child.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass

    try:
        assert child.stdout is not None
        assert child.stderr is not None
        selector.register(child.stdout, selectors.EVENT_READ, "stdout")
        selector.register(child.stderr, selectors.EVENT_READ, "stderr")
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
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                if key.data == "stdout":
                    if len(captured) + len(data) > MAX_CAPTURED_BYTES:
                        overflowed = True
                        break
                    captured.extend(data)
                else:
                    stderr_size += len(data)
                    if stderr_size > MAX_CAPTURED_BYTES:
                        overflowed = True
                        break
            if timed_out or overflowed:
                break
    except (OSError, ValueError):
        stop_child()
        return None, b"", False, False
    finally:
        if timed_out or overflowed:
            stop_child()
        elif child.poll() is None:
            try:
                child.wait(timeout=max(0.0, deadline - time.monotonic()))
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
        return None, b"", False, True
    if timed_out:
        return None, b"", True, False
    return child.returncode, bytes(captured), False, False


def _retry_attempts(
    client: str,
    item: str,
    field: str | None,
    key: str,
    home: str,
    attempts: int,
    timeout: float,
    backoff: float,
    budget: float,
    *,
    started: float | None = None,
    monotonic=time.monotonic,
    sleep=time.sleep,
    run_once=_run_once,
) -> tuple[str, bytes]:
    """Run bounded retries; clock and runner injection keeps policy testable."""
    deadline = (monotonic() if started is None else started) + budget
    for attempt in range(attempts):
        remaining = deadline - monotonic()
        # Reserve the preceding backoff before starting a retry.  This keeps
        # every launched child wholly inside the total budget.
        required = timeout + (backoff if attempt else 0.0)
        if remaining < required:
            return "budget", b""
        if attempt:
            sleep(backoff)
            remaining = deadline - monotonic()
            if remaining < timeout:
                return "budget", b""

        returncode, stdout, timed_out, overflowed = run_once(
            client,
            item,
            field,
            key,
            home,
            timeout,
        )
        if overflowed:
            return "output_limit", b""
        if not timed_out and returncode == EXIT_OK:
            return "ok", stdout
        if not timed_out and (returncode is None or returncode == 2):
            return "config", b""
        if not timed_out and returncode != TRANSIENT_CLIENT_EXIT:
            return "exhausted", b""

    return "exhausted", b""


def main() -> int:
    item = os.environ.get("GARAK_HELPER_ITEM")
    # Garak itself reports a missing URL as client usage (exit 2).  Translate
    # that required runtime setting to this helper's config exit contract
    # before any attempt is launched.
    if not item or not os.environ.get("GARAK_URL"):
        _diagnostic("helper_config_error")
        return EXIT_CONFIG
    key = _read_key()
    if not key:
        _diagnostic("helper_config_error")
        return EXIT_CONFIG

    try:
        attempts = int(os.environ.get("GARAK_HELPER_ATTEMPTS", str(DEFAULT_ATTEMPTS)))
        timeout = float(os.environ.get("GARAK_HELPER_TIMEOUT", str(DEFAULT_TIMEOUT)))
        backoff = float(os.environ.get("GARAK_HELPER_BACKOFF", str(DEFAULT_BACKOFF)))
        budget = float(os.environ.get("GARAK_HELPER_BUDGET", str(DEFAULT_BUDGET)))
    except (TypeError, ValueError, OverflowError):
        _diagnostic("helper_config_error")
        return EXIT_CONFIG
    if (
        attempts <= 0
        or not math.isfinite(timeout)
        or timeout <= 0
        or not math.isfinite(backoff)
        or backoff < 0
        or not math.isfinite(budget)
        or budget <= 0
    ):
        _diagnostic("helper_config_error")
        return EXIT_CONFIG

    if sys.stdout.isatty():
        _diagnostic("helper_usage_error")
        return EXIT_CONFIG

    client = os.environ.get("GARAK_CLIENT") or "garak"
    home = os.environ.get("GARAK_HOME") or str(Path.home() / ".garak")
    secret_key = os.environ.get("HERMES_SECRET_KEY", "")
    field = secret_key or os.environ.get("GARAK_HELPER_BULK_FIELD") or None
    # The configured budget covers child attempts and retry waits, not helper
    # startup or protected-key validation.
    started = time.monotonic()

    status, stdout = _retry_attempts(
        client,
        item,
        field,
        key,
        home,
        attempts,
        timeout,
        backoff,
        budget,
        started=started,
    )
    if status == "ok":
        try:
            sys.stdout.buffer.write(stdout)
            sys.stdout.buffer.flush()
        except (BrokenPipeError, OSError):
            return EXIT_EXHAUSTED
        return EXIT_OK
    if status == "output_limit":
        _diagnostic("helper_output_limit")
        return EXIT_EXHAUSTED
    if status == "config":
        _diagnostic("helper_config_error")
        return EXIT_CONFIG
    if status == "budget":
        _diagnostic("helper_budget_exhausted")
        return EXIT_BUDGET
    _diagnostic("helper_attempts_exhausted")
    return EXIT_EXHAUSTED


if __name__ == "__main__":
    raise SystemExit(main())
PY
