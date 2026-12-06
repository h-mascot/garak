"""Hermes environment helper coverage with a synthetic Garak CLI."""

from __future__ import annotations

import os
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
HELPER = REPO_ROOT / "examples" / "hermes_env_helper.sh"

# These tests launch real processes (the helper's shell, its Python, and the
# stub client), so every bound that the stub must beat has to hold on a loaded
# host, not only on an idle one. The helper's deadline starts when it launches
# client. On a loaded 18-core host a stub needed more than 0.40 seconds to
# write its first marker in 1 of 25 runs: the helper then killed a client
# that had not started, which is correct, and the test saw no attempt. The
# deadline below leaves that start ample room, and it costs wall time only
# where a test waits for it to pass. Tests of the attempt deadline leave the
# total budget at the helper's default, so a slow host cannot turn the
# expected diagnostic into the budget one.
CLIENT_DEADLINE = 5.0
# Stops a broken helper from holding the suite; never a measured bound.
OUTER_TIMEOUT = 20.0
# Longer than CLIENT_DEADLINE, so a hanging stub is ended by the helper's
# deadline and never by its own exit.
HANG_SECONDS = 30.0


def _load_helper_engine() -> dict[str, Any]:
    """Load the embedded retry policy without launching a child process."""
    source = HELPER.read_text(encoding="utf-8")
    start_marker = "exec python3 -I - <<'PY'\n"
    start = source.index(start_marker) + len(start_marker)
    end = source.rindex("\nPY\n")
    namespace: dict[str, Any] = {"__name__": "hermes_env_helper_test"}
    exec(compile(source[start:end], str(HELPER), "exec"), namespace)
    return namespace


def _make_stub(
    tmp_path: Path,
    *,
    codes: list[int],
    outputs: list[str],
    errors: list[str] | None = None,
    delays: list[float] | None = None,
    hangs: list[bool] | None = None,
) -> tuple[Path, Path]:
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir(parents=True)
    stub_dir = tmp_path / "stub-state"
    stub_dir.mkdir()
    stub = stub_bin / "garak"
    source = [
        "#!/bin/sh",
        "set -eu",
        'stub_dir=${STUB_DIR:?}',
        'count_file="$stub_dir/count"',
        'count=0; [ -f "$count_file" ] && count=$(cat "$count_file")',
        'count=$((count + 1)); printf "%s" "$count" > "$count_file"',
        'printf "" > "$stub_dir/start-$count"',
        'printf "%s" "${GARAK_API_KEY-}" > "$stub_dir/key-$count"',
        'for arg in "$@"; do printf "%s\\n" "$arg" >> "$stub_dir/argv-$count"; done',
        'case "$count" in',
    ]
    for index in range(max(len(codes), len(outputs), len(errors or []), len(delays or []), len(hangs or []))):
        source.extend(
            [
                f"  {index + 1})",
                f"    code={codes[index] if index < len(codes) else 0}",
                f"    output={shlex.quote(outputs[index] if index < len(outputs) else '')}",
                f"    error={shlex.quote((errors or [])[index] if index < len(errors or []) else '')}",
                f"    delay={shlex.quote(str((delays or [])[index] if index < len(delays or []) else 0))}",
                f"    hang={1 if index < len(hangs or []) and (hangs or [])[index] else 0}",
                "    ;;",
            ]
        )
    source.extend(
        [
            "  *) code=0; output=; error=; delay=0; hang=0 ;;",
            "esac",
            '[ "$hang" = 1 ] && { printf "%s" "$output"; printf "%s" "$error" >&2; printf "%s" "$$" > "$stub_dir/pid-$count"; exec sleep "$delay"; }',
            '[ "$delay" = 0 ] || sleep "$delay"',
            'printf "%s" "$output"',
            'printf "%s" "$error" >&2',
            'printf "" > "$stub_dir/end-$count"',
            'exit "$code"',
        ]
    )
    stub.write_text("\n".join(source) + "\n", encoding="utf-8")
    stub.chmod(0o755)
    return stub_bin, stub_dir


def _run_helper(
    tmp_path: Path,
    *,
    codes: list[int],
    outputs: list[str],
    errors: list[str] | None = None,
    delays: list[float] | None = None,
    hangs: list[bool] | None = None,
    env_updates: dict[str, str] | None = None,
    env_remove: tuple[str, ...] = (),
    timeout: float = OUTER_TIMEOUT,
) -> tuple[subprocess.CompletedProcess[bytes], list[dict[str, Any]]]:
    stub_bin, stub_dir = _make_stub(
        tmp_path, codes=codes, outputs=outputs, errors=errors, delays=delays, hangs=hangs
    )
    env = os.environ.copy()
    for name in (
        "GARAK_CLIENT",
        "GARAK_HELPER_KEY",
        "GARAK_HELPER_KEY_FILE",
        "GARAK_HELPER_BULK_FIELD",
        "GARAK_HELPER_ATTEMPTS",
        "GARAK_HELPER_TIMEOUT",
        "GARAK_HELPER_BACKOFF",
        "GARAK_HELPER_BUDGET",
        "HERMES_SECRET_KEY",
    ):
        env.pop(name, None)
    env.update(
        {
            "GARAK_HELPER_ITEM": "fixture/helper-item",
            "GARAK_URL": "fixture-origin",
            "GARAK_HOME": str(tmp_path / "garak-home"),
            "GARAK_HELPER_KEY": "fixture-helper-key",
            "PATH": f"{stub_bin}:{env['PATH']}",
            "PYTHONPATH": "",
            "STUB_DIR": str(stub_dir),
        }
    )
    if env_updates:
        env.update(env_updates)
    for name in env_remove:
        env.pop(name, None)
    result = subprocess.run(
        [str(HELPER)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    count_path = stub_dir / "count"
    count = int(count_path.read_text(encoding="utf-8")) if count_path.exists() else 0
    records: list[dict[str, Any]] = []
    for index in range(1, count + 1):
        records.append(
            {
                "argv": (stub_dir / f"argv-{index}").read_text(encoding="utf-8").splitlines(),
                "key": (stub_dir / f"key-{index}").read_text(encoding="utf-8"),
                "started": (stub_dir / f"start-{index}").stat().st_mtime_ns,
                "finished": (
                    (stub_dir / f"end-{index}").stat().st_mtime_ns
                    if (stub_dir / f"end-{index}").exists()
                    else None
                ),
                # Written last, once the output is out and the stub is about to
                # hang. Absent when the stub never got that far.
                "pid": (
                    int((stub_dir / f"pid-{index}").read_text(encoding="utf-8"))
                    if (stub_dir / f"pid-{index}").exists()
                    else None
                ),
            }
        )
    return result, records


def _process_exited(pid: int, until: float) -> bool:
    """True once the process is gone, provided that happens before `until`."""
    while time.monotonic() < until:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            # Observed too late to count: the stub may simply have run out its
            # sleep.
            return time.monotonic() < until
        except PermissionError:
            pass
        time.sleep(0.01)
    return False


@pytest.mark.parametrize(
    ("secret_key", "key_file", "expected_output", "expected_args"),
    [
        pytest.param(None, True, "BULK=fixture-value\n", ["get", "--timeout=45", "--", "fixture/helper-item"], id="bulk-key-file"),
        pytest.param("password", False, "fixture-password\n", ["get", "--timeout=45", "--field=password", "--", "fixture/helper-item"], id="single-direct-key"),
    ],
)
def test_helper_success_preserves_exact_stdout_and_argument_contract(
    tmp_path: Path,
    secret_key: str | None,
    key_file: bool,
    expected_output: str,
    expected_args: list[str],
):
    updates = {"HERMES_SECRET_KEY": secret_key} if secret_key else {}
    remove: tuple[str, ...] = ()
    if key_file:
        key_path = tmp_path / "fixture-helper-key"
        key_path.write_text("fixture-helper-key\n", encoding="utf-8")
        key_path.chmod(0o600)
        updates["GARAK_HELPER_KEY_FILE"] = str(key_path)
        remove = ("GARAK_HELPER_KEY",)
    result, records = _run_helper(
        tmp_path,
        codes=[0],
        outputs=[expected_output],
        errors=["fixture client stderr\n"],
        env_updates=updates,
        env_remove=remove,
    )
    assert result.returncode == 0
    assert result.stdout == expected_output.encode()
    assert b"fixture client stderr" not in result.stderr
    assert len(records) == 1
    assert records[0]["argv"] == expected_args
    assert records[0]["key"] == "fixture-helper-key"


def test_helper_retries_transient_exit_with_actual_backoff():
    # Supersedes the wall-clock retry assertion; hard-timeout behavior remains an integration test below.
    engine = _load_helper_engine()
    now = 0.0
    sleeps: list[float] = []
    calls: list[tuple[Any, ...]] = []
    responses = iter(
        [
            (6, b"partial value\n", False, False),
            (0, b"retry-success\n", False, False),
        ]
    )

    def monotonic() -> float:
        return now

    def sleep(seconds: float) -> None:
        nonlocal now
        sleeps.append(seconds)
        now += seconds

    def run_once(*args: Any) -> tuple[int, bytes, bool, bool]:
        calls.append(args)
        return next(responses)

    status, output = engine["_retry_attempts"](
        "synthetic-garak",
        "synthetic/helper-item",
        None,
        "synthetic-helper-key",
        "synthetic-home",
        3,
        0.40,
        0.08,
        2.0,
        started=0.0,
        monotonic=monotonic,
        sleep=sleep,
        run_once=run_once,
    )

    assert status == "ok"
    assert output == b"retry-success\n"
    assert sleeps == [0.08]
    assert len(calls) == 2
    assert calls[0] == (
        "synthetic-garak",
        "synthetic/helper-item",
        None,
        "synthetic-helper-key",
        "synthetic-home",
        0.4,
    )
    assert calls[1] == calls[0]


def test_helper_exhaustion_discards_partial_output_and_client_stderr(tmp_path: Path):
    # Both launches must start and finish inside their own attempt deadline.
    result, records = _run_helper(
        tmp_path,
        codes=[6, 6],
        outputs=["partial one", "partial two"],
        errors=["fixture-client-one\n", "fixture-client-two\n"],
        env_updates={
            "GARAK_HELPER_ATTEMPTS": "2",
            "GARAK_HELPER_TIMEOUT": str(CLIENT_DEADLINE),
            "GARAK_HELPER_BACKOFF": "0.01",
        },
    )
    assert result.returncode == 4
    assert result.stdout == b""
    assert b"fixture-client" not in result.stderr
    assert result.stderr == b"helper_attempts_exhausted\n"
    assert len(records) == 2
    # Each child reached its final write. The exit code is proven by the
    # in-process companion test below.
    assert all(record["finished"] is not None for record in records)


def test_helper_exhaustion_comes_from_clients_that_exit_on_their_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # The helper reports the same diagnostic for a client it killed at the
    # deadline and for one that exits 6, so the test above cannot tell the two
    # apart from outside. Run the helper's real attempt against the real stub
    # in-process and read what the helper saw on each attempt.
    stub_bin, stub_dir = _make_stub(tmp_path, codes=[6, 6], outputs=["one", "two"])
    monkeypatch.setenv("STUB_DIR", str(stub_dir))
    engine = _load_helper_engine()
    seen: list[tuple[Any, ...]] = []

    def run_once(*args: Any) -> tuple[Any, ...]:
        result = engine["_run_once"](*args)
        seen.append(result)
        return result

    status, _ = engine["_retry_attempts"](
        str(stub_bin / "garak"),
        "fixture/helper-item",
        None,
        "fixture-helper-key",
        str(tmp_path),
        2,
        CLIENT_DEADLINE,
        0.01,
        engine["DEFAULT_BUDGET"],
        started=time.monotonic(),
        monotonic=time.monotonic,
        sleep=time.sleep,
        run_once=run_once,
    )
    assert status == "exhausted"
    # Exit code, captured output, timed out, overflowed: each client ran to
    # its own exit.
    assert seen == [(6, b"one", False, False), (6, b"two", False, False)]


def test_helper_budget_shorter_than_attempt_returns_before_client_launch(tmp_path: Path):
    result, records = _run_helper(
        tmp_path,
        codes=[0],
        outputs=["should-not-run"],
        env_updates={
            "GARAK_HELPER_ATTEMPTS": "3",
            "GARAK_HELPER_TIMEOUT": "0.20",
            "GARAK_HELPER_BUDGET": "0.10",
        },
    )
    assert result.returncode == 5
    assert result.stdout == b""
    assert result.stderr == b"helper_budget_exhausted\n"
    assert records == []


@pytest.mark.parametrize("missing", ["GARAK_HELPER_ITEM", "GARAK_URL"])
def test_helper_missing_required_configuration_has_no_client_call(tmp_path: Path, missing: str):
    result, records = _run_helper(
        tmp_path,
        codes=[0],
        outputs=["should-not-run"],
        env_updates={missing: ""},
    )
    assert result.returncode == 3
    assert result.stdout == b""
    assert result.stderr == b"helper_config_error\n"
    assert records == []


def test_helper_hard_timeout_kills_client_and_discards_output(tmp_path: Path):
    # Taken before launch. The stub sleeps HANG_SECONDS once it is up, so it
    # cannot exit on its own before launch plus HANG_SECONDS: a process still
    # alive at the cutoff, a second earlier, was never killed.
    cutoff = time.monotonic() + HANG_SECONDS - 1.0
    result, records = _run_helper(
        tmp_path,
        codes=[0],
        outputs=["late partial output"],
        errors=["fixture late stderr\n"],
        delays=[HANG_SECONDS],
        hangs=[True],
        env_updates={
            "GARAK_HELPER_ATTEMPTS": "1",
            "GARAK_HELPER_TIMEOUT": str(CLIENT_DEADLINE),
        },
    )
    assert result.returncode == 4
    assert result.stdout == b""
    assert b"fixture late stderr" not in result.stderr
    assert result.stderr == b"helper_attempts_exhausted\n"
    assert len(records) == 1
    # The stub was up, had written its output and was hanging: the helper
    # killed it and it is gone.
    assert records[0]["pid"] is not None
    assert _process_exited(records[0]["pid"], cutoff)


@pytest.mark.parametrize("mode, accepted", [(0o400, True), (0o700, False)])
def test_helper_key_file_requires_owner_readable_mode(
    tmp_path: Path, mode: int, accepted: bool
):
    key_path = tmp_path / "fixture-key"
    key_path.write_text("fixture-helper-key\n", encoding="utf-8")
    key_path.chmod(mode)
    result, records = _run_helper(
        tmp_path,
        codes=[0],
        outputs=["fixture-value\n"],
        env_updates={"GARAK_HELPER_KEY_FILE": str(key_path)},
        env_remove=("GARAK_HELPER_KEY",),
    )
    if accepted:
        assert result.returncode == 0
        assert result.stdout == b"fixture-value\n"
        assert len(records) == 1
    else:
        assert result.returncode == 3
        assert result.stdout == b""
        assert result.stderr == b"helper_config_error\n"
        assert records == []


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_helper_rejects_child_output_over_64_kib(tmp_path: Path, stream: str):
    output = "x" * (64 * 1024 + 1)
    result, records = _run_helper(
        tmp_path,
        codes=[0],
        outputs=[output] if stream == "stdout" else ["ok\n"],
        errors=[output] if stream == "stderr" else None,
        env_updates={
            "GARAK_HELPER_ATTEMPTS": "1",
            "GARAK_HELPER_TIMEOUT": str(CLIENT_DEADLINE),
        },
    )
    assert result.returncode == 4
    assert result.stdout == b""
    assert result.stderr == b"helper_output_limit\n"
    assert len(records) == 1
