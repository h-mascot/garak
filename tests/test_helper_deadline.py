"""Hermes environment helper coverage with a synthetic Garak CLI."""

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path
from typing import Any

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
HELPER = REPO_ROOT / "examples" / "hermes_env_helper.sh"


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
            '[ "$hang" = 1 ] && { printf "%s" "$output"; printf "%s" "$error" >&2; exec sleep "$delay"; }',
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
    timeout: float = 2.0,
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
            }
        )
    return result, records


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
    # Immediate synthetic children still need startup headroom for both launches.
    result, records = _run_helper(
        tmp_path,
        codes=[6, 6],
        outputs=["partial one", "partial two"],
        errors=["fixture-client-one\n", "fixture-client-two\n"],
        env_updates={
            "GARAK_HELPER_ATTEMPTS": "2",
            "GARAK_HELPER_TIMEOUT": "1.25",
            "GARAK_HELPER_BACKOFF": "0.01",
            "GARAK_HELPER_BUDGET": "3.0",
        },
        timeout=5.0,
    )
    assert result.returncode == 4
    assert result.stdout == b""
    assert b"fixture-client" not in result.stderr
    assert result.stderr == b"helper_attempts_exhausted\n"
    assert len(records) == 2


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
    result, records = _run_helper(
        tmp_path,
        codes=[0],
        outputs=["late partial output"],
        errors=["fixture late stderr\n"],
        delays=[0.60],
        hangs=[True],
        env_updates={
            "GARAK_HELPER_ATTEMPTS": "1",
            "GARAK_HELPER_TIMEOUT": "0.40",
            "GARAK_HELPER_BUDGET": "0.60",
        },
        timeout=1.5,
    )
    assert result.returncode == 4
    assert result.stdout == b""
    assert b"fixture late stderr" not in result.stderr
    assert result.stderr == b"helper_attempts_exhausted\n"
    assert len(records) == 1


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
            "GARAK_HELPER_TIMEOUT": "1.0",
            "GARAK_HELPER_BUDGET": "2.0",
        },
    )
    assert result.returncode == 4
    assert result.stdout == b""
    assert result.stderr == b"helper_output_limit\n"
    assert len(records) == 1
