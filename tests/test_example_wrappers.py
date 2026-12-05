"""Regression tests for the public example wrappers."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def test_hermes_fetch_terminates_item_argument(tmp_path: Path) -> None:
    wrapper = Path(__file__).resolve().parents[1] / "examples" / "hermes_fetch.sh"
    fake_client = tmp_path / "fixture-garak"
    argv_log = tmp_path / "argv.log"
    fake_client.write_text(
        "#!/bin/sh\n"
        ": > \"$ARG_LOG\"\n"
        "for arg do printf '%s\\n' \"$arg\" >> \"$ARG_LOG\"; done\n"
        "printf 'fixture-value\\n'\n",
        encoding="utf-8",
    )
    fake_client.chmod(0o700)
    result = subprocess.run(
        [
            "/bin/sh",
            "-c",
            f'set -- "-fixture/item" "fixture-field" && . "{wrapper}"',
        ],
        env={**os.environ, "GARAK_BIN": str(fake_client), "ARG_LOG": str(argv_log)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0
    assert argv_log.read_text(encoding="utf-8").splitlines() == [
        "get",
        "--field=fixture-field",
        "--",
        "-fixture/item",
    ]


def test_hermes_fetch_uses_fixed_failure_diagnostic_and_hides_child_stderr(
    tmp_path: Path,
) -> None:
    wrapper = Path(__file__).resolve().parents[1] / "examples" / "hermes_fetch.sh"
    marker = "marker-hermes-child-never-printed"
    fake_client = tmp_path / "synthetic-garak-fail"
    fake_client.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' '{marker}' >&2\n"
        "exit 6\n",
        encoding="utf-8",
    )
    fake_client.chmod(0o700)

    result = subprocess.run(
        [
            "/bin/sh",
            "-c",
            f'set -- "synthetic/item" && . "{wrapper}"',
        ],
        env={**os.environ, "GARAK_BIN": str(fake_client)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
        check=False,
    )

    assert result.returncode == 6
    assert result.stdout == b""
    assert result.stderr == b"garak_fetch_failed\n"
    assert marker.encode() not in result.stderr
