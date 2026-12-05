"""Tests for the test harness's environment isolation."""

from __future__ import annotations

import shutil
from pathlib import Path

from tests.conftest import make_short_tmpdir


def test_make_short_tmpdir_honours_explicit_tmpdir(
    tmp_path: Path, monkeypatch
) -> None:
    explicit_tmpdir = tmp_path / "fixture-tmp"
    explicit_tmpdir.mkdir()
    monkeypatch.setenv("TMPDIR", str(explicit_tmpdir))
    created = make_short_tmpdir("fixture-short-")
    try:
        assert created.parent == explicit_tmpdir
        assert created.stat().st_mode & 0o777 == 0o700
    finally:
        shutil.rmtree(created)
