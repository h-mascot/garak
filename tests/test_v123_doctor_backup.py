"""v1.2.3 doctor: the read-only ``vault_profile_backup`` check and the corrupt-profile hint."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.bw_state_fixtures import BW_STATE_VERSION, bw_authenticated, bw_blank_default, bw_logged_out
from tests.test_bw_profile_guard import USER_ID, authenticated_profile, blank_default
from tests.test_install_doctor import (
    _check_rows,
    _chmod,
    _doctor_json,
    _invoke,
    _prepare_doctor_fixture,
    _tree_snapshot,
)

SERVER = "https://127.0.0.1:18223"
ACCOUNT = "fixture@example.invalid"


def _backup(profile: Path) -> Path:
    return profile / "data.json.lkg"


def _write_backup(profile: Path, payload, *, mode: int = 0o600) -> None:
    _backup(profile).write_bytes(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
    _chmod(_backup(profile), mode)


def _doctor(tmp_path: Path, capsys: pytest.CaptureFixture[str], **kwargs):
    config, home, profile, log = _prepare_doctor_fixture(tmp_path, **kwargs)
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    return rc, _check_rows(_doctor_json(out)), (config, home, profile, log), out


def test_fresh_install_has_no_backup_yet_and_that_is_only_a_warning(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    rc, rows, _fixture, out = _doctor(tmp_path, capsys)

    assert rc == 0
    assert rows["vault_profile_backup"]["status"] == "warn"
    assert "not present yet" in rows["vault_profile_backup"]["detail"]
    assert "garakd creates it before the first profile write" in rows["vault_profile_backup"]["detail"]
    assert json.loads(out)["checks"]  # stable JSON shape, one more row than before


def test_valid_backup_is_ok_and_doctor_never_touches_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    _write_backup(profile, authenticated_profile(server=SERVER, email=ACCOUNT))
    before = _tree_snapshot(home)

    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)

    assert rc == 0, err
    rows = _check_rows(_doctor_json(out))
    assert rows["vault_profile_backup"] == {"name": "vault_profile_backup", "status": "ok", "detail": "Bitwarden profile backup is present and authenticated"}
    assert _tree_snapshot(home) == before  # read-only: nothing under the home changed


@pytest.mark.parametrize(
    ("payload", "detail"),
    [
        (blank_default(), "holds an unauthenticated profile"),
        (b"{ truncated", "is corrupt"),
        (authenticated_profile(server="https://127.0.0.1:19999", email=ACCOUNT), "points at the wrong server"),
        (authenticated_profile(server=SERVER, email="other@example.invalid"), "has the wrong account"),
    ],
)
def test_unusable_backup_warns_but_does_not_fail_doctor(tmp_path: Path, capsys: pytest.CaptureFixture[str], payload, detail: str):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    _write_backup(profile, payload)

    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)

    assert rc == 0, err
    row = _check_rows(_doctor_json(out))["vault_profile_backup"]
    assert row["status"] == "warn"
    assert detail in row["detail"]
    assert "garakd replaces it from the next valid profile" in row["detail"]
    assert _backup(profile).read_bytes() == (payload if isinstance(payload, bytes) else json.dumps(payload).encode())


def test_unsafe_backup_fails_doctor(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    _write_backup(profile, authenticated_profile(server=SERVER, email=ACCOUNT), mode=0o644)

    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile_backup"] == {
        "name": "vault_profile_backup",
        "status": "fail",
        "detail": "Bitwarden profile backup is unsafe",
    }

    # A symlink is refused as well; doctor never reads through it.
    _backup(profile).unlink()
    os.symlink(tmp_path / "elsewhere", _backup(profile))
    rc, out, _err = _invoke(["doctor", "--home", str(home), "--config", str(config)], capsys)
    assert rc == 1
    assert "vault_profile_backup: fail" in out


def test_corrupt_profile_names_the_backup_that_garakd_will_restore(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    (profile / "data.json").write_bytes(b'{"status": "locked", "serverUrl": ')
    _chmod(profile / "data.json", 0o600)

    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    row = _check_rows(_doctor_json(out))["vault_profile"]
    assert row["status"] == "fail"
    assert row["detail"] == "Bitwarden profile data is corrupt; no status command was run"

    _write_backup(profile, authenticated_profile(server=SERVER, email=ACCOUNT))
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    row = _check_rows(_doctor_json(out))["vault_profile"]
    assert row["detail"] == (
        "Bitwarden profile data is corrupt; a valid backup is present and garakd restores it at its next start; no status command was run"
    )
    # Doctor itself never repaired anything: the corrupt file and the backup are as they were.
    assert (profile / "data.json").read_bytes() == b'{"status": "locked", "serverUrl": '
    assert json.loads(_backup(profile).read_bytes())["authenticatedAccounts"]


def test_backup_check_is_skipped_when_the_profile_directory_is_unavailable(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    os.chmod(profile, 0o755)

    rc, out, _err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)

    assert rc == 1
    rows = _check_rows(_doctor_json(out))
    assert rows["bw-profile_dir"]["status"] == "fail"
    assert rows["vault_profile_backup"]["status"] == "warn"
    assert "skipped because the Bitwarden profile directory is unavailable" in rows["vault_profile_backup"]["detail"]


# --------------------------------------------------------------------------- #
# The installed CLI's own layout (stateVersion 74, flat keys)
# --------------------------------------------------------------------------- #


def test_backup_in_the_installed_clis_state_version_74_layout_is_ok(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    backup = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER)
    assert backup["stateVersion"] == BW_STATE_VERSION and "authenticatedAccounts" not in backup
    _write_backup(profile, backup)
    before = _tree_snapshot(home)

    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)

    assert rc == 0, err
    rows = _check_rows(_doctor_json(out))
    assert rows["vault_profile"] == {"name": "vault_profile", "status": "ok", "detail": "Bitwarden profile is authenticated and locked"}
    assert rows["vault_profile_backup"] == {"name": "vault_profile_backup", "status": "ok", "detail": "Bitwarden profile backup is present and authenticated"}
    assert _tree_snapshot(home) == before  # read-only: the flat-key backup was not rewritten either


@pytest.mark.parametrize(
    ("payload", "detail"),
    [
        (bw_blank_default(), "holds an unauthenticated profile"),
        (bw_logged_out(USER_ID, server=SERVER), "holds an unauthenticated profile"),
        (bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=None, region="EU"), "points at the wrong server"),
        (bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=None, region="US", cloud_urls={"base": SERVER}), "points at the wrong server"),
        (bw_authenticated(user_id=USER_ID, email="other@example.invalid", server=SERVER), "has the wrong account"),
    ],
)
def test_unusable_state_version_74_backup_warns_but_does_not_fail_doctor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], payload, detail: str
):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    _write_backup(profile, payload)

    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)

    assert rc == 0, err
    row = _check_rows(_doctor_json(out))["vault_profile_backup"]
    assert row["status"] == "warn"
    assert detail in row["detail"]


# --------------------------------------------------------------------------- #
# Every unusable data.json names the backup that repairs it
# --------------------------------------------------------------------------- #

BACKUP_HINT = "a valid backup is present and garakd restores it at its next start"


def test_missing_profile_with_a_backup_names_it_and_runs_no_status(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    (profile / "data.json").unlink()
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == "Bitwarden profile is uninitialized; no status command was run"

    _write_backup(profile, authenticated_profile(server=SERVER, email=ACCOUNT))
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == f"Bitwarden profile is uninitialized; {BACKUP_HINT}; no status command was run"
    assert not (profile / "data.json").exists()  # read-only: doctor restored nothing


def test_non_object_profile_with_a_backup_names_it_and_runs_no_status(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    payload = b'[{"status": "locked"}]\n'
    (profile / "data.json").write_bytes(payload)
    _chmod(profile / "data.json", 0o600)
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == "Bitwarden profile data is invalid; no status command was run"

    _write_backup(profile, bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER))
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == f"Bitwarden profile data is invalid; {BACKUP_HINT}; no status command was run"
    assert (profile / "data.json").read_bytes() == payload


def test_unauthenticated_profile_with_a_backup_names_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="unauthenticated")
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == "Bitwarden profile is unauthenticated"

    _write_backup(profile, authenticated_profile(server=SERVER, email=ACCOUNT))
    before = _tree_snapshot(home)
    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)
    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == f"Bitwarden profile is unauthenticated; {BACKUP_HINT}"
    assert _tree_snapshot(home) == before  # the hint is advisory: doctor itself restores nothing


def test_oversized_profile_with_a_backup_names_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config, home, profile, _log = _prepare_doctor_fixture(tmp_path, status="locked")
    (profile / "data.json").write_bytes(b" " * (64 * 1024 * 1024 + 1))
    _chmod(profile / "data.json", 0o600)
    _write_backup(profile, authenticated_profile(server=SERVER, email=ACCOUNT))

    rc, out, err = _invoke(["doctor", "--home", str(home), "--config", str(config), "--json"], capsys)

    assert rc == 1
    assert _check_rows(_doctor_json(out))["vault_profile"]["detail"] == f"Bitwarden profile data exceeds the read limit; {BACKUP_HINT}; no status command was run"
