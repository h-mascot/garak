#!/usr/bin/env python3
"""Live-verify the profile validator against the installed Bitwarden CLI.

Runs the real ``bw`` in a throwaway ``BITWARDENCLI_APPDATA_DIR`` (never Garak's
own profile, never ``~/.garak``, no server and no credential) and checks that
``garak.bw_profile.validate_profile_file`` agrees with ``bw status
--nointeraction`` on every state the CLI can reach offline:

* the blank default ``bw status`` writes for a brand-new profile;
* ``bw config server <url>`` on top of it;
* a synthetic authenticated profile in the CLI's current (``stateVersion`` 74,
  flat-key) layout, built from that blank default with the keys migrations 12,
  38, 45, and 60 define;
* the same profile after ``bw logout``, which leaves the account entry behind
  with an empty email and a lingering refresh token.

For each state ``bw status`` is run with ``--nointeraction`` and its answer
(``unauthenticated`` or not, with ``serverUrl`` and ``userEmail``) is compared
with the validator's verdict and, for the authenticated state, with the
configured server and account.  A disagreement fails the script.

    python3.11 scripts/verify-bw-schema.py [--bw /opt/homebrew/bin/bw]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "src"))

from garak.bw_profile import validate_profile_file  # noqa: E402
from tests.bw_state_fixtures import BW_STATE_VERSION  # noqa: E402

USER_ID = "11111111-1111-4111-8111-000000000074"
EMAIL = "schema-probe@example.invalid"
SERVER = "https://127.0.0.1:18443"  # nothing listens: the CLI's config fetch is refused, status still answers
STATUS_TIMEOUT = 120


class Checks:
    def __init__(self) -> None:
        self.failed = 0

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.failed += 0 if ok else 1
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))
        return bool(ok)


def run_bw(binary: str, appdata: Path, *args: str) -> tuple[int, dict | None, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(appdata.parent),
        "BITWARDENCLI_APPDATA_DIR": str(appdata),
        "NODE_NO_WARNINGS": "1",
    }
    proc = subprocess.run(
        [binary, *args, "--nointeraction"],
        env=env, capture_output=True, text=True, timeout=STATUS_TIMEOUT, check=False, cwd=str(appdata.parent),
    )
    answer: dict | None = None
    if proc.returncode == 0 and proc.stdout.strip().startswith("{"):
        try:
            parsed = json.loads(proc.stdout)
            answer = parsed if isinstance(parsed, dict) else None
        except ValueError:
            answer = None
    return proc.returncode, answer, proc.stderr


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bw", default=shutil.which("bw") or "bw")
    args = parser.parse_args()

    version = subprocess.run([args.bw, "--version"], capture_output=True, text=True, timeout=60, check=False)
    print(f"bw: {args.bw} (version {version.stdout.strip() or 'unknown'})")
    checks = Checks()
    root = Path(tempfile.mkdtemp(prefix="garak-bw-schema-"))
    os.chmod(root, 0o700)
    appdata = root / "bw-profile"
    appdata.mkdir(mode=0o700)
    data_path = appdata / "data.json"
    try:
        # 1. A brand-new profile: `bw status` writes the blank default and answers unauthenticated.
        rc, answer, stderr = run_bw(args.bw, appdata, "status")
        checks.check("bw status initialises a blank default", rc == 0 and answer is not None and answer.get("status") == "unauthenticated", (stderr.splitlines() or [""])[-1][:120])
        blank = json.loads(data_path.read_text(encoding="utf-8"))
        checks.check(
            "blank default is the flat-key layout of the installed CLI",
            blank.get("stateVersion", 0) >= 60
            and {"global_applicationId_appId", "global_config_byServer"} <= set(blank)
            and not any(key.startswith(("global_account_", "user_")) for key in blank),
            f"stateVersion={blank.get('stateVersion')} keys={sorted(blank)}",
        )
        verdict = validate_profile_file(data_path, expected_server_url=SERVER, expected_account=EMAIL)
        checks.check("validator: blank default is unauthenticated", verdict.reason == "unauthenticated", verdict.reason)

        # 2. `bw config server <url>` adds the environment and nothing else.
        rc, _answer, stderr = run_bw(args.bw, appdata, "config", "server", SERVER)
        rc, answer, stderr = run_bw(args.bw, appdata, "status")
        checks.check("bw config server keeps the profile logged out", rc == 0 and answer is not None and answer.get("status") == "unauthenticated", (stderr.splitlines() or [""])[-1][:120])
        configured = json.loads(data_path.read_text(encoding="utf-8"))
        checks.check(
            "bw config server writes global_environment_environment",
            configured.get("global_environment_environment", {}).get("region") == "Self-hosted"
            and configured["global_environment_environment"].get("urls", {}).get("base") == SERVER,
            json.dumps(configured.get("global_environment_environment")),
        )
        verdict = validate_profile_file(data_path, expected_server_url=SERVER, expected_account=EMAIL)
        checks.check("validator: configured-but-logged-out profile is unauthenticated", verdict.reason == "unauthenticated", verdict.reason)

        # 3. A synthetic authenticated profile in the CLI's own layout.
        uid = USER_ID
        configured["global_account_activeAccountId"] = uid
        configured["global_account_accounts"] = {
            uid: {"email": EMAIL, "emailVerified": True, "name": None, "creationDate": "2026-12-13T08:00:00.000Z"}
        }
        configured[f"user_{uid}_token_accessToken"] = "synthetic-schema-probe-access-token|0|synthetic"
        configured[f"user_{uid}_token_refreshToken"] = "synthetic-schema-probe-refresh-token"
        configured[f"user_{uid}_environment_environment"] = configured["global_environment_environment"]
        data_path.write_text(json.dumps(configured), encoding="utf-8")
        os.chmod(data_path, 0o600)
        verdict = validate_profile_file(data_path, expected_server_url=SERVER, expected_account=EMAIL)
        checks.check("validator: synthetic stateVersion 74 profile is authenticated for the configured server", verdict.reason == "ok", verdict.reason)
        rc, answer, stderr = run_bw(args.bw, appdata, "status")
        checks.check(
            "real bw status agrees: locked, on the configured server, as the configured account",
            rc == 0 and answer is not None and answer.get("status") == "locked"
            and answer.get("serverUrl") == SERVER and answer.get("userEmail") == EMAIL and answer.get("userId") == uid,
            json.dumps(answer) if answer else (stderr.splitlines() or [""])[-1][:120],
        )
        checks.check(
            "real bw status did not rewrite the authenticated profile",
            json.loads(data_path.read_text(encoding="utf-8")) == configured,
        )
        verdict = validate_profile_file(data_path, expected_server_url="https://127.0.0.1:19999", expected_account=EMAIL)
        checks.check("validator: the same profile is wrong_server for another configured server", verdict.reason == "wrong_server", verdict.reason)
        verdict = validate_profile_file(data_path, expected_server_url=SERVER, expected_account="other@example.invalid")
        checks.check("validator: the same profile is wrong_account for another configured account", verdict.reason == "wrong_account", verdict.reason)

        # 4. `bw logout`: the account entry survives with an empty email; the refresh token lingers.
        rc, _answer, stderr = run_bw(args.bw, appdata, "logout")
        rc, answer, stderr = run_bw(args.bw, appdata, "status")
        checks.check("real bw status after logout: unauthenticated", rc == 0 and answer is not None and answer.get("status") == "unauthenticated", json.dumps(answer) if answer else (stderr.splitlines() or [""])[-1][:120])
        logged_out = json.loads(data_path.read_text(encoding="utf-8"))
        checks.check(
            "logout leaves the account entry with an empty email and a nulled access token",
            logged_out.get("global_account_accounts", {}).get(uid, {}).get("email") == ""
            and logged_out.get(f"user_{uid}_token_accessToken") is None
            and logged_out.get("global_account_activeAccountId") is None,
            json.dumps({k: v for k, v in logged_out.items() if k.startswith(("global_account", f"user_{uid}_token"))}),
        )
        verdict = validate_profile_file(data_path, expected_server_url=SERVER, expected_account=EMAIL)
        checks.check("validator: logged-out profile is unauthenticated despite the lingering refresh token", verdict.reason == "unauthenticated", verdict.reason)

        checks.check("fixture module tracks the installed CLI's state version", BW_STATE_VERSION == blank.get("stateVersion"), f"fixture={BW_STATE_VERSION} bw={blank.get('stateVersion')}")
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print(f"\nbw schema verification: {'PASS' if checks.failed == 0 else 'FAIL'} ({checks.failed} failed)")
    return 1 if checks.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
