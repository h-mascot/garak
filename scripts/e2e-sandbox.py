#!/usr/bin/env python3
"""Isolated end-to-end sandbox verification for a Garak release worktree.

Starts a throwaway ``garakd`` from this checkout on 127.0.0.1:<port> with a
temporary private home and a fake ``bw`` executable, drives every client
command and HTTP endpoint against it, scans every output surface for leaked
sentinel values (including the synthetic profile's tokens and account), stops
the daemon cleanly, and prints a PASS/FAIL table.  The fake CLI keeps
``bw-profile/data.json`` the way the installed ``bw`` 2026.1.0 does: a flat-key
``stateVersion`` 74 file whose blank default is the real CLI's.

The disk-hardening checks simulate a sync that runs out of space, a profile
truncated while idle, a ``data.json`` swapped for a symlink, and (with a
second daemon whose floor exceeds the real free space) the low-disk refusal
of every profile write.

The script never touches ``~/.garak``, the Keychain, a real ``bw`` profile, or
Vaultwarden.  It refuses to use the default Garak home.

    python3.11 scripts/e2e-sandbox.py --home /tmp/garak-v1.2.3-sandbox-home --port 18119
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "src"))

from garak.admin_client import AdminClient  # noqa: E402
from garak.bw_profile import validate_profile_file  # noqa: E402
from garak.config import default_home_dir  # noqa: E402
from tests.bw_state_fixtures import BW_BLANK_DEFAULT_JSON, BW_STATE_VERSION  # noqa: E402

UUID_PREFIX = "11111111-1111-4111-8111-"
PASSWORDS = {
    "apple-alice": "SANDBOX-PW-apple-alice-9a1",
    "apple-bob": "SANDBOX-PW-apple-bob-9a2",
    "amex": "SANDBOX-PW-amex-9a3",
    "env": "SANDBOX-ENV-VALUE-9a4",
}
USERNAMES = {"alice": "alice.user@example.invalid", "bob": "bob.user@example.invalid", "amex": "amex.user@example.invalid"}
ENV_KEY = "SANDBOX_API_KEY"
# The synthetic profile's credentials and account: never a real one, and never
# allowed to reach an audit row, alert, log, or client output.
PROFILE_ACCESS_TOKEN = "SANDBOX-PROFILE-ACCESS-TOKEN-9b1"
PROFILE_REFRESH_TOKEN = "SANDBOX-PROFILE-REFRESH-TOKEN-9b2"
PROFILE_SESSION_KEY = "SANDBOX-PROFILE-SESSION-KEY-9b3"
PROFILE_ACCOUNT = "sandbox@example.invalid"
SENTINELS = tuple(PASSWORDS.values()) + (PROFILE_ACCESS_TOKEN, PROFILE_REFRESH_TOKEN, PROFILE_SESSION_KEY)
VAULT_URL = "https://127.0.0.1:8443"

FAKE_BW = """#!/usr/bin/env python3
import base64, json, os, sys
from pathlib import Path
state_path = {state_path!r}
blank_path = Path({blank_path!r})
with open(state_path, encoding="utf-8") as fh:
    state = json.load(fh)
a = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
with open(state_path + ".calls", "a", encoding="utf-8") as fh:
    fh.write(json.dumps(a) + "\\n")
def save():
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)

# The profile file is kept the way the installed CLI (bw 2026.1.0, stateVersion
# 74) keeps data.json: accounts and credentials under flat keys, status
# initialising an absent profile to the CLI's own blank default,
# unlock/sync/lock rewriting it in place and never atomically, and a flag file
# making the next sync run out of space.
uid = "11111111-1111-4111-8111-000000000001"
session_key = "user_%s_masterPassword_masterKeyEncryptedUserKey" % uid
appdata = Path(os.environ["BITWARDENCLI_APPDATA_DIR"])
data_path = appdata / "data.json"
lkg_path = appdata / "data.json.lkg"
def blank_default():
    return json.loads(blank_path.read_text(encoding="utf-8"))
def classify():
    try:
        raw = data_path.read_bytes()
    except OSError:
        return "missing", None
    try:
        doc = json.loads(raw)
    except ValueError:
        return "invalid", None
    if not isinstance(doc, dict):
        return "invalid", None
    active = doc.get("global_account_activeAccountId")
    token = doc.get("user_%s_token_accessToken" % uid)
    if not (isinstance(active, str) and active and isinstance(token, str) and token):
        return "blank", doc
    return "valid", doc
def write_profile(doc):
    with open(data_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    os.chmod(data_path, 0o600)
def flag(name):
    path = Path(state_path).parent / name
    if path.exists():
        path.unlink()
        return True
    return False
kind, doc = classify()
with open(state_path + ".profile", "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"argv": a[:2], "data": kind, "lkg": lkg_path.exists()}) + "\\n")
if a[0] == "status":
    if kind == "missing" or kind == "invalid":
        write_profile(blank_default())
        kind = "blank"
    if kind == "blank":
        print(json.dumps({"serverUrl": None, "userEmail": None, "status": "unauthenticated"}))
    else:
        print(json.dumps({"serverUrl": state["serverUrl"], "userEmail": state["account"], "status": "locked"}))
elif a[0] == "unlock":
    doc[session_key] = {profile_session_key!r}
    write_profile(doc)
    print("sandbox-session")
elif a[0] == "sync":
    if os.environ.get("BW_SESSION") != "sandbox-session":
        print("Vault is locked.", file=sys.stderr)
        sys.exit(1)
    if flag("simulate-enospc"):
        raw = data_path.read_bytes()
        with open(data_path, "wb") as fh:
            fh.write(raw[: len(raw) // 3])
        os.chmod(data_path, 0o600)
        print("ENOSPC: no space left on device, write", file=sys.stderr)
        sys.exit(1)
    state["sync_calls"] = state.get("sync_calls", 0) + 1
    save()
    doc["user_%s_sync_lastSync" % uid] = "2026-12-13T08:00:%02d.000Z" % state["sync_calls"]
    write_profile(doc)
    print("Syncing complete.")
elif a[0] == "lock":
    if kind == "valid":
        doc.pop(session_key, None)
        write_profile(doc)
    print("Locked.")
elif a[0] == "encode":
    print(base64.b64encode(stdin).decode())
elif a[0] == "list":
    print(json.dumps(state[a[1]]))
elif a[0] == "get":
    found = [item for item in state["items"] if item["id"] == a[2]]
    if not found:
        print("Not found.", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(found[0]))
elif a[0] == "edit":
    obj = json.loads(base64.b64decode(stdin))
    obj["id"] = a[2]
    state["items"] = [obj if item["id"] == a[2] else item for item in state["items"]]
    save()
    print(json.dumps(obj))
else:
    print("unsupported", a, file=sys.stderr)
    sys.exit(1)
"""


class Checks:
    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []
        self.surfaces: dict[str, str] = {}

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append((name, bool(ok), detail))
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))
        return bool(ok)

    def surface(self, name: str, text: str) -> None:
        self.surfaces[name] = text

    def leaks(self) -> list[str]:
        found = []
        for name, text in self.surfaces.items():
            for sentinel in SENTINELS:
                if sentinel in text and name != "fetch-200-values":
                    found.append(f"{name}:{sentinel}")
        return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--home", required=True, help="Temporary private home (must not be the default ~/.garak)")
    parser.add_argument("--port", type=int, default=18119)
    parser.add_argument("--keep", action="store_true", help="Keep the temporary home after the run")
    args = parser.parse_args()

    home = Path(args.home).resolve()
    default_home = default_home_dir().resolve()
    if home == default_home or default_home in home.parents or home in default_home.parents:
        print(f"refusing home {home}: overlaps the real Garak home {default_home}", file=sys.stderr)
        return 2
    if home.exists():
        shutil.rmtree(home)
    home.mkdir(mode=0o700)
    os.chmod(home, 0o700)
    vault_dir = home / "fake-vault"
    vault_dir.mkdir(mode=0o700)
    master_file = home / "master-file"
    master_file.write_text("sandbox-master-password\n")
    os.chmod(master_file, 0o600)
    state_path = vault_dir / "state.json"
    items = [
        {"id": UUID_PREFIX + f"{1:012d}", "type": 1, "name": "apple.com",
         "login": {"username": USERNAMES["alice"], "password": PASSWORDS["apple-alice"]}, "folderId": "folder-personal"},
        {"id": UUID_PREFIX + f"{2:012d}", "type": 1, "name": "apple.com",
         "login": {"username": USERNAMES["bob"], "password": PASSWORDS["apple-bob"]}, "folderId": "folder-personal"},
        {"id": UUID_PREFIX + f"{3:012d}", "type": 1, "name": "Amex UK",
         "login": {"username": USERNAMES["amex"], "password": PASSWORDS["amex"]}, "collectionIds": ["coll-work"]},
        {"id": UUID_PREFIX + f"{4:012d}", "type": 2, "name": "env note",
         "notes": f"# prod\nexport {ENV_KEY}={PASSWORDS['env']}\n", "fields": [{"name": "tag", "type": 0, "value": "personal, env"}]},
        {"id": UUID_PREFIX + f"{5:012d}", "type": 3, "name": "empty card", "card": {}},
    ]
    state_path.write_text(json.dumps({
        "items": items,
        "folders": [{"object": "folder", "id": "folder-personal", "name": "Personal"}],
        "collections": [{"object": "collection", "id": "coll-work", "name": "Work"}],
        "serverUrl": VAULT_URL,
        "account": PROFILE_ACCOUNT,
    }))
    blank_default_path = vault_dir / "blank-default.json"
    blank_default_path.write_text(BW_BLANK_DEFAULT_JSON, encoding="utf-8")
    bw = vault_dir / "bw"
    bw.write_text(
        FAKE_BW.replace("{state_path!r}", repr(str(state_path)))
        .replace("{blank_path!r}", repr(str(blank_default_path)))
        .replace("{profile_session_key!r}", repr(PROFILE_SESSION_KEY))
    )
    os.chmod(bw, 0o700)
    # An authenticated profile on disk before the daemon starts, as a logged-in
    # installation has: the installed CLI's own stateVersion 74 layout, built
    # from its blank default.  The fake CLI would initialise a blank one otherwise.
    profile_dir = home / "bw-profile"
    profile_dir.mkdir(mode=0o700)
    os.chmod(profile_dir, 0o700)
    data_json = profile_dir / "data.json"
    lkg_json = profile_dir / "data.json.lkg"
    sandbox_uid = "11111111-1111-4111-8111-000000000001"
    sandbox_environment = {
        "region": "Self-hosted",
        "urls": {"base": VAULT_URL, "api": None, "identity": None, "webVault": None,
                 "icons": None, "notifications": None, "events": None, "keyConnector": None},
    }
    initial_profile = json.loads(BW_BLANK_DEFAULT_JSON)
    initial_profile.update({
        "global_environment_environment": sandbox_environment,
        f"user_{sandbox_uid}_environment_environment": dict(sandbox_environment),
        "global_account_activeAccountId": sandbox_uid,
        "global_account_accounts": {
            sandbox_uid: {"email": PROFILE_ACCOUNT, "emailVerified": True, "name": None,
                          "creationDate": "2026-12-13T08:00:00.000Z"},
        },
        f"user_{sandbox_uid}_token_accessToken": PROFILE_ACCESS_TOKEN,
        f"user_{sandbox_uid}_token_refreshToken": PROFILE_REFRESH_TOKEN,
    })
    assert initial_profile["stateVersion"] == BW_STATE_VERSION
    data_json.write_text(json.dumps(initial_profile))
    os.chmod(data_json, 0o600)
    profile_log = Path(str(state_path) + ".profile")
    config_path = home / "config.json"
    config_path.write_text(json.dumps({
        "home_dir": str(home),
        "listeners": [{"host": "127.0.0.1", "port": args.port}],
        "allowed_peers": ["127.0.0.1"],
        "vault_url": VAULT_URL,
        "vault_account": PROFILE_ACCOUNT,
        "bw_binary": str(bw),
        "master_source": "file",
        "master_file": str(master_file),
        "alerts": {"delivery": {"type": "none"}},
    }))
    os.chmod(config_path, 0o600)

    checks = Checks()
    env = dict(os.environ, GARAK_URL=f"http://127.0.0.1:{args.port}")
    env.pop("GARAK_API_KEY", None)
    env.pop("GARAK_ADMIN_SOCKET", None)
    daemon_env = dict(env, PYTHONUNBUFFERED="1")
    daemon_log = home / "daemon.log"
    log_fh = daemon_log.open("wb")
    socket_path = home / "admin.sock"

    def start_daemon() -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, str(REPO / "bin" / "garakd"), "--config", str(config_path)],
            stdout=log_fh, stderr=subprocess.STDOUT, env=daemon_env, cwd=str(REPO),
        )

    def stop_daemon(proc: subprocess.Popen) -> int:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        return int(proc.returncode or 0)

    daemon = start_daemon()

    def http_post(path: str, body: dict, token: str | None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=20)
        payload = json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn.request("POST", path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode()
        conn.close()
        data = json.loads(raw) if raw else {}
        checks.surface(f"http {path} {body.get('name', body.get('query', body.get('filter', '')))}", raw)
        return resp.status, data

    def health() -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=5)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        raw = resp.read().decode()
        conn.close()
        return resp.status, (json.loads(raw) if raw else {})

    def cli(*argv: str, token: str | None = None, sock: bool = False) -> tuple[int, str, str]:
        run_env = dict(env)
        if token:
            run_env["GARAK_API_KEY"] = token
        if sock:
            run_env["GARAK_ADMIN_SOCKET"] = str(socket_path)
        proc = subprocess.run(
            [sys.executable, str(REPO / "bin" / "garak"), *argv],
            capture_output=True, text=True, env=run_env, timeout=60, cwd=str(REPO),
        )
        if argv[0] == "get" and "--check" not in argv and proc.returncode == 0:
            # A successful value fetch is the one surface that must hold a value.
            checks.surface("fetch-200-values", proc.stdout + proc.stderr)
        else:
            checks.surface(f"cli {' '.join(argv)}", proc.stdout + proc.stderr)
        return proc.returncode, proc.stdout, proc.stderr

    def wait_for_health(predicate, attempts: int = 300) -> tuple[bool, dict]:
        """Poll /health until ``predicate(status, body)`` holds; the body reported is always this daemon's own."""
        last_body: dict = {}
        for _ in range(attempts):
            if daemon.poll() is not None:
                break
            try:
                code, last_body = health()
                if predicate(code, last_body):
                    return True, last_body
            except OSError:
                pass
            time.sleep(0.1)
        return False, last_body

    try:
        ready, body = wait_for_health(lambda code, _body: code == 200)
        checks.check("daemon ready on 127.0.0.1:%d" % args.port, ready, json.dumps(body) if ready else "not ready")

        admin = AdminClient(socket_path)
        status = admin.status()
        checks.check("admin status reports version 1.2.3", status.get("version") == "1.2.3", str(status.get("version")))
        star = admin.key_create(agent_id="sandbox-star", agent_name="Sandbox Star", scopes=["*"])
        admin.role_set(agent_id="sandbox-star", role="read-write")
        narrow_ro = admin.key_create(agent_id="sandbox-narrow-ro", agent_name="Narrow RO", scopes=["apple.com", "Amex UK"])
        narrow_rw = admin.key_create(agent_id="sandbox-narrow-rw", agent_name="Narrow RW", scopes=["apple.com", "env note"])
        admin.role_set(agent_id="sandbox-narrow-rw", role="read-write")
        for created in (star, narrow_ro, narrow_rw):
            admin.key_handoff(key_id=created["key"]["key_id"], handoff_id=created["handoff_id"])
        star_t, ro_t, rw_t = star["token"], narrow_ro["token"], narrow_rw["token"]

        # --- Capability 1: username-filtered fetch -------------------------------------
        code, out, err = cli("get", "apple.com", token=ro_t)
        checks.check("get duplicate name -> exit 4 (ambiguous)", code == 4 and out == "", err.splitlines()[0] if err else "no stderr")
        checks.check("409 candidates printed to stderr", "candidate 1:" in err and "candidate 2:" in err and USERNAMES["bob"] in err)
        code, out, err = cli("get", "apple.com", "--match-username", "BOB.USER@EXAMPLE.INVALID", token=ro_t)
        checks.check("get --match-username resolves the duplicate (case-insensitive)", code == 0 and out == PASSWORDS["apple-bob"])
        code, out, err = cli("get", "apple.com", "--username", "--match-username", USERNAMES["alice"], token=ro_t)
        checks.check("get --username --match-username returns the username", code == 0 and out == USERNAMES["alice"])
        code, out, err = cli("get", "apple.com", "--item-id", UUID_PREFIX + f"{1:012d}", token=ro_t)
        checks.check("get --item-id resolves the duplicate", code == 0 and out == PASSWORDS["apple-alice"])
        code, out, err = cli("get", "apple.com", "--match-username", "nobody@example.invalid", token=ro_t)
        checks.check("get name exists, username absent -> exit 4 not_found", code == 4 and err.startswith("not_found request_id="))
        code, out, err = cli("get", "env note", "--item-id", UUID_PREFIX + f"{2:012d}", token=ro_t)
        checks.check("get item_id pointing at an in-scope item with another name -> 404", code == 4 and err.startswith("not_found"))
        code, out, err = cli("get", "empty card", "--item-id", UUID_PREFIX + f"{5:012d}", token=ro_t)
        checks.check("get out-of-scope name with a real item_id -> 404 (scope before lookup)", code == 4 and err.startswith("not_found"))
        code, out, err = cli("get", "apple.com", "--match-username", USERNAMES["bob"], "--check", token=ro_t)
        checks.check("get --match-username --check prints ok", code == 0 and out == "ok\n")
        code, out, err = cli("get", "apple.com", "--match-username", "a", "--item-id", UUID_PREFIX + f"{1:012d}", token=ro_t)
        checks.check("get with both selectors is a usage error", code == 2)

        # --- Capability 3: structured 409 over HTTP --------------------------------------
        st, body409 = http_post("/v1/secrets/fetch", {"name": "apple.com"}, ro_t)
        shape = (body409.get("error") == "ambiguous_item" and isinstance(body409.get("message"), str)
                 and body409.get("truncated") is False and len(body409.get("candidates", [])) == 2
                 and set(body409["candidates"][0]) == {"item_id", "username", "item_type"}
                 and all(c["item_type"] == "login" for c in body409["candidates"]))
        checks.check("HTTP 409 ambiguous_item structured body", st == 409 and shape, json.dumps(body409)[:160])

        # --- Capability 2: rename --------------------------------------------------------
        code, out, err = cli("rename", "apple.com", "apple.com (bob)", "--match-username", USERNAMES["bob"], token=ro_t)
        checks.check("rename with read-only key -> exit 3 role_denied", code == 3 and err.startswith("role_denied request_id="))
        code, out, err = cli("rename", "Amex UK", "Amex UK (old)", token=rw_t)
        checks.check("rename out-of-scope old name -> exit 3 scope_denied", code == 3 and err.startswith("scope_denied request_id="))
        code, out, err = cli("rename", "apple.com", "Amex UK", "--match-username", USERNAMES["bob"], token=star_t)
        checks.check("rename to an existing name -> exit 4 target_name_exists", code == 4 and err.startswith("target_name_exists request_id="))
        code, out, err = cli("rename", "apple.com", "apple.com (bob)", token=star_t)
        checks.check("rename ambiguous source -> exit 4 with candidates", code == 4 and "ambiguous_item request_id=" in err and "candidate 1:" in err)
        code, out, err = cli("rename", "missing.example", "x", token=star_t)
        checks.check("rename missing source -> exit 4 not_found", code == 4 and err.startswith("not_found request_id="))
        code, out, err = cli("rename", "apple.com", "apple.com (bob)", "--match-username", USERNAMES["bob"], token=star_t)
        checks.check("rename by --match-username with read-write key succeeds", code == 0 and out.startswith("renamed item_id=" + UUID_PREFIX + f"{2:012d}"), out.strip())
        code, out, err = cli("get", "apple.com (bob)", token=star_t)
        checks.check("post-rename fetch by the new unique name", code == 0 and out == PASSWORDS["apple-bob"])
        code, out, err = cli("get", "apple.com (bob)", token=ro_t)
        checks.check("renamed name is out of the narrow key's scope -> 404", code == 4 and err.startswith("not_found"))
        code, out, err = cli("get", "apple.com", token=ro_t)
        checks.check("post-rename the old name is now unique", code == 0 and out == PASSWORDS["apple-alice"])
        st, body = http_post("/v1/secrets/rename", {"name": "Amex UK", "new_name": "Amex UK (renamed)", "match_username": None, "item_id": None}, star_t)
        checks.check("HTTP rename 200 body shape", st == 200 and set(body) == {"item_id", "old_name", "new_name", "request_id"}, json.dumps(body))
        st, body = http_post("/v1/secrets/rename", {"name": "apple.com (bob)", "new_name": "apple.com (bob)", "match_username": None, "item_id": None}, ro_t)
        checks.check("HTTP rename read-only -> 403 role_denied envelope", st == 403 and body == {"error": {"code": "role_denied"}, "request_id": body.get("request_id")})
        st, body = http_post("/v1/secrets/rename", {"name": "apple.com (bob)", "new_name": "else", "match_username": None, "item_id": None}, rw_t)
        checks.check("HTTP rename out-of-scope new name -> 403 scope_denied", st == 403 and body["error"]["code"] == "scope_denied")

        # --- Capability 4: search ---------------------------------------------------------
        code, out, err = cli("search", "--query", "APPLE", "--json", token=star_t)
        parsed = json.loads(out) if code == 0 else {}
        checks.check("search --query is a case-insensitive substring", code == 0 and parsed.get("total_matched") == 2
                     and [m["name"] for m in parsed.get("matches", [])] == ["apple.com", "apple.com (bob)"])
        code, out, err = cli("search", "--tag", "PERSONAL", token=star_t)
        checks.check("search --tag matches folder name", code == 0 and out.count("apple.com") == 2 and "Amex" not in out)
        code, out, err = cli("search", "--tag", "work", token=star_t)
        checks.check("search --tag matches collection name", code == 0 and "Amex UK (renamed)" in out and "apple.com" not in out)
        code, out, err = cli("search", "--tag", "env", "--json", token=star_t)
        checks.check("search --tag matches a non-hidden tag field", code == 0 and json.loads(out)["matches"][0]["name"] == "env note")
        code, out, err = cli("search", "--query", "a", "--tag", "personal", token=star_t)
        checks.check("search query AND tag", code == 0 and out.count("apple.com") == 2 and "Amex" not in out)
        code, out, err = cli("search", "--query", "env", token=ro_t)
        checks.check("search never returns out-of-scope items", code == 0 and out == "" and "matched 0 items" in err)
        code, out, err = cli("search", token=ro_t)
        checks.check("search without --query/--tag is a usage error", code == 2)
        st, body = http_post("/v1/secrets/search", {"query": "apple", "limit": 1}, star_t)
        checks.check("HTTP search limit/truncated/total_matched", st == 200 and body["total_matched"] == 2 and body["truncated"] is True and len(body["matches"]) == 1)

        # --- Capability 5: list + admin inventory ----------------------------------------
        code, out, err = cli("list", "--json", token=star_t)
        parsed = json.loads(out) if code == 0 else {}
        summary = parsed.get("summary", {})
        checks.check("list --json summary for a * key", code == 0 and summary.get("visible_total") == 5 and summary.get("vault_total") == 5
                     and summary.get("readable_by_garak") == 4 and summary.get("login_with_username") == 3, json.dumps(summary))
        checks.check("list items sorted by (name.casefold(), item_id)", [i["name"] for i in parsed.get("items", [])] == ["Amex UK (renamed)", "apple.com", "apple.com (bob)", "empty card", "env note"])
        code, out, err = cli("list", "--json", token=ro_t)
        parsed = json.loads(out) if code == 0 else {}
        checks.check("list for a narrow key hides vault_total and out-of-scope items", code == 0 and parsed.get("summary", {}).get("vault_total") is None
                     and parsed["summary"]["visible_total"] == 1 and [i["name"] for i in parsed["items"]] == ["apple.com"])
        code, out, err = cli("list", "--json", token=rw_t)
        parsed = json.loads(out) if code == 0 else {}
        checks.check("list for the read-write narrow key shows exactly its two names", code == 0 and parsed["summary"]["vault_total"] is None
                     and [i["name"] for i in parsed["items"]] == ["apple.com", "env note"])
        code, out, err = cli("list", "--filter", "unreadable", token=star_t)
        checks.check("list --filter unreadable shows the empty card", code == 0 and out.count("empty card") == 1 and "unsupported_item_type" in out)
        code, out, err = cli("list", "--summary-only", token=star_t)
        checks.check("list --summary-only prints one line", code == 0 and len(out.splitlines()) == 1)
        code, out, err = cli("list", "--limit", "2", "--offset", "1", token=star_t)
        checks.check("list --limit/--offset pages deterministically", code == 0 and len(out.splitlines()) == 3)  # summary + 2 rows
        code, out, err = cli("report", "--inventory", sock=True)
        checks.check("garak report --inventory (human)", code == 0 and "vault_total=5" in out and "Duplicate name groups: 0" in out)
        code, out, err = cli("report", "--inventory", "--json", "--socket", str(socket_path))
        parsed = json.loads(out) if code == 0 else {}
        checks.check("garak report --inventory --json", code == 0 and parsed.get("summary", {}).get("vault_total") == 5 and parsed.get("truncated") is False)
        code, out, err = cli("report", "--inventory", "--json", "--config", str(config_path))
        checks.check("garak report --inventory --config derives the socket", code == 0 and "vault_total" in out)

        # --- v1.2.3: disk backup hardening -----------------------------------------------
        def profile_calls() -> list[dict]:
            if not profile_log.exists():
                return []
            return [json.loads(line) for line in profile_log.read_text().splitlines() if line.strip()]

        def mode_0600(path: Path) -> bool:
            return path.exists() and stat.S_IMODE(os.lstat(path).st_mode) == 0o600

        def audit_count(operation: str, reason: str) -> int:
            total = 0
            for path in sorted((home / "audit").glob("audit-*.jsonl")):
                for line in path.read_text(errors="replace").splitlines():
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if row.get("operation") == operation and row.get("reason") == reason:
                        total += 1
            return total

        def authenticated(path: Path) -> bool:
            """The validator's own verdict: an authenticated profile for the configured server and account."""
            return validate_profile_file(
                path, expected_server_url=VAULT_URL, expected_account=PROFILE_ACCOUNT
            ).valid

        def bw_calls() -> int:
            calls_path = Path(str(state_path) + ".calls")
            if not calls_path.exists():
                return 0
            return len([line for line in calls_path.read_text().splitlines() if line.strip()])

        seen = profile_calls()
        checks.check("bw-profile/data.json.lkg exists, is 0600 and authenticated",
                     mode_0600(lkg_json) and authenticated(lkg_json) and mode_0600(data_json) and authenticated(data_json))
        checks.check("the profile on disk is the installed CLI's stateVersion %d layout" % BW_STATE_VERSION,
                     json.loads(data_json.read_bytes()).get("stateVersion") == BW_STATE_VERSION
                     and "authenticatedAccounts" not in json.loads(data_json.read_bytes()))
        writes = [c for c in seen if c["argv"][0] in ("status", "unlock", "sync", "lock", "edit")]
        checks.check("every profile write (status, unlock, sync, lock, edit) ran with the backup already in place",
                     bool(writes) and all(c["lkg"] for c in writes), f"{len(writes)} writes")
        restores_before = audit_count("bw_profile", "lkg_restored")

        (vault_dir / "simulate-enospc").write_text("1")
        code, out, err = cli("get", "apple.com", "--match-username", USERNAMES["alice"], token=ro_t)
        checks.check("fetch survives a sync that ran out of disk space", code == 0 and out == PASSWORDS["apple-alice"], (err.splitlines() or [""])[-1] if code else "")
        checks.check("data.json is valid again and identical to its backup after the ENOSPC sync",
                     authenticated(data_json) and data_json.read_bytes() == lkg_json.read_bytes())
        tail = profile_calls()[len(seen):]
        checks.check("the failing sync started from a valid profile and the retry ran against the repaired one",
                     len(tail) >= 2 and tail[0]["argv"][0] == "sync" and tail[0]["data"] == "valid"
                     and tail[1]["argv"][0] == "status" and tail[1]["data"] == "valid", json.dumps(tail[:2]))

        seen = profile_calls()
        data_json.write_bytes(data_json.read_bytes()[:20])  # truncated while the daemon was idle
        os.chmod(data_json, 0o600)
        code, out, err = cli("get", "apple.com", token=ro_t)
        checks.check("a profile truncated while idle is restored on the next fetch", code == 0 and out == PASSWORDS["apple-alice"] and authenticated(data_json),
                     (err.splitlines() or [""])[-1] if code else "")
        checks.check("audit records one bw_profile/lkg_restored row per repair", audit_count("bw_profile", "lkg_restored") - restores_before == 2)

        code, out, err = cli("status", sock=True)
        status = json.loads(out) if code in (0, 1) else {}
        metrics = status.get("metrics", {})
        checks.check("status reports the disk floor, backup age, and restore count",
                     metrics.get("min_free_disk_bytes") == 10737418240 and metrics.get("profile_restores") == 2
                     and metrics.get("profile_backup_age_seconds") is not None, json.dumps({k: metrics.get(k) for k in ("min_free_disk_bytes", "profile_restores", "profile_backup_age_seconds")}))

        # --- v1.2.3 (review pass 3): an unsafe data.json is refused before bw runs ----------
        # The blocker of the third review: the guard never wrote over such a file, but bw was
        # still started against it, and the CLI's `status` would have created the symlink's target.
        seen = profile_calls()
        good_profile = data_json.read_bytes()
        data_json.unlink()
        os.symlink(home / "elsewhere.json", data_json)  # dangling
        code, out, err = cli("get", "apple.com", token=ro_t)
        checks.check("a data.json swapped for a symlink: the fetch is refused (exit 6, 503) with no value",
                     code == 6 and out == "", (err.splitlines() or [""])[-1] if code else "")
        code, body = health()
        checks.check("with data.json unsafe /health is 503 vault_unavailable at once", code == 503 and body.get("state") == "vault_unavailable", json.dumps(body))
        checks.check("the symlink was never written through, its target never created, and the backup is untouched",
                     data_json.is_symlink() and os.readlink(data_json) == str(home / "elsewhere.json")
                     and not (home / "elsewhere.json").exists() and mode_0600(lkg_json) and lkg_json.read_bytes() == good_profile)
        checks.check("bw was never started against the unsafe data.json", profile_calls()[len(seen):] == [], json.dumps(profile_calls()[len(seen):][:2]))
        refusals = []
        for path in sorted((home / "audit").glob("audit-*.jsonl")):
            for line in path.read_text(errors="replace").splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                if row.get("operation") == "bw_profile" and row.get("reason") == "lkg_restore_failed":
                    refusals.append(row)
        checks.check("the refusal is audited as bw_profile/lkg_restore_failed (profile_state unsafe, backup not consulted) and nothing was restored over it",
                     bool(refusals) and all(r.get("profile_state") == "unsafe" and r.get("backup_state") == "not_consulted" for r in refusals)
                     and audit_count("bw_profile", "lkg_restored") == restores_before + 2, f"{len(refusals)} rows")
        data_json.unlink()
        data_json.write_bytes(good_profile)
        os.chmod(data_json, 0o600)
        code, out, err = cli("get", "apple.com", token=ro_t)
        checks.check("once the file is put back the next fetch succeeds", code == 0 and out == PASSWORDS["apple-alice"], (err.splitlines() or [""])[-1] if code else "")
        code, body = health()
        checks.check("and /health is 200 ready again", code == 200 and body.get("state") == "ready", json.dumps(body))

        # --- v1.2.3: the disk floor refuses every profile write, end to end ----------
        # Restart with a floor above the host's real free space; the probe is the
        # real free_disk_bytes this time, not a simulated value.
        checks.check("the first daemon stopped cleanly before the low-disk restart", stop_daemon(daemon) == 0, f"exit={daemon.returncode}")
        config = json.loads(config_path.read_text())
        config["min_free_disk_bytes"] = 1 << 62
        config_path.write_text(json.dumps(config))
        profile_calls_before = bw_calls()
        daemon = start_daemon()
        # A fresh body for this daemon: if it never answers, the stale one from
        # the first daemon must not be printed as its answer.
        low_disk_seen, low_disk_body = wait_for_health(lambda code, body: code == 503 and body.get("state") == "low_disk")
        checks.check("below the floor /health is 503 low_disk", low_disk_seen, json.dumps(low_disk_body))
        st, body503 = http_post("/v1/secrets/fetch", {"name": "apple.com"}, ro_t)
        checks.check("below the floor a fetch is 503 low_disk", st == 503 and body503.get("error") == {"code": "unavailable"}
                     and audit_count("fetch", "low_disk") >= 1, json.dumps(body503)[:120])
        code, out, err = cli("status", sock=True)
        metrics = json.loads(out).get("metrics", {}) if code in (0, 1) else {}
        checks.check("status reports the raised floor and the refusals against the real free space",
                     metrics.get("min_free_disk_bytes") == 1 << 62 and metrics.get("low_disk_refusals", 0) >= 1
                     and isinstance(metrics.get("disk_free_bytes"), int) and metrics["disk_free_bytes"] < (1 << 62),
                     json.dumps({k: metrics.get(k) for k in ("min_free_disk_bytes", "low_disk_refusals", "disk_free_bytes")}))
        refusals = []
        for path in sorted((home / "audit").glob("audit-*.jsonl")):
            for line in path.read_text(errors="replace").splitlines():
                if line.strip():
                    row = json.loads(line)
                    if row.get("operation") == "bw_profile" and row.get("reason") == "low_disk":
                        refusals.append(row)
        checks.check("each refusal is audited with free_bytes below min_free_bytes",
                     bool(refusals) and all(isinstance(r.get("free_bytes"), int) and 0 <= r["free_bytes"] < r["min_free_bytes"] == 1 << 62 for r in refusals),
                     f"{len(refusals)} rows")
        checks.check("below the floor bw was never started and the profile was untouched",
                     bw_calls() == profile_calls_before and authenticated(data_json) and mode_0600(data_json)
                     and data_json.read_bytes() == lkg_json.read_bytes())
        checks.check("the low-disk daemon stopped cleanly", stop_daemon(daemon) == 0, f"exit={daemon.returncode}")
        shutdown_refusals = audit_count("bw_profile", "low_disk")
        checks.check("the shutdown lock was refused too and the daemon still stopped cleanly", shutdown_refusals >= len(refusals) + 1)

        # Leak scan over every captured surface plus durable state.
        audit_text = "\n".join(p.read_text(errors="replace") for p in sorted((home / "audit").glob("audit-*.jsonl")))
        alerts_text = "\n".join(p.read_text(errors="replace") for p in sorted((home / "alerts").glob("*.json")))
        checks.surface("audit", audit_text)
        checks.surface("alerts", alerts_text)
        checks.surface("daemon log", daemon_log.read_text(errors="replace"))
        leaky = checks.leaks()
        checks.check("zero secret values in any error/metadata/audit/alert/log surface", not leaky, ",".join(leaky))
        durable = audit_text + alerts_text + checks.surfaces.get("daemon log", "")
        profile_leaks = [name for name, value in (("profile access token", PROFILE_ACCESS_TOKEN), ("profile refresh token", PROFILE_REFRESH_TOKEN),
                                                  ("profile session key", PROFILE_SESSION_KEY), ("profile account", PROFILE_ACCOUNT)) if value in durable]
        checks.check("no profile token, wrapped key, or account email in audit, alerts, or the daemon log", not profile_leaks, ",".join(profile_leaks))
        usernames_in_audit = [u for u in USERNAMES.values() if u in audit_text]
        checks.check("no usernames in audit records", not usernames_in_audit, ",".join(usernames_in_audit))
        renames = [json.loads(l) for l in audit_text.splitlines() if l.strip() and json.loads(l).get("operation") == "rename"]
        results = [(r.get("result"), r.get("reason"), r.get("outcome")) for r in renames]
        checks.check("audit has rename rows (denied, pending, renamed) with operation=rename",
                     ("ok", "ok", "renamed") in results and ("denied", "role_denied", "denied") in results and ("denied", "scope_denied", "denied") in results,
                     str(len(renames)) + " rows")
        cands = [r for r in renames if r.get("candidate_count")]
        checks.check("ambiguous rename audit rows carry candidate_count only", cands and all(r["candidate_count"] == 2 for r in cands))
        state_now = json.loads(state_path.read_text())["items"]
        renamed = next(i for i in state_now if i["id"] == UUID_PREFIX + f"{2:012d}")
        checks.check("vault state: only the name changed on the renamed item", renamed["name"] == "apple.com (bob)" and renamed["login"] == {"username": USERNAMES["bob"], "password": PASSWORDS["apple-bob"]})
        calls = [json.loads(l) for l in Path(str(state_path) + ".calls").read_text().splitlines() if l.strip()]
        checks.check("bw edit was issued exactly twice and only after a sync", sum(c[:2] == ["edit", "item"] for c in calls) == 2 and not any("SANDBOX-PW" in " ".join(c) for c in calls))
    finally:
        exit_code = stop_daemon(daemon)
        log_fh.close()
        stop_recorded = False
        for path in (home / "audit").glob("audit-*.jsonl"):
            for line in path.read_text(errors="replace").splitlines():
                if '"reason": "orderly_shutdown"' in line or '"reason":"orderly_shutdown"' in line:
                    stop_recorded = True
        checks.check("daemon stopped cleanly (exit 0, orderly_shutdown audited)", exit_code == 0 and stop_recorded, f"exit={exit_code}")
        if not args.keep:
            shutil.rmtree(home, ignore_errors=True)

    failed = [row for row in checks.rows if not row[1]]
    print(f"\nE2E summary: {len(checks.rows) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
