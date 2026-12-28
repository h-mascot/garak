#!/usr/bin/python3
"""Garak alert route adapter: Discord webhook.

Garak's own ``webhook`` route posts the raw alert payload, which Discord
rejects. This adapter is wired as a ``command`` route instead. Garak runs it
with one JSON alert payload on stdin and treats exit 0 as delivered.

The webhook URL is never passed on argv, never printed, and never logged. It is
read from an owner-only file. The adapter log records timestamps, HTTP status,
event id and rule only.

Usage (Garak):  python3 -I discord-alert-adapter.py < payload.json
Usage (test):   python3 -I discord-alert-adapter.py --test
Usage (render): python3 -I discord-alert-adapter.py --render < payload.json
                (prints the message the route would post; never loads the webhook and
                 never posts. A rejected payload logs the same `invalid` line as a
                 rejected delivery would.)

Exit codes: 0 delivered, 1 rejected by Discord, 2 unreachable, 3 timeout,
4 invalid local setup or payload.
"""

import datetime
import json
import math
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Owner-only files under the invoking user's Garak home.
_GARAK_HOME = os.path.join(os.path.expanduser("~"), ".garak")
URL_FILE = os.path.join(_GARAK_HOME, "alert-webhook.url")
LOG_FILE = os.path.join(_GARAK_HOME, "logs", "discord-alert-adapter.log")
ALLOWED_HOSTS = ("discord.com",)
URL_PATH_PREFIX = "/api/webhooks/"
DEADLINE_SECONDS = 12.0
MAX_ATTEMPTS = 3
MAX_CONTENT = 1900
MAX_PAYLOAD_BYTES = 65536
MAX_FIELD = 120

EXIT_OK = 0
EXIT_REJECTED = 1
EXIT_UNREACHABLE = 2
EXIT_TIMEOUT = 3
EXIT_INVALID = 4


class AdapterError(Exception):
    """A fixed, secret-free label describing what went wrong."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect_rejected", headers, fp)


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _log(text):
    """Append one secret-free line. Logging failures never block delivery."""
    try:
        fd = os.open(LOG_FILE, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (f"{_now_iso()} {text}\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


def load_url():
    try:
        with open(URL_FILE, "rb") as handle:
            raw = handle.read(1024)
    except OSError:
        raise AdapterError("webhook_file_unreadable") from None
    try:
        url = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise AdapterError("webhook_url_invalid") from None
    if not url or len(url) > 512 or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in url):
        raise AdapterError("webhook_url_invalid")
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host:
        raise AdapterError("webhook_url_invalid")
    if not any(host == allowed or host.endswith("." + allowed) for allowed in ALLOWED_HOSTS):
        raise AdapterError("webhook_url_invalid")
    if not parts.path.startswith(URL_PATH_PREFIX) or parts.query or parts.fragment:
        raise AdapterError("webhook_url_invalid")
    if parts.username is not None or parts.password is not None:
        raise AdapterError("webhook_url_invalid")
    return url


def _clean(value):
    """One line, printable, bounded. Field values are ids, labels and numbers.

    Markdown triggers and role mentions are defused so a crafted field can
    never reformat the message or ping a channel.
    """
    text = "".join(ch if ord(ch) >= 0x20 and ord(ch) != 0x7F else " " for ch in str(value))
    for trigger in ("*", "`", "<", ">"):
        text = text.replace(trigger, "")
    for mention in ("@everyone", "@here"):
        text = text.replace(mention, mention[0] + " " + mention[1:])
    return " ".join(text.split())[:MAX_FIELD]


def _text(value):
    return _clean(value) if isinstance(value, str) and value else None


def _int(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return int(value)


def _count(value):
    number = _int(value)
    return None if number is None else max(0, number)


_GLYPHS = {"critical": "🔴", "warning": "🟠", "unknown": "⚪"}
_RECOVERED = "🟢"

# What each broker health state means for a reader who is not the broker.
_HEALTH_GLOSS = {
    "busy": "a fetch has been stuck for the whole window — the daemon is hung mid-request",
    "locked": "the vault is locked and the broker cannot unlock it",
    "vault_unavailable": "the vault (Bitwarden) is unreachable or answers with bad status",
    "wrong_server": "the vault points at the wrong server or account",
    "unauthenticated": "the Bitwarden CLI is not logged in",
    "master_unavailable": "the master secret source (keychain helper) is unavailable",
    "audit_unavailable": "the audit log cannot be written, so the broker fails closed",
    "state_unavailable": "the broker's state store cannot be written",
    "shutting_down": "the daemon is shutting down",
    "unknown": "the broker reports an unknown health state",
}
_HEALTH_ACTION = {
    "busy": "run `garak status`; if it stays stuck, restart the Garak daemon",
    "locked": "unlock Bitwarden (or check the keychain helper); the broker recovers on its own",
    "vault_unavailable": "check the vault URL, CA cert and Bitwarden reachability",
    "wrong_server": "check vault_url and vault_account in ~/.garak/config.json",
    "unauthenticated": "log the Bitwarden CLI back in",
    "master_unavailable": "check the keychain helper item and its ACL",
    "audit_unavailable": "check permissions and free space on ~/.garak/audit",
    "state_unavailable": "check permissions and free space on ~/.garak/state",
    "shutting_down": "expected while the Garak daemon restarts",
    "unknown": "run `garak status` and check the daemon log",
}


def _dur(seconds):
    """336 -> '5m 36s', 802 -> '13m 22s', 3661 -> '1h 01m'; None when unknown."""
    total = _int(seconds)
    if total is None:
        return None
    total = max(0, total)
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {mins:02d}m"
    if mins:
        return f"{mins}m {secs:02d}s"
    return f"{secs}s"


def _stamp(value):
    """'2026-12-08T17:12:30.724759Z' -> '2026-12-08 17:12:30Z'; other text passes through."""
    text = _text(value)
    if not text:
        return None
    core = text.split(".")[0].rstrip("Z")
    if len(core) != 19 or core[10] != "T":
        return text
    return core.replace("T", " ") + "Z"


def _ts_shift(value, seconds):
    """The wall-clock stamp `seconds` before `value`, or None when unparseable or out of range."""
    stamp = _stamp(value)
    if not stamp or seconds is None:
        return None
    try:
        moment = datetime.datetime.strptime(stamp, "%Y-%m-%d %H:%M:%SZ")
        shifted = moment - datetime.timedelta(seconds=max(0, int(seconds)))
    except (ValueError, OverflowError, OSError):
        return None
    return shifted.strftime("%Y-%m-%d %H:%M:%SZ")


def _render(payload):
    """Phrase one payload; anything we cannot phrase is an invalid payload, never a crash."""
    try:
        return format_message(payload)
    except Exception:
        raise AdapterError("payload_unrenderable") from None


def format_message(payload):
    """One alert as plain language: what happened, what it means, what to do, ids last."""
    rule = _text(payload.get("rule")) or "unknown"
    severity = (_text(payload.get("severity")) or "unknown").lower()
    event_id = _text(payload.get("event_id")) or "unknown"
    state = _text(payload.get("health_state")) or ""

    agent = _text(payload.get("agent_id"))
    key_id = _text(payload.get("key_id"))
    peer = _text(payload.get("peer_ip"))
    subject = ", ".join(
        part for part in (
            f"agent {agent}" if agent else "",
            f"key {key_id}" if key_id else "",
            f"peer {peer}" if peer else "",
        ) if part
    )

    count = _count(payload.get("count"))
    folded = _count(payload.get("coalesced_hits")) or 0
    failed = _count(payload.get("failed_requests"))
    downtime = _int(payload.get("downtime_seconds"))
    outage = _int(payload.get("outage_seconds"))

    glyph = _RECOVERED if rule.endswith("_recovered") else _GLYPHS.get(severity, _GLYPHS["unknown"])
    label = "RECOVERED" if rule.endswith("_recovered") else severity.upper()

    what = action = ""
    if rule == "health_not_ready":
        headline = f"broker not ready for {_dur(downtime) or 'an unknown time'}"
        what = f"state **{state}** — {_HEALTH_GLOSS.get(state, 'the broker is not ready')}"
        action = _HEALTH_ACTION.get(state, _HEALTH_ACTION["unknown"])
    elif rule == "health_recovered":
        headline = f"broker back up — was not ready for {_dur(downtime) or 'an unknown time'}"
        what = "health checks pass again; recovery is only reported after the broker stays healthy past the alert threshold"
    elif rule == "fetch_failing":
        headline = f"requests are failing — {failed or 0} failed, no success for {_dur(outage) or 'an unknown time'}"
        what = "requests reach the broker and fail (HTTP 5xx or cancelled) with no successful fetch in the window — agents cannot fetch secrets"
        action = "run `garak status` and check the daemon log"
    elif rule == "fetch_recovered":
        headline = f"serving again — {failed or 0} requests had failed over {_dur(outage) or 'an unknown time'}"
        what = "the first successful fetch closed the outage window"
    elif rule == "rapid_distinct_reads":
        headline = f"{subject or 'an agent'} read {count if count is not None else 'several'} different secrets in 60s"
        what = "that pattern is what a looping job or a leaked key looks like"
        action = f"check what {agent} is running" if agent else "check which agent is reading"
    elif rule == "secret_create":
        headline = "a secret was created" if severity == "info" else "a secret creation attempt was denied or failed"
        what = "the create-only endpoint recorded this request"
        action = "check the audit log using the request ID below"
    elif rule == "unknown_source":
        headline = f"blocked a request from an unlisted IP — {peer or 'unknown peer'}"
        what = "the peer is not in allowed_peers, so the request was refused"
        action = "if this IP is expected, add it to allowed_peers in ~/.garak/config.json and restart the Garak daemon"
    elif rule == "repeated_denials":
        headline = f"{count if count is not None else 'repeated'} denials in 60s — {subject or 'unknown caller'}"
        what = "the caller is refused repeatedly: a wrong or revoked key, or a scope it does not hold (scope denials look like 'not found' to the caller)"
        action = "check `garak key list` for the key's scopes and the agent's key file"
    else:
        headline = f"unrecognised alert rule {rule}"
        what = "this adapter does not know this rule yet; the raw fields are below"

    lines = [f"{glyph} **{label}: Garak {headline}**"]
    if what:
        lines.append(what[:320])
    if action:
        lines.append(f"**Do:** {action}")

    first = _stamp(payload.get("ts"))
    last = _stamp(payload.get("last_seen_at"))
    when = ""
    if rule == "health_not_ready" and first:
        since = _ts_shift(payload.get("ts"), downtime)
        when = f"down since {since}, alert at {first}" if since else f"alert at {first}"
    elif first:
        when = f"first {first}" + (f", last {last}" if last and last != first else "")
    if when:
        lines.append(when)

    footer = f"event {event_id}"
    incident = _text(payload.get("incident_id"))
    if incident:
        footer += f" · incident {incident}"
    if folded:
        footer += f" · {folded} more hits while it stayed open"
    lines.append(footer)
    return "\n".join(lines)[:MAX_CONTENT]


def _post(url, content, timeout):
    """POST {"content": ...} without proxying or following redirects."""
    body = json.dumps({"content": content}, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "garak-alert-adapter/1"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        return int(response.getcode())


def _retry_after(exc):
    try:
        data = json.loads(exc.read(4096).decode("utf-8", "replace"))
        value = float(data.get("retry_after"))
        return value if 0.0 <= value <= 30.0 else None
    except (ValueError, TypeError, AttributeError, OSError):
        return None


def deliver(url, content, label):
    deadline = time.monotonic() + DEADLINE_SECONDS
    for attempt in range(1, MAX_ATTEMPTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            _log(f"timeout {label} attempt={attempt}")
            return EXIT_TIMEOUT
        try:
            status = _post(url, content, remaining)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            if status == 429 and attempt < MAX_ATTEMPTS:
                delay = _retry_after(exc)
                exc.close()
                if delay is not None and time.monotonic() + delay < deadline - 0.5:
                    time.sleep(delay + 0.2)
                    continue
            exc.close()
            _log(f"rejected {label} status={status} attempt={attempt}")
            return EXIT_REJECTED
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            timed_out = isinstance(reason, (TimeoutError,)) or isinstance(exc, TimeoutError)
            _log(f"{'timeout' if timed_out else 'unreachable'} {label} attempt={attempt}")
            return EXIT_TIMEOUT if timed_out else EXIT_UNREACHABLE
        _log(f"ok {label} status={status} attempt={attempt}")
        return EXIT_OK
    return EXIT_REJECTED


def read_payload():
    raw = sys.stdin.buffer.read(MAX_PAYLOAD_BYTES + 1)
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise AdapterError("payload_too_large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AdapterError("payload_invalid") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("event_id"), str):
        raise AdapterError("payload_invalid")
    return payload


def main(argv):
    try:
        if argv == ["--render"]:
            sys.stdout.write(_render(read_payload()) + "\n")
            return EXIT_OK
        url = load_url()
        if argv == ["--test"]:
            payload = {"rule": "route_test", "severity": "info", "event_id": "adapter-standalone"}
            content = f"Garak alert route test. Standalone adapter run at {_now_iso()}."
        elif argv:
            raise AdapterError("usage_invalid")
        else:
            payload = read_payload()
            content = _render(payload)
    except AdapterError as exc:
        _log(f"invalid error={exc}")
        sys.stderr.write(f"garak-discord-adapter: {exc}\n")
        return EXIT_INVALID
    label = f"event={_clean(payload.get('event_id'))} rule={_clean(payload.get('rule'))}"
    return deliver(url, content, label)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
