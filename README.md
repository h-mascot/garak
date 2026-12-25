# Garak

**Garak is a local, read-only secrets broker for agent runtimes.** It fronts a
Vaultwarden/Bitwarden-compatible vault through the `bw` CLI with per-agent
scoped keys, bounded reads, a durable audit log, and local anomaly alerts.

## Version 1.2.3

Patch release. The Bitwarden profile is now protected against a full disk.
On 2026-12-13 the data volume filled up during a `bw sync`. The CLI writes
`bw-profile/data.json` by truncating and rewriting it in place, so the file
was left truncated; the CLI then found invalid JSON on its next start,
reinitialised the profile to an 8 KB blank default pointing at
`api.bitwarden.com`, and Garak answered 503 `unauthenticated` (1,814 errors)
until the profile was logged in again by hand. Four guards now prevent
that, all applied under the existing profile lock
(`state/bw-profile.lock`) so no two checks or copies race:

- **Free-space floor.** `min_free_disk_bytes` (default 10 GiB, `10737418240`;
  `GARAK_MIN_FREE_DISK_BYTES`; `0` disables the floor) is the minimum free
  space on the filesystem holding `bw-profile/`. Below it garakd starts no
  `bw` command that can rewrite the profile: `status`, `unlock`, `lock`,
  `sync`, `create`, `edit`, and anything unknown, because `status`
  initialises an absent profile and newer CLIs migrate profile state on
  upgrade. Only `list`, `get`, and `encode` are treated as read-only. A
  refused command raises `low_disk`: `/health` answers 503 `low_disk`, fetches
  are 503 with audit reason `low_disk`, the health alert carries
  `health_state: low_disk`, and each refusal writes a `bw_profile` audit row
  with `free_bytes` and `min_free_bytes`. The floor is measured on
  `bw-profile/` itself, or on its nearest existing ancestor when that
  directory does not exist yet. An already-unlocked session keeps serving
  reads that need no sync (`fetch_sync_max_age_seconds`); a background sync
  refused by the floor counts as a failure and reports `low_disk` but does not
  discard that recent sync, which expires on its own. `/health` names
  `low_disk` at once: a recent successful sync never lets it answer `ready`
  while the floor is refusing writes. The broker recovers by itself once
  space is freed. Garak fails closed (`low_disk`, reason `disk_unavailable`)
  when free space cannot be measured at all; the measurement is taken through
  a descriptor of the very directory that was inspected, so nothing swapped
  in between can redirect it.
- **Last-known-good backup.** Before every profile write, when the current
  `data.json` is an authenticated profile, garakd saves a copy as
  `bw-profile/data.json.lkg`: write to a temp file, `fsync`, `chmod 0600`,
  `rename`, directory `fsync`. The copy follows every sync, is not rewritten
  while the profile is unchanged, and is never written from a profile that
  is not valid. A failure at any step (even closing or renaming the temp
  file) removes the temp file, so no secret-bearing `.tmp` file is left
  behind; an existing destination is only ever replaced when it is a regular
  file owned by the running user. The backup is trusted only while it is
  still the very file garakd wrote or validated (owner, mode 0600, and its
  inode signature), so a backup truncated or overwritten in place is detected
  and rewritten from the next valid profile, never restored from.
- **Automatic restore.** After every `bw` command, and once at startup before
  the first one, `data.json` is validated. When it is missing, truncated,
  invalid JSON, or a blank default, and a valid `data.json.lkg` exists, it is
  restored atomically (same sequence, 0600), a `bw_profile` audit row with
  reason `lkg_restored` records the command and a value-free `profile_state`
  (`invalid_json`, `unauthenticated`, `missing`), and the command is failed
  as session-invalidated so the caller's single recovery (status, unlock,
  sync) retries against the repaired profile. A profile that was already
  unusable before the command keeps the CLI's own answer (`unauthenticated`).
  Before a `bw` command (and at startup) a damaged file whose mtime is moments
  old is given half a second to finish being written (an operator's manual
  `bw`) before it is treated as damaged; after garakd's own `bw` child exits
  the repair is immediate.
- **Profile directory and file.** `bw-profile/` itself is validated before
  every profile read and write (a real directory owned by the running user, mode
  0700, no symlink from the Garak home down), read-only commands and a
  disabled floor included: a directory swapped for a symlink or opened up
  after startup fails the command as `profile_guard_failed` (`/health`
  answers `vault_unavailable` at once, whatever a recent sync says) instead of
  letting `bw` read through it; only a `bw-profile/` that does not exist yet
  passes, never a home that is itself a symlink. A `data.json` that is not a
  regular file owned by the running user (a symlink, FIFO or device, a
  directory, a foreign-owned file) or that cannot be inspected (`EACCES`,
  `ENOTDIR`, `ELOOP`) is `unsafe`, never mistaken for a missing one: it is
  never written over, the refusal is audited once as `lkg_restore_failed`
  (`profile_state` `unsafe`), and no `bw` command is started against it
  either — the command fails as `profile_guard_failed` before the CLI can
  follow the symlink or block on the FIFO, exactly as `garak doctor` already
  refused to.

Valid means: strict UTF-8 JSON, one object, at most 64 MiB, that proves a
logged-in account in the layout its `stateVersion` uses, judged the way the
CLI's own `AuthService` judges it. Every CLI with `stateVersion` 60 or later
(2025.12+, including `bw` 2026.1.0) keeps known accounts under
`global_account_accounts` and `global_account_activeAccountId` and the
credentials and environment under per-account flat keys, and acts on the
account named by `global_account_activeAccountId` alone: a file is valid
only when that id is non-empty, `user_<id>_token_accessToken` is non-empty (a
lingering `user_<id>_token_refreshToken` alone proves nothing, exactly as in
`bw status`), and the active account's record holds its `email`; no other
account's record, token, or email is ever consulted. Older files keep a
non-empty `authenticatedAccounts` list whose ids each have a record holding a
profile with that account's `email` (`<id>.data.profile` or the legacy
`<id>.profile`). The blank default the CLI writes for a new or logged-out
profile (about 8 KB of feature flags, no account) and the state `bw logout`
leaves behind (no active id, the account entry with an empty email, no access
token) prove no account and are never valid, so they can never replace the
backup. When `vault_url` and `vault_account` are configured, the active
account's email must match and the active environment must name the
configured origin. The layout alone decides where that environment is read,
as it decides the account: a `stateVersion` 60+ file is judged by its
`user_<id>_environment_environment` alone (when that key is missing or empty
the CLI consults nothing else and reports a null `serverUrl`, so the profile is
`wrong_server`, never `ok` on the strength of a `global_environment_environment`
left beside it), and an older file by its legacy `global.environment` alone
(with its sibling `global.environmentUrls`); stray keys of the other layout are
ignored. A cloud region decides by itself
(`US` is `bitwarden.com`, `vault.bitwarden.com`, or `api.bitwarden.com`; `EU`
is their `.eu` counterparts; whatever stale URLs are stored beside it), and a
self-hosted region is decided by its `base` URL, so an auxiliary URL
(`icons`, `notifications`) can never vouch for a server the base URL points
away from, nor for a `base` that is not a usable URL at all (`wrong_server`
outright); only when no base URL is stored do the remaining URLs count. A
profile with no environment at all is `wrong_server`, and so is a configured
`vault_url` that is not a usable origin: the check fails closed. Nothing from
the file is logged or audited: events carry reason codes and byte counts
only. A backup that is not a 0600 file owned by the running user is not
restored from, reports no age, and is replaced by the next valid profile.
`scripts/verify-bw-schema.py` runs the installed `bw` in a throwaway profile
directory and checks that this validator agrees with `bw status` on every
state the CLI can reach offline, including a nulled active id, a nulled access
token beside a lingering refresh token, and both cloud regions.

`garak status` adds `metrics.min_free_disk_bytes`,
`metrics.profile_backup_age_seconds`, `metrics.profile_restores`, and
`metrics.low_disk_refusals`, and reports `metrics.disk_free_bytes` on
`bw-profile/`'s own filesystem, the figure the floor measures. `garak doctor`
adds the read-only `vault_profile_backup` check: it warns when the backup is
absent (garakd creates it before the first profile write) or unusable (garakd
replaces it from the next valid profile), fails only when the file is unsafe,
and for an uninitialized, invalid, or logged-out profile with a valid backup
says that garakd restores it at its next start. Doctor never repairs anything
itself. The sandbox script
(`scripts/e2e-sandbox.py`) keeps the profile in the installed CLI's
`stateVersion` 74 layout (its blank default is the real CLI's), simulates a
sync that runs out of space and a profile truncated while idle, verifies both
repairs end to end, restarts with a floor above the host's real free space to
exercise the `low_disk` refusal of every profile write, and scans every
surface for the synthetic profile's tokens and account as well as the vault
values.

## Version 1.2.2

Feature release. Garak can now tell duplicate items apart, rename an item,
search the vault by name or tag, and list what a key can actually read. The
read path still returns values only through `POST /v1/secrets/fetch`; the new
metadata endpoints return names, types, usernames, ids, and tags, never a
password, note, URI, or custom field value.

- **Qualified fetch.** `POST /v1/secrets/fetch` accepts an optional
  `match_username` (trimmed, at most 256 characters, no control characters,
  case-insensitive exact match on the login username; non-login items are
  ignored) or an optional `item_id` (UUID). The two are mutually exclusive.
  The name's scope check still runs before any lookup: an out-of-scope name is
  404 `not_found` whatever selector accompanies it, and an `item_id` whose item
  does not carry the requested name is 404 as well. The CLI flags are
  `garak get NAME --match-username USER` and `garak get NAME --item-id UUID`.
- **Structured 409.** When two or more live items share the requested name
  (or the name and username), fetch and rename answer 409 with
  `{"error": "ambiguous_item", "message", "request_id", "candidates",
  "truncated"}`. Each candidate carries only `item_id`, `username`, and
  `item_type` (`login`, `secure_note`, `card`, `identity`, or `other`); at most
  25 are returned and `truncated` says whether more exist. Candidates are
  produced only after the scope check passed. The CLI prints them to stderr and
  exits 4. Duplicate custom fields inside one item keep the historical
  `{"error": {"code": "ambiguous"}}` shape. Audit records carry
  `candidate_count`, never a username.
- **Rename.** `POST /v1/secrets/rename` with
  `{"name", "new_name", "match_username", "item_id"}` changes only the name of
  exactly one live item and returns `{"item_id", "old_name", "new_name",
  "request_id"}`. It requires a `read-write` agent (`403 role_denied`) and both
  names in scope (`403 scope_denied`, checked before any lookup). A target
  name already held by another live item is 409 `target_name_exists`
  (case-insensitive, like create); an ambiguous source is the structured 409;
  a missing source is 404. The adapter fetches the full item, replaces only
  `name`, and pipes the `bw encode` output to `bw edit item <id>` over stdin,
  never argv; the name index is dropped before the edit is attempted and the
  item is synced first so the edit cannot clobber a newer upstream change. The
  audit log records a pending `rename` row before the write and a committed
  row (`operation: "rename"`, `outcome: "renamed"`) after it, and the
  `secret_rename` alert rule mirrors `secret_create`. CLI: `garak rename OLD
  NEW [--match-username USER | --item-id UUID]`.
- **Search.** `POST /v1/secrets/search` with `query` (case-insensitive
  substring of the item name) and/or `tag` (case-insensitive exact match on a
  Bitwarden folder name, collection name, or a non-hidden custom text field
  named `tag`/`tags`, comma-separated); at least one is required and both are
  ANDed. Deleted items are excluded, and results are strictly filtered to the
  caller's scopes before anything is counted, so `total_matched` and the
  `duplicate_name` flag describe only what the key may read. `limit` defaults
  to 50 (max 200). Results are ordered by `(name.casefold(), item_id)`. CLI:
  `garak search [--query S] [--tag T] [--limit N] [--json]`.
- **List and inventory.** `POST /v1/secrets/list` returns the visible items
  (`item_id`, `name`, `item_type`, `username`, `readable_by_garak`,
  `readable_fields`, `duplicate_name`, `unreadable_reason`) with a summary
  (`visible_total`, `readable_by_garak`, `readable_unambiguous`,
  `login_with_username`, `duplicate_name_groups`, `duplicate_items_total`,
  `vault_total`). `vault_total` is included only for a `*` key and is `null`
  otherwise. `readable_fields` names the built-in `password`/`username`
  selectors and non-hidden text custom fields; hidden custom fields and
  `KEY=value` note entries make an item readable but are never named.
  `filter` is `all`, `readable`, `unreadable`, or `duplicates`; `limit`
  defaults to 200 (max 1000) and `offset` pages through the same deterministic
  order. `garak report --inventory [--json]` reads the unscoped full-vault
  summary plus duplicate name groups (ids and types only, no usernames) over
  the local admin socket; it accepts `--socket` or derives the socket from
  `--config`. The inventory has its own 110-second admin deadline because it
  reads the whole vault through the single CLI worker. CLI: `garak list
  [--filter F] [--summary-only] [--limit N] [--offset N] [--json]`.
- Search, list, and rename share the per-key rate limit, the bounded read
  queue, and the single `bw` worker with fetch; their audit rows record counts
  only, never the query text, item names, or usernames.

## Version 1.1.6

Patch release. Health alerts now match what the broker is actually doing, and
a new alert reports failed requests that health checks never saw. In 1.1.5
every `busy` health poll counted as not-ready, but `busy` only means a fetch
is in progress. A broker under load whose fetches all succeeded could
therefore raise `health_not_ready` again and again, while an outage in which
every fetch failed raised no alert at all, because health kept returning to
ready between the busy spells. Both are fixed:

- A `busy` poll is a serving state. It becomes not-ready only once one busy
  spell has lasted `alerts.health_not_ready_seconds` continuously (300
  seconds by default), a spell that long points at a hung fetch or a stalled
  worker, and the incident's clock starts at that spell's first poll. A
  broker that is busy at every poll for that long is reported the same way
  even if its fetches are still completing. `/health` itself is unchanged and
  still answers 503 `busy` during a fetch.
- An incident closes only after ready has been observed for one full
  threshold. A `busy` poll inside an open incident is neither a healthy
  observation nor a not-ready one: it does not recover the incident and does
  not spend recovery time, so a short return to ready followed by busy polls
  stays one incident with one outage alert.
- A new `fetch_failing` alert (critical) reports a broker that answers health
  checks while the requests it serves fail. It fires once at least five
  fetches have returned an error (HTTP 5xx, or cancelled by the client) with
  no successful fetch (HTTP 200) in between, and that run has lasted the
  threshold since its first failure. Denials on the caller's side (400, 401,
  404, 409, 429) are neutral: they neither count nor end a run. The alert
  carries `failed_requests` and `outage_seconds`. The first successful fetch
  after it emits one `fetch_recovered` alert (warning) with the same
  `incident_id` and the totals for the whole run, and the rule re-arms.
- One page per outage: a failing-fetch run and a health incident that
  overlap are one outage and page once. `fetch_failing` stays quiet while a
  health incident's page stands, and a health incident does not page again
  once `fetch_failing` paged for it. An open health incident that has not
  paged yet never silences a qualifying `fetch_failing`. If fetches keep
  failing after a health page and the health incident has closed, the next
  failure reports the whole run. If the fetch run recovers first, the
  still-open health incident pages at its own crossing.
- `garak report` counts both new rules by name.

No new setting: both rules reuse `alerts.health_not_ready_seconds`. The
failure run is kept in memory, so a daemon restart starts a fresh one.
`fetch_recovered` is not held back for a delivery attempt on its
`fetch_failing` the way `health_recovered` is.

## Version 1.1.5

Patch release. The health alert now treats a flapping outage as one
incident. In 1.1.4 a single healthy poll closed an open incident and reset
its clock, so an outage in which no not-ready stretch reached
`alerts.health_not_ready_seconds` at a poll raised no alert, and a short
return to ready inside an alerted outage split it in two: a `health_recovered`
alert, then a second `health_not_ready` alert once the next not-ready
stretch reached the threshold. An incident now ends only after health has
been ready for one full `alerts.health_not_ready_seconds` (300 seconds by
default): a shorter return keeps the same incident, its clock and its
alert, so no second outage alert is raised and no recovery is announced
until ready has held for that long. The recovery alert's `downtime_seconds`
spans the first to the last not-ready observation, where 1.1.4 counted one
continuous not-ready stretch. When the daemon restarts during an open
incident, health must stay ready for one threshold after the restart, and
the recovery reports the outage up to the restart, or up to the last
not-ready poll when ready had already returned before it and that poll was
written to the alert state. No new setting:
the threshold keeps its key and its default, and now also decides how long
health must stay ready before a recovery is announced.

## Version 1.1.4

Patch release. `garak doctor` now accepts large Bitwarden profiles. The
Bitwarden CLI keeps the whole encrypted vault in the profile's `data.json`,
about 1.4 KB per vault item. 1.1.0 through 1.1.3 limited that read to 1 MiB,
so `doctor` failed every installation with more than roughly 750 vault items:
`vault_profile` reported `fail` with `Bitwarden profile data exceeds the read
limit`, `garak install` then exited 1, and a health check that should have
passed stopped a working installation from being upgraded. The limit is now
64 MiB (roughly 45,000 items) and still holds: a larger profile fails the
same way, and doctor still never runs `bw` for it. Every other read keeps its
1 MiB limit, because none of them grows with the vault. The daemon never
reads this file and was not affected.

## Version 1.1.3

Patch release. `garak doctor` now warns when no alert route is configured:
`alerts.delivery` omitted, set to `null`, or set to `{"type": "none"}`. Garak
still records alerts in that state but sends no notification. In 1.1.2 the
`alert_delivery` check reported `ok` even when no route was configured. The
warning names the fix (set `alerts.delivery` to a command or webhook, then run
`garak alert retry`) and alone leaves the exit status at 0, because a disabled
route is a valid choice for an install that is watched locally. A valid
command or webhook route still reports `ok`, and doctor never delivers.

## Version 1.1.2

Patch release. `garak doctor` now explains the supervisor check (the
LaunchAgent or systemd unit that keeps `garakd` running). A definition that
other users can read fails with its mode and the `chmod 600` command that
fixes it. One that differs from the installer's plan names the keys that
differ; any other key in the file is counted, never echoed. An interpreter
reached through a symlink (`python3` beside
`python3.15`) now counts as the interpreter the installer records, and an
owner-only read-only definition (mode 0400) passes. 1.1.1 reported only
`unsafe` or `differs from the install plan`, which sent the operator to
replace a service definition that was correct.

## Version 1.1.1

Patch release. `garak status`, `/health`, and `garak doctor` now name a
logged-out vault profile `unauthenticated`. The `bw` CLI reports that state
with a null server URL and no account. 1.1.0 checked the server URL first, so
the daemon reported `vault_unavailable` and `garak doctor` reported a wrong
server (1.1.0's predecessor reported `wrong_server`), which sends the
operator to fix a URL instead of logging the profile in. The health alert for
this state is now recorded and delivered as `unauthenticated` instead of
`unknown`, and the same holds for `master_unavailable` and `busy`.

## Version 1.1.0

This release includes durable health monitoring and delivery, health/key
lifecycle records, p50/p95 latency metrics, bounded sanitized reports, local
doctor/install diagnostics, and Hermes helper wrappers.

~~~
agent ──HTTP──▶ `garakd` ──`bw` CLI──▶ Vaultwarden/Bitwarden-compatible vault
                 │
                 ├── keystore: per-agent keys + item-name scopes
                 ├── ratelimit: bounded request rates per key
                 ├── audit: append-only JSONL, never fetched values
                 └── alerts: rapid-read / denial / source detection
~~~

## Design invariants

- **Read path stays read-only.** Fetching never mutates the vault. The only
  writes are the explicit, `read-write`-gated create (1.2.0) and rename
  (1.2.2) endpoints; nothing can delete an item, and rename changes nothing
  but the name.
- **Scoped keys.** Each consumer gets a key (`gk_...`) with explicit item-name
  scopes, `*` for all names, or an empty scope that permits nothing. Scope
  denials and missing items both return 404. Key creation requires an explicit
  `--scope` or `--empty-scope`.
- **No values in audit or process logs.** Successful audit records may contain
  operation metadata and item names/digests, never fetched values or raw keys.
  Raw key output is refused on a TTY. Interrupted key delivery triggers an
  attempt to revoke the issued key when the daemon detects a failed reply.
  New agent IDs and display names reject credential-shaped values. Public
  key metadata redacts credential-shaped values from legacy records.
- **Bounded pipeline.** At the defaults, request lines are capped at 2048 bytes,
  headers at 64 lines/32 KiB (8 KiB per line), bodies at 4096 bytes, item names
  at 512 bytes, custom fields at 128 bytes, values at 64 KiB, and queued reads
  at 8. A key admits 60 requests per rolling 60 seconds. The server read
  deadline is 105 seconds, below the 120-second client default. The read
  deadline budgets provider calls, release lock acquisition, and the
  condition wait. Initial authentication, queue admission, and final key
  lookup use locks that do not honour the remaining budget. Queue-full
  auditing runs inside queue admission.
  Synchronous audit fsync and alert writes under the release lock have no
  deadline. Cleanup also reacquires the condition lock without a deadline.
- **Explicit network policy.** Listeners and allowed peers use explicit IPv4
  addresses; wildcard binds are rejected. The vault URL is an explicit
  loopback IPv4 origin.

## Health, alerts, and recovery

`/health` checks the private keystore, audit store, and vault. `garak status`
uses the latest health observation and reports pending health before the first
observation. Healthy responses are `ready` or, when the configured stale-sync
grace applies, `ready_stale_sync`. Failures identify states such as `state_unavailable`,
`audit_unavailable`, `locked`, `wrong_server`, `unauthenticated`,
`vault_unavailable`, `low_disk`, or `shutting_down`. The daemon records broker start/stop
events and durable health transitions. A not-ready incident ends only after health
has been ready again for `alerts.health_not_ready_seconds` (300 seconds by
default): a shorter return to ready keeps the same incident and its clock, so an
outage whose state flaps still reaches the threshold, and a recovery is announced
only once ready has held for that long. After an alerted incident recovers, the
alert stream records a `health_recovered` event whose `downtime_seconds` spans
the first to the last not-ready observation. When the daemon restarts during an
open incident, the restart counts as the last not-ready observation; when ready
had already returned before the restart, the recovery instead reports the outage
to the last not-ready poll, as long as that poll was written to the alert state.
Either way health must stay ready for one threshold after the restart. Health
probes use
a 10-second budget, 5-second cache, and 60-second sync-freshness window by
default. A failed vault recovery backs off for 30 seconds by default.

The Bitwarden profile file is guarded against a full disk (1.2.3): below
`min_free_disk_bytes` (10 GiB by default) no `bw` command that can rewrite
`bw-profile/data.json` runs and health reports `low_disk`; a last-known-good
copy (`data.json.lkg`) is kept before every profile write and is restored
automatically, under the profile lock, whenever the file is found missing,
truncated, invalid, or wiped to a blank default.

`busy` means a fetch is in progress. For alerts it is a serving state: it
counts as not-ready only after one busy spell has lasted
`alerts.health_not_ready_seconds`, and a busy poll during an open incident
neither recovers it nor spends recovery time. Alongside the health rules,
`fetch_failing` (critical) reports at least five failed fetches (5xx or
client-cancelled) with no success in between over one full threshold, and
`fetch_recovered` (warning) reports the first success after it; caller-side
denials are neutral. A failing-fetch run and an open health incident page
once between them, whichever rule pages first; a health incident that has
not paged yet does not silence a qualifying fetch page. Both new alerts
carry `failed_requests` and `outage_seconds`.

The daemon reopens audit segments after an outage, records the outage gap, and
on restart flushes pending admin events and rebuilds alert windows from recent
audit records. Invalid sessions are discarded and recovered once within the
bounded request deadline. After a failed delivery attempt, the worker waits
about 5, 15, 45, 120, then 300 seconds, with up to 20% jitter per delay. It
makes at most six autonomous attempts per event. At that cap, a failed event
remains pending for explicit `garak alert retry`. For newly emitted alerts,
retention considers exhausted events first when the pending queue fills.
Queueing a recovery durably closes its incident. Both scheduled and explicit
delivery require a recorded attempt on the outage alert. That prerequisite
survives retention of the outage alert. A ready restart keeps the same pending
recovery and its event ID. A new outage after restart can open its own incident
while an earlier recovery remains pending. An incident that resolves before
an outage alert is recorded closes without a recovery alert.

A legacy alert snapshot above 4 MiB is preserved. Status reports
`alert_maintenance_error` as `snapshot_too_large` and sets
`alert_state_writes_blocked` while the queue is unavailable for writes.
If the migrated snapshot would exceed that limit, Garak keeps the original and
holds writes with the same status.
Upgrading preserves valid pending and completed events within the snapshot
byte bound, including snapshots already above the count caps. The count caps
limit newly emitted alerts to 500 pending and 1,000 completed events.
The daemon counts new alerts as dropped while the queue is full and retention
cannot free a slot. If the legacy grouping salt is invalid, unreadable, or
cannot be persisted, the daemon holds alert writes and continues serving
secrets. The alert startup lock has no wait deadline.

Alerts are kept in private local state. The detectors cover the first request
from an unknown peer (critical), five auth/scope denials in 60 seconds
(critical), ten distinct successful reads by one agent in 60 seconds (warning),
and health not-ready incidents after the configured grace (300 seconds by
default). Coalescing is 60 seconds by default. A live delivery worker queues up
to 64 events. Each route has a 10-second default timeout. Explicit retry queues
selected attempts and reports `attempted` separately from `delivered`. A queued
attempt may still fail or remain pending. To give an operator an external notice,
configure alerts.delivery as command (metadata JSON on stdin) or webhook
(metadata JSON POST). Without a route, alerts stay in local state and nobody
is told; `garak doctor` warns. Webhooks require `https://`. Plaintext `http://` is
accepted only for loopback receivers (`127.0.0.0/8` or `::1`). Delivery
payloads contain typed alert metadata. Unknown-source and repeated-denial alerts
include a validated `peer_ip` when available. Outage and recovery alerts include
`health_state` and `downtime_seconds`. Delivery uses at-least-once semantics
within the retry limits. A receiver may accept an event before Garak can save
the result, so receivers should deduplicate by `event_id`. HTTP errors and
redirects use `receiver_failed`, connection failures use
`receiver_unreachable`, and timeouts use `receiver_timeout`. An unclassified
webhook child exit uses `delivery_failed`.

**A stopped process cannot report its own death.** If the `garakd` process is
stopped, health polling and delivery stop with it; use the generated supervisor
plan to restart it. Vault shutdown can wait for the profile lock without a
deadline. `garak install --config garak.json --launch-agent --dry-run`
previews the launchd plist location and bootstrap command on macOS, or the
systemd user unit elsewhere. The launchd plan uses RunAtLoad, KeepAlive.SuccessfulExit=false,
ThrottleInterval=10, and Umask=077; the systemd unit uses Restart=on-failure
and UMask=0077. Supervisor restart and operator notification are separate:
configure an independent platform supervisor/state monitor for process-down
notices. `alerts.delivery` reports live daemon alerts only. On macOS, `--apply`
runs `launchctl bootstrap` for the generated plist; on Linux, Garak prints the
systemd user unit but does not install or enable it.

## Configuration and requirements

Python `3.11+`, the `bw` CLI on `PATH`, and a reachable vault account are
required. On macOS, the default master source is Keychain (optionally through
the helper); on Linux, use the explicit `master_source: "file"` with a private
`master_file`. File master mode ignores Keychain settings. A Keychain helper
must be an absolute, regular non-symlink file owned by the running UID,
owner-executable, and writable only by the owner.
`garak doctor` is a bounded local capability check for configuration,
private directories, listener status, the vault profile and its backup,
helper/TLS state, alert delivery, runtime, and pending alerts. Its TLS check parses local
certificate metadata. Doctor itself uses no network and performs no vault
login. It stages a temporary owner-only vault profile copy. Configure only
trusted status and helper executables. These child processes run with the
operator's permissions and control their own filesystem and network activity.
Config, CA, listener, pending-alert, and status-output reads are
bounded at 1 MiB. The vault profile is read whole because it holds the
encrypted vault; that read is bounded at 64 MiB (about 45,000 vault items),
and a larger profile fails the `vault_profile` check without running `bw`.
Listener status uses the daemon's private listener snapshot and a PID
check. Doctor emits human or JSON diagnostics and exits 1 when a capability
check fails. Pass `--service-label` to check a supervisor installed with a
custom label. Doctor checks the selected label and uses the persisted PATH
from the supervisor definition. It checks the executable and working directory
against current defaults unless an install plan explicitly selects them.
The supervisor definition must be readable by its owner only: one that other
users can read fails with its mode and the `chmod 600` command that fixes it,
one that differs from the installer's plan names the keys that differ (other
keys in the file are counted, never echoed), and an
interpreter reached through a symlink counts as the installer's interpreter.
A malformed alert delivery status fails the pending-alert check. With no
alert route configured (`alerts.delivery` omitted, `null`, or
`{"type": "none"}`), the alert delivery check warns that alerts are recorded
and never sent, names the fix, and does not by itself change the exit status.
Invalid configuration produces a fixed diagnostic and exit 2.

The local admin socket uses a 5-second wire deadline, caps replies at 1 MiB,
and serves at most 32 concurrent connections. Excess connections receive a
fixed error. A timed-out request can still occupy a backend dispatch slot
until the work returns. Status shares those slots with mutations and can wait
on synchronous storage. Key mutations, handoff acknowledgement, and alert
acknowledgement check for cancellation before committing. A timeout or reply
failure after commit can leave the outcome unconfirmed to the client.

The daemon records issuance pending handoff. The CLI acknowledges handoff
after writing the credential to the output descriptor. If the acknowledgement
is unconfirmed, the CLI directs the operator to list and revoke the issued key
before retrying. Keys issued by an older client remain usable within their
scope and stay pending until an upgraded client acknowledges the handoff or
an operator revokes the key.
Pending keys cannot be used as rotation replacements. Clients that repeat
`AdminClient.key_create` with the same `idempotency_key` receive the original
key ID. The replay omits the raw token. An explicit revoke ends a pending
handoff in the same transaction as revocation. If the create audit is still
pending, Garak retains an audit-only record without a handoff receipt or key
material and replays it after audit recovers. A known credential reply failure
triggers an attempt at compensating revocation. If the compensating revocation
fails before committing, the key stays active and its handoff remains pending.
The key can authorize requests within its scope before acknowledgement. List
the issued key and explicitly revoke it before retrying issuance. A failure
before commit produces no compensating revocation audit record.

`config.example.json` contains accepted `GarakConfig` fields with deliberately
nonworking `.invalid` account placeholders and a loopback example origin.
Replace those values before use. JSON configuration covers `home_dir`,
`listeners`, `allowed_peers`, vault and master settings, queue/rate limits,
timeouts and freshness/recovery controls, the profile free-space floor
(`min_free_disk_bytes`), audit rotation, alert thresholds, and
`alerts` delivery. Environment defaults include `GARAK_HOME`, the
`GARAK_BIND_PORT`/`GARAK_VAULT_*`/`GARAK_KEYCHAIN_*` overrides, `GARAK_BW_BINARY`,
`GARAK_CA_CERT`, and `GARAK_MIN_FREE_DISK_BYTES`.

When upgrading from 1.0.0, the implicit loopback vault port moves from `18223`
to `8443`. The formerly empty vault and Keychain account defaults now use the
placeholder `you@example.com`. Set `vault_url` and `vault_account` explicitly,
and set `keychain_account` when using Keychain. Those settings also have
`GARAK_VAULT_URL`, `GARAK_VAULT_ACCOUNT`, and `GARAK_KEYCHAIN_ACCOUNT` environment
overrides. All configuration readers use the same strict UTF-8 JSON parser
with a 1 MiB file limit and up to 64 levels of nesting. Configuration errors
print two lines to stderr with a field name, a reason code, and a fixed hint,
then exit 2.

The daemon starts in degraded alert-delivery mode when a valid configuration
document has a notifier-only validation error, such as an out-of-range
notifier timeout. Document-wide encoding, syntax, size and depth checks still
apply. `garak status` shows
`metrics.alert_delivery_config_error` as `invalid_delivery_configuration`.
Alerts are recorded and stay pending, with no delivery attempts. The malformed
value is never written. `garak doctor`, `garak report`, and `garak install`
return the configuration error and exit 2. Install leaves the malformed
configuration unstaged.

## Quick start

~~~bash
# 1. Copy the example, then replace its nonworking vault/account placeholders.
cp config.example.json garak.json
chmod 600 garak.json
# On Linux, set master_source to file and provide a private master_file.

# 2. Create the private runtime; install also runs doctor.
./bin/garak install --config garak.json

# 3. Check the local capability results again when the runtime is installed.
./bin/garak doctor --config garak.json --json

# 4. Start the daemon with the materialized private config.
./bin/garakd --config ~/.garak/config.json

# 5. Create a key on a protected non-TTY descriptor.
umask 077
./bin/garak key create --agent example-agent --scope "Example DB password" \
  --key-fd 3 3>garak.key

# 6. Check availability/scope interactively without printing a secret.
GARAK_URL=http://127.0.0.1:18110 GARAK_API_KEY=gk_... \
  ./bin/garak get --check "Example DB password"
~~~

A non-dry install writes the private runtime before running doctor or applying
a supervisor plan. If a later step fails, it exits 1 and leaves the partial
install in place for inspection or re-application. Re-applying a macOS launch
agent treats an already-loaded service as success. Both install modes validate
the exact configuration bytes planned for the destination. `--dry-run`
performs no writes.
Use canonical paths for the source config, runtime destination, and `HOME`
when installing a LaunchAgent. Symlinks are rejected anywhere in these paths,
including standard macOS temporary-directory aliases and symlinked home
directories. Use paths without `..` components. Apply verifies the directory
chains again and anchors its writes to the verified directories.

```sh
garak install --dry-run --config "$(python3 -c 'from pathlib import Path; print(Path("config.json").resolve())')"
```

## CLI surface

| Command | What it does |
|---|---|
| `garak get NAME [--field F \| --username] [--match-username USER \| --item-id UUID] [--check] [--timeout S] [--receipt-fd FD]` | Fetch the login password, the login username, or an exact custom field; the selectors pick one of several items with the same name. `--check` returns only `ok`/an error label. A 409 prints the value-free candidates to stderr and exits 4. |
| `garak rename OLD NEW [--match-username USER \| --item-id UUID]` | Change only the name of one in-scope item (read-write key). |
| `garak search [--query SUBSTR] [--tag TAG] [--limit N] [--json]` | Find in-scope items by name substring and/or tag; metadata only. |
| `garak list [--filter all\|readable\|unreadable\|duplicates] [--summary-only] [--limit N] [--offset N] [--json]` | List in-scope items with a readability summary; metadata only. |
| `garak key create --agent A (--scope ITEM ... \| --empty-scope) [--key-fd FD]` | Mint a scoped key and write raw key material once to a protected non-TTY descriptor. |
| `garak key list [--limit N] [--offset N]` | List key metadata and scopes. Supply either option to request a page. |
| `garak key revoke KEY_ID [--replaced-by ID]` | Revoke a key, optionally recording its rotation replacement. |
| `garak status` | Show health, listener, queue, latency (including p50/p95), vault, audit, and alert metrics. |
| `garak alert list [--pending]` | List local anomaly alerts. |
| `garak alert ack EVENT_ID` | Acknowledge one local alert as `local-operator`. |
| `garak alert retry` | Retry delivery of pending alerts. |
| `garak report [--config PATH] [--from ISO] [--to ISO] [--agent ID] [--result LABEL] [--limit N] [--json]` | Read a bounded, sanitized report from private audit and alert state. |
| `garak report --inventory [--socket PATH] [--json]` | Read the unscoped full-vault inventory summary and duplicate name groups over the local admin socket (never values). |
| `garak doctor [--home PATH] [--config PATH] [--service-label LABEL] [--json]` | Run local installation diagnostics. |
| `garak install --config PATH [--launch-agent] [--dry-run\|--apply]` | Preview or install a private runtime and optional supervisor definition. |
| `garakd [--config PATH]` | Run the broker daemon. |

Bare `key list` uses the legacy unpaged response contract within the admin
reply cap. Request a page if the full list exceeds the cap. A page starts at
offset 0 with a default limit of 100. Page limits must be positive. When
`truncated` is true, use `next_offset` to request the next page. A page counts
the continuation cursor toward the reply cap.

`key revoke --replaced-by` uses an explicit rotation request. It requires a
daemon that supports rotation and a distinct, active replacement for the same
agent with its handoff acknowledged. A 1.0.0 daemon rejects the rotation
request before changing either key.

## Reports and scope

Reports read only persisted private audit and alert state; they do not claim
unrecorded events and do not inspect or create vault login sessions. --from and
--to select a UTC half-open time window for both sources. --agent and --result
filter audit fetch/check and lifecycle rows; alert totals remain the window
totals. --limit (0–10000, default 25) caps displayed agent, item-digest, and
lifecycle rows. Aggregates include every scanned record. Each audit segment is
read up to 1 MiB and the total audit scan is capped at 8 MiB. Alert snapshots
above 1 MiB are omitted. When an input budget is reached or a snapshot is
omitted, JSON sets `truncated: true` and human output includes a truncation
note. Audit coverage shows the timestamp span actually read and whether the
scan was complete. Both formats use validated IDs, fixed lifecycle values, and
opaque digests. Audit history recorded before 1.1.0 has no agent ID writer
provenance. Reports group those historical agent IDs under opaque labels that
are linkable only within a single report. Both formats omit the original text
of those historical IDs and exclude display names.

## Hermes helper

`examples/hermes_fetch.sh` is a POSIX sourceable wrapper. It reads
`GARAK_URL`/`GARAK_API_KEY`, preserves fetched text (including trailing
newlines), disables tracing, and keeps credentials out of argv and logs. The
wrapper supports text without NUL bytes. It discards child stderr and prints
fixed failure messages.

`examples/hermes_env_helper.sh` requires `GARAK_URL` and reads
`GARAK_HELPER_ITEM` plus a key from
`GARAK_HELPER_KEY` or a protected `GARAK_HELPER_KEY_FILE`; `GARAK_CLIENT` and
`GARAK_HOME` override its client and state home. `HERMES_SECRET_KEY` selects a
custom field, otherwise `GARAK_HELPER_BULK_FIELD` selects one and an unset field
means the login password. `GARAK_HELPER_ATTEMPTS`, `GARAK_HELPER_TIMEOUT`,
`GARAK_HELPER_BACKOFF`, and `GARAK_HELPER_BUDGET` default to 3 attempts, 45
seconds per attempt, 5 seconds between retries, and 170 seconds total. Each
attempt is a direct `garak get` child with both a hard timeout and the CLI
timeout; only transient exit 6 or a hard timeout is retried. Exit 3 is
configuration/usage, 4 is exhausted attempts, and 5 is an exhausted total
budget. The key file must be a regular, non-symlink file owned by the current
user with mode `0600` or `0400`. Captured child stdout and stderr are each
capped at 64 KiB. Overflow returns the fixed `helper_output_limit` error. The
configured budget covers fetch attempts. Python startup, process reaping, and
forwarding a successful value to the caller can add time. Only a successful
value is written to stdout.

## Checks

Run `scripts/check`. It runs, in order, `python3 -m compileall -q src bin
tests`, `sh -n` on every shipped `.sh` outside `.git`, `scratch`, and `venv`,
then `python3 -m pytest tests/ -q -o addopts=`. Every step reports its exit
status and the script exits nonzero if any step fails.

Two scripts need a real `bw` on `PATH` and are run by hand, never by the test
suite: `python3 scripts/e2e-sandbox.py --home <temporary home> --port <port>`
(the fake CLI stands in for `bw`; nothing real is contacted) and
`python3 scripts/verify-bw-schema.py`, which runs the installed `bw` in a
throwaway profile directory and checks that Garak's profile validator agrees
with `bw status` on every state the CLI can reach offline.

## License

MIT — see [LICENSE](LICENSE).
