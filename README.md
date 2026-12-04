# Garak

**Garak is a local, read-only secrets broker for agent runtimes.** It fronts a
Vaultwarden/Bitwarden vault (via the `bw` CLI) with per-agent scoped API keys,
rate limits, an append-only audit log, and an owner-only Unix-socket admin
interface — so automated agents can fetch exactly the secrets they are scoped
to, and nothing else.

```
agent ──HTTP──▶ garakd ──bw CLI──▶ Vaultwarden (self-hosted or bitwarden.com)
                 │
                 ├── keystore: per-agent keys + item-name scopes
                 ├── ratelimit: bounded request rates per key
                 ├── audit: append-only JSONL, name digests (never values)
                 └── alerts: rapid-read / repeated-denial detection
```

## Design invariants

- **Read-only.** Garak can fetch existing vault items; it cannot create,
  modify, or delete anything upstream.
- **Scoped keys.** Every consumer gets its own key (`gk_...`). A key is bound
  to an explicit allowlist of vault item names (`--scope`, or `--empty-scope`
  for a key that permits nothing yet). Out-of-scope requests are
  indistinguishable from missing items (404), so scopes don't leak.
- **No values on disk, no values in logs.** Audit records store item-name
  digests and key ids, never secret values. Master-password retrieval goes
  through a dedicated Keychain helper binary (or an opt-in file source), never
  plaintext config.
- **Bounded everything.** Request body size, item/field name sizes, value
  size, queued reads, request rate, read timeouts — all capped in config.
- **Timeout layering.** Server read deadline stays strictly below the client
  wait, so a cold upstream timeout returns a clean 503 instead of a dropped
  connection.

## Quick start

```bash
# 1. Requirements: python3.10+, `bw` CLI on PATH, a Vaultwarden account.
#    The Vaultwarden server must be reachable on loopback (e.g. via an SSH
#    tunnel or local reverse proxy) — vault_url accepts 127.x.x.x origins only.

# 2. Configure (JSON) — see config.example.json
cp config.example.json garak.json

# 3. Start the daemon
./bin/garakd --config garak.json

# 4. Create a scoped key for an agent (owner-only, via admin socket)
./bin/garak key create --agent my-agent --scope "Prod DB password"

# 5. Fetch (agent side, with the key it was issued)
GARAK_URL=http://127.0.0.1:18110 GARAK_API_KEY=gk_... \
  ./bin/garak get "Prod DB password"
```

Environment overrides for the built-in defaults (all also settable in the
config file): `GARAK_BIND_PORT`, `GARAK_VAULT_URL`, `GARAK_VAULT_ACCOUNT`,
`GARAK_BW_BINARY`, `GARAK_CA_CERT`, `GARAK_KEYCHAIN_SERVICE`,
`GARAK_KEYCHAIN_ACCOUNT`, `GARAK_KEYCHAIN_HELPER`.

## CLI surface

| Command | What it does |
|---|---|
| `garak get NAME [--field F] [--check]` | Fetch an item's password or custom field; `--check` verifies availability/scope without returning a value |
| `garak key create --agent A --scope ITEM` | Mint a scoped key; raw key goes to a protected fd, never the terminal log |
| `garak key list / revoke / status` | Manage keys via the admin socket |
| `garak alert list / ack / retry` | Inspect and acknowledge anomaly alerts |
| `garakd` | Run the broker daemon |

## Deployment notes

- Bind additional listener interfaces in the config file (the default binds
  loopback only). Restrict `allowed_peers` to the exact client IPs you expect.
- Put TLS in front (or use the built-in CA-cert option against a local
  Vaultwarden) — keys travel as bearer headers.
- The Keychain helper path (`keychain_helper`) must be an absolute path to a
  regular file owned by the running UID, non-symlink, not group/world
  writable — the daemon refuses anything else.
- Schema version 1; the key DB, audit log, alerts and state live under
  `~/.garak` (configurable via `home_dir`).

## License

MIT — see [LICENSE](LICENSE).
