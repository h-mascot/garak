#!/bin/sh
# Hermes / POSIX startup wrapper example for Garak v1.
# - POSIX-portable (works under dash, sh, bash, zsh):
#     set -- "item-name" ["custom-field"]; . /path/to/hermes_fetch.sh
# - Disables shell tracing (set +x) before handling secret bytes.
# - Reads GARAK_URL and GARAK_API_KEY from the protected runtime environment.
# - Preserves exact secret bytes including trailing newlines (no $(...) stripping).
# - Never passes credentials in argv or echoes captured values.
# - Fails closed with Garak's exit code if the required secret cannot be fetched.

set -eu
set +x

if [ "$#" -lt 1 ]; then
  echo "usage: hermes_fetch.sh <item-name> [custom-field-name]" >&2
  exit 2
fi

ITEM_NAME="$1"
GARAK_BIN="${GARAK_BIN:-garak}"

# Append a non-newline sentinel (:<exit_code>) inside the subshell so POSIX
# command substitution cannot strip trailing newlines from the secret value.
if [ "$#" -ge 2 ]; then
  _garak_raw="$(
    _rc=0
    "$GARAK_BIN" get --field="$2" -- "$ITEM_NAME" 2>/dev/null || _rc=$?
    printf ':%s' "$_rc"
  )"
else
  _garak_raw="$(
    _rc=0
    "$GARAK_BIN" get -- "$ITEM_NAME" 2>/dev/null || _rc=$?
    printf ':%s' "$_rc"
  )"
fi

_garak_rc="${_garak_raw##*:}"
SECRET_VALUE="${_garak_raw%:*}"
unset _garak_raw

if [ "$_garak_rc" -ne 0 ]; then
  unset SECRET_VALUE
  printf '%s\n' 'garak_fetch_failed' >&2
  exit "$_garak_rc"
fi

if [ -z "$SECRET_VALUE" ]; then
  echo "garak_fetch_empty" >&2
  exit 4
fi

# Example: export into the child consumer process only (never echo or log).
export GARAK_FETCHED_SECRET="$SECRET_VALUE"
unset SECRET_VALUE
unset _garak_rc
