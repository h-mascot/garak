#!/bin/sh
# Build and ad-hoc codesign the dedicated Garak Keychain helper binary.
# Output: <repo>/helper/bin/garak-keychain-helper (gitignored).
#
# Does NOT touch the macOS Keychain, does NOT modify any ACL, and does NOT run
# against any real Keychain item.

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SRC="$SCRIPT_DIR/garak-keychain-helper.swift"
OUT_DIR="$SCRIPT_DIR/bin"
OUT_BIN="$OUT_DIR/garak-keychain-helper"
# Signing identifier. Set GARAK_HELPER_IDENTIFIER when a deployment's Keychain ACL or
# tooling expects a specific label.
IDENTIFIER="${GARAK_HELPER_IDENTIFIER:-io.garak.keychain-helper}"

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

MODULE_CACHE="${TMPDIR:-/tmp}/garak-swift-module-cache"
mkdir -p "$MODULE_CACHE"

/usr/bin/swiftc \
  -O \
  -module-cache-path "$MODULE_CACHE" \
  -framework Security \
  -framework Foundation \
  -o "$OUT_BIN" \
  "$SRC"

chmod 700 "$OUT_BIN"

/usr/bin/codesign \
  -s - \
  --force \
  --identifier "$IDENTIFIER" \
  "$OUT_BIN"

echo "Built and signed: $OUT_BIN"
