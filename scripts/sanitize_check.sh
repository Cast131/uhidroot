#!/usr/bin/env bash
# Scan the public tree for PII, device identifiers, and secret material.
# Exits 0 and prints nothing when the tree is clean.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

# Keep this list focused on sensitive material. Generic technical terms such
# as "wireless debugging", "adb_wifi_enabled" in the uninstall script, or the
# word "pairing" are not secrets; their concrete keys/tokens/serials are.
PATTERNS=(
  'R5CTA02RLGR'
  'cast131'
  '/Users/'
  '\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b'
  'Yiga5'
  'yuneko\.dev|aiko-chan|Discord|discord\.gg'
  'MacBook-Pro'
  '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
  'storePassword|keyPassword|keyAlias|bootroot\.keystore|keystore\.properties'
  'adbkey|auth_token|pairing[_ -]?(key|secret|token)'
  'BEGIN [A-Z ]*PRIVATE KEY'
  '([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}'
  '\b[0-9a-fA-F]{64}\b'
  '\b10286\b|u0_a286'
)

FOUND=0
for pat in "${PATTERNS[@]}"; do
  out=$(grep -RInE -I \
      --exclude-dir=.git \
      --exclude-dir=LICENSES \
      --exclude=LICENSE \
      --exclude=sanitize_check.sh \
      --exclude=gradle-wrapper.jar \
      --exclude='*.png' \
      -e "$pat" . 2>/dev/null || true)
  if [ -n "$out" ]; then
    echo "[sanitize] pattern '$pat' matched:"
    echo "$out"
    FOUND=1
  fi
done

if [ "$FOUND" -eq 0 ]; then
  # Clean scan: intentionally no output.
  exit 0
fi
exit 1
