#!/usr/bin/env bash
# Escanea el árbol público buscando PII, identificadores de dispositivo y material secreto.
# Sale con 0 y no imprime nada cuando el árbol está limpio.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

# Esta lista se centra en material sensible. Términos técnicos genéricos como
# "wireless debugging", "adb_wifi_enabled" en el script de desinstalación o la
# palabra "pairing" no son secretos; sí lo son sus claves/tokens/series concretos.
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
  'ghp_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+'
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
  # El bundle id público de la GUI (mismo handle público del repo) es intencional.
  if [ "$pat" = "cast131" ] && [ -n "$out" ]; then
    out=$(printf '%s\n' "$out" | grep -v 'com\.cast131\.uhidroot' || true)
  fi
  if [ -n "$out" ]; then
    echo "[sanitize] el patrón '$pat' coincidió:"
    echo "$out"
    FOUND=1
  fi
done

if [ "$FOUND" -eq 0 ]; then
  # Escaneo limpio: sin salida intencionalmente.
  exit 0
fi
exit 1
