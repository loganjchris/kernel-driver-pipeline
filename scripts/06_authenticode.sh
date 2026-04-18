#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="$ROOT/triage/inventory.csv"
OUT="$ROOT/results/authenticode.json"

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV (run 01_inventory.sh first)" >&2
  exit 1
fi

if ! command -v osslsigncode >/dev/null 2>&1; then
  echo "osslsigncode not installed; writing empty authenticode results" >&2
  echo "[]" > "$OUT"
  echo "layer auth -> $OUT"
  exit 0
fi

echo "[" > "$OUT"
first=1

while IFS= read -r sys; do
  [ -z "$sys" ] && continue
  status=$(osslsigncode verify "$sys" 2>&1 | tr '\n' ' ' || true)
  [ "$first" -eq 0 ] && echo "," >> "$OUT"
  first=0
  jq -Rsn --arg p "$sys" --arg s "$status" '{path:$p, status:$s}' >> "$OUT"
done < <(awk -F, 'NR>1{print $4}' "$INV")

echo "]" >> "$OUT"
echo "layer auth -> $OUT"
