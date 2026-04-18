#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="$ROOT/triage/inventory.csv"
CAPA="$ROOT/tools/capa/capa"
OUT="$ROOT/results/layer3_capa.json"

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV (run 01_inventory.sh first)" >&2
  exit 1
fi

if [ ! -x "$CAPA" ]; then
  echo "capa binary not found or not executable: $CAPA" >&2
  echo "run 00_bootstrap.sh first" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"

echo "[" > "$OUT"
first=1

while IFS= read -r sys; do
  [ -z "$sys" ] && continue
  res=$("$CAPA" -j --os windows --format pe "$sys" 2>/dev/null || echo '{}')
  [ "$first" -eq 0 ] && echo "," >> "$OUT"
  first=0
  jq -n --arg p "$sys" --argjson r "$res" '{path:$p, capa:$r}' >> "$OUT"
done < <(awk -F, 'NR>1{print $4}' "$INV")

echo "]" >> "$OUT"
echo "layer 3 -> $OUT"
