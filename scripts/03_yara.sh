#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="$ROOT/triage/inventory.csv"
OUT="$ROOT/results/layer2_yara.json"

if ! command -v yara >/dev/null 2>&1; then
  echo "yara CLI is required for layer 2" >&2
  exit 1
fi

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV (run 01_inventory.sh first)" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"

RULES_TMP=$(mktemp -d)
trap 'rm -rf "$RULES_TMP"' EXIT

find "$ROOT/rules/yara" -type f \( -name '*.yar' -o -name '*.yara' \) \
  | while IFS= read -r rule; do
      if yara -w "$rule" /dev/null >/dev/null 2>&1; then
        printf '%s\n' "$rule"
      fi
    done > "$RULES_TMP/rulelist.txt"

if [ ! -s "$RULES_TMP/rulelist.txt" ]; then
  echo "no valid YARA rules found - check rules/ directory and yara installation" >&2
  exit 1
fi

while IFS= read -r rule; do
  printf 'include "%s"\n' "$rule"
done < "$RULES_TMP/rulelist.txt" > "$RULES_TMP/combined.yar"

echo "[" > "$OUT"
first=1

while IFS= read -r sys; do
  [ -z "$sys" ] && continue
  out=$(yara -w -s "$RULES_TMP/combined.yar" "$sys" 2>/dev/null || true)
  [ -z "$out" ] && continue
  [ "$first" -eq 0 ] && echo "," >> "$OUT"
  first=0
  jq -Rsn --arg p "$sys" --arg m "$out" '{path:$p, matches:$m}' >> "$OUT"
done < <(awk -F, 'NR>1{print $4}' "$INV")

echo "]" >> "$OUT"
echo "layer 2 -> $OUT"
