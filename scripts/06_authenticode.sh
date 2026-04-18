#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="${PIPELINE_INVENTORY:-$ROOT/triage/inventory.csv}"
OUT="$ROOT/results/authenticode.json"

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV (run 01_inventory.sh first)" >&2
  exit 1
fi

HAS_OSSLSIGNCODE=1
if ! command -v osslsigncode >/dev/null 2>&1; then
  HAS_OSSLSIGNCODE=0
  echo "osslsigncode not installed; recording unavailable status for pending drivers" >&2
fi

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

merge_outputs() {
  local old_json="$1"
  local new_json="$2"
  local out_json="$3"
  jq -s '
    [.[0][]?, .[1][]?]
    | reduce .[] as $item ({}; .[($item.sha256 // $item.path)] = $item)
    | [.[]]
  ' "$old_json" "$new_json" > "$out_json"
}

NEW_JSON="$TMPDIR/auth_new.json"
OLD_JSON="$TMPDIR/auth_old.json"

if [ -s "$OUT" ] && jq -e . "$OUT" >/dev/null 2>&1; then
  cp "$OUT" "$OLD_JSON"
else
  echo "[]" > "$OLD_JSON"
fi

echo "[" > "$NEW_JSON"
first=1

while IFS=, read -r sha _ _ sys; do
  [ "$sha" = "sha256" ] && continue
  [ -z "$sys" ] && continue
  if [ "$HAS_OSSLSIGNCODE" -eq 1 ]; then
    status=$(osslsigncode verify "$sys" 2>&1 | tr '\n' ' ' || true)
  else
    status="osslsigncode unavailable"
  fi
  [ "$first" -eq 0 ] && echo "," >> "$NEW_JSON"
  first=0
  jq -Rsn --arg h "$sha" --arg p "$sys" --arg s "$status" '{sha256:$h, path:$p, status:$s}' >> "$NEW_JSON"
done < "$INV"

echo "]" >> "$NEW_JSON"
merge_outputs "$OLD_JSON" "$NEW_JSON" "$OUT"

new_count=$(jq 'length' "$NEW_JSON")
total_count=$(jq 'length' "$OUT")
echo "layer auth: $new_count new / $total_count total -> $OUT"
