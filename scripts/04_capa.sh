#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="${PIPELINE_INVENTORY:-$ROOT/triage/inventory.csv}"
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

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

NEW_JSON="$TMPDIR/layer3_new.json"
OLD_JSON="$TMPDIR/layer3_old.json"
ITEM_JSON="$TMPDIR/layer3_item.json"
DONE_SHA="$TMPDIR/layer3_done_sha.txt"

if [ -s "$OUT" ] && jq -e . "$OUT" >/dev/null 2>&1; then
  cp "$OUT" "$OLD_JSON"
  jq -r '.[]? | .sha256? // empty' "$OUT" | sed '/^$/d' | sort -u > "$DONE_SHA"
else
  echo "[]" > "$OLD_JSON"
  : > "$DONE_SHA"
fi

cp "$OLD_JSON" "$OUT"

echo "[" > "$NEW_JSON"
first=1
skipped=0

upsert_item() {
  local out_json="$1"
  local item_json="$2"
  local tmp_json="$TMPDIR/layer3_merge.json"
  jq -s '
    [.[0][]?, .[1]]
    | reduce .[] as $item ({}; .[($item.sha256 // $item.path)] = $item)
    | [.[]]
  ' "$out_json" "$item_json" > "$tmp_json"
  mv "$tmp_json" "$out_json"
}

while IFS=, read -r sha _ _ sys; do
  [ "$sha" = "sha256" ] && continue
  [ -z "$sys" ] && continue
  if [ -n "$sha" ] && grep -Fxq "$sha" "$DONE_SHA"; then
    skipped=$((skipped + 1))
    continue
  fi
  capa_json="$TMPDIR/capa.json"
  if "$CAPA" -j --os windows --format pe "$sys" > "$capa_json" 2>/dev/null; then
    if ! jq -e . "$capa_json" >/dev/null 2>&1; then
      printf '{}\n' > "$capa_json"
    fi
  else
      printf '{}\n' > "$capa_json"
  fi
  [ "$first" -eq 0 ] && echo "," >> "$NEW_JSON"
  first=0
  jq -c --arg s "$sha" --arg p "$sys" '. as $r | {sha256:$s, path:$p, capa:$r}' "$capa_json" >> "$NEW_JSON"
  jq -c --arg s "$sha" --arg p "$sys" '. as $r | {sha256:$s, path:$p, capa:$r}' "$capa_json" > "$ITEM_JSON"
  upsert_item "$OUT" "$ITEM_JSON"
  if [ -n "$sha" ]; then
    printf '%s\n' "$sha" >> "$DONE_SHA"
  fi
  echo "layer 3: processed $(basename "$sys")"
done < "$INV"

echo "]" >> "$NEW_JSON"
merge_outputs "$OLD_JSON" "$NEW_JSON" "$OUT"

new_count=$(jq 'length' "$NEW_JSON")
total_count=$(jq 'length' "$OUT")
echo "layer 3: $new_count new / $skipped skipped / $total_count total -> $OUT"
