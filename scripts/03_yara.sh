#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="${PIPELINE_INVENTORY:-$ROOT/triage/inventory.csv}"
OUT="$ROOT/results/layer2_yara.json"
CUSTOM_DIR="$ROOT/rules/yara/custom"
YARA_DEBUG="${PIPELINE_YARA_DEBUG:-0}"
YARA_THREADS="${PIPELINE_YARA_THREADS:-8}"

if ! command -v yara >/dev/null 2>&1; then
  echo "yara CLI is required for layer 2" >&2
  exit 1
fi

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV (run 01_inventory.sh first)" >&2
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

custom_rule_count=$(awk -v prefix="$CUSTOM_DIR/" 'index($0,prefix)==1{c++} END{print c+0}' "$RULES_TMP/rulelist.txt")
if [ "$custom_rule_count" -eq 0 ]; then
  echo "no valid custom YARA rules found under $CUSTOM_DIR" >&2
  echo "add/repair custom rules before running layer 2" >&2
  exit 1
fi

total_rule_count=$(wc -l < "$RULES_TMP/rulelist.txt")

while IFS= read -r rule; do
  printf 'include "%s"\n' "$rule"
done < "$RULES_TMP/rulelist.txt" > "$RULES_TMP/combined.yar"

NEW_JSON="$RULES_TMP/layer2_new.json"
OLD_JSON="$RULES_TMP/layer2_old.json"
ITEM_JSON="$RULES_TMP/layer2_item.json"
DONE_SHA="$RULES_TMP/layer2_done_sha.txt"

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
scanned=0
drivers_with_matches=0
total_rule_matches=0
skipped=0

upsert_item() {
  local out_json="$1"
  local item_json="$2"
  local tmp_json="$RULES_TMP/layer2_merge.json"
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
  scanned=$((scanned + 1))
  out=$(yara -p "$YARA_THREADS" -w -s "$RULES_TMP/combined.yar" "$sys" 2>/dev/null || true)
  matched_rules=$(printf '%s\n' "$out" | awk 'NF>=2 && $1 !~ /^0x[0-9A-Fa-f]+:/ {print $1}' | sort -u)
  match_count=$(printf '%s\n' "$matched_rules" | sed '/^$/d' | wc -l)
  if [ "$match_count" -gt 0 ]; then
    drivers_with_matches=$((drivers_with_matches + 1))
    total_rule_matches=$((total_rule_matches + match_count))
  fi
  if [ "$YARA_DEBUG" = "1" ]; then
    match_names=$(printf '%s\n' "$matched_rules" | sed '/^$/d' | paste -sd, -)
    [ -z "$match_names" ] && match_names="-"
    echo "layer2-debug: sha=$sha file=$(basename "$sys") rules=$match_count names=$match_names"
  fi
  [ "$first" -eq 0 ] && echo "," >> "$NEW_JSON"
  first=0
  jq -Rsn --arg s "$sha" --arg p "$sys" --arg m "$out" '{sha256:$s, path:$p, matches:$m}' >> "$NEW_JSON"
  jq -Rsn --arg s "$sha" --arg p "$sys" --arg m "$out" '{sha256:$s, path:$p, matches:$m}' > "$ITEM_JSON"
  upsert_item "$OUT" "$ITEM_JSON"
  if [ -n "$sha" ]; then
    printf '%s\n' "$sha" >> "$DONE_SHA"
  fi
  echo "layer 2: processed $(basename "$sys")"
done < "$INV"

echo "]" >> "$NEW_JSON"
merge_outputs "$OLD_JSON" "$NEW_JSON" "$OUT"

new_count=$(jq 'length' "$NEW_JSON")
total_count=$(jq 'length' "$OUT")
if [ "$YARA_DEBUG" = "1" ]; then
  echo "layer2-debug-summary: scanned=$scanned drivers_with_matches=$drivers_with_matches total_rule_matches=$total_rule_matches"
fi
echo "layer 2: $new_count new / $skipped skipped / $total_count total (rules: $total_rule_count, custom: $custom_rule_count, threads: $YARA_THREADS) -> $OUT"
