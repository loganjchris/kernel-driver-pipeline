#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GHIDRA="$ROOT/tools/ghidra"
ANALYZE="$GHIDRA/support/analyzeHeadless"
PROJ="$ROOT/tools/ghidra_proj"
SCRIPTS="$ROOT/rules/ghidra_scripts"
INV="${PIPELINE_INVENTORY:-$ROOT/triage/inventory.csv}"

L1="$ROOT/results/layer1_imports.json"
L2="$ROOT/results/layer2_yara.json"
L3="$ROOT/results/layer3_capa.json"
OUT="$ROOT/results/layer4_ghidra.json"
LOGDIR="$ROOT/results/layer4_logs"

if [ ! -x "$ANALYZE" ]; then
  echo "Ghidra analyzeHeadless not found: $ANALYZE" >&2
  echo "run 00_bootstrap.sh first" >&2
  exit 1
fi

for required in "$L1" "$L2" "$L3"; do
  if [ ! -f "$required" ]; then
    echo "missing prerequisite output: $required" >&2
    echo "run layers 1-3 first" >&2
    exit 1
  fi
done

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV (run 01_inventory.sh first)" >&2
  exit 1
fi

mkdir -p "$PROJ" "$(dirname "$OUT")" "$LOGDIR"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

INV_PATHS="$TMPDIR/inv_paths.txt"
INV_SHA_PATH="$TMPDIR/inv_sha_path.tsv"
DONE_SHA="$TMPDIR/done_sha.txt"
NEW_JSON="$TMPDIR/layer4_new.json"
OLD_JSON="$TMPDIR/layer4_old.json"
ITEM_JSON="$TMPDIR/layer4_item.json"

awk -F, 'NR>1{print $4}' "$INV" | sed '/^$/d' | sort -u > "$INV_PATHS"
awk -F, 'NR>1{print $1"\t"$4}' "$INV" > "$INV_SHA_PATH"

if [ -s "$OUT" ] && jq -e . "$OUT" >/dev/null 2>&1; then
  cp "$OUT" "$OLD_JSON"
  jq -r '.[]? | .sha256? // empty' "$OUT" | sed '/^$/d' | sort -u > "$DONE_SHA"
else
  echo "[]" > "$OLD_JSON"
  : > "$DONE_SHA"
fi

cp "$OLD_JSON" "$OUT"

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

upsert_item() {
  local out_json="$1"
  local item_json="$2"
  local tmp_json="$TMPDIR/layer4_merge.json"
  jq -s '
    [.[0][]?, .[1]]
    | reduce .[] as $item ({}; .[($item.sha256 // $item.path)] = $item)
    | [.[]]
  ' "$out_json" "$item_json" > "$tmp_json"
  mv "$tmp_json" "$out_json"
}

CANDIDATES=$(
  {
    jq -r '.[] | select((.score // 0) >= 10) | .path' "$L1" 2>/dev/null
    jq -r '.[] | select(
      ((.capa.rules // {}) | to_entries[]? | .key | test(
        "host-interaction/(driver|process|memory|filesystem|hardware)|" +
        "persistence/driver|" +
        "anti-analysis|" +
        "linking/runtime-linking"
      ))
    ) | .path' "$L3" 2>/dev/null
    jq -r '.[] | select((.matches // "") | test("BYOVD_|Driver_")) | .path' "$L2" 2>/dev/null
  } | sed '/^$/d' | sort -u
)

CANDIDATES=$(while IFS= read -r p; do
  [ -z "$p" ] && continue
  if grep -Fxq "$p" "$INV_PATHS"; then
    printf '%s\n' "$p"
  fi
done <<< "$CANDIDATES")

if [ -z "$(echo "$CANDIDATES" | sed '/^$/d')" ]; then
  echo "no Layer 1-3 candidates met thresholds for this inventory; falling back to inventory drivers" >&2
  CANDIDATES=$(cat "$INV_PATHS")
fi

if [ -z "$(echo "$CANDIDATES" | sed '/^$/d')" ]; then
  echo "no drivers available for Layer 4 analysis" >&2
  exit 1
fi

echo "[" > "$NEW_JSON"
first=1
analyzed=0
skipped=0

while IFS= read -r sys; do
  [ -z "$sys" ] && continue
  sha=$(awk -F'\t' -v p="$sys" '$2==p{print $1; exit}' "$INV_SHA_PATH")
  if [ -n "$sha" ] && grep -Fxq "$sha" "$DONE_SHA"; then
    skipped=$((skipped + 1))
    continue
  fi
  name=$(basename "$sys")
  log="$LOGDIR/$name.log"
  tmp_obj="$TMPDIR/$name.json"

  "$ANALYZE" "$PROJ" byovd \
    -import "$sys" \
    -scriptPath "$SCRIPTS" \
    -postScript ByovdTriage.java "$tmp_obj" \
    -deleteProject \
    -overwrite > "$log" 2>&1 || true

  if [ -s "$tmp_obj" ]; then
    [ "$first" -eq 0 ] && echo "," >> "$NEW_JSON"
    first=0
    jq -c --arg p "$sys" --arg s "$sha" '.path = $p | .sha256 = ((.sha256 // $s))' "$tmp_obj" >> "$NEW_JSON"
    jq -c --arg p "$sys" --arg s "$sha" '.path = $p | .sha256 = ((.sha256 // $s))' "$tmp_obj" > "$ITEM_JSON"
    upsert_item "$OUT" "$ITEM_JSON"
    analyzed=$((analyzed + 1))
  else
    echo "no output for $name - see $log" >&2
    [ "$first" -eq 0 ] && echo "," >> "$NEW_JSON"
    first=0
    jq -cn --arg p "$sys" --arg s "$sha" '{path:$p, sha256:$s, verdict:"inconclusive", verdict_reason:"no output from Ghidra script", analysis_errors:["no output from Ghidra script"]}' >> "$NEW_JSON"
    jq -cn --arg p "$sys" --arg s "$sha" '{path:$p, sha256:$s, verdict:"inconclusive", verdict_reason:"no output from Ghidra script", analysis_errors:["no output from Ghidra script"]}' > "$ITEM_JSON"
    upsert_item "$OUT" "$ITEM_JSON"
    analyzed=$((analyzed + 1))
  fi
  if [ -n "$sha" ]; then
    printf '%s\n' "$sha" >> "$DONE_SHA"
  fi
  echo "layer 4: processed $name"
done <<< "$CANDIDATES"

echo "]" >> "$NEW_JSON"
merge_outputs "$OLD_JSON" "$NEW_JSON" "$OUT"

total_count=$(jq 'length' "$OUT")
echo "layer 4: $analyzed new / $skipped skipped / $total_count total -> $OUT"
