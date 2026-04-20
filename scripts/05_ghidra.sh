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
GHIDRA_THREADS="${PIPELINE_GHIDRA_THREADS:-2}"

if [ ! -x "$ANALYZE" ]; then
  echo "Ghidra analyzeHeadless not found: $ANALYZE" >&2
  echo "run 00_bootstrap.sh first" >&2
  exit 1
fi

if ! [[ "$GHIDRA_THREADS" =~ ^[0-9]+$ ]] || [ "$GHIDRA_THREADS" -lt 1 ]; then
  echo "invalid PIPELINE_GHIDRA_THREADS='$GHIDRA_THREADS' (must be integer >= 1)" >&2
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

WORKDIR="$TMPDIR/work"
DONE_DIR="$TMPDIR/done"
PROJ_TMP="$TMPDIR/ghidra_projects"
mkdir -p "$WORKDIR" "$DONE_DIR" "$PROJ_TMP"

INV_PATHS="$TMPDIR/inv_paths.txt"
INV_SHA_PATH="$TMPDIR/inv_sha_path.tsv"
DONE_SHA="$TMPDIR/done_sha.txt"
NEW_JSON="$TMPDIR/layer4_new.json"
OLD_JSON="$TMPDIR/layer4_old.json"
PENDING="$TMPDIR/layer4_pending.tsv"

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
: > "$PENDING"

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

append_new_item() {
  local item_json="$1"
  [ "$first" -eq 0 ] && echo "," >> "$NEW_JSON"
  first=0
  jq -c . "$item_json" >> "$NEW_JSON"
}

record_item() {
  local item_json="$1"
  local sha="$2"
  local name="$3"
  append_new_item "$item_json"
  upsert_item "$OUT" "$item_json"
  if [ -n "$sha" ]; then
    printf '%s\n' "$sha" >> "$DONE_SHA"
  fi
  analyzed=$((analyzed + 1))
  echo "layer 4: processed $name"
}

worker_run() {
  local sha="$1"
  local sys="$2"
  local idx="$3"
  local key
  if [ -n "$sha" ]; then
    key="$sha"
  else
    key="path$(printf '%s' "$sys" | sha256sum | awk '{print $1}')"
  fi

  local name
  name=$(basename "$sys")
  local log="$LOGDIR/${key}_${name}.log"
  local tmp_obj="$WORKDIR/$key.obj.json"
  local item_json="$DONE_DIR/$key.item.json"
  local status_json="$DONE_DIR/$key.status.json"
  local status_tmp="$DONE_DIR/$key.status.tmp"
  local proj_dir="$PROJ_TMP/$key"
  local proj_name="byovd_${idx}_${key:0:12}"

  mkdir -p "$proj_dir"

  "$ANALYZE" "$proj_dir" "$proj_name" \
    -import "$sys" \
    -scriptPath "$SCRIPTS" \
    -postScript ByovdTriage.java "$tmp_obj" \
    -deleteProject \
    -overwrite > "$log" 2>&1 || true

  if [ -s "$tmp_obj" ]; then
    jq -c --arg p "$sys" --arg s "$sha" '.path = $p | .sha256 = ((.sha256 // $s))' "$tmp_obj" > "$item_json"
  else
    jq -cn --arg p "$sys" --arg s "$sha" '{path:$p, sha256:$s, verdict:"inconclusive", verdict_reason:"no output from Ghidra script", analysis_errors:["no output from Ghidra script"]}' > "$item_json"
  fi

  jq -cn --arg s "$sha" --arg p "$sys" --arg n "$name" --arg i "$item_json" --argjson x "$idx" \
    '{sha256:$s, path:$p, name:$n, item:$i, slot:$x}' > "$status_tmp"
  mv "$status_tmp" "$status_json"
}

flush_completed() {
  local status_json
  for status_json in "$DONE_DIR"/*.status.json; do
    [ -e "$status_json" ] || break
    local item_json sha name
    item_json=$(jq -r '.item' "$status_json")
    sha=$(jq -r '.sha256 // ""' "$status_json")
    name=$(jq -r '.name // "unknown"' "$status_json")
    if [ -f "$item_json" ]; then
      record_item "$item_json" "$sha" "$name"
    fi
    mv "$status_json" "$status_json.processed"
  done
}

interrupt_handler() {
  interrupted=1
  echo "layer 4: interrupt received; stopping new jobs and flushing completed outputs" >&2
  local pid
  for pid in $(jobs -pr); do
    kill "$pid" 2>/dev/null || true
  done
}

trap interrupt_handler INT TERM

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
active=0
idx=0
interrupted=0

while IFS= read -r sys; do
  [ -z "$sys" ] && continue
  sha=$(awk -F'\t' -v p="$sys" '$2==p{print $1; exit}' "$INV_SHA_PATH")
  if [ -n "$sha" ] && grep -Fxq "$sha" "$DONE_SHA"; then
    skipped=$((skipped + 1))
    continue
  fi
  printf '%s\t%s\n' "$sha" "$sys" >> "$PENDING"
done <<< "$CANDIDATES"

while IFS=$'\t' read -r sha sys; do
  [ -z "$sys" ] && continue
  if [ "$interrupted" -eq 1 ]; then
    break
  fi
  worker_run "$sha" "$sys" "$idx" &
  idx=$((idx + 1))
  active=$((active + 1))
  if [ "$active" -ge "$GHIDRA_THREADS" ]; then
    wait -n || true
    active=$((active - 1))
    flush_completed
  fi
done < "$PENDING"

while [ "$active" -gt 0 ]; do
  wait -n || true
  active=$((active - 1))
  flush_completed
done

flush_completed

echo "]" >> "$NEW_JSON"
merge_outputs "$OLD_JSON" "$NEW_JSON" "$OUT"

total_count=$(jq 'length' "$OUT")
echo "layer 4: $analyzed new / $skipped skipped / $total_count total (threads: $GHIDRA_THREADS) -> $OUT"

if [ "$interrupted" -eq 1 ]; then
  echo "layer 4 interrupted; partial results were saved and rerun is safe" >&2
  exit 130
fi
