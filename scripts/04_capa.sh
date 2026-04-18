#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="${PIPELINE_INVENTORY:-$ROOT/triage/inventory.csv}"
CAPA="$ROOT/tools/capa/capa"
OUT="$ROOT/results/layer3_capa.json"
CAPA_THREADS="${PIPELINE_CAPA_THREADS:-8}"

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV (run 01_inventory.sh first)" >&2
  exit 1
fi

if [ ! -x "$CAPA" ]; then
  echo "capa binary not found or not executable: $CAPA" >&2
  echo "run 00_bootstrap.sh first" >&2
  exit 1
fi

if ! [[ "$CAPA_THREADS" =~ ^[0-9]+$ ]] || [ "$CAPA_THREADS" -lt 1 ]; then
  echo "invalid PIPELINE_CAPA_THREADS='$CAPA_THREADS' (must be integer >= 1)" >&2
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

WORKDIR="$TMPDIR/work"
DONE_DIR="$TMPDIR/done"
mkdir -p "$WORKDIR" "$DONE_DIR"

NEW_JSON="$TMPDIR/layer3_new.json"
OLD_JSON="$TMPDIR/layer3_old.json"
DONE_SHA="$TMPDIR/layer3_done_sha.txt"
PENDING="$TMPDIR/layer3_pending.tsv"

if [ -s "$OUT" ] && jq -e . "$OUT" >/dev/null 2>&1; then
  cp "$OUT" "$OLD_JSON"
  jq -r '.[]? | .sha256? // empty' "$OUT" | sed '/^$/d' | sort -u > "$DONE_SHA"
else
  echo "[]" > "$OLD_JSON"
  : > "$DONE_SHA"
fi

cp "$OLD_JSON" "$OUT"
: > "$PENDING"

echo "[" > "$NEW_JSON"
first=1
analyzed=0
skipped=0
active=0
interrupted=0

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
  echo "layer 3: processed $name"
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

  local raw_json="$WORKDIR/$key.raw.json"
  local item_json="$DONE_DIR/$key.item.json"
  local status_json="$DONE_DIR/$key.status.json"
  local status_tmp="$DONE_DIR/$key.status.tmp"

  if "$CAPA" -j --os windows --format pe "$sys" > "$raw_json" 2>/dev/null; then
    if ! jq -e . "$raw_json" >/dev/null 2>&1; then
      printf '{}\n' > "$raw_json"
    fi
  else
    printf '{}\n' > "$raw_json"
  fi

  jq -c --arg s "$sha" --arg p "$sys" '. as $r | {sha256:$s, path:$p, capa:$r}' "$raw_json" > "$item_json"
  jq -cn --arg s "$sha" --arg p "$sys" --arg n "$(basename "$sys")" --arg i "$item_json" --argjson x "$idx" \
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
  echo "layer 3: interrupt received; stopping new jobs and flushing completed outputs" >&2
  local pid
  for pid in $(jobs -pr); do
    kill "$pid" 2>/dev/null || true
  done
}

trap interrupt_handler INT TERM

while IFS=, read -r sha _ _ sys; do
  [ "$sha" = "sha256" ] && continue
  [ -z "$sys" ] && continue
  if [ -n "$sha" ] && grep -Fxq "$sha" "$DONE_SHA"; then
    skipped=$((skipped + 1))
    continue
  fi
  printf '%s\t%s\n' "$sha" "$sys" >> "$PENDING"
done < "$INV"

idx=0
while IFS=$'\t' read -r sha sys; do
  [ -z "$sys" ] && continue
  if [ "$interrupted" -eq 1 ]; then
    break
  fi
  worker_run "$sha" "$sys" "$idx" &
  idx=$((idx + 1))
  active=$((active + 1))
  if [ "$active" -ge "$CAPA_THREADS" ]; then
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

new_count=$(jq 'length' "$NEW_JSON")
total_count=$(jq 'length' "$OUT")
echo "layer 3: $new_count new / $skipped skipped / $total_count total (threads: $CAPA_THREADS) -> $OUT"

if [ "$interrupted" -eq 1 ]; then
  echo "layer 3 interrupted; partial results were saved and rerun is safe" >&2
  exit 130
fi
