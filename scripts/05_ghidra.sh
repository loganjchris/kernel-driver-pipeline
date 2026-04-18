#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GHIDRA="$ROOT/tools/ghidra"
ANALYZE="$GHIDRA/support/analyzeHeadless"
PROJ="$ROOT/tools/ghidra_proj"
SCRIPTS="$ROOT/rules/ghidra_scripts"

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

mkdir -p "$PROJ" "$(dirname "$OUT")" "$LOGDIR"

CANDIDATES=$(
  {
    jq -r '.[] | select((.score // 0) >= 10) | .path' "$L1" 2>/dev/null
    jq -r '.[] | select(((.capa.rules // {}) | to_entries[]? | .key | test("host-interaction/driver|hardware/cpu|memory/map"))) | .path' "$L3" 2>/dev/null
    jq -r '.[] | select((.matches // "") | test("BYOVD_|Driver_")) | .path' "$L2" 2>/dev/null
  } | sed '/^$/d' | sort -u
)

echo "[" > "$OUT"
first=1

while IFS= read -r sys; do
  [ -z "$sys" ] && continue
  name=$(basename "$sys")
  log="$LOGDIR/$name.log"

  "$ANALYZE" "$PROJ" byovd \
    -import "$sys" \
    -scriptPath "$SCRIPTS" \
    -postScript ByovdTriage.java "$OUT.tmp" \
    -deleteProject \
    -overwrite > "$log" 2>&1 || true

  if [ -s "$OUT.tmp" ]; then
    [ "$first" -eq 0 ] && echo "," >> "$OUT"
    first=0
    cat "$OUT.tmp" >> "$OUT"
    rm -f "$OUT.tmp"
  else
    echo "no output for $name - see $log" >&2
  fi
done <<< "$CANDIDATES"

echo "]" >> "$OUT"
echo "layer 4 -> $OUT ($(echo "$CANDIDATES" | sed '/^$/d' | wc -l) candidates analyzed)"
