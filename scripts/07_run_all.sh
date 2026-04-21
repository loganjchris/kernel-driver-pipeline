#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPTS="$ROOT/scripts"
INV="$ROOT/triage/inventory.csv"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

bootstrap_ready() {
  [ -x "$ROOT/tools/venv/bin/python" ] && \
  [ -x "$ROOT/tools/capa/capa" ] && \
  [ -x "$ROOT/tools/ghidra/support/analyzeHeadless" ]
}

if ! bootstrap_ready; then
  echo "pipeline tools not fully bootstrapped; running 00_bootstrap.sh"
  bash "$SCRIPTS/00_bootstrap.sh"
fi

bash "$SCRIPTS/01_inventory.sh"

if [ ! -f "$INV" ]; then
  echo "inventory missing after 01_inventory.sh: $INV" >&2
  exit 1
fi

PYTHON_BIN="$ROOT/tools/venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3)"
fi
PYTHON_BIN="$(realpath "$PYTHON_BIN")"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

pending_count() {
  local file="$1"
  local lines
  lines=$(wc -l < "$file")
  if [ "$lines" -le 1 ]; then
    echo 0
  else
    echo $((lines - 1))
  fi
}

make_pending_inventory() {
  local out_json="$1"
  local pending_csv="$2"
  local hashes="$TMPDIR/done_hashes.txt"

  if [ ! -s "$out_json" ] || ! jq -e . "$out_json" >/dev/null 2>&1; then
    cp "$INV" "$pending_csv"
    return
  fi

  jq -r '.[]? | .sha256? // empty' "$out_json" | sed '/^$/d' | sort -u > "$hashes"

  if [ ! -s "$hashes" ]; then
    cp "$INV" "$pending_csv"
    return
  fi

  awk -F, '
    NR==FNR { done[$1]=1; next }
    FNR==1 { print; next }
    !($1 in done) { print }
  ' "$hashes" "$INV" > "$pending_csv"
}

run_layer() {
  local label="$1"
  local out_json="$2"
  shift 2

  local pending_csv="$TMPDIR/${label}.pending.csv"
  make_pending_inventory "$out_json" "$pending_csv"
  local count
  count=$(pending_count "$pending_csv")

  if [ "$count" -eq 0 ]; then
    echo "$label: skip (no pending drivers)"
    return
  fi

  echo "$label: processing $count pending drivers"
  PIPELINE_INVENTORY="$pending_csv" "$@"
}

run_layer "layer1_imports" "$ROOT/results/layer1_imports.json" "$PYTHON_BIN" "$SCRIPTS/02_imports.py"
run_layer "layer2_yara" "$ROOT/results/layer2_yara.json" bash "$SCRIPTS/03_yara.sh"
run_layer "layer3_capa" "$ROOT/results/layer3_capa.json" bash "$SCRIPTS/04_capa.sh"
run_layer "layer4_ghidra" "$ROOT/results/layer4_ghidra.json" bash "$SCRIPTS/05_ghidra.sh"
run_layer "authenticode" "$ROOT/results/authenticode.json" bash "$SCRIPTS/06_authenticode.sh"

echo "Running layer 5: Yara Signature Generation"
"$PYTHON_BIN" "$SCRIPTS/10_yara_generator.py" || true

echo "Running layer 6: Dynamic Emulation"
"$PYTHON_BIN" "$SCRIPTS/11_emulate_poc.py" || true

# Layer 5 (Binja deep static) runs AFTER Ghidra (layer 4) and emulation (layer 6)
# so it can consume their outputs as enrichment context.
# Set BINJA_PATH if binaryninja is not on $PATH.
if command -v binaryninja >/dev/null 2>&1 || [ -n "${BINJA_PATH:-}" ]; then
  run_layer "layer5_binja" "$ROOT/results/layer5_binja.json" \
    "$PYTHON_BIN" "$SCRIPTS/12_binja.py" --inventory "$INV"
else
  echo "layer5_binja: skip (binaryninja not found; set BINJA_PATH to enable)"
fi

"$PYTHON_BIN" "$SCRIPTS/99_aggregate.py"
echo "pipeline run complete"
