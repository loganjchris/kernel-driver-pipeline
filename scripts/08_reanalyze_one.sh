#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPTS="$ROOT/scripts"
INV="$ROOT/triage/inventory.csv"

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <triage-file-path>" >&2
  exit 1
fi

target_input="$1"
if [ -f "$target_input" ]; then
  target_path="$(realpath "$target_input")"
elif [ -f "$ROOT/$target_input" ]; then
  target_path="$(realpath "$ROOT/$target_input")"
else
  echo "target file not found: $target_input" >&2
  exit 1
fi

bash "$SCRIPTS/01_inventory.sh"

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV" >&2
  exit 1
fi

row=$(awk -F, -v p="$target_path" 'NR>1 && $4==p {print; exit}' "$INV")
if [ -z "$row" ]; then
  echo "target is not in inventory: $target_path" >&2
  exit 1
fi

sha=$(printf '%s\n' "$row" | awk -F, '{print $1}')

prune_output() {
  local json_path="$1"
  local tmp
  [ -f "$json_path" ] || return 0
  if ! jq -e . "$json_path" >/dev/null 2>&1; then
    return 0
  fi
  tmp="$(mktemp)"
  jq --arg s "$sha" --arg p "$target_path" '
    map(select((.sha256 // "") != $s and (.path // "") != $p))
  ' "$json_path" > "$tmp"
  mv "$tmp" "$json_path"
}

prune_output "$ROOT/results/layer1_imports.json"
prune_output "$ROOT/results/layer2_yara.json"
prune_output "$ROOT/results/layer3_capa.json"
prune_output "$ROOT/results/layer4_ghidra.json"
prune_output "$ROOT/results/layer5_yara.json"
prune_output "$ROOT/results/layer6_emulation.json"
prune_output "$ROOT/results/authenticode.json"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

target_inv="$TMPDIR/target_inventory.csv"
{
  echo "sha256,size,vendor,path"
  echo "$row"
} > "$target_inv"

PYTHON_BIN="$ROOT/tools/venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3)"
fi
PYTHON_BIN="$(realpath "$PYTHON_BIN")"

echo "force reanalysis target: $target_path"
PIPELINE_INVENTORY="$target_inv" "$PYTHON_BIN" "$SCRIPTS/02_imports.py"
PIPELINE_INVENTORY="$target_inv" bash "$SCRIPTS/03_yara.sh"
PIPELINE_INVENTORY="$target_inv" bash "$SCRIPTS/04_capa.sh"
PIPELINE_INVENTORY="$target_inv" bash "$SCRIPTS/05_ghidra.sh"
PIPELINE_INVENTORY="$target_inv" bash "$SCRIPTS/06_authenticode.sh"
"$PYTHON_BIN" "$SCRIPTS/10_yara_generator.py"
"$PYTHON_BIN" "$SCRIPTS/11_emulate_poc.py"
"$PYTHON_BIN" "$SCRIPTS/99_aggregate.py"

echo "force reanalysis complete: $target_path"
