#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INV="$ROOT/triage/inventory.csv"
RULES_FILE="${PIPELINE_YARA_CUSTOM_RULES:-$ROOT/rules/yara/custom/byovd.yar}"
VERBOSE="${PIPELINE_YARA_VALIDATE_VERBOSE:-0}"

if ! command -v yara >/dev/null 2>&1; then
  echo "yara CLI is required" >&2
  exit 1
fi

if [ ! -f "$RULES_FILE" ]; then
  echo "custom rules file missing: $RULES_FILE" >&2
  exit 1
fi

if ! yara -w "$RULES_FILE" /dev/null >/dev/null 2>&1; then
  echo "rules file failed validation: $RULES_FILE" >&2
  exit 1
fi

bash "$ROOT/scripts/01_inventory.sh" >/dev/null

if [ ! -f "$INV" ]; then
  echo "inventory missing: $INV" >&2
  exit 1
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

RULE_HITS="$TMPDIR/rule_hits.txt"
UNMATCHED="$TMPDIR/unmatched.txt"
touch "$RULE_HITS" "$UNMATCHED"

total=0
matched=0

while IFS=, read -r sha _ _ sys; do
  [ "$sha" = "sha256" ] && continue
  [ -z "$sys" ] && continue
  total=$((total + 1))

  out=$(yara -w -s "$RULES_FILE" "$sys" 2>/dev/null || true)
  rules=$(printf '%s\n' "$out" | awk 'NF>=2 && $1 !~ /^0x[0-9A-Fa-f]+:/ {print $1}' | sort -u)
  rule_count=$(printf '%s\n' "$rules" | sed '/^$/d' | wc -l)

  if [ "$rule_count" -gt 0 ]; then
    matched=$((matched + 1))
    printf '%s\n' "$rules" >> "$RULE_HITS"
    if [ "$VERBOSE" = "1" ]; then
      names=$(printf '%s\n' "$rules" | paste -sd, -)
      echo "validate-match: sha=$sha file=$(basename "$sys") rules=$rule_count names=$names"
    fi
  else
    printf '%s,%s\n' "$sha" "$sys" >> "$UNMATCHED"
    if [ "$VERBOSE" = "1" ]; then
      echo "validate-miss: sha=$sha file=$(basename "$sys")"
    fi
  fi
done < "$INV"

if [ "$total" -eq 0 ]; then
  echo "inventory has no drivers" >&2
  exit 1
fi

recall=$(awk -v m="$matched" -v t="$total" 'BEGIN { printf "%.2f", (m*100)/t }')

echo "yara-validation: rules_file=$RULES_FILE"
echo "yara-validation: total_drivers=$total matched_drivers=$matched recall_percent=$recall"
echo "yara-validation: per-rule hit counts"
if [ -s "$RULE_HITS" ]; then
  sort "$RULE_HITS" | uniq -c | sort -nr | awk '{printf "  %s %s\n", $1, $2}'
else
  echo "  (no rule matches)"
fi

unmatched_count=$(wc -l < "$UNMATCHED")
echo "yara-validation: unmatched_drivers=$unmatched_count"
if [ "$unmatched_count" -gt 0 ]; then
  echo "yara-validation: unmatched sample (up to 20)"
  awk -F, 'NR<=20 {printf "  %s\n", $2}' "$UNMATCHED"
fi
