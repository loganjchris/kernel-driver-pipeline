#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TRIAGE="$ROOT/triage"
INV="$TRIAGE/inventory.csv"
mkdir -p "$TRIAGE"

if [ -z "$(find "$TRIAGE" -type f -iname '*.sys' -print -quit 2>/dev/null)" ]; then
  echo "no .sys files found in $TRIAGE - stage drivers there first" >&2
  exit 1
fi

echo "sha256,size,vendor,path" > "$INV"

find "$TRIAGE" -type f -iname '*.sys' | sort | while IFS= read -r f; do
  sha=$(sha256sum "$f" | awk '{print $1}')
  size=$(stat -c%s "$f")
  rel="${f#$TRIAGE/}"
  vendor="${rel%%/*}"
  [ "$vendor" = "$rel" ] && vendor="unknown"
  printf '%s,%s,%s,%s\n' "$sha" "$size" "$vendor" "$f" >> "$INV"
done

echo "inventory: $(( $(wc -l < "$INV") - 1 )) drivers -> $INV"
