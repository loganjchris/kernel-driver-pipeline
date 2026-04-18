#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

mkdir -p \
  tools \
  rules/yara/elastic \
  rules/yara/signature-base \
  rules/yara/yara-rules \
  rules/yara/custom \
  rules/ghidra_scripts \
  scripts \
  triage \
  results

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required for bootstrap" >&2
  exit 1
fi

if ! command -v git >/dev/null 2>&1; then
  echo "git is required for bootstrap" >&2
  exit 1
fi

if ! command -v unzip >/dev/null 2>&1; then
  echo "unzip is required for bootstrap" >&2
  exit 1
fi

python3 -m venv tools/venv
tools/venv/bin/pip install --upgrade pip
tools/venv/bin/pip install pefile yara-python

CAPA_VER="v7.4.0"
CAPA_ZIP="/tmp/capa-${CAPA_VER}-linux.zip"
curl -L -o "$CAPA_ZIP" "https://github.com/mandiant/capa/releases/download/${CAPA_VER}/capa-${CAPA_VER}-linux.zip"
mkdir -p tools/capa
unzip -o "$CAPA_ZIP" -d tools/capa/
chmod +x tools/capa/capa

GHIDRA_VER="11.1.2_PUBLIC_20240709"
GHIDRA_ZIP="/tmp/ghidra_${GHIDRA_VER}.zip"
curl -L -o "$GHIDRA_ZIP" "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.1.2_build/ghidra_${GHIDRA_VER}.zip"
unzip -o "$GHIDRA_ZIP" -d tools/
mv tools/ghidra_* tools/ghidra 2>/dev/null || true

if [ ! -d rules/yara/elastic/.git ]; then
  rm -rf rules/yara/elastic
  git clone --depth 1 https://github.com/elastic/protections-artifacts.git rules/yara/elastic
else
  git -C rules/yara/elastic pull --ff-only
fi

if [ ! -d rules/yara/signature-base/.git ]; then
  rm -rf rules/yara/signature-base
  git clone --depth 1 https://github.com/Neo23x0/signature-base.git rules/yara/signature-base
else
  git -C rules/yara/signature-base pull --ff-only
fi

if [ ! -d rules/yara/yara-rules/.git ]; then
  rm -rf rules/yara/yara-rules
  git clone --depth 1 https://github.com/Yara-Rules/rules.git rules/yara/yara-rules
else
  git -C rules/yara/yara-rules pull --ff-only
fi

echo "bootstrap complete"
