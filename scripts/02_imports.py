#!/usr/bin/env python3
"""Layer 1: scan .sys imports for BYOVD-relevant APIs."""

from __future__ import annotations

import csv
import json
import pathlib

import pefile

ROOT = pathlib.Path(__file__).resolve().parents[1]
INV = ROOT / "triage" / "inventory.csv"
OUT = ROOT / "results" / "layer1_imports.json"

WEIGHTS = {
    "high": [
        "MmMapIoSpace",
        "MmMapIoSpaceEx",
        "HalTranslateBusAddress",
        "MmCopyMemory",
        "MmGetPhysicalAddress",
        "MmGetVirtualForPhysical",
        "MmCopyVirtualMemory",
        "ZwMapViewOfSection",
    ],
    "medium": [
        "PsLookupProcessByProcessId",
        "ZwTerminateProcess",
        "KeAttachProcess",
        "ObOpenObjectByPointer",
        "ZwOpenFile",
        "ZwReadVirtualMemory",
        "ZwWriteVirtualMemory",
    ],
    "low": ["ExAllocatePoolWithTag", "ZwAllocateVirtualMemory"],
}

SCORE = {"high": 10, "medium": 4, "low": 1}


def scan(path: str) -> dict:
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    except Exception as exc:
        return {"error": str(exc)}

    hits = {"high": [], "medium": [], "low": []}
    score = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            if not imp.name:
                continue
            name = imp.name.decode(errors="ignore")
            for tier, apis in WEIGHTS.items():
                if name in apis:
                    hits[tier].append(name)
                    score += SCORE[tier]
    return {"score": score, "hits": hits}


def main() -> None:
    if not INV.exists():
        raise SystemExit(f"inventory missing: {INV} (run 01_inventory.sh first)")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    results = []

    with INV.open(newline="") as handle:
        for row in csv.DictReader(handle):
            result = {
                "sha256": row["sha256"],
                "path": row["path"],
                "vendor": row["vendor"],
            }
            result.update(scan(row["path"]))
            results.append(result)

    results.sort(key=lambda item: item.get("score", -1), reverse=True)
    OUT.write_text(json.dumps(results, indent=2) + "\n")
    print(f"layer 1: {len(results)} drivers -> {OUT}")


if __name__ == "__main__":
    main()
