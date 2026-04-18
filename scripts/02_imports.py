#!/usr/bin/env python3
"""Layer 1: scan .sys imports for BYOVD-relevant APIs."""

from __future__ import annotations

import csv
import json
import pathlib
import argparse
import os

import pefile

ROOT = pathlib.Path(__file__).resolve().parents[1]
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
        # IRP-proxy disk access: driver builds async read/write IRPs and sends them
        # directly to a disk device object obtained by name — equivalent to raw disk R/W
        # without going through the filesystem stack.
        "IoBuildAsynchronousFsdRequest",
        "IoGetDeviceObjectPointer",
        "ObReferenceObjectByName",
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


def load_existing(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
    except Exception:
        return []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def merge_by_identity(old: list[dict], new: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for item in old + new:
        sha = str(item.get("sha256") or "").strip()
        key = f"sha:{sha}" if sha else f"path:{item.get('path', '')}"
        if key == "path:":
            continue
        merged[key] = item
    out = list(merged.values())
    out.sort(key=lambda item: item.get("score", -1), reverse=True)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--inventory",
        default=os.environ.get("PIPELINE_INVENTORY", str(ROOT / "triage" / "inventory.csv")),
        help="path to inventory.csv",
    )
    args = parser.parse_args()

    inv = pathlib.Path(args.inventory)
    if not inv.exists():
        raise SystemExit(f"inventory missing: {inv} (run 01_inventory.sh first)")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    existing = load_existing(OUT)
    done_sha = {str(item.get("sha256") or "").strip() for item in existing}
    done_sha.discard("")
    new_results = []

    with inv.open(newline="") as handle:
        for row in csv.DictReader(handle):
            sha = row["sha256"].strip()
            if sha in done_sha:
                continue
            result = {
                "sha256": sha,
                "path": row["path"],
                "vendor": row["vendor"],
            }
            result.update(scan(row["path"]))
            new_results.append(result)

    results = merge_by_identity(existing, new_results)
    OUT.write_text(json.dumps(results, indent=2) + "\n")
    print(f"layer 1: {len(new_results)} new / {len(results)} total -> {OUT}")


if __name__ == "__main__":
    main()
