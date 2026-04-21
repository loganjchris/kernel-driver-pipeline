#!/usr/bin/env python3
"""Layer 5 (Binja): deep static analysis via Binary Ninja semi-headless.

Reads
-----
- results/layer4_ghidra.json  — IOCTL dispatcher addresses, sinks, verdict
- results/layer1_imports.json — suspicious API hits for sink augmentation
- triage/inventory.csv        — driver paths + SHA256

Writes
------
- results/layer5_binja.json   — per-driver Binja findings list
- results/layer5_logs/<sha>_<name>.log (stderr from binaryninja)

Trigger condition
-----------------
By default only drivers that already have a Layer 4 *high* or *critical* verdict
get the expensive Binja pass.  Override with --all to scan every driver in the
inventory, or --path <driver.sys> for a single-driver re-run.

Binja runs semi-headlessly: the GUI is launched with BINJA_EXTRA_ANALYSIS=1 so
the startup.py in ~/.binaryninja (or the --startup-py path) fires automatically.
A pipeline_context.json is written next to each driver before launch so the
orchestrator modules can consume Layer 1 / 4 data without re-computing it.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import shutil

ROOT = pathlib.Path(__file__).resolve().parents[1]
L1_JSON = ROOT / "results" / "layer1_imports.json"
L4_JSON = ROOT / "results" / "layer4_ghidra.json"
INV_DEFAULT = ROOT / "triage" / "inventory.csv"
OUT = ROOT / "results" / "layer5_binja.json"
LOGDIR = ROOT / "results" / "layer5_logs"

# Path to the binja_modules directory shipped with this pipeline
BINJA_MODULES = pathlib.Path(__file__).parent / "binja_modules"

BINJA_BINARY = os.environ.get("BINJA_PATH", "binaryninja")
BINJA_TIMEOUT = int(os.environ.get("BINJA_TIMEOUT", "300"))


# ── Index helpers ──────────────────────────────────────────────────────────────

def _load_json(path: pathlib.Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text())
    except Exception:
        return default


def _index(items: list, key: str = "sha256") -> dict:
    return {item[key]: item for item in items if item.get(key)}


# ── Context builder ────────────────────────────────────────────────────────────

def _build_context(sha: str, path: str, l1_idx: dict, l4_idx: dict) -> dict:
    """Assemble a pipeline_context.json payload for this driver."""
    l1 = l1_idx.get(sha, {})
    l4 = l4_idx.get(sha)

    ctx: dict = {
        "sha256": sha,
        "path": path,
        "detected_framework": "unknown",
        "architecture": None,
        "suspicious_imports": [],
        "dispatcher_address": None,
    }

    # Layer 1: high-severity imports act as extra taint sinks for Binja
    hits = l1.get("hits", {})
    ctx["suspicious_imports"] = (
        hits.get("high", []) + hits.get("medium", [])
    )

    # Layer 4: if Ghidra already found the dispatcher address, forward it so
    # Binja can skip its own DriverEntry search
    if l4:
        disp = l4.get("dispatcher") or {}
        if disp.get("address"):
            ctx["dispatcher_address"] = disp["address"]
        ctx["ghidra_verdict"] = l4.get("verdict", "unknown")
        ctx["ghidra_ioctls"] = [
            c.get("code") for c in (disp.get("ioctls") or []) if c.get("code")
        ]

    return ctx


# ── Driver selection ───────────────────────────────────────────────────────────

def _candidates(inv: pathlib.Path, l4_idx: dict, scan_all: bool) -> list[dict]:
    rows: list[dict] = []
    if not inv.exists():
        return rows
    with inv.open(newline="") as fh:
        for row in csv.DictReader(fh):
            sha = row.get("sha256", "").strip()
            path = row.get("path", "").strip()
            if not path or not pathlib.Path(path).exists():
                continue
            if not scan_all:
                l4 = l4_idx.get(sha, {})
                if l4.get("verdict") not in ("critical", "high"):
                    continue
            rows.append({"sha256": sha, "path": path, "vendor": row.get("vendor", "")})
    return rows


# ── Per-driver Binja run ───────────────────────────────────────────────────────

def _run_binja(driver_path: str, context: dict, log_path: pathlib.Path) -> dict | None:
    """Write pipeline_context.json, launch Binja, collect the ledger."""
    driver = pathlib.Path(driver_path)
    ctx_file = driver.parent / "pipeline_context.json"
    ctx_file.write_text(json.dumps(context, indent=2))

    env = os.environ.copy()
    env["BINJA_EXTRA_ANALYSIS"] = "1"
    # Make sure the binja_modules directory is on Binja's Python path
    existing_path = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{BINJA_MODULES}:{existing_path}" if existing_path else str(BINJA_MODULES)

    cmd = [BINJA_BINARY, str(driver)]
    log_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with log_path.open("w") as lf:
            subprocess.run(
                cmd,
                env=env,
                timeout=BINJA_TIMEOUT,
                check=False,
                stdout=lf,
                stderr=subprocess.STDOUT,
            )
    except subprocess.TimeoutExpired:
        with log_path.open("a") as lf:
            lf.write("\n[pipeline] binja timed out\n")
    except FileNotFoundError:
        with log_path.open("a") as lf:
            lf.write(f"\n[pipeline] binaryninja not found at: {BINJA_BINARY}\n")
        return None

    # The startup.py orchestrator writes the ledger next to the driver
    ledger_path = pathlib.Path(f"{driver_path}_binja_ledger.json")
    if ledger_path.exists():
        try:
            data = json.loads(ledger_path.read_text())
            ledger_path.unlink()
            return data
        except Exception:
            return None

    # Cleanup leftover context file on failure
    if ctx_file.exists():
        ctx_file.unlink()
    return None


# ── Merge helpers ──────────────────────────────────────────────────────────────

def _load_existing() -> list[dict]:
    return _load_json(OUT, [])


def _merge(existing: list[dict], new_items: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for item in existing + new_items:
        key = item.get("sha256") or item.get("path", "")
        if key:
            merged[key] = item
    return list(merged.values())


# ── Main ───────────────────────────────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(description="Layer 5: Binary Ninja deep static analysis")
    ap.add_argument("--all", action="store_true", dest="scan_all",
                    help="scan all drivers, not just high/critical")
    ap.add_argument("--path", metavar="DRIVER", help="analyze a single driver by path")
    ap.add_argument("--inventory", default=str(INV_DEFAULT))
    args = ap.parse_args()

    l1_list = _load_json(L1_JSON, [])
    l4_list = _load_json(L4_JSON, [])
    l1_idx = _index(l1_list)
    l4_idx = _index(l4_list)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    existing = _load_existing()
    done_shas = {item.get("sha256", "") for item in existing}

    if args.path:
        # Single-driver mode
        driver_p = pathlib.Path(args.path)
        if not driver_p.exists():
            sys.exit(f"driver not found: {args.path}")
        sha = ""
        inv = pathlib.Path(args.inventory)
        if inv.exists():
            with inv.open(newline="") as fh:
                for row in csv.DictReader(fh):
                    if row.get("path", "").strip() == str(driver_p):
                        sha = row.get("sha256", "").strip()
                        break
        candidates = [{"sha256": sha, "path": str(driver_p), "vendor": ""}]
    else:
        candidates = _candidates(pathlib.Path(args.inventory), l4_idx, args.scan_all)

    new_results: list[dict] = []
    for drv in candidates:
        sha = drv["sha256"]
        path = drv["path"]
        name = pathlib.Path(path).name

        if sha and sha in done_shas:
            print(f"layer5: skip (already done) {name}")
            continue

        print(f"layer5: analyzing {name} ...")
        log_path = LOGDIR / f"{sha or 'nohash'}_{name}.log"
        ctx = _build_context(sha, path, l1_idx, l4_idx)

        ledger = _run_binja(path, ctx, log_path)
        if ledger is None:
            print(f"layer5: no ledger for {name} (binja may not be installed)")
            ledger = {"driver_name": name, "binja_findings": []}

        record = {
            "sha256": sha,
            "path": path,
            "vendor": drv.get("vendor", ""),
            "driver_name": name,
            "binja_findings": ledger.get("binja_findings", []),
            "framework": ledger.get("framework", "unknown"),
        }
        new_results.append(record)
        print(f"layer5: {name} → {len(record['binja_findings'])} findings")

    merged = _merge(existing, new_results)
    OUT.write_text(json.dumps(merged, indent=2) + "\n")
    print(f"layer5: {len(new_results)} new / {len(merged)} total → {OUT}")


if __name__ == "__main__":
    main()
