"""
binja_orchestrator.py — Binary-type-aware orchestration of Binja analysis modules.

Routing logic
-------------
Driver (.sys / PE image type = "kernel")
    → ioctl_discovery + structure_recovery + vulnerability_scanner  (existing)

General PE / ELF / Mach-O (user-mode executables, DLLs, shellcode)
    → general.dynamic_resolution + general.api_call_graph +
      general.obfuscation_heuristics

The binary type is determined by:
  1. File extension (.sys → driver)
  2. PE characteristics flag (IMAGE_FILE_SYSTEM → driver)
  3. ``binary_type`` key in the pipeline context (explicit override)

Context propagation
-------------------
Findings from early modules are forwarded to later modules:
  - ``dispatcher_address`` from ioctl_discovery → vulnerability_scanner
  - ``floss_strings`` from pipeline context → api_call_graph arg annotation
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import binaryninja as bn

# ── Module imports (driver-specific) ──────────────────────────────────────────
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

_DRIVER = _HERE / "driver"
if str(_DRIVER) not in sys.path:
    sys.path.insert(0, str(_DRIVER))

import ioctl_discovery
import structure_recovery
import vulnerability_scanner

# ── Module imports (general malware) ──────────────────────────────────────────
_GENERAL = _HERE / "general"
if str(_GENERAL) not in sys.path:
    sys.path.insert(0, str(_GENERAL))

import dynamic_resolution
import api_call_graph
import obfuscation_heuristics


# ── Binary type detection ──────────────────────────────────────────────────────

def _detect_binary_type(bv: bn.BinaryView, context: dict) -> str:
    """Return ``'driver'`` or ``'general'``."""
    # Explicit override from pipeline context
    explicit = context.get("binary_type", "").lower()
    if explicit in ("driver", "general"):
        return explicit

    # Extension heuristic
    name = os.path.basename(bv.file.filename).lower()
    if name.endswith(".sys"):
        return "driver"

    # PE characteristics flag
    if bv.arch and "x86" in bv.arch.name.lower():
        raw = bv.read(0, 0x400)
        if raw and len(raw) >= 0x40:
            e_lfanew = int.from_bytes(raw[0x3C:0x40], "little")
            if e_lfanew + 0x18 < len(raw):
                characteristics = int.from_bytes(
                    raw[e_lfanew + 0x16: e_lfanew + 0x18], "little"
                )
                IMAGE_FILE_SYSTEM = 0x1000
                if characteristics & IMAGE_FILE_SYSTEM:
                    return "driver"

    return "general"


def _detect_driver_framework(bv: bn.BinaryView) -> str:
    if bv.get_functions_by_name("WdfVersionBind"):
        return "KMDF"
    if bv.get_functions_by_name("FltRegisterFilter"):
        return "MiniFilter"
    if bv.get_functions_by_name("WdfDriverCreate"):
        return "KMDF"
    return "WDM"


def _merge_dispatcher(findings: list[dict], context: dict) -> dict:
    updated = dict(context)
    for f in findings:
        if f.get("type") == "Dispatcher_Found":
            updated["dispatcher_address"] = f["dispatcher_address"]
            break
    return updated


# ── Driver analysis ────────────────────────────────────────────────────────────

def _run_driver_analysis(bv: bn.BinaryView, context: dict) -> list[dict]:
    findings: list[dict] = []

    framework = context.get("detected_framework") or _detect_driver_framework(bv)
    context = {**context, "detected_framework": framework}
    print(f"[+] Driver framework: {framework}")

    ioctl_results = ioctl_discovery.run_ioctl_discovery(bv, context)
    findings.extend(ioctl_results.get("findings", []))

    enriched = _merge_dispatcher(findings, context)

    if framework in ("WDM", "KMDF"):
        struct_results = structure_recovery.run_structure_recovery(bv, enriched)
        findings.extend(struct_results.get("findings", []))

        taint_results = vulnerability_scanner.run_taint_analysis(bv, enriched)
        findings.extend(taint_results.get("findings", []))

    elif framework == "MiniFilter":
        struct_results = structure_recovery.run_structure_recovery(bv, enriched)
        findings.extend(struct_results.get("findings", []))

    return findings


# ── General malware analysis ───────────────────────────────────────────────────

def _run_general_analysis(bv: bn.BinaryView, context: dict) -> list[dict]:
    findings: list[dict] = []

    dynres = dynamic_resolution.run_dynamic_resolution(bv, context)
    findings.extend(dynres.get("findings", []))

    call_graph = api_call_graph.run_api_call_graph(bv, context)
    findings.extend(call_graph.get("findings", []))

    obfus = obfuscation_heuristics.run_obfuscation_heuristics(bv, context)
    findings.extend(obfus.get("findings", []))

    return findings


# ── Public API ─────────────────────────────────────────────────────────────────

def orchestrate_with_context(bv: bn.BinaryView, context: dict) -> dict:
    """Run the appropriate analysis suite for the detected binary type.

    Parameters
    ----------
    bv:
        Open, fully-analysed BinaryView.
    context:
        Pipeline context injected from pipeline_context.json.

        Driver keys consumed:
          ``dispatcher_address``, ``suspicious_imports``, ``detected_framework``

        General malware keys consumed:
          ``floss_strings``, ``binary_type``

    Returns
    -------
    A binja ledger dict::

        {
            "driver_name": "sample.exe",
            "binary_type": "general",
            "framework": "WDM" | null,
            "binja_findings": [...]
        }
    """
    bv.update_analysis_and_wait()

    binary_type = _detect_binary_type(bv, context)
    print(f"[+] Binary type: {binary_type}")

    if binary_type == "driver":
        findings = _run_driver_analysis(bv, context)
        framework = context.get("detected_framework", "WDM")
    else:
        findings = _run_general_analysis(bv, context)
        framework = None

    total = len(findings)
    high = sum(1 for f in findings if f.get("severity") in ("High", "Critical"))
    print(f"[*] Analysis complete: {total} findings ({high} high/critical)")

    return {
        "driver_name": os.path.basename(bv.file.filename),
        "binary_type": binary_type,
        "framework": framework,
        "binja_findings": findings,
    }


def export_to_ledger(driver_path: str, all_results: dict) -> Path:
    ledger_path = Path(f"{driver_path}_binja_ledger.json")
    ledger_path.write_text(json.dumps(all_results, indent=4))
    print(f"[*] Ledger exported to {ledger_path}")
    return ledger_path


def archive_and_cleanup(bv: bn.BinaryView) -> None:
    driver_path = bv.file.filename
    bndb_path = Path(f"{driver_path}.bndb")

    bv.create_database(str(bndb_path))
    print(f"[*] Database saved to {bndb_path}")

    archive_dir = Path(driver_path).parent / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)

    target = archive_dir / bndb_path.name
    shutil.move(str(bndb_path), str(target))
    print(f"[*] Database archived to {target}")

    ctx_file = Path(driver_path).parent / "pipeline_context.json"
    if ctx_file.exists():
        ctx_file.unlink()
