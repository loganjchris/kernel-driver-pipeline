"""
obfuscation_heuristics.py — Detect code obfuscation / packing / virtualization.

Why this matters
----------------
Packed or obfuscated samples present a misleading surface to capa and FLOSS because
those tools operate on the static file — they can't see the unpacked payload.
This module uses Binary Ninja's CFG and instruction-level analysis to flag
functions that likely represent:

  A. Stub / unpack routines (high instruction density, many memory writes, no calls)
  B. Virtualized code (large switch tables, opaque predicates)
  C. Encrypted blocks (high entropy instruction mix, XOR-heavy, no recognizable sequences)

Heuristics implemented
-----------------------
1.  Cyclomatic complexity (M = E - N + 2P) — packed stubs often have very high M.
2.  XOR instruction density — high ratio of XOR/ROL/ROR in a function → likely cipher.
3.  Null sub-graph (entry function with no calls out, many memory stores) → classic stub.
4.  Switch table width — a switch on a computed value with 50+ cases → bytecode dispatch.
5.  Function size outlier — functions > 2× the binary's median size are suspicious.

Output schema
-------------
{
  "type": "Obfuscation_Heuristic",
  "subtype": "High_XOR_Density" | "Cyclomatic_Complexity" |
             "No_Call_Stub" | "Wide_Switch" | "Size_Outlier",
  "function": "0x401100",
  "score": 0.87,        # 0.0–1.0 confidence
  "detail": "...",
  "severity": "High" | "Medium" | "Low"
}
"""

from __future__ import annotations

import statistics

import binaryninja as bn
from binaryninja import HighLevelILOperation, LowLevelILOperation


# ── Thresholds ─────────────────────────────────────────────────────────────────
_XOR_DENSITY_HIGH   = 0.25   # >25 % of instructions are XOR/ROL/ROR → cipher
_XOR_DENSITY_MED    = 0.12
_COMPLEXITY_HIGH    = 40
_COMPLEXITY_MED     = 20
_SWITCH_WIDE        = 40     # cases in a single switch
_MIN_FUNC_INSNS     = 30     # skip tiny functions


def _cyclomatic_complexity(func: bn.Function) -> int:
    """M = edges - nodes + 2."""
    llil = func.low_level_il
    if not llil:
        return 1
    nodes = sum(1 for _ in llil)
    edges = 0
    for block in llil:
        edges += len(block.outgoing_edges)
    return max(1, edges - nodes + 2)


def _xor_density(func: bn.Function) -> float:
    """Fraction of LLIL instructions that perform XOR/ROL/ROR/NOT."""
    llil = func.low_level_il
    if not llil:
        return 0.0
    total = xors = 0
    XOR_OPS = {
        LowLevelILOperation.LLIL_XOR,
        LowLevelILOperation.LLIL_ROL,
        LowLevelILOperation.LLIL_ROR,
        LowLevelILOperation.LLIL_NOT,
        LowLevelILOperation.LLIL_SHL,
        LowLevelILOperation.LLIL_LSR,
        LowLevelILOperation.LLIL_ASR,
    }
    for block in llil:
        for instr in block:
            total += 1
            if instr.operation in XOR_OPS:
                xors += 1
    return (xors / total) if total else 0.0


def _is_no_call_stub(func: bn.Function) -> bool:
    """True if the function has no outgoing calls but many store instructions."""
    llil = func.low_level_il
    if not llil:
        return False
    stores = calls = total = 0
    for block in llil:
        for instr in block:
            total += 1
            if instr.operation == LowLevelILOperation.LLIL_CALL:
                calls += 1
            if instr.operation == LowLevelILOperation.LLIL_STORE:
                stores += 1
    return calls == 0 and total >= _MIN_FUNC_INSNS and (stores / max(total, 1)) > 0.25


def _max_switch_width(func: bn.Function) -> int:
    """Return the widest switch statement case count in *func*'s HLIL."""
    if not func.high_level_il:
        return 0
    widest = 0
    for block in func.high_level_il:
        for instr in block:
            if instr.operation == HighLevelILOperation.HLIL_SWITCH:
                widest = max(widest, len(instr.cases))
    return widest


def run_obfuscation_heuristics(bv: bn.BinaryView, context: dict | None = None) -> dict:
    """Scan all functions for obfuscation / packing indicators.

    Returns
    -------
    ::

        {"module": "obfuscation_heuristics", "findings": [...]}
    """
    results: dict = {"module": "obfuscation_heuristics", "findings": []}
    ctx = context or {}

    bv.update_analysis_and_wait()

    # Compute median function size (in LLIL instructions) for outlier detection
    sizes: list[int] = []
    for func in bv.functions:
        if func.low_level_il:
            n = sum(len(list(b)) for b in func.low_level_il)
            if n >= _MIN_FUNC_INSNS:
                sizes.append(n)
    median_size = statistics.median(sizes) if sizes else 200

    for func in bv.functions:
        if not func.low_level_il:
            continue
        func_size = sum(len(list(b)) for b in func.low_level_il)
        if func_size < _MIN_FUNC_INSNS:
            continue

        faddr = hex(func.start)

        # --- XOR density ---
        xd = _xor_density(func)
        if xd >= _XOR_DENSITY_HIGH:
            results["findings"].append({
                "type": "Obfuscation_Heuristic",
                "subtype": "High_XOR_Density",
                "function": faddr,
                "score": round(min(xd / 0.5, 1.0), 2),
                "detail": f"XOR/rotate instructions account for {xd:.0%} of function body (likely cipher/decoder)",
                "severity": "High",
            })
        elif xd >= _XOR_DENSITY_MED:
            results["findings"].append({
                "type": "Obfuscation_Heuristic",
                "subtype": "High_XOR_Density",
                "function": faddr,
                "score": round(xd / 0.5, 2),
                "detail": f"Elevated XOR/rotate density: {xd:.0%}",
                "severity": "Medium",
            })

        # --- Cyclomatic complexity ---
        cc = _cyclomatic_complexity(func)
        if cc >= _COMPLEXITY_HIGH:
            results["findings"].append({
                "type": "Obfuscation_Heuristic",
                "subtype": "Cyclomatic_Complexity",
                "function": faddr,
                "score": round(min(cc / 100, 1.0), 2),
                "detail": f"Cyclomatic complexity {cc} (possible virtualized/obfuscated code)",
                "severity": "High",
            })
        elif cc >= _COMPLEXITY_MED:
            results["findings"].append({
                "type": "Obfuscation_Heuristic",
                "subtype": "Cyclomatic_Complexity",
                "function": faddr,
                "score": round(cc / 100, 2),
                "detail": f"Cyclomatic complexity {cc}",
                "severity": "Medium",
            })

        # --- No-call stub ---
        if _is_no_call_stub(func):
            results["findings"].append({
                "type": "Obfuscation_Heuristic",
                "subtype": "No_Call_Stub",
                "function": faddr,
                "score": 0.7,
                "detail": "Large function with no outgoing calls and many stores (possible unpack stub)",
                "severity": "Medium",
            })

        # --- Wide switch (bytecode dispatch) ---
        sw = _max_switch_width(func)
        if sw >= _SWITCH_WIDE:
            results["findings"].append({
                "type": "Obfuscation_Heuristic",
                "subtype": "Wide_Switch",
                "function": faddr,
                "score": round(min(sw / 200, 1.0), 2),
                "detail": f"Switch statement with {sw} cases (possible bytecode interpreter / VM dispatch)",
                "severity": "High" if sw >= 100 else "Medium",
            })

        # --- Size outlier ---
        if func_size >= 3 * median_size:
            results["findings"].append({
                "type": "Obfuscation_Heuristic",
                "subtype": "Size_Outlier",
                "function": faddr,
                "score": round(min(func_size / (5 * median_size), 1.0), 2),
                "detail": f"Function is {func_size / median_size:.1f}× median size ({func_size} vs {median_size:.0f} insns)",
                "severity": "Medium",
            })

    return results
