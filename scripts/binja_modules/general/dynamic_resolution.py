"""
dynamic_resolution.py — Detect runtime API resolution patterns in general malware.

Why this matters
----------------
Most packers and loaders avoid placing suspicious strings in the import table.
Instead they call GetProcAddress(LoadLibraryA("ntdll"), "NtAllocateVirtualMemory")
or they hash API names (common in shellcode, Cobalt Strike, etc.).

This module finds those patterns using HLIL call argument tracking:

  Pattern A: LoadLibrary → GetProcAddress chain
    The result of LoadLibraryA/W is passed directly to GetProcAddress as the
    hModule argument, and the procName argument is a constant string.

  Pattern B: GetProcAddress with a hashed name
    GetProcAddress is called where the second argument (procName) is NOT a
    string constant but an integer — typical of hash-based resolution.

  Pattern C: LdrGetProcedureAddress (direct NT call)
    Some loaders bypass kernel32 and call ntdll!LdrGetProcedureAddress directly.

  Pattern D: Indirect call through a computed function pointer
    A function pointer is loaded from a table offset and called — indicates
    an IAT rebuild or runtime-linked dispatch table.

Output schema (per finding)
---------------------------
{
  "type": "Dynamic_Resolution",
  "subtype": "LoadLibrary_GetProcAddress" | "Hashed_API" | "LdrGetProcedureAddress" | "Indirect_FPtr",
  "address": "0x401234",       # address of the suspicious call
  "function": "0x401100",      # containing function
  "detail": "GetProcAddress called with non-string arg (possible hash)",
  "severity": "Medium" | "High"
}
"""

from __future__ import annotations

import binaryninja as bn
from binaryninja import MediumLevelILOperation, HighLevelILOperation


# ── API name sets ──────────────────────────────────────────────────────────────
_LOAD_LIBRARY = {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"}
_GET_PROC = {"GetProcAddress"}
_LDR_PROC = {"LdrGetProcedureAddress", "LdrLoadDll"}
_ALL_RESOLUTION_APIS = _LOAD_LIBRARY | _GET_PROC | _LDR_PROC


def _callee_name(bv: bn.BinaryView, dest_expr) -> str | None:
    """Return the name of the function being called, or None."""
    if not hasattr(dest_expr, "constant"):
        return None
    func = bv.get_function_at(dest_expr.constant)
    return func.name if func else None


def _is_string_constant(bv: bn.BinaryView, expr) -> bool:
    """Heuristically check if *expr* resolves to a pointer into a string section."""
    if hasattr(expr, "constant"):
        val = expr.constant
        if val == 0:
            return False
        # Check if the address points into a readable section that looks like text
        data = bv.read(val, 64)
        if data and all(0x20 <= b < 0x7F or b == 0 for b in data[:32]):
            return True
    return False


def _trace_to_loadlib(bv: bn.BinaryView, var, mlil_ssa, visited=None) -> bool:
    """Return True if *var* traces back to a LoadLibrary call."""
    if visited is None:
        visited = set()
    if not hasattr(var, "version"):
        return False
    key = (getattr(var, "index", id(var)), getattr(var, "version", 0))
    if key in visited:
        return False
    visited.add(key)

    defn = mlil_ssa.get_ssa_var_definition(var)
    if defn is None:
        return False

    if defn.operation == MediumLevelILOperation.MLIL_CALL_OUTPUT_SSA:
        # Check the call that produced this output
        parent = defn.il_basic_block
        for instr in parent:
            if (instr.operation == MediumLevelILOperation.MLIL_CALL_SSA
                    and hasattr(instr.dest, "constant")):
                name = _callee_name(bv, instr.dest)
                if name in _LOAD_LIBRARY:
                    return True
    return False


def run_dynamic_resolution(bv: bn.BinaryView, context: dict | None = None) -> dict:
    """Scan for runtime API resolution patterns.

    Returns
    -------
    Standard findings dict::

        {"module": "dynamic_resolution", "findings": [...]}
    """
    results: dict = {"module": "dynamic_resolution", "findings": []}

    bv.update_analysis_and_wait()

    for func in bv.functions:
        if not func.medium_level_il:
            continue
        mlil_ssa = func.medium_level_il.ssa_form
        if not mlil_ssa:
            continue

        for block in mlil_ssa:
            for instr in block:
                if instr.operation != MediumLevelILOperation.MLIL_CALL_SSA:
                    continue
                if not hasattr(instr.dest, "constant"):
                    # Indirect call — possible function pointer dispatch
                    results["findings"].append({
                        "type": "Dynamic_Resolution",
                        "subtype": "Indirect_FPtr",
                        "address": hex(instr.address),
                        "function": hex(func.start),
                        "detail": "Indirect call via computed function pointer (possible IAT rebuild)",
                        "severity": "Medium",
                    })
                    continue

                name = _callee_name(bv, instr.dest)
                if name is None:
                    continue

                # Pattern A: GetProcAddress with LoadLibrary-derived hModule
                if name in _GET_PROC and len(instr.params) >= 2:
                    hmodule_param = instr.params[0]
                    proc_param = instr.params[1]

                    hmodule_from_loadlib = any(
                        _trace_to_loadlib(bv, v, mlil_ssa)
                        for v in hmodule_param.vars_read
                    )
                    proc_is_string = _is_string_constant(bv, proc_param)

                    if hmodule_from_loadlib:
                        proc_name = None
                        if hasattr(proc_param, "constant"):
                            try:
                                raw = bv.read(proc_param.constant, 64)
                                if raw:
                                    proc_name = raw.split(b"\x00")[0].decode(errors="ignore")
                            except Exception:
                                pass
                        results["findings"].append({
                            "type": "Dynamic_Resolution",
                            "subtype": "LoadLibrary_GetProcAddress",
                            "address": hex(instr.address),
                            "function": hex(func.start),
                            "detail": f"GetProcAddress resolving '{proc_name or '?'}' from LoadLibrary-loaded module",
                            "severity": "High",
                        })
                        continue

                    # Pattern B: GetProcAddress with non-string second arg (hash)
                    if not proc_is_string and len(instr.params) >= 2:
                        results["findings"].append({
                            "type": "Dynamic_Resolution",
                            "subtype": "Hashed_API",
                            "address": hex(instr.address),
                            "function": hex(func.start),
                            "detail": "GetProcAddress called with non-string procName (possible API hash)",
                            "severity": "High",
                        })

                # Pattern C: LdrGetProcedureAddress
                if name in _LDR_PROC:
                    results["findings"].append({
                        "type": "Dynamic_Resolution",
                        "subtype": "LdrGetProcedureAddress",
                        "address": hex(instr.address),
                        "function": hex(func.start),
                        "detail": f"Direct NT-layer API resolution via {name}",
                        "severity": "High",
                    })

    return results
