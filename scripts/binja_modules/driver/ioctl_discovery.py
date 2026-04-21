"""
ioctl_discovery.py — Binary Ninja module for IOCTL dispatch table recovery.

Strategy
--------
Windows WDM drivers populate the MajorFunction table in DriverEntry:

    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DeviceControlDispatcher;

IRP_MJ_DEVICE_CONTROL is slot 14 (0xe).  Inside the dispatcher the driver decodes
the IoControlCode from the IRP stack location and branches on it, typically via a
switch statement.

We recover IOCTL codes in two passes:

  Pass 1  Find the IRP_MJ_DEVICE_CONTROL handler address from DriverEntry's HLIL.
          If the pipeline already identified it (``context["dispatcher_address"]``),
          we skip this step.

  Pass 2  Walk the handler function's HLIL for a HLIL_SWITCH node.  Each case holds
          constant IOCTL codes we record in the findings.  We also check one level of
          called functions (tail-call dispatch is common in KMDF drivers).

Enrichment
----------
The function also emits ``dispatcher_address`` back into the ledger findings so the
structure_recovery and vulnerability_scanner modules can use it without re-searching.
"""

from __future__ import annotations

import binaryninja as bn
from binaryninja import HighLevelILOperation


def _find_driver_entry(bv: bn.BinaryView) -> bn.Function | None:
    """Return DriverEntry by name, or fall back to the binary's entry point."""
    candidates = bv.get_functions_by_name("DriverEntry")
    if candidates:
        return candidates[0]
    entry_addr = bv.entry_point
    if entry_addr:
        return bv.get_function_at(entry_addr)
    return None


def _find_handler_from_hlil(func: bn.Function) -> int | None:
    """Scan *func*'s HLIL for MajorFunction[0xe] assignment and return the RHS address."""
    if not func.high_level_il:
        return None
    for block in func.high_level_il:
        for instr in block:
            instr_str = str(instr)
            # Both string representations seen in practice:
            #   "MajorFunction[0xe]" (after type info applied)
            #   "*(MajorFunction + 0x70)"  (0x70 = 0xe * 8 for x64)
            if ("MajorFunction" in instr_str and "[0xe]" in instr_str) or (
                "MajorFunction" in instr_str and "0x70" in instr_str
            ):
                # The source operand should be a constant (function pointer)
                src = getattr(instr, "src", None)
                if src is not None and hasattr(src, "constant"):
                    return src.constant
    return None


def _extract_switch_cases(func: bn.Function) -> list[dict]:
    """Return a list of IOCTL finding dicts from HLIL_SWITCH nodes in *func*."""
    findings: list[dict] = []
    if not func.high_level_il:
        return findings
    for block in func.high_level_il:
        for instr in block:
            if instr.operation == HighLevelILOperation.HLIL_SWITCH:
                for case in instr.cases:
                    # case.values holds the constant integers for each case arm
                    for val in case.values:
                        findings.append({
                            "type": "IOCTL_Discovery",
                            "value": hex(val),
                            "offset": hex(instr.address),
                            "handler": hex(func.start),
                        })
    return findings


def _callee_functions(func: bn.Function, bv: bn.BinaryView, max_depth: int = 1) -> list[bn.Function]:
    """Return direct callees of *func* up to *max_depth* levels."""
    if max_depth == 0 or not func.high_level_il:
        return []
    callees: list[bn.Function] = []
    for callee_addr in func.callee_addresses:
        callee = bv.get_function_at(callee_addr)
        if callee and callee.start != func.start:
            callees.append(callee)
    return callees


def run_ioctl_discovery(bv: bn.BinaryView, context: dict | None = None) -> dict:
    """Discover IOCTL codes from the IRP_MJ_DEVICE_CONTROL dispatcher.

    Parameters
    ----------
    bv:
        The open BinaryView.
    context:
        Optional pipeline context.  Keys consumed:

        - ``dispatcher_address`` (str hex): skip DriverEntry scan.

    Returns
    -------
    ::

        {
            "module": "ioctl_discovery",
            "findings": [
                {"type": "IOCTL_Discovery", "value": "0x222018",
                 "offset": "0x14000112c", "handler": "0x140001100"},
                {"type": "Dispatcher_Found", "dispatcher_address": "0x140001100"},
                ...
            ]
        }
    """
    ctx = context or {}
    results: dict = {"module": "ioctl_discovery", "findings": []}

    # --- Pass 1: locate handler ---
    handler_func: bn.Function | None = None
    known_addr = ctx.get("dispatcher_address")
    if known_addr:
        handler_func = bv.get_function_at(int(known_addr, 16))

    if handler_func is None:
        driver_entry = _find_driver_entry(bv)
        if driver_entry:
            handler_addr = _find_handler_from_hlil(driver_entry)
            if handler_addr:
                handler_func = bv.get_function_at(handler_addr)

    if handler_func is None:
        results["findings"].append({
            "type": "Warning",
            "description": "IRP_MJ_DEVICE_CONTROL handler not found; DriverEntry HLIL may be incomplete.",
        })
        return results

    results["findings"].append({
        "type": "Dispatcher_Found",
        "dispatcher_address": hex(handler_func.start),
    })

    # --- Pass 2: extract switch cases ---
    cases = _extract_switch_cases(handler_func)
    results["findings"].extend(cases)

    # If no direct switch, look one level deeper (KMDF tail-call helpers)
    if not cases:
        for callee in _callee_functions(handler_func, bv, max_depth=1):
            deep_cases = _extract_switch_cases(callee)
            if deep_cases:
                results["findings"].extend(deep_cases)
                break

    return results
