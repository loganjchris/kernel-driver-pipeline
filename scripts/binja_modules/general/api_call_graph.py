"""
api_call_graph.py — Build a focused API call-site map for general malware.

Why this matters
----------------
capa / imports tell you *what* APIs a binary uses.  This module tells you *where*
and *how*: which function calls VirtualAlloc, what size argument it passes, and
whether that function also calls CreateRemoteThread — the combination that
unambiguously indicates shellcode injection.

The module produces two outputs:

  1. ``api_hotspots``  — functions that call 2+ suspicious APIs (high analyst value).
  2. ``api_callsites`` — every individual suspicious API call with call-site address
     and (when available) constant arguments.

Suspicious API tiers
--------------------
CRITICAL  ExAllocatePool / VirtualAllocEx + WriteProcessMemory + CreateRemoteThread
           (shellcode injection triad)
HIGH      VirtualAlloc, VirtualAllocEx, WriteProcessMemory, CreateRemoteThread,
           NtAllocateVirtualMemory, NtWriteVirtualMemory, NtCreateThreadEx,
           QueueUserAPC, SetWindowsHookEx
MEDIUM    recv, WSARecv, InternetReadFile, URLDownloadToFile,
          RegSetValueEx, CreateProcess, WinExec, ShellExecute
LOW       CreateFile, OpenProcess, ReadFile, WriteFile

Output schema
-------------
{
  "type": "API_Callsite",
  "api": "VirtualAllocEx",
  "tier": "HIGH",
  "address": "0x401234",
  "function": "0x401100",
  "const_args": {"size": "0x1000"},   # any constant arguments extracted
  "co_apis": ["WriteProcessMemory"]   # other suspicious APIs in same function
}
{
  "type": "API_Hotspot",
  "function": "0x401100",
  "apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
  "severity": "Critical",
  "reason": "Injection triad: allocate + write + execute"
}
"""

from __future__ import annotations

from collections import defaultdict

import binaryninja as bn
from binaryninja import MediumLevelILOperation


# ── API tiers ──────────────────────────────────────────────────────────────────
_CRITICAL_INJECT = {
    "VirtualAllocEx", "NtAllocateVirtualMemory",
    "WriteProcessMemory", "NtWriteVirtualMemory",
    "CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread",
}
_HIGH_APIS = _CRITICAL_INJECT | {
    "VirtualAlloc", "VirtualProtect", "VirtualProtectEx",
    "QueueUserAPC", "NtQueueApcThread",
    "SetWindowsHookEx", "SetWindowsHookExW",
    "ZwUnmapViewOfSection", "NtUnmapViewOfSection",
    "OpenProcess", "NtOpenProcess",
    "ZwOpenProcess",
}
_MEDIUM_APIS = {
    "recv", "WSARecv", "WSARecvFrom",
    "InternetReadFile", "InternetOpenUrl",
    "URLDownloadToFile", "URLDownloadToCacheFile",
    "RegSetValueEx", "RegSetValueExW", "RegSetValueExA",
    "CreateProcessA", "CreateProcessW",
    "WinExec", "ShellExecuteA", "ShellExecuteW",
    "CreateServiceA", "CreateServiceW",
    "CryptDecrypt", "CryptEncrypt",
    "BCryptDecrypt", "BCryptEncrypt",
}
_LOW_APIS = {
    "CreateFileA", "CreateFileW",
    "ReadFile", "WriteFile",
    "CopyFileA", "CopyFileW", "MoveFileA", "MoveFileW",
    "DeleteFileA", "DeleteFileW",
}

_ALL_INTERESTING: dict[str, str] = (
    {a: "Critical" for a in _CRITICAL_INJECT}
    | {a: "High"     for a in _HIGH_APIS - _CRITICAL_INJECT}
    | {a: "Medium"   for a in _MEDIUM_APIS}
    | {a: "Low"      for a in _LOW_APIS}
)

# Injection triad detection
_INJECT_TRIAD = (
    {"VirtualAllocEx", "NtAllocateVirtualMemory"},
    {"WriteProcessMemory", "NtWriteVirtualMemory"},
    {"CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread",
     "QueueUserAPC", "NtQueueApcThread"},
)


def _extract_const_args(instr, bv: bn.BinaryView) -> dict[str, str]:
    """Pull any constant integer / string arguments from a call instruction."""
    consts: dict[str, str] = {}
    for i, param in enumerate(instr.params):
        if hasattr(param, "constant"):
            val = param.constant
            # Heuristically identify string pointers
            try:
                raw = bv.read(val, 64)
                if raw and all(0x20 <= b < 0x7F or b == 0 for b in raw[:16]):
                    text = raw.split(b"\x00")[0].decode(errors="ignore")
                    if len(text) > 2:
                        consts[f"arg{i}_str"] = text
                        continue
            except Exception:
                pass
            consts[f"arg{i}"] = hex(val)
    return consts


def _has_inject_triad(apis_in_func: set[str]) -> bool:
    return all(any(a in apis_in_func for a in group) for group in _INJECT_TRIAD)


def run_api_call_graph(bv: bn.BinaryView, context: dict | None = None) -> dict:
    """Map suspicious API call sites and detect high-value function hotspots.

    Parameters
    ----------
    bv:
        Open BinaryView (analysis must be complete).
    context:
        Optional pipeline context.  Key consumed:
        - ``floss_strings`` (list[str]): known strings to annotate const args.

    Returns
    -------
    ::

        {
            "module": "api_call_graph",
            "findings": [
                {"type": "API_Callsite", ...},
                {"type": "API_Hotspot", ...},
                ...
            ]
        }
    """
    ctx = context or {}
    results: dict = {"module": "api_call_graph", "findings": []}

    bv.update_analysis_and_wait()

    # func_start → {api_name → [callsite_finding]}
    func_apis: dict[int, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))

    for func in bv.functions:
        if not func.medium_level_il:
            continue

        for block in func.medium_level_il:
            for instr in block:
                if instr.operation != MediumLevelILOperation.MLIL_CALL:
                    continue
                if not hasattr(instr.dest, "constant"):
                    continue

                callee = bv.get_function_at(instr.dest.constant)
                if callee is None:
                    continue

                tier = _ALL_INTERESTING.get(callee.name)
                if tier is None:
                    continue

                finding = {
                    "type": "API_Callsite",
                    "api": callee.name,
                    "tier": tier,
                    "address": hex(instr.address),
                    "function": hex(func.start),
                    "const_args": _extract_const_args(instr, bv),
                    "co_apis": [],  # filled in below
                }
                func_apis[func.start][callee.name].append(finding)
                results["findings"].append(finding)

    # Second pass: annotate co_apis and emit hotspots
    for func_addr, api_map in func_apis.items():
        apis_in_func = set(api_map.keys())

        # Fill in co-APIs for each callsite
        for api_name, site_list in api_map.items():
            co = sorted(apis_in_func - {api_name})
            for site in site_list:
                site["co_apis"] = co

        # Hotspot detection
        if len(apis_in_func) < 2:
            continue

        if _has_inject_triad(apis_in_func):
            severity = "Critical"
            reason = "Injection triad: allocate + write + execute"
        elif len(apis_in_func & _HIGH_APIS) >= 3:
            severity = "High"
            reason = f"{len(apis_in_func & _HIGH_APIS)} high-tier APIs in one function"
        elif len(apis_in_func) >= 4:
            severity = "Medium"
            reason = f"{len(apis_in_func)} suspicious APIs concentrated in one function"
        else:
            continue

        results["findings"].append({
            "type": "API_Hotspot",
            "function": hex(func_addr),
            "apis": sorted(apis_in_func),
            "severity": severity,
            "reason": reason,
        })

    return results
