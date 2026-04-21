"""
structure_recovery.py — Binary Ninja module for automatic DeviceExtension struct recovery.

Approach
--------
Windows drivers commonly use an opaque DeviceExtension pointer cast to a custom struct.
We walk each function's HLIL tree looking for two patterns:

  1. HLIL_DEREF_FIELD  — direct member access on a pointer at a known offset
     (e.g. device_ext->field_0x18)
  2. HLIL_DEREF of (ptr + constant) — raw pointer arithmetic followed by a dereference
     (e.g. *(uint64_t*)(ext + 0x28))

Each unique (function, offset) pair becomes a tentative struct member.  Once we have
collected all accesses for a function we build a StructureBuilder, add the fields,
and register it with Binary Ninja's type system so it appears in the GUI.
"""

from __future__ import annotations

import binaryninja as bn
from binaryninja import HighLevelILOperation, MediumLevelILOperation


def _walk_hlil(instr):
    """Yield every HLIL instruction/expression in the subtree rooted at *instr*."""
    yield instr
    for operand in instr.operands:
        if isinstance(operand, bn.HighLevelILInstruction):
            yield from _walk_hlil(operand)
        elif isinstance(operand, list):
            for item in operand:
                if isinstance(item, bn.HighLevelILInstruction):
                    yield from _walk_hlil(item)


def _extract_field_accesses(func) -> dict[int, int]:
    """Return a mapping of {byte_offset: access_width_bytes} for all pointer
    dereferences found in *func*'s HLIL.

    Returns an empty dict when HLIL is unavailable.
    """
    accesses: dict[int, int] = {}

    if not func.high_level_il:
        return accesses

    for block in func.high_level_il:
        for root_instr in block:
            for instr in _walk_hlil(root_instr):
                # Pattern 1: named field access via HLIL_DEREF_FIELD
                if instr.operation == HighLevelILOperation.HLIL_DEREF_FIELD:
                    offset = getattr(instr, "offset", None)
                    width = getattr(instr, "size", 8)
                    if isinstance(offset, int) and 0 < offset < 0x10000:
                        accesses[offset] = width

                # Pattern 2: *(ptr + constant)  →  HLIL_DEREF of an ADD expression
                elif instr.operation == HighLevelILOperation.HLIL_DEREF:
                    src = instr.src
                    if (
                        hasattr(src, "operation")
                        and src.operation == HighLevelILOperation.HLIL_ADD
                    ):
                        for child in src.operands:
                            if isinstance(child, bn.HighLevelILInstruction):
                                const_val = getattr(child, "constant", None)
                                if isinstance(const_val, int) and 0 < const_val < 0x10000:
                                    accesses[const_val] = getattr(instr, "size", 8)

    return accesses


def _build_struct(name: str, accesses: dict[int, int]) -> bn.Structure:
    """Create and return an immutable StructureBuilder populated with placeholder
    members at each discovered offset."""
    builder = bn.StructureBuilder.create()
    for offset, width in sorted(accesses.items()):
        field_name = f"field_{hex(offset)}"
        try:
            builder.insert(offset, bn.Type.int(width), field_name)
        except Exception:
            # Skip overlapping / invalid offsets
            pass
    return builder.immutable_copy()


def run_structure_recovery(bv: bn.BinaryView, context: dict | None = None) -> dict:
    """Automatically define structs based on pointer-offset access patterns.

    Parameters
    ----------
    bv:
        The open BinaryView.
    context:
        Optional pipeline context (e.g. ``dispatcher_address``) from earlier phases.

    Returns
    -------
    A findings dict compatible with the binja ledger schema::

        {
            "module": "structure_recovery",
            "findings": [
                {"type": "Structure_Recovery", "name": "recovered_struct_0x1400010a0",
                 "fields": 5, "function": "0x1400010a0"},
                ...
            ]
        }
    """
    results: dict = {"module": "structure_recovery", "findings": []}

    # If the pipeline already identified the DeviceControl dispatcher, start there;
    # otherwise scan all functions (slower but complete).
    known_dispatcher = (context or {}).get("dispatcher_address")
    if known_dispatcher:
        candidates = []
        func = bv.get_function_at(int(known_dispatcher, 16))
        if func:
            candidates.append(func)
    else:
        candidates = list(bv.functions)

    for func in candidates:
        accesses = _extract_field_accesses(func)
        if not accesses:
            continue

        struct_name = f"recovered_struct_{hex(func.start)}"
        struct = _build_struct(struct_name, accesses)
        try:
            bv.define_user_type(struct_name, struct)
        except Exception:
            pass

        results["findings"].append({
            "type": "Structure_Recovery",
            "name": struct_name,
            "function": hex(func.start),
            "fields": len(accesses),
            "offsets": sorted(accesses.keys()),
        })

    return results
