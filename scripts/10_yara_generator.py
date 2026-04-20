#!/usr/bin/env python3
"""
Layer 5: Generate opcode-based YARA signatures from Layer 4 findings.
"""
import json
import pathlib
import string
import hashlib
import pefile
try:
    import capstone
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
except ImportError:
    print("capstone not installed. Please run 00_bootstrap.sh again.")
    exit(1)

ROOT = pathlib.Path(__file__).resolve().parents[1]
L4_OUT = ROOT / "results" / "layer4_ghidra.json"
YARA_OUT = ROOT / "rules" / "yara" / "custom" / "auto_generated.yar"

def mask_instruction(insn):
    """
    Simple heuristic to mask operands (displacements, immediates) 
    while preserving opcodes and ModRM bytes for x86/x64.
    """
    b = insn.bytes
    hex_bytes = [f"{x:02X}" for x in b]
    length = len(hex_bytes)
    
    if length <= 2:
        # Too small to have disp32/imm32, keep as is
        return " ".join(hex_bytes)
    
    # E8 (CALL rel32) or E9 (JMP rel32)
    if b[0] in (0xE8, 0xE9) and length == 5:
        return f"{hex_bytes[0]} ?? ?? ?? ??"
        
    # Check for two-byte opcodes (0F xx)
    if b[0] == 0x0F:
        keep = 3 # 0F + opcode + ModRM
    else:
        keep = 2 # opcode + ModRM
        
    for i in range(keep, length):
        hex_bytes[i] = "??"
        
    return " ".join(hex_bytes)

def generate_rule(driver_name, sha256, hex_pattern):
    # Create a safe rule name
    safe_name = "".join(c if c.isalnum() else "_" for c in driver_name)
    rule_name = f"Auto_BYOVD_{safe_name}_{sha256[:8]}"
    
    return f"""
rule {rule_name} {{
    meta:
        description = "Auto-generated opcode signature for {driver_name}"
        sha256 = "{sha256}"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = {{ {hex_pattern} }}
    condition:
        uint16(0) == 0x5A4D and $opcodes
}}
"""

def main():
    if not L4_OUT.exists():
        print(f"Layer 4 output not found at {L4_OUT}. Run 05_ghidra.sh first.")
        return

    with L4_OUT.open() as f:
        try:
            results = json.load(f)
        except json.JSONDecodeError:
            print("Failed to parse layer4_ghidra.json")
            return

    new_rules = []
    
    for res in results:
        # Only generate for high/critical to minimize false positives
        verdict = res.get("verdict")
        if verdict not in ("critical", "high"):
            continue
            
        path = res.get("path")
        sha256 = res.get("sha256")
        arch = res.get("arch", "x86_64")
        
        try:
            pe = pefile.PE(path, fast_load=True)
        except Exception as e:
            print(f"Failed to load {path} with pefile: {e}")
            continue
            
        dispatcher = res.get("dispatcher")
        if not dispatcher or not dispatcher.get("ioctls"):
            continue
            
        # Initialize capstone
        cs_mode = capstone.CS_MODE_64 if arch == "x86_64" else capstone.CS_MODE_32
        md = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
        md.detail = True
        
        for ioctl in dispatcher.get("ioctls"):
            handler_addr_str = ioctl.get("handler")
            if not handler_addr_str:
                continue
                
            try:
                handler_rva = int(handler_addr_str, 16) - pe.OPTIONAL_HEADER.ImageBase
                handler_offset = pe.get_offset_from_rva(handler_rva)
            except Exception:
                continue
                
            with open(path, "rb") as f_drv:
                f_drv.seek(handler_offset)
                code = f_drv.read(64) # Read 64 bytes of the handler
                
            pattern = []
            count = 0
            # Disassemble up to 10 instructions to form a solid signature
            for insn in md.disasm(code, int(handler_addr_str, 16)):
                pattern.append(mask_instruction(insn))
                count += 1
                if count >= 10:
                    break
                    
            if count >= 5: # Need at least a few instructions for a decent rule
                hex_pattern = " ".join(pattern)
                new_rules.append(generate_rule(pathlib.Path(path).name, sha256, hex_pattern))
                break # Only generate one rule per driver (from the first valid handler) to avoid clutter

    if new_rules:
        YARA_OUT.parent.mkdir(parents=True, exist_ok=True)
        with YARA_OUT.open("a") as f:
            for rule in new_rules:
                f.write(rule + "\n")
        print(f"layer 5: Generated {len(new_rules)} new YARA rules → {YARA_OUT}")
    else:
        print("layer 5: No new rules generated.")

if __name__ == "__main__":
    main()
