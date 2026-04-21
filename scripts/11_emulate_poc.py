#!/usr/bin/env python3
"""
Layer 6: Dynamic verification of BYOVD vulnerabilities using Speakeasy.
This script provides the scaffolding to emulate a vulnerable driver and dispatch
an IOCTL to prove reachability of dangerous kernel sinks.
"""
import argparse
import csv
import json
import os
import pathlib
import sys

try:
    import speakeasy
except ImportError:
    print("speakeasy-emu not installed. Please run 00_bootstrap.sh again.")
    sys.exit(1)

ROOT = pathlib.Path(__file__).resolve().parents[1]
L4_OUT = ROOT / "results" / "layer4_ghidra.json"
OUT = ROOT / "results" / "layer6_emulation.json"

TAINT_PHYSICAL_ADDR = 0x1337BEEF000
TAINT_BUFFER_LEN = 0x1000

# Speakeasy API hook for MmMapIoSpace
def hook_MmMapIoSpace(emu, api_name, func, argc, argv):
    phys_addr = argv[0]
    num_bytes = argv[1]
    
    print(f"\n[!] EMULATOR TRAPPED MmMapIoSpace!")
    print(f"    -> PhysicalAddress: {hex(phys_addr)}")
    print(f"    -> NumberOfBytes:   {hex(num_bytes)}")
    
    # Check if the physical address matches our tainted input buffer
    if phys_addr == TAINT_PHYSICAL_ADDR:
        print("    [VULNERABILITY PROVEN] Attacker-controlled physical address reached MmMapIoSpace!")
        global VULN_PROVEN
        VULN_PROVEN = True
        
    # Return a dummy kernel virtual address
    return 0xFFFFAA0000000000

def hook_RtlCopyMemory(emu, api_name, func, argc, argv):
    dst = argv[0]
    src = argv[1]
    length = argv[2]
    # Simple taint check for arbitrary write
    if dst == TAINT_PHYSICAL_ADDR or src == TAINT_PHYSICAL_ADDR:
        print(f"\n[!] EMULATOR TRAPPED RtlCopyMemory/memcpy!")
        global VULN_PROVEN
        VULN_PROVEN = True
    return dst

# Privilege Spoofing Hooks
def hook_SeSinglePrivilegeCheck(emu, api_name, func, argc, argv):
    return 1 # Force return TRUE (Privilege Held)

def hook_ExGetPreviousMode(emu, api_name, func, argc, argv):
    return 0 # Force return KernelMode (0) instead of UserMode (1)

def emulate_driver(driver_path, ioctl_code, method, handler_addr, arch):
    print(f"\n[*] Starting emulation for {pathlib.Path(driver_path).name}")
    print(f"[*] Target IOCTL: {ioctl_code} (Method: {method}) -> Handler: {handler_addr}")
    print(f"[*] Architecture: {arch}")
    
    is_x64 = arch == "x86_64"
    se_arch = 'amd64' if is_x64 else 'x86'
    ptr_size = 8 if is_x64 else 4
    
    se = speakeasy.Speakeasy()
    global VULN_PROVEN
    VULN_PROVEN = False
    
    # Hook dangerous sinks
    se.add_api_hook(hook_MmMapIoSpace, "ntoskrnl.exe", "MmMapIoSpace")
    se.add_api_hook(hook_RtlCopyMemory, "ntoskrnl.exe", "RtlCopyMemory")
    se.add_api_hook(hook_RtlCopyMemory, "ntoskrnl.exe", "memcpy")
    
    # Privilege spoofing hooks
    se.add_api_hook(hook_SeSinglePrivilegeCheck, "ntoskrnl.exe", "SeSinglePrivilegeCheck")
    se.add_api_hook(hook_ExGetPreviousMode, "ntoskrnl.exe", "ExGetPreviousMode")
    
    # Load the driver
    try:
        module = se.load_module(driver_path)
    except Exception as e:
        print(f"[-] Failed to load module into Speakeasy: {e}")
        return False
        
    print("[*] Driver loaded. Emulating DriverEntry...")
    try:
        # Run DriverEntry
        se.run_module(module)
    except Exception as e:
        print(f"[-] Emulation halted during DriverEntry (normal for some drivers): {e}")

    # Set up a dummy IRP and IO_STACK_LOCATION for the dispatch call
    irp_addr = se.mem_alloc(0x1000)
    irp_sp_addr = se.mem_alloc(0x1000)
    
    # Tainted buffers
    in_buf_addr = se.mem_alloc(TAINT_BUFFER_LEN)
    
    # Taint Spraying: Fill the entire input buffer with our tainted physical address
    taint_bytes = TAINT_PHYSICAL_ADDR.to_bytes(8, 'little')
    for offset in range(0, TAINT_BUFFER_LEN, 8):
        se.mem_write(in_buf_addr + offset, taint_bytes)
    
    # Architecture-specific offsets
    if is_x64:
        irp_sys_buf_offset = 0x18
        irp_user_buf_offset = 0x70
        stack_out_len = 0x00
        stack_in_len = 0x08
        stack_ioctl = 0x10
        stack_type3 = 0x18
    else:
        irp_sys_buf_offset = 0x0c
        irp_user_buf_offset = 0x3c
        stack_out_len = 0x00
        stack_in_len = 0x04
        stack_ioctl = 0x08
        stack_type3 = 0x0c

    # Populate the relevant IRP fields
    if "METHOD_NEITHER" in method:
        se.mem_write(irp_addr + irp_user_buf_offset, in_buf_addr.to_bytes(ptr_size, 'little'))
        se.mem_write(irp_sp_addr + stack_type3, in_buf_addr.to_bytes(ptr_size, 'little'))
    else:
        se.mem_write(irp_addr + irp_sys_buf_offset, in_buf_addr.to_bytes(ptr_size, 'little'))

    # Also set the IOCTL code and Buffer Lengths in the IO_STACK_LOCATION Parameters
    ioctl_int = int(ioctl_code, 16)
    se.mem_write(irp_sp_addr + stack_in_len, TAINT_BUFFER_LEN.to_bytes(4, 'little'))
    se.mem_write(irp_sp_addr + stack_out_len, TAINT_BUFFER_LEN.to_bytes(4, 'little'))
    se.mem_write(irp_sp_addr + stack_ioctl, ioctl_int.to_bytes(4, 'little'))
    
    # CurrentStackLocation offset approximation (x64: ~0x60, x86: ~0x24)
    stack_loc_offset = 0x60 if is_x64 else 0x24
    se.mem_write(irp_addr + stack_loc_offset, irp_sp_addr.to_bytes(ptr_size, 'little'))

    # Prepare arguments for the IOCTL Dispatcher: (DeviceObject, Irp)
    dev_obj_addr = se.mem_alloc(0x1000)
    
    handler_int = int(handler_addr, 16)
    
    print(f"[*] Emulating IOCTL Dispatch at {hex(handler_int)}...")
    try:
        # Call the dispatcher function directly
        if is_x64:
            # x64 fastcall: RCX = DeviceObject, RDX = IRP
            se.call(handler_int, [dev_obj_addr, irp_addr])
        else:
            # x86 stdcall: Push IRP, Push DeviceObject
            se.call(handler_int, [dev_obj_addr, irp_addr])
    except Exception as e:
        print(f"[-] Emulation halted during IOCTL dispatch: {e}")
        
    return VULN_PROVEN

def load_existing(path):
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
    except Exception:
        pass
    return []

def merge_by_identity(old, new):
    merged = {}
    for item in old + new:
        p = item.get("path")
        if p:
            merged[p] = item
    return list(merged.values())

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--inventory",
        default=os.environ.get("PIPELINE_INVENTORY", str(ROOT / "triage" / "inventory.csv")),
        help="path to inventory.csv",
    )
    args = parser.parse_args()

    inv = pathlib.Path(args.inventory)
    target_paths = set()
    if inv.exists():
        with inv.open(newline="") as handle:
            for row in csv.DictReader(handle):
                target_paths.add(row["path"])

    if not L4_OUT.exists():
        print(f"Layer 4 output not found at {L4_OUT}. Run 05_ghidra.sh first.")
        return

    with L4_OUT.open() as f:
        try:
            results = json.load(f)
        except json.JSONDecodeError:
            print("Failed to parse layer4_ghidra.json")
            return

    existing = load_existing(OUT)
    done_paths = {item.get("path") for item in existing if item.get("path")}
    new_results = []
    
    try:
        for res in results:
            path = res.get("path")
            if path not in target_paths:
                continue
            if path in done_paths:
                continue
                
            verdict = res.get("verdict")
            if verdict not in ("critical", "high"):
                continue
                
            arch = res.get("arch", "x86_64")
            dispatcher = res.get("dispatcher")
            if not dispatcher or not dispatcher.get("ioctls"):
                continue
                
            driver_proven = False
            for ioctl in dispatcher.get("ioctls"):
                code = ioctl.get("code")
                method = ioctl.get("decoded", {}).get("method", "")
                handler = ioctl.get("handler")
                
                if not handler:
                    continue
                    
                proven = emulate_driver(path, code, method, handler, arch)
                if proven:
                    driver_proven = True
                    print(f"[+] Successfully proven exploit path for IOCTL {code} in {pathlib.Path(path).name}!")
                    new_results.append({
                        "path": path,
                        "ioctl_code": code,
                        "method": method,
                        "proven": True
                    })
                    break # Move to next driver once we prove one primitive
                    
            if not driver_proven:
                print(f"[-] Could not prove exploit path for {pathlib.Path(path).name}.")
                new_results.append({
                    "path": path,
                    "proven": False
                })
    except KeyboardInterrupt:
        print("\n[!] Emulation interrupted by user. Saving progress...")
    finally:
        merged_results = merge_by_identity(existing, new_results)
    
        if merged_results:
            OUT.parent.mkdir(parents=True, exist_ok=True)
            with OUT.open("w") as f:
                json.dump(merged_results, f, indent=2)
            print(f"\nlayer 6: Emulation finished. {len(new_results)} newly processed -> {OUT}")
        else:
            print("\nlayer 6: No vulnerabilities definitively proven.")

if __name__ == "__main__":
    main()
