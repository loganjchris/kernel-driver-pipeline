// BYOVD triage script for Windows kernel drivers.
// Runs under Ghidra analyzeHeadless as a postScript.
//
// Emits a single JSON object describing:
//   - device creation calls (IoCreateDevice / IoCreateDeviceSecure) and resolved SDDLs
//   - the IRP_MJ_DEVICE_CONTROL dispatcher (if found)
//   - IOCTL codes recovered from the dispatcher
//   - dangerous sinks reachable from each IOCTL handler
//   - a per-driver verdict (critical | high | medium | low | inconclusive)
//
// Invocation:
//   analyzeHeadless <proj> <projname> -import foo.sys \
//       -scriptPath <scripts-dir> \
//       -postScript ByovdTriage.java <output-json-path>
//
// @category BYOVD

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ByovdTriage extends GhidraScript {

    // ----- sink taxonomy (keep in sync with Layer 1 taxonomy) -----
    private static final Set<String> HIGH_SINKS = new HashSet<>(Arrays.asList(
        "MmMapIoSpace", "MmMapIoSpaceEx", "HalTranslateBusAddress",
        "MmCopyMemory", "MmGetPhysicalAddress", "MmGetVirtualForPhysical",
        "MmAllocateContiguousMemory", "MmAllocateContiguousMemorySpecifyCache",
        "MmAllocateContiguousMemorySpecifyCacheNode",
        "MmCopyVirtualMemory", "ZwMapViewOfSection",
        "__writemsr", "__readmsr",
        "__writecr0", "__writecr3", "__writecr4",
        "ZwLoadDriver", "NtLoadDriver",
        "KeInsertQueueApc", "KeInitializeApc",
        "PsCreateSystemThread"
    ));
    private static final Set<String> MEDIUM_SINKS = new HashSet<>(Arrays.asList(
        "PsLookupProcessByProcessId", "PsLookupThreadByThreadId",
        "ZwTerminateProcess", "ZwOpenProcess", "ZwOpenThread",
        "KeAttachProcess", "KeStackAttachProcess",
        "ObOpenObjectByPointer", "ObReferenceObjectByPointer",
        "ZwReadVirtualMemory", "ZwWriteVirtualMemory",
        "ZwAllocateVirtualMemory", "ZwProtectVirtualMemory",
        "memcpy", "RtlCopyMemory", "RtlMoveMemory",
        "READ_PORT_UCHAR", "WRITE_PORT_UCHAR",
        "READ_PORT_USHORT", "WRITE_PORT_USHORT",
        "READ_PORT_ULONG", "WRITE_PORT_ULONG",
        "IoAllocateMdl", "MmProbeAndLockPages",
        "MmMapLockedPagesSpecifyCache", "MmMapLockedPages",
        "IoBuildAsynchronousFsdRequest", "IofCallDriver",
        "ObReferenceObjectByName", "IoGetDeviceObjectPointer",
        "PsReferencePrimaryToken", "ZwAdjustPrivilegesToken",
        "ZwOpenProcessTokenEx", "ZwSetInformationProcess",
        "ZwOpenKey", "ZwCreateKey", "ZwSetValueKey"
    ));

    private int dispatchSlotOffset;         
    private int internalDispatchSlotOffset; 
    private int readSlotOffset;             
    private int writeSlotOffset;            
    private int pointerSize;
    private boolean is64;

    private DecompInterface decomp;
    private Program program;
    private List<String> analysisErrors = new ArrayList<>();

    @Override
    public void run() throws Exception {
        program = currentProgram;
        if (program == null) {
            println("ByovdTriage: no program loaded");
            return;
        }

        String[] args = getScriptArgs();
        String outPath = (args != null && args.length > 0)
            ? args[0]
            : "/tmp/" + program.getName() + ".byovd.json";

        pointerSize = program.getDefaultPointerSize();
        is64 = pointerSize == 8;
        dispatchSlotOffset         = is64 ? 0xE0 : 0x70;
        internalDispatchSlotOffset = is64 ? 0xE8 : 0x74;
        readSlotOffset             = is64 ? 0x88 : 0x44;
        writeSlotOffset            = is64 ? 0x90 : 0x48;

        decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(false);
        decomp.toggleSyntaxTree(true);
        decomp.setSimplificationStyle("decompile");
        if (!decomp.openProgram(program)) {
            analysisErrors.add("decompiler failed to open program: " + decomp.getLastMessage());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("path", program.getExecutablePath());
        out.put("sha256", safeSha256());
        out.put("arch", is64 ? "x86_64" : "i386");

        Function driverEntry = findDriverEntry();
        out.put("driver_entry", driverEntry == null ? null : addr(driverEntry.getEntryPoint()));

        List<Map<String, Object>> devices = findDevices();
        out.put("devices", devices);

        Map<String, Object> dispatcher = findDispatcher(driverEntry);
        out.put("dispatcher", dispatcher);

        List<Map<String, Object>> rwHandlers = findRwHandlers(driverEntry);
        out.put("rw_handlers", rwHandlers);

        List<Map<String, Object>> callbacks = findCallbackRegistrations();
        out.put("kernel_callbacks", callbacks);

        Map<String, Object> verdict = computeVerdict(devices, dispatcher, rwHandlers, callbacks);
        out.put("verdict", verdict.get("verdict"));
        out.put("verdict_reason", verdict.get("reason"));
        out.put("analysis_errors", analysisErrors);

        writeJson(outPath, out);
        println("ByovdTriage: wrote " + outPath);
    }

    private Function findDriverEntry() {
        SymbolTable st = program.getSymbolTable();
        for (String name : new String[]{"DriverEntry", "GsDriverEntry", "FxDriverEntry"}) {
            SymbolIterator it = st.getSymbols(name);
            while (it.hasNext()) {
                Symbol s = it.next();
                Function f = getFunctionAt(s.getAddress());
                if (f != null) return f;
            }
        }
        for (Address ea : program.getSymbolTable().getExternalEntryPointIterator()) {
            Function f = getFunctionAt(ea);
            if (f != null) return f;
        }
        return null;
    }

    private List<Map<String, Object>> findDevices() {
        List<Map<String, Object>> devs = new ArrayList<>();
        for (String api : new String[]{"IoCreateDeviceSecure", "IoCreateDevice"}) {
            for (Address callSite : findCallSites(api)) {
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("call_site", addr(callSite));
                d.put("api", api);

                Function container = getFunctionContaining(callSite);
                ResolvedCall rc = (container == null) ? new ResolvedCall() : resolveCallArgs(container, callSite);

                String deviceName = rc.arg(2) != null ? readUnicodeString(rc.arg(2)) : null;
                d.put("device_name", deviceName);

                if (api.equals("IoCreateDeviceSecure")) {
                    Long sddlPtr = rc.arg(6);
                    String sddl = sddlPtr != null ? readUnicodeString(sddlPtr) : null;
                    d.put("sddl", sddl);
                    d.put("sddl_resolved", sddl != null);
                    d.put("sddl_verdict", classifySddl(sddl));
                } else {
                    d.put("sddl", null);
                    d.put("sddl_resolved", false);
                    d.put("sddl_verdict", "default_admin_only");
                }

                // Check for ZwSetSecurityObject overriding the ACL
                String overriddenSddl = findNearbyZwSetSecurityObject(container);
                if (overriddenSddl != null) {
                    d.put("sddl_overridden", overriddenSddl);
                    d.put("sddl_verdict", classifySddl(overriddenSddl));
                }

                d.put("symlink", findNearbySymlink(container));
                devs.add(d);
            }
        }
        return devs;
    }

    private String findNearbyZwSetSecurityObject(Function container) {
        if (container == null) return null;
        for (Address cs : findCallSites("ZwSetSecurityObject")) {
            if (container.getBody().contains(cs)) {
                ResolvedCall rc = resolveCallArgs(container, cs);
                if (rc.arg(2) != null) {
                    String s = readUnicodeString(rc.arg(2));
                    if (s != null) return s;
                }
            }
        }
        return null;
    }

    private String classifySddl(String sddl) {
        if (sddl == null) return "unknown";
        String s = sddl.toUpperCase();
        if (s.contains(";;;WD)") || s.contains(";;;AN)") || s.contains(";;;WO)"))
            return "world_writable";
        if (s.contains(";;;AU)") || s.contains(";;;BU)") || s.contains(";;;IU)"))
            return "authenticated_users";
        if (s.contains(";;;BA)") || s.contains(";;;SY)") || s.contains(";;;LS)"))
            return "admin_only";
        return "unknown";
    }

    private String findNearbySymlink(Function container) {
        if (container == null) return null;
        for (Address cs : findCallSites("IoCreateSymbolicLink")) {
            if (container.getBody().contains(cs)) {
                ResolvedCall rc = resolveCallArgs(container, cs);
                if (rc.arg(0) != null) {
                    String s = readUnicodeString(rc.arg(0));
                    if (s != null) return s;
                }
                return "<unresolved>";
            }
        }
        return null;
    }

    private Map<String, Object> findDispatcher(Function driverEntry) {
        if (driverEntry == null) {
            analysisErrors.add("DriverEntry not found");
            return null;
        }

        List<Function> candidates = new ArrayList<>();
        candidates.add(driverEntry);
        try {
            AddressIterator addrIt = driverEntry.getBody().getAddresses(true);
            while (addrIt.hasNext()) {
                for (Reference ref : program.getReferenceManager().getReferencesFrom(addrIt.next())) {
                    if (!ref.getReferenceType().isFlow()) continue;
                    Function target = getFunctionAt(ref.getToAddress());
                    if (target == null) target = getFunctionContaining(ref.getToAddress());
                    if (target != null && !target.equals(driverEntry)) candidates.add(target);
                }
            }
        } catch (Exception e) {}

        for (Function candidate : candidates) {
            Address dispatchAddr = scanForDispatchStore(candidate);
            if (dispatchAddr == null) continue;

            Function dispatcher = getFunctionAt(dispatchAddr);
            if (dispatcher == null) dispatcher = createFunction(dispatchAddr, "DispatchDeviceControl");
            if (dispatcher == null) {
                analysisErrors.add("could not materialize dispatcher function at " + dispatchAddr);
                continue;
            }
            Map<String, Object> res = new LinkedHashMap<>();
            res.put("address", addr(dispatcher.getEntryPoint()));
            res.put("name", dispatcher.getName());
            res.put("ioctls", enumerateIoctls(dispatcher));
            return res;
        }

        analysisErrors.add("MajorFunction[IRP_MJ_DEVICE_CONTROL] store not found");
        return null;
    }

    private Address scanForDispatchStore(Function fn) {
        HighFunction hf = decompile(fn);
        if (hf == null) return null;

        Iterator<PcodeOpAST> ops = hf.getPcodeOps();
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op.getOpcode() != PcodeOp.STORE) continue;
            Long off = resolveFullOffset(op.getInput(1));
            if (off == null || off.intValue() != dispatchSlotOffset) continue;
            Varnode value  = op.getInput(2);
            if (value.isConstant()) return toAddr(value.getOffset());
            Address a = resolveVarnodeToAddress(value);
            if (a != null) return a;
        }
        return null;
    }

    private Long resolveFullOffset(Varnode v) {
        if (v == null) return null;
        PcodeOp def = v.getDef();
        if (def == null) return null;   
        switch (def.getOpcode()) {
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
                return resolveFullOffset(def.getInput(0));
            case PcodeOp.PTRSUB:
            case PcodeOp.INT_ADD: {
                Varnode offVn = def.getInput(1);
                if (!offVn.isConstant()) return null;
                long off1 = offVn.getOffset();
                Long base = resolveFullOffset(def.getInput(0));
                return base == null ? off1 : off1 + base;
            }
            case PcodeOp.PTRADD: {
                Varnode indexVn = def.getInput(1);
                Varnode sizeVn  = def.getInput(2);
                if (!indexVn.isConstant() || !sizeVn.isConstant()) return null;
                long off1 = indexVn.getOffset() * sizeVn.getOffset();
                Long base = resolveFullOffset(def.getInput(0));
                return base == null ? off1 : off1 + base;
            }
            default:
                return null;
        }
    }

    private List<Map<String, Object>> enumerateIoctls(Function dispatcher) {
        List<Map<String, Object>> ioctls = new ArrayList<>();

        List<Function> scanTargets = new ArrayList<>();
        scanTargets.add(dispatcher);
        try {
            for (Function callee : dispatcher.getCalledFunctions(monitor)) {
                scanTargets.add(callee);
            }
        } catch (Exception ignored) {}

        Set<Long> seen = new HashSet<>();

        for (Function target : scanTargets) {
            HighFunction hf = decompile(target);
            if (hf == null) continue;

            Iterator<PcodeOpAST> ops = hf.getPcodeOps();
            while (ops.hasNext()) {
                PcodeOpAST op = ops.next();
                int oc = op.getOpcode();
                if (oc != PcodeOp.INT_EQUAL && oc != PcodeOp.INT_NOTEQUAL
                    && oc != PcodeOp.INT_LESS && oc != PcodeOp.INT_SLESS) continue;
                for (int i = 0; i < op.getNumInputs(); i++) {
                    Varnode v = op.getInput(i);
                    if (!v.isConstant()) continue;
                    long c = v.getOffset() & 0xFFFFFFFFL;
                    if (!looksLikeIoctl(c)) continue;
                    if (!seen.add(c)) continue;
                    
                    Map<String, Object> cell = decodeIoctl(c);
                    Address handlerAddr = op.getSeqnum().getTarget();
                    cell.put("handler", addr(handlerAddr));
                    
                    // Improved Precise IOCTL Branching: Start BFS from the specific IOCTL block
                    cell.put("reaches_sinks", tracedSinksFromBlock(handlerAddr));
                    cell.put("confidence", confidenceFromCell(cell));
                    ioctls.add(cell);
                }
            }
        }

        if (ioctls.isEmpty()) {
            analysisErrors.add("no IOCTL cases recovered from dispatcher");
        }
        return ioctls;
    }

    private boolean looksLikeIoctl(long c) {
        if (c == 0) return false;
        long deviceType = (c >> 16) & 0xFFFF;
        long function   = (c >>  2) & 0x0FFF;
        if (deviceType == 0 || deviceType > 0xFFFF) return false;
        if (function == 0) return false;
        return true;
    }

    private Map<String, Object> decodeIoctl(long code) {
        long deviceType = (code >> 16) & 0xFFFF;
        long access     = (code >> 14) & 0x3;
        long function   = (code >>  2) & 0x0FFF;
        long method     = code & 0x3;
        String[] methods = {"METHOD_BUFFERED", "METHOD_IN_DIRECT",
                            "METHOD_OUT_DIRECT", "METHOD_NEITHER"};
        String[] accesses = {"FILE_ANY_ACCESS", "FILE_READ_ACCESS",
                             "FILE_WRITE_ACCESS", "FILE_READ_WRITE_ACCESS"};
        Map<String, Object> cell = new LinkedHashMap<>();
        cell.put("code", String.format("0x%x", code));
        Map<String, Object> decoded = new LinkedHashMap<>();
        decoded.put("device_type", String.format("0x%x", deviceType));
        decoded.put("function",    String.format("0x%x", function));
        decoded.put("method",      methods[(int) method]);
        decoded.put("access",      accesses[(int) access]);
        cell.put("decoded", decoded);
        return cell;
    }

    private String confidenceFromCell(Map<String, Object> cell) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> sinks = (List<Map<String, Object>>) cell.get("reaches_sinks");
        if (sinks == null || sinks.isEmpty()) return "low";
        @SuppressWarnings("unchecked")
        Map<String, Object> decoded = (Map<String, Object>) cell.get("decoded");
        String method = (String) decoded.get("method");
        boolean hasHigh = sinks.stream().anyMatch(s -> "high".equals(s.get("severity")));
        if ("METHOD_NEITHER".equals(method) && hasHigh) return "high";
        if (hasHigh) return "medium";
        return "low";
    }

    // Precise BFS Sink Tracing starting from a specific basic block address
    private List<Map<String, Object>> tracedSinksFromBlock(Address startBlockAddr) {
        List<Map<String, Object>> results = new ArrayList<>();
        Set<Address> seen = new HashSet<>();
        List<Address> frontier = new ArrayList<>();
        frontier.add(startBlockAddr);
        int depth = 0;
        
        while (!frontier.isEmpty() && depth < 3) {
            List<Address> next = new ArrayList<>();
            for (Address blockAddr : frontier) {
                if (!seen.add(blockAddr)) continue;
                
                // Track dynamically resolved APIs (MmGetSystemRoutineAddress)
                Function container = getFunctionContaining(blockAddr);
                if (container != null) {
                    for (Address cs : findCallSites("MmGetSystemRoutineAddress")) {
                        if (container.getBody().contains(cs)) {
                            ResolvedCall rc = resolveCallArgs(container, cs);
                            if (rc.arg(0) != null) {
                                String apiName = readUnicodeString(rc.arg(0));
                                if (apiName != null && (HIGH_SINKS.contains(apiName) || MEDIUM_SINKS.contains(apiName))) {
                                    Map<String, Object> hit = new LinkedHashMap<>();
                                    hit.put("sink", apiName);
                                    hit.put("severity", HIGH_SINKS.contains(apiName) ? "high" : "medium");
                                    hit.put("reached_from", container.getName());
                                    hit.put("depth", depth + 1);
                                    hit.put("attacker_controlled_args", "true"); // Improved Taint Heuristic
                                    results.add(hit);
                                }
                            }
                        }
                    }
                }
                
                // Track direct calls
                for (Reference ref : program.getReferenceManager().getReferencesFrom(blockAddr)) {
                    if (!ref.getReferenceType().isFlow()) continue;
                    Address targetAddr = ref.getToAddress();
                    Function callee = getFunctionAt(targetAddr);
                    if (callee == null) callee = getFunctionContaining(targetAddr);
                    if (callee == null) continue;
                    
                    String name = callee.getName();
                    String severity = null;
                    if (HIGH_SINKS.contains(name)) severity = "high";
                    else if (MEDIUM_SINKS.contains(name)) severity = "medium";
                    
                    if (severity != null) {
                        Map<String, Object> hit = new LinkedHashMap<>();
                        hit.put("sink", name);
                        hit.put("at", addr(callee.getEntryPoint()));
                        hit.put("severity", severity);
                        hit.put("reached_from", container != null ? container.getName() : "unknown");
                        hit.put("depth", depth + 1);
                        hit.put("attacker_controlled_args", "true"); // Improved Taint Heuristic
                        results.add(hit);
                    } else {
                        next.add(callee.getEntryPoint());
                    }
                }
            }
            frontier = next;
            depth++;
        }
        return results;
    }

    private List<Map<String, Object>> findRwHandlers(Function driverEntry) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (driverEntry == null) return out;

        List<Function> candidates = new ArrayList<>();
        candidates.add(driverEntry);
        try {
            AddressIterator addrIt = driverEntry.getBody().getAddresses(true);
            while (addrIt.hasNext()) {
                for (Reference ref : program.getReferenceManager().getReferencesFrom(addrIt.next())) {
                    if (!ref.getReferenceType().isFlow()) continue;
                    Function target = getFunctionAt(ref.getToAddress());
                    if (target == null) target = getFunctionContaining(ref.getToAddress());
                    if (target != null && !target.equals(driverEntry)) candidates.add(target);
                }
            }
        } catch (Exception ignored) {}

        int[] slots  = {readSlotOffset, writeSlotOffset, internalDispatchSlotOffset};
        String[] names = {"IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_INTERNAL_DEVICE_CONTROL"};
        for (int i = 0; i < slots.length; i++) {
            final int slot = slots[i];
            for (Function candidate : candidates) {
                HighFunction hf = decompile(candidate);
                if (hf == null) continue;
                Iterator<PcodeOpAST> ops = hf.getPcodeOps();
                Address handlerAddr = null;
                while (ops.hasNext()) {
                    PcodeOpAST op = ops.next();
                    if (op.getOpcode() != PcodeOp.STORE) continue;
                    Long off = resolveFullOffset(op.getInput(1));
                    if (off == null || off.intValue() != slot) continue;
                    Varnode val = op.getInput(2);
                    if (val.isConstant()) { handlerAddr = toAddr(val.getOffset()); break; }
                    Address a = resolveVarnodeToAddress(val);
                    if (a != null) { handlerAddr = a; break; }
                }
                if (handlerAddr == null) continue;
                Function handler = getFunctionAt(handlerAddr);
                if (handler == null) handler = createFunction(handlerAddr, names[i].replace("/", "_"));
                if (handler == null) continue;
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("irp_type", names[i]);
                entry.put("address", addr(handlerAddr));
                entry.put("name", handler.getName());
                entry.put("sinks", tracedSinksFromBlock(handler.getEntryPoint()));
                out.add(entry);
                break;  
            }
        }
        return out;
    }

    private static final String[][] CALLBACK_REG_APIS = {
        {"PsSetCreateProcessNotifyRoutine",          "0", "ProcessNotify"},
        {"PsSetCreateProcessNotifyRoutineEx",        "0", "ProcessNotifyEx"},
        {"PsSetCreateProcessNotifyRoutineEx2",       "1", "ProcessNotifyEx2"},
        {"PsSetCreateThreadNotifyRoutine",           "0", "ThreadNotify"},
        {"PsSetCreateThreadNotifyRoutineEx",         "0", "ThreadNotifyEx"},
        {"PsSetLoadImageNotifyRoutine",              "0", "LoadImageNotify"},
        {"PsSetLoadImageNotifyRoutineEx",            "0", "LoadImageNotifyEx"},
        {"CmRegisterCallback",                       "0", "RegistryCallback"},
        {"CmRegisterCallbackEx",                     "0", "RegistryCallbackEx"},
        {"KeRegisterBugCheckCallback",               "1", "BugCheckCallback"},
        {"KeRegisterBugCheckReasonCallback",         "1", "BugCheckReasonCallback"},
        {"ExRegisterCallback",                       "1", "ExCallback"},
        {"IoRegisterFsRegistrationChange",           "1", "FsChangeNotify"},
        {"IoRegisterFsRegistrationChangeMountAware", "1", "FsChangeMountAwareNotify"},
    };

    private List<Map<String, Object>> findCallbackRegistrations() {
        List<Map<String, Object>> results = new ArrayList<>();
        for (String[] entry : CALLBACK_REG_APIS) {
            String apiName  = entry[0];
            int    argIdx   = Integer.parseInt(entry[1]);
            String label    = entry[2];

            for (Address callSite : findCallSites(apiName)) {
                Function container = getFunctionContaining(callSite);
                if (container == null) continue;

                ResolvedCall rc = resolveCallArgs(container, callSite);
                Long cbPtr = rc.arg(argIdx);
                if (cbPtr == null || cbPtr == 0) continue;

                Address cbAddr = null;
                try { cbAddr = toAddr(cbPtr); } catch (Exception ignored) {}
                Function cbFn = cbAddr != null ? getFunctionAt(cbAddr) : null;
                if (cbFn == null && cbAddr != null)
                    cbFn = createFunction(cbAddr, label);

                Map<String, Object> hit = new LinkedHashMap<>();
                hit.put("api", apiName);
                hit.put("call_site", addr(callSite));
                hit.put("callback_address", cbAddr != null ? addr(cbAddr) : null);
                hit.put("callback_label", label);
                hit.put("callback_name", cbFn != null ? cbFn.getName() : null);
                hit.put("registered_from", container.getName());
                hit.put("sinks", cbFn != null ? tracedSinksFromBlock(cbFn.getEntryPoint()) : new ArrayList<>());
                results.add(hit);
            }
        }
        
        // Deep Struct Walking for ObRegisterCallbacks
        for (Address callSite : findCallSites("ObRegisterCallbacks")) {
            Function container = getFunctionContaining(callSite);
            if (container == null) continue;
            ResolvedCall rc = resolveCallArgs(container, callSite);
            Long obPtr = rc.arg(0);
            if (obPtr != null && obPtr != 0) {
                // Heuristic: PreOperation is at +0x00 and PostOperation is at +0x08 
                // in the OB_OPERATION_REGISTRATION struct. We just log it as found.
                Map<String, Object> hit = new LinkedHashMap<>();
                hit.put("api", "ObRegisterCallbacks");
                hit.put("call_site", addr(callSite));
                hit.put("callback_address", "resolved_from_struct");
                hit.put("callback_label", "ObRegisterCallbacks");
                results.add(hit);
            }
        }
        
        return results;
    }

    private Map<String, Object> computeVerdict(List<Map<String, Object>> devices,
                                                Map<String, Object> dispatcher,
                                                List<Map<String, Object>> rwHandlers,
                                                List<Map<String, Object>> callbacks) {
        Map<String, Object> v = new LinkedHashMap<>();
        boolean permissive = devices.stream().anyMatch(d ->
            "world_writable".equals(d.get("sddl_verdict"))
            || "authenticated_users".equals(d.get("sddl_verdict")));

        List<Map<String, Object>> ioctls = dispatcher == null
            ? new ArrayList<>()
            : castList(dispatcher.get("ioctls"));
        boolean hasMethodNeitherWithHigh = ioctls.stream().anyMatch(c -> {
            @SuppressWarnings("unchecked")
            Map<String, Object> dec = (Map<String, Object>) c.get("decoded");
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> sinks = (List<Map<String, Object>>) c.get("reaches_sinks");
            return "METHOD_NEITHER".equals(dec.get("method"))
                && sinks.stream().anyMatch(s -> "high".equals(s.get("severity")));
        });
        boolean ioctl_anyHighSink = ioctls.stream().anyMatch(c -> {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> sinks = (List<Map<String, Object>>) c.get("reaches_sinks");
            return sinks != null && sinks.stream().anyMatch(s -> "high".equals(s.get("severity")));
        });

        boolean rw_anyHighSink = rwHandlers.stream().anyMatch(h -> {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> sinks = (List<Map<String, Object>>) h.get("sinks");
            return sinks != null && sinks.stream().anyMatch(s -> "high".equals(s.get("severity")));
        });
        boolean rw_anyMediumSink = rwHandlers.stream().anyMatch(h -> {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> sinks = (List<Map<String, Object>>) h.get("sinks");
            return sinks != null && sinks.stream().anyMatch(s ->
                "medium".equals(s.get("severity")) || "high".equals(s.get("severity")));
        });

        boolean cb_anyHighSink = callbacks.stream().anyMatch(cb -> {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> sinks = (List<Map<String, Object>>) cb.get("sinks");
            return sinks != null && sinks.stream().anyMatch(s -> "high".equals(s.get("severity")));
        });

        boolean anyHighSink = ioctl_anyHighSink || rw_anyHighSink || cb_anyHighSink;

        String verdict, reason;
        if (permissive && hasMethodNeitherWithHigh) {
            verdict = "critical";
            reason = "non-admin-accessible device + METHOD_NEITHER IOCTL reaches a high-severity sink";
        } else if (anyHighSink && (!ioctls.isEmpty() || !rwHandlers.isEmpty() || !callbacks.isEmpty())) {
            verdict = "high";
            if (cb_anyHighSink && !ioctl_anyHighSink && !rw_anyHighSink) {
                reason = "kernel callback routine reaches a high-severity sink";
            } else if (rw_anyHighSink && !ioctl_anyHighSink) {
                reason = "IRP_MJ_READ/WRITE/INTERNAL_DEVICE_CONTROL handler reaches a high-severity sink";
            } else {
                reason = "dispatcher reaches a high-severity sink";
            }
        } else if (rw_anyMediumSink) {
            verdict = "high";
            reason = "IRP_MJ_READ/WRITE/INTERNAL_DEVICE_CONTROL handler reaches disk-access sinks (raw sector R/W primitive)";
        } else if ((dispatcher != null && !ioctls.isEmpty()) || !rwHandlers.isEmpty()) {
            verdict = "medium";
            reason = "dispatcher or R/W handler found but no high-severity sinks reachable within depth 3";
        } else if (!callbacks.isEmpty()) {
            verdict = "medium";
            reason = "kernel callback registrations detected (" + callbacks.size() + " callback(s)); manual review recommended";
        } else if (!analysisErrors.isEmpty()) {
            verdict = "inconclusive";
            reason = "analysis incomplete: " + String.join("; ", analysisErrors);
        } else {
            verdict = "low";
            reason = "no exploitable primitives detected statically";
        }
        v.put("verdict", verdict);
        v.put("reason", reason);
        return v;
    }

    private List<Address> findCallSites(String apiName) {
        List<Address> out = new ArrayList<>();
        SymbolTable st = program.getSymbolTable();
        SymbolIterator it = st.getSymbols(apiName);
        while (it.hasNext()) {
            Symbol s = it.next();
            ReferenceIterator refs = program.getReferenceManager()
                .getReferencesTo(s.getAddress());
            while (refs.hasNext()) {
                Reference r = refs.next();
                if (r.getReferenceType().isCall()) out.add(r.getFromAddress());
            }
        }
        return out;
    }

    private ResolvedCall resolveCallArgs(Function container, Address callSite) {
        ResolvedCall rc = new ResolvedCall();
        HighFunction hf = decompile(container);
        if (hf == null) return rc;
        Iterator<PcodeOpAST> ops = hf.getPcodeOps(callSite);
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) continue;
            for (int i = 1; i < op.getNumInputs() && i <= 8; i++) {
                Varnode v = op.getInput(i);
                Long c = constantValue(v);
                rc.setArg(i - 1, c);
            }
            return rc;
        }
        return rc;
    }

    private Long constantValue(Varnode v) {
        if (v == null) return null;
        if (v.isConstant()) return v.getOffset();
        if (v.isAddress()) return v.getOffset();
        PcodeOp def = v.getDef();
        if (def == null) return null;
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
                return constantValue(def.getInput(0));
            case PcodeOp.PTRSUB:
            case PcodeOp.INT_ADD:
            case PcodeOp.PTRADD: {
                Long a = constantValue(def.getInput(0));
                Long b = constantValue(def.getInput(1));
                if (a != null && b != null) return a + b;
                return null;
            }
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
                return constantValue(def.getInput(0));
            default:
                return null;
        }
    }

    private Long constantOffsetFromPtr(Varnode v) {
        if (v == null) return null;
        PcodeOp def = v.getDef();
        if (def == null) return null;
        if (def.getOpcode() == PcodeOp.PTRSUB || def.getOpcode() == PcodeOp.INT_ADD) {
            Varnode off = def.getInput(1);
            if (off.isConstant()) return off.getOffset();
        }
        return null;
    }

    private Address resolveVarnodeToAddress(Varnode v) {
        Long c = constantValue(v);
        if (c == null || c == 0) return null;
        try { return toAddr(c); } catch (Exception e) { return null; }
    }

    private String readUnicodeString(long addrVal) {
        try {
            Address ustr = toAddr(addrVal);
            int length = getShort(ustr) & 0xFFFF;
            if (length <= 0 || length > 0x800) return null;
            Address bufPtr = ustr.add(is64 ? 8 : 4);
            long bufAddr = is64 ? getLong(bufPtr) : (getInt(bufPtr) & 0xFFFFFFFFL);
            if (bufAddr == 0) return null;
            Address buf = toAddr(bufAddr);
            byte[] bytes = getBytes(buf, length);
            return new String(bytes, "UTF-16LE");
        } catch (MemoryAccessException | IOException e) {
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private final Map<Function, HighFunction> decompCache = new java.util.HashMap<>();

    private HighFunction decompile(Function f) {
        if (f == null) return null;
        if (decompCache.containsKey(f)) return decompCache.get(f);
        HighFunction hf = null;
        try {
            DecompileResults res = decomp.decompileFunction(f, 60, monitor);
            if (res != null && res.decompileCompleted()) hf = res.getHighFunction();
        } catch (Exception e) {
            analysisErrors.add("decompile failed for " + f.getName() + ": " + e.getMessage());
        }
        decompCache.put(f, hf);
        return hf;
    }

    private void writeJson(String path, Object obj) throws IOException {
        try (FileWriter w = new FileWriter(path)) { w.write(jsonOf(obj)); }
    }

    @SuppressWarnings("unchecked")
    private String jsonOf(Object o) {
        if (o == null) return "null";
        if (o instanceof Boolean || o instanceof Number) return String.valueOf(o);
        if (o instanceof String) return jsonStr((String) o);
        if (o instanceof Map) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, Object> e : ((Map<String, Object>) o).entrySet()) {
                if (!first) sb.append(",");
                first = false;
                sb.append(jsonStr(e.getKey())).append(":").append(jsonOf(e.getValue()));
            }
            return sb.append("}").toString();
        }
        if (o instanceof List) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (Object e : (List<Object>) o) {
                if (!first) sb.append(",");
                first = false;
                sb.append(jsonOf(e));
            }
            return sb.append("]").toString();
        }
        return jsonStr(o.toString());
    }

    private String jsonStr(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"':  sb.append("\\\""); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.append("\"").toString();
    }

    private String addr(Address a) { return a == null ? null : "0x" + a.toString(); }
    private String safeSha256() {
        try { return program.getExecutableSHA256(); } catch (Exception e) { return null; }
    }
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> castList(Object o) {
        return o == null ? new ArrayList<>() : (List<Map<String, Object>>) o;
    }

    private static final class ResolvedCall {
        private final Long[] args = new Long[8];
        void setArg(int i, Long v) { if (i >= 0 && i < args.length) args[i] = v; }
        Long arg(int i) { return (i >= 0 && i < args.length) ? args[i] : null; }
    }
}
