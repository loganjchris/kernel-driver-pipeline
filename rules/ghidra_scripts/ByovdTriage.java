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
        "MmCopyVirtualMemory", "ZwMapViewOfSection",
        "__writemsr", "__readmsr",
        "__writecr0", "__writecr3", "__writecr4"
    ));
    private static final Set<String> MEDIUM_SINKS = new HashSet<>(Arrays.asList(
        "PsLookupProcessByProcessId", "ZwTerminateProcess",
        "KeAttachProcess", "ObOpenObjectByPointer",
        "ZwReadVirtualMemory", "ZwWriteVirtualMemory",
        "memcpy", "RtlCopyMemory", "RtlMoveMemory",
        "READ_PORT_UCHAR", "WRITE_PORT_UCHAR",
        "READ_PORT_ULONG", "WRITE_PORT_ULONG"
    ));

    // DRIVER_OBJECT.MajorFunction slot offset for IRP_MJ_DEVICE_CONTROL.
    //   x64:  MajorFunction @ +0x70, slot 14, ptr size 8 → +0xE0
    //   x86:  MajorFunction @ +0x38, slot 14, ptr size 4 → +0x70
    private int dispatchSlotOffset;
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
        dispatchSlotOffset = is64 ? 0xE0 : 0x70;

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

        Map<String, Object> verdict = computeVerdict(devices, dispatcher);
        out.put("verdict", verdict.get("verdict"));
        out.put("verdict_reason", verdict.get("reason"));
        out.put("analysis_errors", analysisErrors);

        writeJson(outPath, out);
        println("ByovdTriage: wrote " + outPath);
    }

    // ===================================================================
    //  DriverEntry discovery
    // ===================================================================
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
        // Fallback: entry point.
        for (Address ea : program.getSymbolTable().getExternalEntryPointIterator()) {
            Function f = getFunctionAt(ea);
            if (f != null) return f;
        }
        return null;
    }

    // ===================================================================
    //  Device creation + SDDL extraction
    // ===================================================================
    private List<Map<String, Object>> findDevices() {
        List<Map<String, Object>> devs = new ArrayList<>();
        for (String api : new String[]{"IoCreateDeviceSecure", "IoCreateDevice"}) {
            for (Address callSite : findCallSites(api)) {
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("call_site", addr(callSite));
                d.put("api", api);

                // Resolve arguments via decompiler PCode on the containing function.
                Function container = getFunctionContaining(callSite);
                ResolvedCall rc = (container == null)
                    ? new ResolvedCall()
                    : resolveCallArgs(container, callSite);

                // IoCreateDevice(DriverObject, DevExtSize, DeviceName, DeviceType, DevChar, Exclusive, OutDevice)
                //   arg index of DeviceName = 2 (0-based)
                // IoCreateDeviceSecure(DriverObject, DevExtSize, DeviceName, DeviceType, DevChar,
                //                     Exclusive, DefaultSDDL, DeviceClassGuid, OutDevice)
                //   arg index of DeviceName = 2, DefaultSDDL = 6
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

                // Best-effort symlink discovery: any IoCreateSymbolicLink call in the same function.
                d.put("symlink", findNearbySymlink(container));
                devs.add(d);
            }
        }
        return devs;
    }

    private String classifySddl(String sddl) {
        if (sddl == null) return "unknown";
        String s = sddl.toUpperCase();
        // WD = Everyone, AN = Anonymous, WO = Write Owner
        if (s.contains(";;;WD)") || s.contains(";;;AN)") || s.contains(";;;WO)"))
            return "world_writable";
        // AU = Authenticated Users, BU = Built-in Users, IU = Interactive Users
        if (s.contains(";;;AU)") || s.contains(";;;BU)") || s.contains(";;;IU)"))
            return "authenticated_users";
        // BA = Built-in Administrators, SY = LocalSystem, LS = LocalService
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

    // ===================================================================
    //  Dispatcher discovery + IOCTL walk
    // ===================================================================
    private Map<String, Object> findDispatcher(Function driverEntry) {
        if (driverEntry == null) {
            analysisErrors.add("DriverEntry not found");
            return null;
        }
        HighFunction hf = decompile(driverEntry);
        if (hf == null) {
            analysisErrors.add("failed to decompile DriverEntry");
            return null;
        }

        // Walk PCode ops looking for a STORE where the offset to the base pointer
        // matches our MajorFunction[IRP_MJ_DEVICE_CONTROL] slot. In practice
        // Ghidra usually decompiles this as:
        //   *(qword_ptr)(driverObj + 0xE0) = dispatchFn;
        Address dispatchAddr = null;
        Iterator<PcodeOpAST> ops = hf.getPcodeOps();
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op.getOpcode() != PcodeOp.STORE) continue;
            Varnode dstPtr = op.getInput(1);
            Varnode value  = op.getInput(2);
            Long off = constantOffsetFromPtr(dstPtr);
            if (off == null) continue;
            if (off.intValue() != dispatchSlotOffset) continue;
            // value should be a constant (address of dispatcher) or something resolvable
            if (value.isConstant()) {
                dispatchAddr = toAddr(value.getOffset());
                break;
            }
            // Sometimes the value is a Varnode produced by PTRSUB / PTRADD of the image base.
            Address a = resolveVarnodeToAddress(value);
            if (a != null) { dispatchAddr = a; break; }
        }

        if (dispatchAddr == null) {
            analysisErrors.add("MajorFunction[IRP_MJ_DEVICE_CONTROL] store not found in DriverEntry");
            return null;
        }

        Function dispatcher = getFunctionAt(dispatchAddr);
        if (dispatcher == null) {
            dispatcher = createFunction(dispatchAddr, "DispatchDeviceControl");
        }
        if (dispatcher == null) {
            analysisErrors.add("could not materialize dispatcher function at " + dispatchAddr);
            return null;
        }

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("address", addr(dispatcher.getEntryPoint()));
        res.put("name", dispatcher.getName());
        res.put("ioctls", enumerateIoctls(dispatcher));
        return res;
    }

    private List<Map<String, Object>> enumerateIoctls(Function dispatcher) {
        List<Map<String, Object>> ioctls = new ArrayList<>();
        HighFunction hf = decompile(dispatcher);
        if (hf == null) {
            analysisErrors.add("failed to decompile dispatcher");
            return ioctls;
        }

        // Strategy: look at every INT_EQUAL / INT_NOTEQUAL / CBRANCH PCode op in the
        // dispatcher. If one side is a constant matching a plausible IOCTL code
        // (DeviceType >= 0x22, Function != 0, method bits 0..3), record it.
        Set<Long> seen = new HashSet<>();
        boolean addedCoarseMappingNote = false;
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
                // Handler = function containing the comparison. For more precise
                // per-case handlers, we'd need to follow the CBRANCH target.
                Address handlerAddr = op.getSeqnum().getTarget();
                cell.put("handler", addr(handlerAddr));
                cell.put("reaches_sinks", tracedSinks(dispatcher));
                if (!addedCoarseMappingNote) {
                    analysisErrors.add("ioctl-to-handler mapping is coarse; reaches_sinks is traced from dispatcher and may over-approximate per-case reachability");
                    addedCoarseMappingNote = true;
                }
                cell.put("confidence", confidenceFromCell(cell));
                ioctls.add(cell);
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
        // DeviceType >= 0x22 is the user-defined range; stock ones (1..0x21) also valid but rarer.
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

    // ===================================================================
    //  Sink reachability (forward call-graph BFS, depth 3)
    // ===================================================================
    private List<Map<String, Object>> tracedSinks(Function root) {
        List<Map<String, Object>> results = new ArrayList<>();
        Set<Function> seen = new HashSet<>();
        List<Function> frontier = new ArrayList<>();
        frontier.add(root);
        int depth = 0;
        while (!frontier.isEmpty() && depth < 3) {
            List<Function> next = new ArrayList<>();
            for (Function f : frontier) {
                if (!seen.add(f)) continue;
                for (Function callee : f.getCalledFunctions(monitor)) {
                    String name = callee.getName();
                    String severity = null;
                    if (HIGH_SINKS.contains(name)) severity = "high";
                    else if (MEDIUM_SINKS.contains(name)) severity = "medium";
                    if (severity != null) {
                        Map<String, Object> hit = new LinkedHashMap<>();
                        hit.put("sink", name);
                        hit.put("at", addr(callee.getEntryPoint()));
                        hit.put("severity", severity);
                        hit.put("reached_from", f.getName());
                        hit.put("depth", depth + 1);
                        // Taint information would require per-arg data-flow tracking.
                        // Mark as "unknown" — manual confirmation step documents this.
                        hit.put("attacker_controlled_args", "unknown");
                        results.add(hit);
                    } else {
                        next.add(callee);
                    }
                }
            }
            frontier = next;
            depth++;
        }
        return results;
    }

    // ===================================================================
    //  Verdict synthesis
    // ===================================================================
    private Map<String, Object> computeVerdict(List<Map<String, Object>> devices,
                                                Map<String, Object> dispatcher) {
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
        boolean anyHighSink = ioctls.stream().anyMatch(c -> {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> sinks = (List<Map<String, Object>>) c.get("reaches_sinks");
            return sinks != null && sinks.stream().anyMatch(s -> "high".equals(s.get("severity")));
        });

        String verdict, reason;
        if (permissive && hasMethodNeitherWithHigh) {
            verdict = "critical";
            reason = "non-admin-accessible device + METHOD_NEITHER IOCTL reaches a high-severity sink";
        } else if (anyHighSink && !ioctls.isEmpty()) {
            verdict = "high";
            reason = "dispatcher reaches a high-severity sink (admin-only device still BYOVD-usable post-admin)";
        } else if (dispatcher != null && !ioctls.isEmpty()) {
            verdict = "medium";
            reason = "dispatcher found but no high-severity sinks reachable within depth 3";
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

    // ===================================================================
    //  Helpers: call sites, arg resolution, UNICODE_STRING reading
    // ===================================================================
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

    /** Resolve up to the first 8 args of the call at `callSite` via decompiler PCode. */
    private ResolvedCall resolveCallArgs(Function container, Address callSite) {
        ResolvedCall rc = new ResolvedCall();
        HighFunction hf = decompile(container);
        if (hf == null) return rc;
        Iterator<PcodeOpAST> ops = hf.getPcodeOps(callSite);
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) continue;
            // input[0] = target; input[1..n] = args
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
        // Walk one step back: if defined by COPY / PTRSUB / PTRADD of a constant.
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

    /** If this Varnode represents `base + constOffset`, return constOffset. */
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

    /**
     * Given the address of a UNICODE_STRING struct, read the inline wide string.
     * UNICODE_STRING layout: USHORT Length; USHORT MaxLength; PWSTR Buffer;
     * Total size: 8 bytes on x86, 16 bytes on x64 (Buffer is aligned to ptr size).
     */
    private String readUnicodeString(long addrVal) {
        try {
            Address ustr = toAddr(addrVal);
            int length = getShort(ustr) & 0xFFFF;  // byte length of string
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

    // ===================================================================
    //  Decompilation cache
    // ===================================================================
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

    // ===================================================================
    //  JSON emit (minimal, no external deps)
    // ===================================================================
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

    // ===================================================================
    //  Small utilities
    // ===================================================================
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
