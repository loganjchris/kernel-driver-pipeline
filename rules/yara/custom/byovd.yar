rule BYOVD_PhysicalMemory_Map_Chain {
    meta:
        author = "local"
        severity = "high"
        confidence = "high"
        family = "memory"
        description = "Physical memory object plus map/copy primitives"
    strings:
        $phys = "\\Device\\PhysicalMemory" ascii wide nocase
        $open1 = "ZwOpenSection" ascii wide
        $open2 = "ZwMapViewOfSection" ascii wide
        $map1 = "MmMapIoSpace" ascii wide
        $map2 = "MmMapIoSpaceEx" ascii wide
        $copy1 = "MmCopyMemory" ascii wide
        $copy2 = "MmGetPhysicalAddress" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        $phys and 1 of ($open*) and 1 of ($map*,$copy*)
}

rule BYOVD_UserAccessible_Device_Primitive {
    meta:
        author = "local"
        severity = "high"
        confidence = "high"
        family = "device"
        description = "User-reachable device path paired with dangerous primitive"
    strings:
        $dev1 = "IoCreateDevice" ascii wide
        $dev2 = "IoCreateDeviceSecure" ascii wide
        $sym = "IoCreateSymbolicLink" ascii wide
        $acl1 = ";;;WD)" ascii wide
        $acl2 = ";;;AU)" ascii wide
        $acl3 = ";;;BU)" ascii wide
        $prim1 = "MmMapIoSpace" ascii wide
        $prim2 = "MmCopyVirtualMemory" ascii wide
        $prim3 = "ZwWriteVirtualMemory" ascii wide
        $prim4 = "ZwReadVirtualMemory" ascii wide
        $prim5 = "__writemsr" ascii wide
        $prim6 = "__writecr0" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        ($dev1 or $dev2) and $sym and 1 of ($acl*) and 1 of ($prim*)
}

rule BYOVD_Kernel_ProcessMemory_Primitive {
    meta:
        author = "local"
        severity = "high"
        confidence = "medium"
        family = "process"
        description = "Kernel process lookup plus memory tamper/read primitives"
    strings:
        $proc1 = "PsLookupProcessByProcessId" ascii wide
        $proc2 = "ObOpenObjectByPointer" ascii wide
        $mem1 = "MmCopyVirtualMemory" ascii wide
        $mem2 = "ZwWriteVirtualMemory" ascii wide
        $mem3 = "ZwReadVirtualMemory" ascii wide
        $ctl1 = "ZwTerminateProcess" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        1 of ($proc*) and (1 of ($mem*) or $ctl1)
}

rule BYOVD_Dynamic_Sink_Resolution {
    meta:
        author = "local"
        severity = "medium"
        confidence = "medium"
        family = "resolver"
        description = "Dynamic resolution of risky kernel routines"
    strings:
        $resolver = "MmGetSystemRoutineAddress" ascii wide
        $name1 = "MmMapIoSpace" ascii wide
        $name2 = "MmMapIoSpaceEx" ascii wide
        $name3 = "MmCopyVirtualMemory" ascii wide
        $name4 = "MmCopyMemory" ascii wide
        $name5 = "ZwWriteVirtualMemory" ascii wide
        $name6 = "ZwReadVirtualMemory" ascii wide
        $name7 = "ZwMapViewOfSection" ascii wide
        $name8 = "__writemsr" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        $resolver and 2 of ($name*)
}

rule BYOVD_MethodNeither_UserBuffer_Surface {
    meta:
        author = "local"
        severity = "medium"
        confidence = "medium"
        family = "ioctl"
        description = "Likely METHOD_NEITHER style user-buffer surface"
    strings:
        $surf1 = "Type3InputBuffer" ascii wide
        $surf2 = "UserBuffer" ascii wide
        $irp = "IoGetCurrentIrpStackLocation" ascii wide
        $probe1 = "ProbeForRead" ascii wide
        $probe2 = "ProbeForWrite" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        $irp and 1 of ($surf*) and not 1 of ($probe*)
}

rule BYOVD_PortIO_Primitive_Strong {
    meta:
        author = "local"
        severity = "medium"
        confidence = "medium"
        family = "hardware"
        description = "Direct port I/O helper usage"
    strings:
        $p1 = "READ_PORT_UCHAR" ascii wide
        $p2 = "READ_PORT_USHORT" ascii wide
        $p3 = "READ_PORT_ULONG" ascii wide
        $p4 = "WRITE_PORT_UCHAR" ascii wide
        $p5 = "WRITE_PORT_USHORT" ascii wide
        $p6 = "WRITE_PORT_ULONG" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($p*)
}

rule BYOVD_ControlReg_MSR_Abuse {
    meta:
        author = "local"
        severity = "high"
        confidence = "medium"
        family = "cpu"
        description = "Control-register or MSR manipulation patterns"
    strings:
        $cr0 = "__writecr0" ascii wide
        $cr3 = "__writecr3" ascii wide
        $cr4 = "__writecr4" ascii wide
        $rdmsr_sym = "__readmsr" ascii wide
        $wrmsr_sym = "__writemsr" ascii wide
        $rdmsr_op = { 0F 32 }
        $wrmsr_op = { 0F 30 }
        $mov_cr_from = { 0F 20 ?? }
        $mov_cr_to = { 0F 22 ?? }
    condition:
        uint16(0) == 0x5A4D and (
            1 of ($cr*) or
            ($rdmsr_sym and $wrmsr_sym) or
            (#rdmsr_op > 0 and #wrmsr_op > 0) or
            (#mov_cr_from > 0 and #mov_cr_to > 0)
        )
}

rule BYOVD_Raw_Disk_Primitive_Chain {
    meta:
        author = "local"
        severity = "high"
        confidence = "medium"
        family = "disk"
        description = "Raw physical disk access primitive chain"
    strings:
        $dev1 = "\\Device\\PhysicalDrive" ascii wide nocase
        $dev2 = "\\??\\PhysicalDrive" ascii wide nocase
        $open1 = "ZwOpenFile" ascii wide
        $open2 = "ZwCreateFile" ascii wide
        $rw1 = "ZwReadFile" ascii wide
        $rw2 = "ZwWriteFile" ascii wide
        $rw3 = "IoBuildAsynchronousFsdRequest" ascii wide
        $rw4 = "IoCallDriver" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        1 of ($dev*) and 1 of ($open*) and 1 of ($rw*)
}

rule BYOVD_Arbitrary_RawDisk_IOCTL_Chain {
    meta:
        author = "local"
        severity = "critical"
        confidence = "high"
        family = "disk"
        description = "Driver-mediated raw disk access path via kernel I/O request building"
        vulnerability = "arbitrary raw disk read/write"
    strings:
        $disk1 = "\\Device\\Harddisk%d\\Partition0" ascii wide nocase
        $disk2 = "\\Device\\Harddisk%d%s" ascii wide nocase
        $disk3 = "\\Device\\PhysicalDrive" ascii wide nocase
        $obj1 = "IoGetDeviceObjectPointer" ascii wide
        $obj2 = "ObReferenceObjectByName" ascii wide
        $io1 = "IoBuildAsynchronousFsdRequest" ascii wide
        $io2 = "IoBuildDeviceIoControlRequest" ascii wide
        $io3 = "IofCallDriver" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        1 of ($disk*) and
        1 of ($obj*) and
        ($io1 or $io2) and
        $io3
}

rule BYOVD_Arbitrary_Registry_Tamper_Chain {
    meta:
        author = "local"
        severity = "high"
        confidence = "high"
        family = "registry"
        description = "Driver contains a complete registry mutation chain"
        vulnerability = "arbitrary registry modification/deletion"
    strings:
        $k1 = "ZwOpenKey" ascii wide
        $k2 = "ZwSetValueKey" ascii wide
        $k3 = "ZwDeleteKey" ascii wide
        $k4 = "ZwEnumerateKey" ascii wide
        $k5 = "ZwQueryKey" ascii wide
        $k6 = "ZwFlushKey" ascii wide
        $k7 = "ZwClose" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        $k1 and $k7 and 3 of ($k2,$k3,$k4,$k5,$k6)
}

rule BYOVD_Exposed_MultiDevice_Control_Surface {
    meta:
        author = "local"
        severity = "high"
        confidence = "medium"
        family = "device"
        description = "Multiple user-visible device interfaces combined with device/symlink creation"
        vulnerability = "large user-reachable attack surface"
    strings:
        $api1 = "IoCreateDevice" ascii wide
        $api2 = "IoCreateSymbolicLink" ascii wide
        $dev1 = "\\Device\\wogui" ascii wide nocase
        $dos1 = "\\DosDevices\\wogui" ascii wide nocase
        $dev2 = "\\Device\\wowrt" ascii wide nocase
        $dos2 = "\\DosDevices\\wowrt" ascii wide nocase
        $dev3 = "\\Device\\wowreg001" ascii wide nocase
        $dos3 = "\\??\\wowreg" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        $api1 and $api2 and
        2 of ($dev1,$dos1,$dev2,$dos2,$dev3,$dos3)
}

rule BYOVD_Bugcheck_DOS_Surface {
    meta:
        author = "local"
        severity = "medium"
        confidence = "medium"
        family = "dos"
        description = "Kernel bugcheck primitive in a user-facing control driver"
        vulnerability = "potential privileged denial-of-service"
    strings:
        $bc = "KeBugCheckEx" ascii wide
        $api1 = "IoCreateDevice" ascii wide
        $api2 = "IoCreateSymbolicLink" ascii wide
        $dev = "\\Device\\" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        $bc and $api1 and $api2 and $dev
}

rule BYOVD_Family_Wowreg_Ampa_Fingerprint {
    meta:
        author = "local"
        severity = "info"
        confidence = "high"
        family = "fingerprint"
        description = "Sample family fingerprint (ampa.pdb + wowreg/wogui naming)"
        note = "Identification rule, not direct vulnerability proof"
    strings:
        $pdb = "ampa.pdb" ascii wide nocase
        $fam1 = "\\Device\\wogui" ascii wide nocase
        $fam2 = "\\Device\\wowrt" ascii wide nocase
        $fam3 = "\\??\\wowreg" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        $pdb and 1 of ($fam*)
}

rule BYOVD_Generic_ControlSurface_SinkCombo_HighRecall {
    meta:
        author = "local"
        severity = "medium"
        confidence = "low"
        family = "heuristic"
        description = "High-recall heuristic: user control surface plus risky sink families"
        vulnerability = "potential IOCTL-reachable privileged primitive"
    strings:
        $surf1 = "IoCreateDevice" ascii wide
        $surf2 = "IoCreateDeviceSecure" ascii wide
        $surf3 = "IoCreateSymbolicLink" ascii wide
        $surf4 = "IoGetCurrentIrpStackLocation" ascii wide
        $sink1 = "MmMapIoSpace" ascii wide
        $sink2 = "MmMapIoSpaceEx" ascii wide
        $sink3 = "MmCopyVirtualMemory" ascii wide
        $sink4 = "ZwWriteVirtualMemory" ascii wide
        $sink5 = "ZwReadVirtualMemory" ascii wide
        $sink6 = "ZwMapViewOfSection" ascii wide
        $sink7 = "IoBuildAsynchronousFsdRequest" ascii wide
        $sink8 = "IoBuildDeviceIoControlRequest" ascii wide
        $sink9 = "IofCallDriver" ascii wide
        $sink10 = "PsLookupProcessByProcessId" ascii wide
        $sink11 = "ObReferenceObjectByName" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        2 of ($surf*) and 1 of ($sink*)
}

rule BYOVD_Generic_PrivilegedPrimitive_Cluster_HighRecall {
    meta:
        author = "local"
        severity = "medium"
        confidence = "low"
        family = "heuristic"
        description = "High-recall cluster of primitives frequently seen in vulnerable BYOVD drivers"
        vulnerability = "likely privileged memory/process/driver primitive exposure"
    strings:
        $p1 = "MmMapIoSpace" ascii wide
        $p2 = "MmMapIoSpaceEx" ascii wide
        $p3 = "MmCopyVirtualMemory" ascii wide
        $p4 = "MmCopyMemory" ascii wide
        $p5 = "MmGetSystemRoutineAddress" ascii wide
        $p6 = "ZwMapViewOfSection" ascii wide
        $p7 = "ZwReadVirtualMemory" ascii wide
        $p8 = "ZwWriteVirtualMemory" ascii wide
        $p9 = "PsLookupProcessByProcessId" ascii wide
        $p10 = "ObOpenObjectByPointer" ascii wide
        $p11 = "ObReferenceObjectByName" ascii wide
        $p12 = "IoBuildAsynchronousFsdRequest" ascii wide
        $p13 = "IoBuildDeviceIoControlRequest" ascii wide
        $p14 = "IofCallDriver" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($p*)
}
