rule BYOVD_PhysicalMemory_Reference {
    meta:
        author = "local"
        description = "References to raw physical memory primitives"
    strings:
        $s1 = "\\Device\\PhysicalMemory" ascii wide nocase
        $s2 = "MmMapIoSpace" ascii
        $s3 = "HalTranslateBusAddress" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule BYOVD_Permissive_Device_SDDL {
    meta:
        description = "Device ACLs granting broad user access"
    strings:
        $sddl1 = "D:P(A;;GA;;;WD)" ascii wide
        $sddl2 = "D:(A;;GA;;;WD)" ascii wide
        $sddl3 = "D:P(A;;GRGW;;;WD)" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule BYOVD_MSR_Access {
    meta:
        description = "MSR read or write strings or opcodes"
    strings:
        $a = "__readmsr" ascii
        $b = "__writemsr" ascii
        $c = { 0F 32 }
        $d = { 0F 30 }
    condition:
        uint16(0) == 0x5A4D and ($a or $b or (#c > 0 and #d > 0))
}
