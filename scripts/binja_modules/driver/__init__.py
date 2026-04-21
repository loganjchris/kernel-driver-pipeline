"""
driver — Binary Ninja analysis modules for Windows kernel drivers.

Modules
-------
ioctl_discovery       MajorFunction[0xe] dispatch table recovery + HLIL_SWITCH IOCTL extraction
structure_recovery    Automatic DeviceExtension struct recovery via HLIL dereference walk
vulnerability_scanner SSA-based taint analysis from IRP sources to kernel sinks
"""
