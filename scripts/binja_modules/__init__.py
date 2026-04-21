"""
binja_modules — Binary Ninja analysis plugins for the malware-triage-pipeline.

Modules
-------
ioctl_discovery       IOCTL dispatch table recovery (MajorFunction[0xe] + HLIL_SWITCH)
structure_recovery    Automatic DeviceExtension struct recovery via HLIL dereference walk
vulnerability_scanner SSA-based taint analysis from IRP sources to kernel sinks
binja_orchestrator    Driver-type-aware orchestration and ledger export
startup               BinaryDataNotification auto-trigger (copy/link to ~/.binaryninja)

Installation
------------
1.  Ensure Binary Ninja's Python environment can import these modules by adding
    this directory to PYTHONPATH or installing it into Binja's site-packages.
2.  Copy (or symlink) startup.py to your Binary Ninja user folder.
3.  When running via the triage pipeline, set BINJA_EXTRA_ANALYSIS=1.
"""
