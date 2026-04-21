"""
startup.py — Binary Ninja auto-load script for the malware-triage-pipeline.

Installation
------------
Copy (or symlink) this file to your Binary Ninja user folder:

    Linux:   ~/.binaryninja/startup.py
    Windows: %APPDATA%\\Binary Ninja\\startup.py
    macOS:   ~/Library/Application Support/Binary Ninja/startup.py

The script registers a BinaryDataNotification that fires on every new BinaryView.
When the environment variable ``BINJA_EXTRA_ANALYSIS=1`` is set (by the pipeline
runner), the full orchestration runs automatically on load.

Usage (from the triage pipeline)
---------------------------------
    env BINJA_EXTRA_ANALYSIS=1 binaryninja /path/to/driver.sys

The pipeline runner sets this variable and the script auto-starts when Binja opens
the file, writes the binja_ledger.json, archives the .bndb, then quits the GUI.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import binaryninja as bn

# ── Path bootstrap ─────────────────────────────────────────────────────────────
# Allow the script to find binja_orchestrator and sibling modules whether startup.py
# lives in the user folder (symlink) or directly in binja_modules/.
_THIS_DIR = Path(__file__).resolve().parent
for _candidate in (_THIS_DIR,):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

import binja_orchestrator  # noqa: E402


# ── Notification class ─────────────────────────────────────────────────────────

class DriverAnalysisNotification(bn.BinaryDataNotification):
    """Triggers the pipeline analysis when a new BinaryView is initialised."""

    def binary_view_initialized(self, view: bn.BinaryView) -> None:
        if os.environ.get("BINJA_EXTRA_ANALYSIS") != "1":
            return

        print(f"[*] Extra analysis requested for: {view.file.filename}")

        # Load enrichment data written by the triage pipeline
        context_file = Path(view.file.filename).parent / "pipeline_context.json"
        context: dict = {}
        if context_file.exists():
            try:
                with context_file.open() as fh:
                    context = json.load(fh)
                print(f"[*] Loaded pipeline context (framework={context.get('detected_framework', 'unknown')})")
            except Exception as exc:
                print(f"[!] Failed to load pipeline_context.json: {exc}")

        # Wait for background analysis to finish — HLIL/SSA require this
        view.update_analysis_and_wait()

        try:
            results = binja_orchestrator.orchestrate_with_context(view, context)
            binja_orchestrator.export_to_ledger(view.file.filename, results)
            binja_orchestrator.archive_and_cleanup(view)
            print("[+] Automated driver analysis complete.")
        except Exception as exc:
            print(f"[!] Pipeline error: {exc}")
            raise
        finally:
            # Close the GUI when running fully automated (non-interactive)
            if os.environ.get("BINJA_EXTRA_ANALYSIS") == "1":
                bn.mainthread.execute_on_main_thread(lambda: bn.app().quit())


# ── Registration ───────────────────────────────────────────────────────────────
_notification = DriverAnalysisNotification()
bn.BinaryView.register_notification(_notification)

print("[*] Driver Analysis Pipeline: startup.py loaded and listening.")
