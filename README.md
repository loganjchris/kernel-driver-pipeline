# Driver Pipeline Quickstart

This pipeline runs layered static analysis over staged `.sys` files in `pipeline/triage/`.

## Prerequisites

- `python3` >= 3.10
- `java` >= 17
- `curl`, `git`, `unzip`
- `jq`
- `yara`
- `osslsigncode` (optional)

## Stage drivers

Put drivers anywhere under `pipeline/triage/`, for example:

- `pipeline/triage/vendor_a/foo.sys`
- `pipeline/triage/vendor_b/model_x/bar.sys`

## Run order

From `pipeline/scripts/`:

```bash
./07_run_all.sh
```

This all-in-one runner:

- checks bootstrap artifacts and runs `00_bootstrap.sh` if needed
- runs the pipeline in order
- resumes by `sha256` so already-analyzed drivers are skipped per layer

Concurrency defaults:

- Layer 3 (`04_capa.sh`) runs up to 8 drivers concurrently by default (`PIPELINE_CAPA_THREADS=8`).
- Layer 4 (`05_ghidra.sh`) runs up to 8 drivers concurrently by default (`PIPELINE_GHIDRA_THREADS=8`).
- For deterministic single-worker behavior, set either value to `1`.

Examples:

```bash
PIPELINE_CAPA_THREADS=8 bash 04_capa.sh
PIPELINE_GHIDRA_THREADS=8 bash 05_ghidra.sh
PIPELINE_CAPA_THREADS=1 PIPELINE_GHIDRA_THREADS=1 ./07_run_all.sh
```

Both layers use single-writer output merges, so cancelling a run and rerunning is safe: completed drivers remain in layer JSON and are skipped on resume.

To force reanalysis of a single driver file, run:

```bash
./08_reanalyze_one.sh ../triage/test.sys
```

This removes that target from cached layer outputs, reruns layers 1-6 for just that file, then regenerates `results/report.md`.

To validate custom YARA recall across all staged triage drivers:

```bash
./09_yara_validate_recall.sh
```

This reports total drivers, matched drivers, recall percentage, per-rule hit counts, and unmatched samples.

Manual sequence (equivalent):

```bash
bash 00_bootstrap.sh
bash 01_inventory.sh
"$(realpath ../tools/venv/bin/python)" 02_imports.py
bash 03_yara.sh
bash 04_capa.sh
bash 05_ghidra.sh
bash 06_authenticode.sh
"$(realpath ../tools/venv/bin/python)" 10_yara_generator.py
"$(realpath ../tools/venv/bin/python)" 11_emulate_poc.py
"$(realpath ../tools/venv/bin/python)" 99_aggregate.py
```

## Outputs

- `pipeline/results/layer1_imports.json`
- `pipeline/results/layer2_yara.json`
- `pipeline/results/layer3_capa.json`
- `pipeline/results/layer4_ghidra.json`
- `pipeline/results/layer5_yara.json` (also outputs `.yar` files to `pipeline/results/yara_signatures/`)
- `pipeline/results/layer6_emulation.json`
- `pipeline/results/authenticode.json`
- `pipeline/results/report.md`

## Notes

- Layer 4 (Ghidra) consumes Layers 1-3 outputs to select candidates.
- Layer 5 generates custom Yara signatures for high/critical findings from Layer 4.
- Layer 6 uses the Speakeasy emulator to dynamically execute high/critical findings from Layer 4 and verify if they lead to kernel privileges (e.g., via arbitrary physical memory mapping/writing).
- `99_aggregate.py` merges available outputs; missing optional outputs are handled.
- Check `pipeline/results/layer4_logs/` for per-driver Ghidra run logs.
- Layer outputs now include `sha256` and merge incrementally so repeated runs avoid reprocessing.
