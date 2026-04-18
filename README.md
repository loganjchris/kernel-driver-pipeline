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
bash 00_bootstrap.sh
bash 01_inventory.sh
../tools/venv/bin/python 02_imports.py
bash 03_yara.sh
bash 04_capa.sh
bash 05_ghidra.sh
bash 06_authenticode.sh
../tools/venv/bin/python 99_aggregate.py
```

## Outputs

- `pipeline/results/layer1_imports.json`
- `pipeline/results/layer2_yara.json`
- `pipeline/results/layer3_capa.json`
- `pipeline/results/layer4_ghidra.json`
- `pipeline/results/authenticode.json`
- `pipeline/results/report.md`

## Notes

- Layer 4 consumes Layers 1-3 outputs to select candidates.
- `99_aggregate.py` merges available outputs; missing optional outputs are handled.
- Check `pipeline/results/layer4_logs/` for per-driver Ghidra run logs.
