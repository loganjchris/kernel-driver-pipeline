#!/usr/bin/env python3
"""Aggregate all pipeline layer outputs into a ranked Markdown report.

Output sections:
  1. Critical / High findings table (driver → vulnerable functions)
  2. Full driver → sinks list (every analyzed driver with any sink reached)
  3. Medium / Low (summary counts)
  4. Per-layer coverage stats
  5. Methodology & caveats
"""
import csv
import json
import pathlib
from collections import defaultdict

ROOT = pathlib.Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
INV = ROOT / "triage" / "inventory.csv"
OUT = RESULTS / "report.md"

VERDICT_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "inconclusive": 4}


def load_json(name, default):
    p = RESULTS / name
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text())
    except Exception:
        return default


def index_by_path(items):
    return {it.get("path"): it for it in items if it.get("path")}


def identity_key(item):
    sha = (item or {}).get("sha256")
    if sha:
        return f"sha:{sha}"
    path = (item or {}).get("path")
    if path:
        return f"path:{path}"
    return None


def index_by_identity(items):
    out = {}
    for item in items:
        k = identity_key(item)
        if k:
            out[k] = item
    return out


def main():
    inv_by_path = {}
    inv_by_sha = {}
    if INV.exists():
        with INV.open() as f:
            for row in csv.DictReader(f):
                inv_by_path[row["path"]] = row
                if row.get("sha256"):
                    inv_by_sha[row["sha256"]] = row

    l1 = index_by_identity(load_json("layer1_imports.json", []))
    l2 = index_by_identity(load_json("layer2_yara.json", []))
    l3 = index_by_identity(load_json("layer3_capa.json", []))
    l4 = index_by_identity(load_json("layer4_ghidra.json", []))
    l5 = index_by_identity(load_json("layer5_binja.json", []))
    l6 = index_by_identity(load_json("layer6_emulation.json", []))
    auth = index_by_identity(load_json("authenticode.json", []))

    # Merge per-driver records.
    ids = set(l1) | set(l2) | set(l3) | set(l4) | set(l5) | set(l6) | set(auth)
    ids |= {f"sha:{sha}" for sha in inv_by_sha.keys()}
    ids |= {
        f"path:{path}"
        for path, row in inv_by_path.items()
        if not row.get("sha256")
    }
    drivers = []
    for driver_id in ids:
        l1_item = l1.get(driver_id) or {}
        l2_item = l2.get(driver_id) or {}
        l3_item = l3.get(driver_id) or {}
        l4_item = l4.get(driver_id)
        l5_item = l5.get(driver_id)
        l6_item = l6.get(driver_id)
        auth_item = auth.get(driver_id) or {}

        sha = (
            l1_item.get("sha256")
            or l2_item.get("sha256")
            or l3_item.get("sha256")
            or (l4_item or {}).get("sha256")
            or (l5_item or {}).get("sha256")
            or (l6_item or {}).get("sha256")
            or auth_item.get("sha256")
        )
        path = (
            l1_item.get("path")
            or l2_item.get("path")
            or l3_item.get("path")
            or (l4_item or {}).get("path")
            or (l5_item or {}).get("path")
            or (l6_item or {}).get("path")
            or auth_item.get("path")
        )

        inv_row = inv_by_sha.get(sha) if sha else None
        if not inv_row and path:
            inv_row = inv_by_path.get(path)

        resolved_path = path or (inv_row or {}).get("path", "")
        row = {
            "path": resolved_path,
            "vendor": (inv_row or {}).get("vendor", "unknown"),
            "sha256": sha or (inv_row or {}).get("sha256", ""),
            "l1_score": l1_item.get("score", 0),
            "l1_hits": l1_item.get("hits", {}),
            "l2_matches": l2_item.get("matches", ""),
            "l3_rules": extract_capa_rules(l3_item),
            "l4": l4_item,
            "l5": l5_item,
            "l6": l6_item,
            "auth_status": auth_item.get("status", ""),
        }
        row["verdict"] = classify(row)
        row["risk_score"] = score(row)
        row["vuln_functions"] = extract_vuln_functions(row["l4"])
        drivers.append(row)

    drivers.sort(key=lambda r: (VERDICT_ORDER.get(r["verdict"], 9), -r["risk_score"]))

    write_report(drivers)
    print(f"report → {OUT}")


def extract_capa_rules(entry):
    if not entry:
        return []
    rules = (entry.get("capa") or {}).get("rules") or {}
    return [k for k in rules.keys()
            if any(ns in k for ns in (
                "host-interaction/driver",
                "host-interaction/hardware/cpu",
                "host-interaction/memory/map",
                "host-interaction/process/terminate"))]


def count_yara_rule_matches(matches):
    if not matches:
        return 0
    names = set()
    for line in matches.splitlines():
        line = line.strip()
        if not line:
            continue
        token = line.split()[0]
        if token.startswith("0x"):
            continue
        names.add(token)
    return len(names)


def classify(row):
    """Combine Layer 4 verdict (if present) with L1/L2/L3 signals."""
    if row["l4"] and row["l4"].get("verdict"):
        return row["l4"]["verdict"]
    # No Layer 4 coverage — fall back to signal-count heuristic.
    signals = 0
    if row["l1_score"] >= 20: signals += 2
    elif row["l1_score"] >= 10: signals += 1
    if row["l3_rules"]: signals += 1
    if row["l2_matches"] and ("BYOVD_" in row["l2_matches"] or "Driver_" in row["l2_matches"]):
        signals += 1
    return {0: "low", 1: "low", 2: "medium", 3: "high", 4: "high"}.get(signals, "high")


def score(row):
    s = 2 * row["l1_score"]
    s += 3 * len(row["l3_rules"])
    if row["l2_matches"]:
        s += 2 * row["l2_matches"].count("BYOVD_")
        s += row["l2_matches"].count("Driver_")
    if row["l4"]:
        ioctls = ((row["l4"].get("dispatcher") or {}).get("ioctls") or [])
        for c in ioctls:
            sinks = c.get("reaches_sinks") or []
            s += 5 * sum(1 for x in sinks if x.get("severity") == "high")
            s += 2 * sum(1 for x in sinks if x.get("severity") == "medium")
        for d in row["l4"].get("devices") or []:
            if d.get("sddl_verdict") == "world_writable": s += 10
            elif d.get("sddl_verdict") == "authenticated_users": s += 5
    # Binja taint violations boost score
    if row.get("l5"):
        findings = (row["l5"] or {}).get("binja_findings", [])
        s += 8 * sum(1 for f in findings if f.get("severity") in ("Critical", "High") and f.get("type") == "Taint_Violation")
        s += 3 * sum(1 for f in findings if f.get("type") == "IOCTL_Discovery")
    return s


def extract_vuln_functions(l4):
    """Return a list of {handler_addr, ioctl_code, method, sinks[]} tuples
    describing specific functions in this driver that are potentially exploitable."""
    if not l4 or not l4.get("dispatcher"):
        return []
    out = []
    disp = l4["dispatcher"]
    for ioctl in disp.get("ioctls") or []:
        sinks = ioctl.get("reaches_sinks") or []
        if not sinks:
            continue
        out.append({
            "handler": ioctl.get("handler"),
            "ioctl_code": ioctl.get("code"),
            "method": (ioctl.get("decoded") or {}).get("method"),
            "access": (ioctl.get("decoded") or {}).get("access"),
            "confidence": ioctl.get("confidence"),
            "sinks": [{"name": s.get("sink"),
                       "severity": s.get("severity"),
                       "at": s.get("at"),
                       "reached_from": s.get("reached_from")}
                      for s in sinks],
        })
    # Also include dispatcher itself if found.
    return out


def write_report(drivers):
    lines = []
    lines.append("# Driver BYOVD Analysis Report\n")
    lines.append(f"Total drivers analyzed: **{len(drivers)}**\n")
    counts = defaultdict(int)
    for d in drivers:
        counts[d["verdict"]] += 1
    lines.append(
        "Verdict breakdown: "
        + " · ".join(f"**{v}**: {counts[v]}" for v in
                     ("critical", "high", "medium", "low", "inconclusive"))
        + "\n")

    # ---- Section 1: Critical + High with per-driver vulnerable function list ----
    lines.append("## 1. Critical & High — drivers with potentially vulnerable functions\n")
    hits = [d for d in drivers if d["verdict"] in ("critical", "high") and d["vuln_functions"]]
    if not hits:
        lines.append("_None found._\n")
    else:
        for d in hits:
            proven_msg = " 🟢 **[BYOVD PROVEN DYNAMICALLY]**" if (d.get("l6") or {}).get("proven") else ""
            lines.append(f"### `{pathlib.Path(d['path']).name}`  — **{d['verdict'].upper()}**  (risk {d['risk_score']}){proven_msg}\n")
            lines.append(f"- Path: `{d['path']}`")
            lines.append(f"- Vendor: `{d['vendor']}`")
            lines.append(f"- SHA256: `{d['sha256']}`")
            devs = (d["l4"] or {}).get("devices") or []
            if devs:
                lines.append("- Devices:")
                for dev in devs:
                    lines.append(f"  - `{dev.get('device_name') or '?'}` "
                                 f"symlink=`{dev.get('symlink') or '-'}` "
                                 f"sddl=`{dev.get('sddl') or '-'}` "
                                 f"(**{dev.get('sddl_verdict')}**)")
            lines.append(f"- Verdict reason: {(d['l4'] or {}).get('verdict_reason','-')}")
            lines.append("")

            # Binary Ninja deep-analysis findings
            l5 = d.get("l5") or {}
            binja_findings = l5.get("binja_findings", [])
            taint_violations = [f for f in binja_findings if f.get("type") == "Taint_Violation"]
            ioctl_codes = [f.get("value") for f in binja_findings if f.get("type") == "IOCTL_Discovery"]
            if taint_violations or ioctl_codes:
                lines.append("**Binary Ninja Analysis:**")
                if ioctl_codes:
                    lines.append(f"- IOCTL codes discovered: {', '.join(f'`{c}`' for c in ioctl_codes)}")
                for tv in taint_violations:
                    lines.append(
                        f"- ⚠️ Taint violation @ `{tv.get('address', '?')}` "
                        f"→ `{tv.get('sink', '?')}` ({tv.get('severity', '?')})")
                lines.append("")

            lines.append("| IOCTL code | Method | Handler | Confidence | Sinks reached |")
            lines.append("|---|---|---|---|---|")
            for fn in d["vuln_functions"]:
                sinks_str = ", ".join(
                    f"{s['name']} (**{s['severity']}**@{s['at']}, via `{s['reached_from']}`)"
                    for s in fn["sinks"])
                lines.append(
                    f"| `{fn['ioctl_code']}` | {fn['method']} | `{fn['handler']}` "
                    f"| {fn['confidence']} | {sinks_str} |")
            lines.append("")

    # ---- Section 2: full driver → sink map (every driver where L4 found any sink) ----
    lines.append("## 2. Driver → reached-sink index\n")
    lines.append("Every driver where Layer 4 found at least one dangerous sink reachable "
                 "from the IOCTL dispatcher, sorted by risk score.\n")
    any_sink = [d for d in drivers if d["vuln_functions"]]
    if not any_sink:
        lines.append("_No drivers had any reachable dangerous sinks._\n")
    else:
        lines.append("| Driver | Vendor | Verdict | Risk | Unique sinks | L6 Proven |")
        lines.append("|---|---|---|---|---|---|")
        for d in any_sink:
            all_sinks = set()
            for fn in d["vuln_functions"]:
                for s in fn["sinks"]:
                    all_sinks.add(f"{s['name']}({s['severity']})")
            proven = "✅ Yes" if (d.get("l6") or {}).get("proven") else ("❌ No" if d.get("l6") else "-")
            lines.append(
                f"| `{pathlib.Path(d['path']).name}` | {d['vendor']} "
                f"| {d['verdict']} | {d['risk_score']} "
                f"| {', '.join(sorted(all_sinks))} | {proven} |")
        lines.append("")

    # ---- Section 3: full driver inventory ----
    lines.append("## 3. All drivers\n")
    lines.append("Complete inventory view across all verdicts and analysis layers.\n")
    lines.append("| Driver | Vendor | Verdict | Risk | L1 | L2 rules | L3 rules | L4 analyzed | L5 binja | L6 proven |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for d in drivers:
        name = pathlib.Path(d["path"]).name if d["path"] else "<unknown>"
        l2_count = count_yara_rule_matches(d["l2_matches"])
        l4_analyzed = "yes" if d["l4"] else "no"
        l5_analyzed = "yes" if d.get("l5") else "-"
        proven = "yes" if (d.get("l6") or {}).get("proven") else ("no" if d.get("l6") else "-")
        lines.append(
            f"| `{name}` | {d['vendor']} | {d['verdict']} | {d['risk_score']} "
            f"| {d['l1_score']} | {l2_count} | {len(d['l3_rules'])} | {l4_analyzed} | {l5_analyzed} | {proven} |"
        )
    lines.append("")

    # ---- Section 4: medium / low / inconclusive ----
    lines.append("## 4. Medium / Low / Inconclusive (summary)\n")
    for v in ("medium", "low", "inconclusive"):
        rows = [d for d in drivers if d["verdict"] == v]
        lines.append(f"### {v.capitalize()} — {len(rows)} drivers\n")
        if rows:
            for d in rows[:20]:
                lines.append(f"- `{pathlib.Path(d['path']).name}` "
                             f"(vendor={d['vendor']}, L1={d['l1_score']}, "
                             f"L3={len(d['l3_rules'])}, risk={d['risk_score']})")
            if len(rows) > 20:
                lines.append(f"- _…and {len(rows) - 20} more_")
        lines.append("")

    # ---- Section 5: coverage stats ----
    lines.append("## 5. Coverage\n")
    lines.append(f"- Layer 1 (imports): {sum(1 for d in drivers if d['l1_score'] > 0)}/{len(drivers)} drivers with hits")
    lines.append(f"- Layer 2 (YARA):    {sum(1 for d in drivers if d['l2_matches'])}/{len(drivers)} drivers with matches")
    lines.append(f"- Layer 3 (capa):    {sum(1 for d in drivers if d['l3_rules'])}/{len(drivers)} drivers with driver-relevant rules")
    lines.append(f"- Layer 4 (Ghidra):  {sum(1 for d in drivers if d['l4'])}/{len(drivers)} drivers analyzed")
    lines.append(f"- Layer 5 (Binja):   {sum(1 for d in drivers if d.get('l5'))}/{len(drivers)} drivers analyzed")
    lines.append(f"- Layer 6 (Emulation): {sum(1 for d in drivers if (d.get('l6') or {}).get('proven'))}/{sum(1 for d in drivers if d.get('l6'))} drivers proven dynamically")
    lines.append("")

    # ---- Section 6: caveats ----
    lines.append("## 6. Caveats\n")
    lines.append("- Layer 4 sink reachability is a forward call-graph BFS to depth 3. "
                 "It does **not** confirm attacker-controlled data reaches the sink — "
                 "only that the sink is called somewhere downstream of the dispatcher. "
                 "Confirm by hand per `DRIVER_ANALYSIS_PIPELINE_PLAN.md`, §Layer 4 / Manual confirmation workflow.")
    lines.append("- Layer 6 (Speakeasy) performs dynamic execution to definitively prove exploitability "
                 "(e.g., reaching MmMapIoSpace with attacker-controlled addresses). If proven, the driver is a confirmed BYOVD.")
    lines.append("- `attacker_controlled_args: unknown` in Layer 4 output means taint tracking was not performed; "
                 "manual review required.")
    lines.append("- Drivers with `inconclusive` verdicts failed one or more analysis steps "
                 "(unsupported format, indirect dispatch, decompiler timeout). "
                 "Check `results/layer4_logs/<driver>.log` for details.")
    lines.append("- Admin-only SDDLs still matter: a driver with a dangerous IOCTL is BYOVD-usable "
                 "once an attacker has admin, which is the standard BYOVD threat model.")

    OUT.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
