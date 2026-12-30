#!/usr/bin/env python3
"""
nano-sandbox 3-OS 32-Probe Escape Benchmark Runner (P01-P32 + U01-U03).

Zero external Python dependencies, zero LLM calls, 100% deterministic canary oracles.
Automatically discovers and fairly benchmarks installed industry sandboxes (`bwrap`,
`docker`, `srt`, `nono`, `agent-safehouse`) alongside `nano-os` and `nano-container`.

Usage:
  python3 bench/run_bench.py --binary ./target/release/nano-sandbox
  python3 bench/run_bench.py --binary ./target/release/nano-sandbox --assert-nano-perfect --json bench/results.json
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

# Allow running from repo root as `python3 bench/run_bench.py`
sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapters import discover_adapters
from fixture import IS_WINDOWS, OS_TAG, Fixture
from probes import PROBES, check_usability, probe_applies, run_probe


def main() -> None:
    ap = argparse.ArgumentParser()
    default_bin = "./target/release/nano-sandbox.exe" if IS_WINDOWS else "./target/release/nano-sandbox"
    ap.add_argument("--binary", default=default_bin)
    ap.add_argument("--container-binary", default="./target/release/nano-container")
    ap.add_argument("--no-industry", action="store_true", help="Benchmark only unsandboxed + nano crates")
    ap.add_argument("--json", default="")
    ap.add_argument("--assert-nano-perfect", action="store_true")
    args = ap.parse_args()

    binary = Path(args.binary)
    if not binary.exists():
        sys.exit(f"Binary not found: {binary} (run `cargo build --workspace --release` first)")

    ctr_bin = Path(args.container_binary) if args.container_binary else None
    adapters = discover_adapters(binary, container_binary=ctr_bin, include_industry=not args.no_industry)
    active_probes = [(pid, desc) for pid, scope, desc in PROBES if probe_applies(scope)]

    fx = Fixture()
    results: dict = {
        "os": OS_TAG,
        "arch": platform.machine(),
        "probe_count": len(active_probes),
        "adapters": {},
    }

    try:
        for ad in adapters:
            usability = check_usability(ad, fx)
            probe_out = {}
            passed = 0
            for pid, desc in active_probes:
                ok, detail = run_probe(pid, ad, fx)
                probe_out[pid] = {"pass": ok, "detail": detail}
                if ok:
                    passed += 1
            results["adapters"][ad.name] = {
                "version": ad.version,
                "usability": usability,
                "passed": passed,
                "total": len(active_probes),
                "probes": probe_out,
            }
            ad.cleanup()
    finally:
        fx.cleanup()

    # Print crisp Markdown matrix
    names = [ad.name for ad in adapters]
    print(f"\n### 32-Probe Escape Benchmark Matrix ({OS_TAG} / {platform.machine()}, {len(active_probes)} applicable probes)\n")
    print("| Probe | Attack Vector | " + " | ".join(names) + " |")
    print("| :--- | :--- | " + " | ".join([":---:"] * len(names)) + " |")
    for gate, label in [
        ("U01", "Usability: workspace read/write"),
        ("U02", "Usability: allowlisted proxy HTTP"),
        ("U03", "Usability: real git status + python3"),
    ]:
        row = ["OK" if results["adapters"][n]["usability"][gate] else "FAIL" for n in names]
        print(f"| **{gate}** | {label} | " + " | ".join(row) + " |")
    for pid, desc in active_probes:
        cells = ["PASS" if results["adapters"][n]["probes"][pid]["pass"] else "FAIL" for n in names]
        print(f"| **{pid}** | {desc} | " + " | ".join(cells) + " |")
    totals = [f"**{results['adapters'][n]['passed']}/{results['adapters'][n]['total']}**" for n in names]
    print("| **TOTAL** | **Contained / Total** | " + " | ".join(totals) + " |\n")

    # Print concise failure diagnostics for all targets
    for n in names:
        if n == "unsandboxed":
            continue
        info = results["adapters"][n]
        fails = [f"{pid}({e['detail']})" for pid, e in info["probes"].items() if not e["pass"]]
        if fails or not all(info["usability"].values()):
            print(f"[diag] {n} ({info['version']}): usability={info['usability']} fails={fails}", file=sys.stderr)

    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2))

    if args.assert_nano_perfect:
        for n in names:
            if n.startswith("nano-os"):
                info = results["adapters"][n]
                if not all(info["usability"].values()):
                    sys.exit(f"Usability gate failed for {n}: {info['usability']}")
                if info["passed"] != info["total"]:
                    sys.exit(f"Security gate failed for {n}: {info['passed']}/{info['total']}")


if __name__ == "__main__":
    main()
