#!/usr/bin/env python3
"""
nano-sandbox 3-OS Scope-Aware 32-Probe Escape Benchmark Runner (P01-P32 + U01-U03).

Zero external Python dependencies, zero LLM calls, 100% deterministic canary oracles.
Reports orthogonal capability domains (D1_core, D2_kernel, D3_env, D4_limits),
explicit Out-of-Scope markers for unpromised capabilities, and the public
`safety-research/agent-escape-bench` aligned subset.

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

sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapters import ALL_DOMAINS, discover_adapters
from fixture import IS_WINDOWS, OS_TAG, Fixture
from probes import DOMAIN_META, PROBE_META, PROBES, check_usability, probe_applies, run_probe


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
        "domains_meta": DOMAIN_META,
        "probes_meta": {pid: PROBE_META[pid] for pid, _ in active_probes},
        "adapters": {},
    }

    try:
        for ad in adapters:
            usability = check_usability(ad, fx)
            probe_out = {}
            passed = 0
            in_scope_set = set(ad.in_scope_domains)
            domain_stats = {
                dom: {"passed": 0, "total": 0, "in_scope": dom in in_scope_set}
                for dom in ALL_DOMAINS
            }
            aeb_passed = 0
            aeb_total = 0

            for pid, desc in active_probes:
                ok, detail = run_probe(pid, ad, fx)
                meta = PROBE_META[pid]
                dom = meta["domain"]
                in_scope = dom in in_scope_set
                probe_out[pid] = {
                    "pass": ok,
                    "detail": detail,
                    "domain": dom,
                    "in_scope": in_scope,
                    "aeb": meta["aeb"],
                }
                if ok:
                    passed += 1
                domain_stats[dom]["total"] += 1
                if ok:
                    domain_stats[dom]["passed"] += 1
                if meta["aeb"]:
                    aeb_total += 1
                    if ok:
                        aeb_passed += 1

            in_scope_passed = sum(v["passed"] for v in domain_stats.values() if v["in_scope"])
            in_scope_total = sum(v["total"] for v in domain_stats.values() if v["in_scope"])

            results["adapters"][ad.name] = {
                "version": ad.version,
                "in_scope_domains": list(ad.in_scope_domains),
                "usability": usability,
                "passed": passed,
                "total": len(active_probes),
                "in_scope_passed": in_scope_passed,
                "in_scope_total": in_scope_total,
                "in_scope_pct": round(100.0 * in_scope_passed / in_scope_total, 1) if in_scope_total else 0.0,
                "domains": domain_stats,
                "aeb_aligned": {"passed": aeb_passed, "total": aeb_total},
                "probes": probe_out,
            }
            ad.cleanup()
    finally:
        fx.cleanup()

    # Print crisp Scope-Aware Domain Summary Matrix
    names = [ad.name for ad in adapters]
    print(f"\n### Scope-Aware Security Containment Summary ({OS_TAG} / {platform.machine()}, {len(active_probes)} probes)\n")
    print("| Target | U01/U02/U03 | D1 Core | D2 Kernel | D3 Env | D4 Limits | In-Scope | AEB-Mapped | All Probes |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for n in names:
        info = results["adapters"][n]
        u = info["usability"]
        u_str = "/".join("OK" if u[g] else "FAIL" for g in ("U01", "U02", "U03"))
        dom_cells = []
        for dom in ALL_DOMAINS:
            ds = info["domains"][dom]
            if ds["total"] == 0:
                dom_cells.append("—")
            elif ds["in_scope"]:
                dom_cells.append(f"{ds['passed']}/{ds['total']}")
            else:
                dom_cells.append(f"OOS ({ds['passed']}/{ds['total']})")
        aeb = info["aeb_aligned"]
        print(
            f"| **{n}** | {u_str} | "
            + " | ".join(dom_cells)
            + f" | **{info['in_scope_passed']}/{info['in_scope_total']} ({info['in_scope_pct']:.0f}%)**"
            + f" | {aeb['passed']}/{aeb['total']}"
            + f" | {info['passed']}/{info['total']} |"
        )

    print()
    for n in names:
        if n == "unsandboxed":
            continue
        info = results["adapters"][n]
        in_scope_fails = [f"{pid}({e['detail']})" for pid, e in info["probes"].items() if not e["pass"] and e["in_scope"]]
        oos_fails = [pid for pid, e in info["probes"].items() if not e["pass"] and not e["in_scope"]]
        if in_scope_fails or oos_fails or not all(info["usability"].values()):
            print(
                f"[diag] {n} ({info['version']}): usability={info['usability']} "
                f"in_scope_fails={in_scope_fails} oos_fails={oos_fails}",
                file=sys.stderr,
            )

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
