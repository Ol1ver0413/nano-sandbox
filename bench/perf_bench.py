#!/usr/bin/env python3
"""
nano-sandbox Startup Latency & Binary Size Micro-Benchmark.

Measures p50 / p95 / p99 / mean cold-spawn overhead across N runs of `/bin/true`,
comparing bare exec vs nano-sandbox (no-net and proxy mode) vs OS baselines.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def bench_cmd(cmd: list[str], cwd: str, runs: int) -> dict:
    # 3 warmup runs
    for _ in range(3):
        subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        samples.append((time.perf_counter() - t0) * 1000.0)
    samples.sort()
    return {
        "p50": samples[len(samples) // 2],
        "p95": samples[int(len(samples) * 0.95)],
        "p99": samples[min(len(samples) - 1, int(len(samples) * 0.99))],
        "mean": statistics.mean(samples),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="./target/release/nano-sandbox")
    ap.add_argument("--runs", type=int, default=40)
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    bin_kb = binary.stat().st_size / 1024.0
    true_bin = "/usr/bin/true" if Path("/usr/bin/true").exists() else "/bin/true"
    ws = Path(os.path.realpath(tempfile.mkdtemp(prefix="nano-perf-")))

    targets = [
        ("bare `/bin/true`", [true_bin]),
        ("nano-sandbox (no-net)", [str(binary), "--workspace", str(ws), "--", true_bin]),
        ("nano-sandbox (proxy)", [str(binary), "--workspace", str(ws), "--allow-host", "example.com", "--", true_bin]),
    ]
    if sys.platform == "darwin":
        targets.append(("raw `sandbox-exec`", ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "--", true_bin]))
    if sys.platform.startswith("linux") and shutil.which("bwrap"):
        targets.append(("`bwrap` (basic)", ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--", true_bin]))

    print(f"\n### Startup Latency Benchmark ({sys.platform} / {platform.machine()}, N={args.runs}, binary={bin_kb:.0f} KiB)\n")
    print("| Target | p50 (ms) | p95 (ms) | p99 (ms) | mean (ms) |")
    print("| :--- | ---: | ---: | ---: | ---: |")
    try:
        for label, cmd in targets:
            s = bench_cmd(cmd, str(ws), args.runs)
            print(f"| {label} | {s['p50']:.2f} | {s['p95']:.2f} | {s['p99']:.2f} | {s['mean']:.2f} |")
    finally:
        shutil.rmtree(ws, ignore_errors=True)
    print()


if __name__ == "__main__":
    main()
