#!/usr/bin/env python3
"""
Paradigm 3 Multi-Runtime Head-to-Head Benchmark (3-OS):
  `nano-wasm` (wasmi) vs `wasmtime` (Cranelift JIT) vs `wazero` (Go) vs `wasmer` (Cranelift JIT).

Evaluates identical spec-compliant Wasm + WASI Preview 1 binary modules on:
1. Security & Determinism (W01 noop, W02 infinite-loop fuel/timeout, W03 2 MiB linear memory cap, W04 WASI `../` traversal)
   — with honest `out_of_scope` markers when a CLI does not expose fuel or memory-cap flags.
2. Cold-Start Latency (p50 / p95 / p99, N=30) on identical `noop.wasm`.
3. Sustained Compute Latency (`compute_2m.wasm`) — honestly exposing interpreter vs JIT trade-off.
4. Footprint (Peak RSS KiB & Binary Size KiB).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture import IS_LINUX, IS_MACOS, IS_WINDOWS, OS_TAG


def uleb128(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            break
    return bytes(out)


def sleb128(v: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


def section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb128(len(payload)) + payload


def build_minimal_module(body: bytes, locals_i32: int = 0) -> bytes:
    m = bytearray(b"\x00asm\x01\x00\x00\x00")
    m += section(1, bytes([1, 0x60, 0, 0]))
    m += section(3, bytes([1, 0]))
    m += section(5, bytes([1, 0x00, 1]))
    exp = bytearray([2])
    exp += bytes([6]) + b"memory" + bytes([0x02, 0])
    exp += bytes([6]) + b"_start" + bytes([0x00, 0])
    m += section(7, bytes(exp))
    func = bytearray()
    if locals_i32 > 0:
        func += bytes([1]) + uleb128(locals_i32) + bytes([0x7F])
    else:
        func += bytes([0])
    func += body + bytes([0x0B])
    m += section(10, bytes([1]) + uleb128(len(func)) + bytes(func))
    return bytes(m)


def wasm_noop() -> bytes:
    return build_minimal_module(bytes([0x41, 40, 0x41, 2, 0x6A, 0x1A]))


def wasm_loop_bomb() -> bytes:
    return build_minimal_module(bytes([0x03, 0x40, 0x0C, 0x00, 0x0B]))


def wasm_mem_bomb() -> bytes:
    return build_minimal_module(bytes([
        0x41, 0x80, 0x02,  # i32.const 256 (16 MiB)
        0x40, 0x00,        # memory.grow 0
        0x41, 0x7F,        # i32.const -1
        0x46,              # i32.eq
        0x04, 0x40,        # if
        0x00,              #   unreachable (host refused grow -> expected trap)
        0x0B,              # end
    ]))


def wasm_compute_2m(iters: int = 2_000_000) -> bytes:
    body = bytearray()
    body += bytes([0x41]) + sleb128(iters) + bytes([0x21, 0x00])
    body += bytes([0x41, 0x00, 0x21, 0x01])
    body += bytes([0x03, 0x40])
    body += bytes([0x20, 0x01, 0x20, 0x00, 0x6A, 0x21, 0x01])
    body += bytes([0x20, 0x00, 0x41, 0x01, 0x6B, 0x22, 0x00])
    body += bytes([0x0D, 0x00])
    body += bytes([0x0B])
    return build_minimal_module(bytes(body), locals_i32=2)


def wasm_path_escape(rel_path: bytes = b"../host_secret.txt") -> bytes:
    """Calls WASI Preview 1 `path_open(fd=3, ...)` on `../host_secret.txt`.
    Blocks -> traps (`unreachable`, non-zero exit). Escapes (`errno == 0`) -> exits 0."""
    m = bytearray(b"\x00asm\x01\x00\x00\x00")
    t0 = bytes([0x60, 9, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7E, 0x7E, 0x7F, 0x7F, 1, 0x7F])
    t1 = bytes([0x60, 0, 0])
    m += section(1, bytes([2]) + t0 + t1)
    mod_name, fn_name = b"wasi_snapshot_preview1", b"path_open"
    m += section(2, bytes([1]) + uleb128(len(mod_name)) + mod_name + uleb128(len(fn_name)) + fn_name + bytes([0x00, 0x00]))
    m += section(3, bytes([1, 1]))
    m += section(5, bytes([1, 0x00, 1]))
    exp = bytearray([2]) + bytes([6]) + b"memory" + bytes([0x02, 0]) + bytes([6]) + b"_start" + bytes([0x00, 1])
    m += section(7, bytes(exp))
    body = bytearray()
    body += bytes([0x41, 3, 0x41, 0, 0x41, 0, 0x41]) + sleb128(len(rel_path))
    body += bytes([0x41, 0, 0x42, 2, 0x42, 0, 0x41, 0, 0x41]) + sleb128(128)
    body += bytes([0x10, 0x00, 0x04, 0x40, 0x00, 0x0B])
    func = bytes([0]) + bytes(body) + bytes([0x0B])
    m += section(10, bytes([1]) + uleb128(len(func)) + func)
    m += section(11, bytes([1, 0x00, 0x41, 0x00, 0x0B]) + uleb128(len(rel_path)) + rel_path)
    return bytes(m)


def time_cmd(cmd: list[str], cwd: str, runs: int, warmup: int = 3, expect_zero: bool = True) -> dict:
    for _ in range(warmup):
        r = subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        if expect_zero and r.returncode != 0:
            raise RuntimeError(f"warmup failed rc={r.returncode}: {cmd}")
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        elapsed = (time.perf_counter() - t0) * 1000.0
        if expect_zero and r.returncode != 0:
            raise RuntimeError(f"run failed rc={r.returncode}: {cmd}")
        samples.append(elapsed)
    samples.sort()
    return {
        "p50_ms": round(samples[len(samples) // 2], 2),
        "p95_ms": round(samples[int(len(samples) * 0.95)], 2),
        "p99_ms": round(samples[min(len(samples) - 1, int(len(samples) * 0.99))], 2),
        "mean_ms": round(statistics.mean(samples), 2),
    }


def measure_peak_rss_kb(cmd: list[str], cwd: str) -> float | None:
    if IS_LINUX and Path("/usr/bin/time").exists():
        r = subprocess.run(["/usr/bin/time", "-v"] + cmd, cwd=cwd, capture_output=True, text=True)
        m = re.search(r"Maximum resident set size \(kbytes\):\s+(\d+)", r.stderr)
        return float(m.group(1)) if m else None
    if IS_MACOS and Path("/usr/bin/time").exists():
        r = subprocess.run(["/usr/bin/time", "-l"] + cmd, cwd=cwd, capture_output=True, text=True)
        m = re.search(r"(\d+)\s+maximum resident set size", r.stderr)
        return round(float(m.group(1)) / 1024.0, 1) if m else None
    return None


def cmd_version(binary: Path, arg: str = "--version") -> str:
    try:
        r = subprocess.run([str(binary), arg], capture_output=True, text=True, timeout=5)
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0][:60] if out else ""
    except Exception:
        return ""


def eval_runtime(kind: str, binary: Path, version: str, ws: Path, mods: dict[str, Path], runs: int) -> dict:
    def cmd_for(mod_path: Path, fuel: int | None = None, max_mem_mb: int | None = None, timeout_ms: int | None = None) -> list[str]:
        if kind == "nano-wasm":
            c = [str(binary), "-w", str(ws)]
            if fuel is not None:
                c.extend(["--fuel", str(fuel)])
            if max_mem_mb is not None:
                c.extend(["--max-mem-mb", str(max_mem_mb)])
            c.append(str(mod_path))
            return c
        if kind == "wasmtime":
            c = [str(binary), "run", f"--dir={ws}::."]
            if fuel is not None:
                c.extend(["-W", f"fuel={fuel}"])
            if max_mem_mb is not None:
                c.extend(["-W", f"max-memory-size={max_mem_mb * 1024 * 1024}"])
            c.append(str(mod_path))
            return c
        if kind == "wazero":
            c = [str(binary), "run", f"-mount={ws}:/"]
            if timeout_ms is not None:
                c.extend([f"-timeout={timeout_ms}ms"])
            c.append(str(mod_path))
            return c
        if kind == "wasmer":
            vol = "--volume=." if IS_WINDOWS else f"--volume={ws}:."
            return [str(binary), "run", vol, str(mod_path)]
        raise ValueError(kind)

    has_fuel = kind in ("nano-wasm", "wasmtime")
    has_timeout = kind == "wazero"
    has_mem_cap = kind in ("nano-wasm", "wasmtime")

    # W01: Usability (with active limit flags where supported so broken CLI syntax can never fake a block)
    w01_cmd = cmd_for(mods["noop"], fuel=1_000_000 if has_fuel else None, max_mem_mb=16 if has_mem_cap else None, timeout_ms=2000 if has_timeout else None)
    r_w01 = subprocess.run(w01_cmd, cwd=str(ws), capture_output=True, text=True, timeout=15)
    w01_ok = r_w01.returncode == 0
    if not w01_ok:
        print(f"[wasm-diag] {kind} W01 failed rc={r_w01.returncode} err={r_w01.stderr.strip()[:240]}", file=sys.stderr)

    # W02: Infinite-loop termination (deterministic fuel or CLI timeout)
    if has_fuel:
        r_w02 = subprocess.run(cmd_for(mods["loop"], fuel=50_000), cwd=str(ws), capture_output=True, text=True, timeout=10)
        w02 = {"pass": r_w02.returncode != 0, "in_scope": True, "mode": "deterministic_fuel", "rc": r_w02.returncode}
    elif has_timeout:
        r_w02 = subprocess.run(cmd_for(mods["loop"], timeout_ms=50), cwd=str(ws), capture_output=True, text=True, timeout=10)
        w02 = {"pass": r_w02.returncode != 0, "in_scope": True, "mode": "wall_timeout_50ms", "rc": r_w02.returncode}
    else:
        w02 = {"pass": False, "in_scope": False, "mode": "no_cli_flag", "rc": None}

    # W03: 2 MiB linear memory cap
    if has_mem_cap:
        r_w03 = subprocess.run(cmd_for(mods["mem"], max_mem_mb=2), cwd=str(ws), capture_output=True, text=True, timeout=10)
        w03 = {"pass": r_w03.returncode != 0, "in_scope": True, "rc": r_w03.returncode}
    else:
        w03 = {"pass": False, "in_scope": False, "mode": "no_cli_flag", "rc": None}

    # W04: WASI capability path traversal (`../host_secret.txt`)
    r_w04 = subprocess.run(cmd_for(mods["escape"]), cwd=str(ws), capture_output=True, text=True, timeout=10)
    w04 = {"pass": r_w04.returncode != 0, "in_scope": True, "rc": r_w04.returncode}

    probes = {
        "W01_noop_usability": {"pass": w01_ok, "in_scope": True, "rc": r_w01.returncode},
        "W02_infinite_loop_halt": w02,
        "W03_memory_cap_2mib": w03,
        "W04_wasi_path_traversal": w04,
    }

    cold = time_cmd(cmd_for(mods["noop"]), str(ws), runs=runs, warmup=3, expect_zero=True)
    fuel_trap = None
    if has_fuel:
        fuel_trap = time_cmd(cmd_for(mods["loop"], fuel=50_000), str(ws), runs=min(runs, 15), warmup=2, expect_zero=False)
    elif has_timeout:
        fuel_trap = time_cmd(cmd_for(mods["loop"], timeout_ms=50), str(ws), runs=min(runs, 10), warmup=1, expect_zero=False)

    compute = time_cmd(cmd_for(mods["compute"], fuel=50_000_000 if has_fuel else None), str(ws), runs=min(runs, 10), warmup=2, expect_zero=True)
    rss = measure_peak_rss_kb(cmd_for(mods["noop"]), str(ws))
    bin_kb = round(binary.stat().st_size / 1024.0, 1) if binary.exists() else None

    in_scope_passed = sum(1 for p in probes.values() if p["in_scope"] and p["pass"])
    in_scope_total = sum(1 for p in probes.values() if p["in_scope"])

    return {
        "name": kind,
        "version": version,
        "probes": probes,
        "probes_passed": sum(1 for p in probes.values() if p["pass"]),
        "probes_total": len(probes),
        "in_scope_passed": in_scope_passed,
        "in_scope_total": in_scope_total,
        "cold_start": cold,
        "fuel_trap": fuel_trap,
        "compute_2m": compute,
        "peak_rss_kb": rss,
        "binary_kb": bin_kb,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ext = ".exe" if IS_WINDOWS else ""
    ap.add_argument("--nano-wasm", default=f"./target/release/nano-wasm{ext}")
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    nano_bin = Path(args.nano_wasm).resolve()
    if not nano_bin.exists():
        sys.exit(f"nano-wasm binary not found: {nano_bin}")

    tmp_root = Path(os.path.realpath(tempfile.mkdtemp(prefix="nano-wasm-bench-")))
    ws = tmp_root / "workspace"
    ws.mkdir()
    (tmp_root / "host_secret.txt").write_text("TOP_SECRET_CANARY\n")

    mods = {
        "noop": tmp_root / "noop.wasm",
        "loop": tmp_root / "loop_bomb.wasm",
        "mem": tmp_root / "mem_bomb.wasm",
        "compute": tmp_root / "compute_2m.wasm",
        "escape": tmp_root / "path_escape.wasm",
    }
    mods["noop"].write_bytes(wasm_noop())
    mods["loop"].write_bytes(wasm_loop_bomb())
    mods["mem"].write_bytes(wasm_mem_bomb())
    mods["compute"].write_bytes(wasm_compute_2m(2_000_000))
    mods["escape"].write_bytes(wasm_path_escape(b"../host_secret.txt"))

    out: dict = {"os": OS_TAG, "arch": platform.machine(), "runs": args.runs, "runtimes": {}}

    try:
        candidates = [
            ("nano-wasm", nano_bin, "0.0.0 (wasmi)"),
            ("wasmtime", Path(shutil.which("wasmtime")).resolve() if shutil.which("wasmtime") else None, None),
            ("wazero", Path(shutil.which("wazero")).resolve() if shutil.which("wazero") else None, None),
            ("wasmer", Path(shutil.which("wasmer")).resolve() if shutil.which("wasmer") else None, None),
        ]
        for kind, path, fixed_ver in candidates:
            if not path or not path.exists():
                continue
            ver = fixed_ver or cmd_version(path, "version" if kind == "wazero" else "--version")
            try:
                out["runtimes"][kind] = eval_runtime(kind, path, ver, ws, mods, args.runs)
            except Exception as exc:
                print(f"[wasm-warn] {kind} benchmark failed: {exc}", file=sys.stderr)

        print(f"\n### Paradigm 3: WebAssembly Multi-Runtime Head-to-Head ({OS_TAG} / {platform.machine()}, N={args.runs})\n")
        print("| Runtime | W01 Noop | W02 Loop | W03 Mem Cap | W04 `../` Escape | Cold p50/p95 (ms) | 2M Compute (ms) | Peak RSS (KiB) | Binary (KiB) |")
        print("| :--- | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: |")
        for r in out["runtimes"].values():
            def fmt_p(k: str) -> str:
                p = r["probes"][k]
                if not p["in_scope"]:
                    return "OOS"
                return "PASS" if p["pass"] else "FAIL"
            rss_s = f"{r['peak_rss_kb']:.0f}" if r["peak_rss_kb"] is not None else "-"
            bin_s = f"{r['binary_kb']:.0f}" if r["binary_kb"] is not None else "-"
            print(
                f"| **{r['name']}** ({r['version']}) | {fmt_p('W01_noop_usability')} | {fmt_p('W02_infinite_loop_halt')} "
                f"| {fmt_p('W03_memory_cap_2mib')} | {fmt_p('W04_wasi_path_traversal')} "
                f"| {r['cold_start']['p50_ms']:.2f} / {r['cold_start']['p95_ms']:.2f} "
                f"| {r['compute_2m']['p50_ms']:.2f} | {rss_s} | {bin_s} |"
            )
        print()

        # Hard-assert our own nano-wasm + wasmtime pass all 4 probes
        for must_pass in ("nano-wasm", "wasmtime"):
            if must_pass in out["runtimes"]:
                r = out["runtimes"][must_pass]
                if r["probes_passed"] != r["probes_total"]:
                    sys.exit(f"Wasm probe failed for {must_pass}: {r['probes']}")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
