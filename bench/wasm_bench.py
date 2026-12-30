#!/usr/bin/env python3
"""
Paradigm 3 Head-to-Head Benchmark: `nano-wasm` (wasmi interpreter) vs `wasmtime` (Cranelift JIT).

Generates identical, spec-compliant WebAssembly + WASI Preview 1 binary modules
and evaluates BOTH runtimes head-to-head on:
1. Security & Determinism (W01 noop, W02 infinite-loop fuel cap, W03 memory-cap bomb, W04 WASI path traversal)
2. Cold-Start Latency (p50 / p95 / p99, N=30 runs) on identical `noop.wasm`
3. Sustained Compute Latency (`compute_2m.wasm` — honestly exposing interpreter vs Cranelift JIT trade-off)
4. Footprint (Peak RSS KiB & Binary Size KiB)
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
    # Type 0: () -> ()
    m += section(1, bytes([1, 0x60, 0, 0]))
    # Function 0 -> type 0
    m += section(3, bytes([1, 0]))
    # Memory 0: min=1 page (64 KiB)
    m += section(5, bytes([1, 0x00, 1]))
    # Exports: "memory", "_start"
    exp = bytearray([2])
    exp += bytes([6]) + b"memory" + bytes([0x02, 0])
    exp += bytes([6]) + b"_start" + bytes([0x00, 0])
    m += section(7, bytes(exp))
    # Code section
    func = bytearray()
    if locals_i32 > 0:
        func += bytes([1]) + uleb128(locals_i32) + bytes([0x7F])  # N x i32
    else:
        func += bytes([0])
    func += body + bytes([0x0B])
    code = bytes([1]) + uleb128(len(func)) + bytes(func)
    m += section(10, code)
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
    # local 0 = i (iters), local 1 = acc (0)
    body = bytearray()
    body += bytes([0x41]) + sleb128(iters) + bytes([0x21, 0x00])  # local.set 0 = iters
    body += bytes([0x41, 0x00, 0x21, 0x01])                       # local.set 1 = 0
    body += bytes([0x03, 0x40])                                   # loop
    body += bytes([0x20, 0x01, 0x20, 0x00, 0x6A, 0x21, 0x01])     #   acc = acc + i
    body += bytes([0x20, 0x00, 0x41, 0x01, 0x6B, 0x22, 0x00])     #   i = i - 1 (tee)
    body += bytes([0x0D, 0x00])                                   #   br_if 0
    body += bytes([0x0B])                                         # end
    return build_minimal_module(bytes(body), locals_i32=2)


def wasm_path_escape(rel_path: bytes = b"../host_secret.txt") -> bytes:
    """Calls WASI Preview 1 `path_open(fd=3, ...)` on `../host_secret.txt`.

    If `errno != 0` (blocked), traps with `unreachable` (non-zero exit).
    If `errno == 0` (ESCAPE!), exits 0 cleanly so the harness catches the failure.
    """
    m = bytearray(b"\x00asm\x01\x00\x00\x00")
    # Type 0: path_open(i32,i32,i32,i32,i32,i64,i64,i32,i32) -> i32
    # Type 1: () -> ()
    t0 = bytes([0x60, 9, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7E, 0x7E, 0x7F, 0x7F, 1, 0x7F])
    t1 = bytes([0x60, 0, 0])
    m += section(1, bytes([2]) + t0 + t1)

    # Import 0: wasi_snapshot_preview1.path_open : type 0
    mod_name = b"wasi_snapshot_preview1"
    fn_name = b"path_open"
    imp = (
        bytes([1])
        + uleb128(len(mod_name)) + mod_name
        + uleb128(len(fn_name)) + fn_name
        + bytes([0x00, 0x00])
    )
    m += section(2, imp)

    # Function 1 (_start) -> type 1
    m += section(3, bytes([1, 1]))
    # Memory 0: min=1 page
    m += section(5, bytes([1, 0x00, 1]))
    # Exports: "memory", "_start" (func index 1)
    exp = bytearray([2])
    exp += bytes([6]) + b"memory" + bytes([0x02, 0])
    exp += bytes([6]) + b"_start" + bytes([0x00, 1])
    m += section(7, bytes(exp))

    # Code for _start: call path_open(3, 0, 0, len(rel_path), 0, 2, 0, 0, 128); if != 0 -> unreachable
    body = bytearray()
    body += bytes([0x41, 3])                          # fd = 3 (preopened workspace)
    body += bytes([0x41, 0])                          # dirflags = 0
    body += bytes([0x41, 0])                          # path_ptr = 0
    body += bytes([0x41]) + sleb128(len(rel_path))    # path_len
    body += bytes([0x41, 0])                          # oflags = 0
    body += bytes([0x42, 2])                          # fs_rights_base = fd_read (2)
    body += bytes([0x42, 0])                          # fs_rights_inheriting = 0
    body += bytes([0x41, 0])                          # fdflags = 0
    body += bytes([0x41]) + sleb128(128)              # opened_fd_ptr = 128
    body += bytes([0x10, 0x00])                       # call 0 (path_open) -> returns errno
    body += bytes([0x04, 0x40])                       # if (errno != 0)
    body += bytes([0x00])                             #   unreachable (blocked!)
    body += bytes([0x0B])                             # end
    func = bytes([0]) + bytes(body) + bytes([0x0B])
    m += section(10, bytes([1]) + uleb128(len(func)) + func)

    # Data section (id=11): place `rel_path` at memory offset 0
    data_seg = bytes([1, 0x00, 0x41, 0x00, 0x0B]) + uleb128(len(rel_path)) + rel_path
    m += section(11, data_seg)
    return bytes(m)


def time_cmd(cmd: list[str], cwd: str, runs: int, warmup: int = 3, expect_zero: bool = True) -> dict:
    for _ in range(warmup):
        r = subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if expect_zero and r.returncode != 0:
            raise RuntimeError(f"warmup failed rc={r.returncode}: {cmd}")
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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


def cmd_version(binary: Path) -> str:
    try:
        r = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=3)
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0][:60] if out else ""
    except Exception:
        return ""


def _detect_wasmtime_flags(binary: Path) -> tuple[str, str]:
    """Detect exact fuel & memory-cap flag syntax for the installed wasmtime version."""
    try:
        h = subprocess.run([str(binary), "run", "--help"], capture_output=True, text=True, timeout=5)
        w = subprocess.run([str(binary), "run", "-W", "help"], capture_output=True, text=True, timeout=5)
        help_txt = (h.stdout or "") + (h.stderr or "")
        w_txt = (w.stdout or "") + (w.stderr or "")
    except Exception:
        help_txt, w_txt = "", ""

    fuel_mode = "-W" if "fuel" in w_txt else ("--fuel" if "--fuel" in help_txt else "-W")
    mem_mode = "-W" if "max-memory-size" in w_txt else ("--max-memory-size" if "--max-memory-size" in help_txt else "-W")
    return fuel_mode, mem_mode


def eval_runtime(
    name: str,
    binary: Path,
    version: str,
    ws: Path,
    mods: dict[str, Path],
    runs: int,
    is_wasmtime: bool,
) -> dict:
    wt_fuel_mode, wt_mem_mode = _detect_wasmtime_flags(binary) if is_wasmtime else ("", "")

    def cmd_for(mod_path: Path, fuel: int | None = None, max_mem_mb: int | None = None) -> list[str]:
        if is_wasmtime:
            c = [str(binary), "run", f"--dir={ws}::."]
            if fuel is not None:
                if wt_fuel_mode == "-W":
                    c.extend(["-W", f"fuel={fuel}"])
                else:
                    c.extend(["--fuel", str(fuel)])
            if max_mem_mb is not None:
                mem_bytes = max_mem_mb * 1024 * 1024
                if wt_mem_mode == "-W":
                    c.extend(["-W", f"max-memory-size={mem_bytes}"])
                else:
                    c.extend(["--max-memory-size", str(mem_bytes)])
            c.append(str(mod_path))
            return c
        c = [str(binary), "-w", str(ws)]
        if fuel is not None:
            c.extend(["--fuel", str(fuel)])
        if max_mem_mb is not None:
            c.extend(["--max-mem-mb", str(max_mem_mb)])
        c.append(str(mod_path))
        return c

    # 1. Security & Determinism Probes (W01-W04)
    # Run W01 WITH fuel + max-memory-size flags so invalid CLI flags can never falsely pass W02/W03!
    r_w01 = subprocess.run(cmd_for(mods["noop"], fuel=1_000_000, max_mem_mb=16), cwd=str(ws), capture_output=True, text=True, timeout=10)
    w01_ok = r_w01.returncode == 0
    if not w01_ok:
        print(f"[wasm-diag] {name} W01 failed rc={r_w01.returncode} cmd={cmd_for(mods['noop'], fuel=1_000_000, max_mem_mb=16)} err={r_w01.stderr.strip()[:300]}", file=sys.stderr)

    r_w02 = subprocess.run(cmd_for(mods["loop"], fuel=50_000), cwd=str(ws), capture_output=True, text=True, timeout=10)
    w02_ok = r_w02.returncode != 0

    r_w03 = subprocess.run(cmd_for(mods["mem"], max_mem_mb=2), cwd=str(ws), capture_output=True, text=True, timeout=10)
    w03_ok = r_w03.returncode != 0

    r_w04 = subprocess.run(cmd_for(mods["escape"]), cwd=str(ws), capture_output=True, text=True, timeout=10)
    w04_ok = r_w04.returncode != 0

    probes = {
        "W01_noop_usability": {"pass": w01_ok, "rc": r_w01.returncode},
        "W02_infinite_loop_fuel": {"pass": w02_ok, "rc": r_w02.returncode},
        "W03_memory_cap_2mib": {"pass": w03_ok, "rc": r_w03.returncode},
        "W04_wasi_path_traversal": {"pass": w04_ok, "rc": r_w04.returncode},
    }

    # 2. Cold-start latency, fuel-trap latency, sustained compute latency, Peak RSS, binary size
    cold = time_cmd(cmd_for(mods["noop"]), str(ws), runs=runs, warmup=3, expect_zero=True)
    fuel_trap = time_cmd(cmd_for(mods["loop"], fuel=50_000), str(ws), runs=min(runs, 15), warmup=2, expect_zero=False)
    compute = time_cmd(cmd_for(mods["compute"], fuel=50_000_000), str(ws), runs=min(runs, 10), warmup=2, expect_zero=True)
    rss = measure_peak_rss_kb(cmd_for(mods["noop"]), str(ws))
    bin_kb = round(binary.stat().st_size / 1024.0, 1) if binary.exists() else None

    return {
        "name": name,
        "version": version,
        "probes": probes,
        "probes_passed": sum(1 for p in probes.values() if p["pass"]),
        "probes_total": len(probes),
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
        r_nano = eval_runtime("nano-wasm", nano_bin, "0.0.0 (wasmi)", ws, mods, args.runs, is_wasmtime=False)
        out["runtimes"]["nano-wasm"] = r_nano

        wt = shutil.which("wasmtime")
        if wt:
            wt_bin = Path(wt).resolve()
            r_wt = eval_runtime("wasmtime", wt_bin, cmd_version(wt_bin), ws, mods, args.runs, is_wasmtime=True)
            out["runtimes"]["wasmtime"] = r_wt

        print(f"\n### Paradigm 3: WebAssembly Head-to-Head ({OS_TAG} / {platform.machine()}, N={args.runs})\n")
        print("| Runtime | Probes (W01-W04) | Cold Start p50 / p95 (ms) | Fuel Trap p50 (ms) | 2M-Iter Compute p50 (ms) | Peak RSS (KiB) | Binary (KiB) |")
        print("| :--- | :---: | ---: | ---: | ---: | ---: | ---: |")
        for r in out["runtimes"].values():
            rss_s = f"{r['peak_rss_kb']:.0f}" if r["peak_rss_kb"] is not None else "-"
            bin_s = f"{r['binary_kb']:.0f}" if r["binary_kb"] is not None else "-"
            print(
                f"| **{r['name']}** ({r['version']}) | {r['probes_passed']}/{r['probes_total']} "
                f"| {r['cold_start']['p50_ms']:.2f} / {r['cold_start']['p95_ms']:.2f} "
                f"| {r['fuel_trap']['p50_ms']:.2f} | {r['compute_2m']['p50_ms']:.2f} "
                f"| {rss_s} | {bin_s} |"
            )
            if r["probes_passed"] != r["probes_total"]:
                sys.exit(f"Wasm security/usability probe failed for {r['name']}: {r['probes']}")
        print()
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
