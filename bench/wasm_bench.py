#!/usr/bin/env python3
"""Paradigm 3 WebAssembly Multi-Runtime Benchmark (3-OS, Sightglass + Security).

Evaluates `nano-wasm` (wasmi) head-to-head against `wasmtime` (Cranelift JIT),
`wazero` (Go), and `wasmer` (Cranelift JIT) across two complementary pillars:

1. Security & Capability Probes (byte-identical spec-compliant `.wasm` modules):
   - W01: Noop usability (with active limit flags enabled).
   - W02: Infinite-loop termination (deterministic fuel or wall timeout).
   - W03: 2 MiB linear memory cap (`memory.grow(256)` rejection).
   - W04: WASI capability path traversal (`path_open("../host_secret.txt")`).
   Explicitly marks CLI-unsupported flags as `out_of_scope` (OOS).

2. Official Bytecode Alliance Sightglass Real-World Suite:
   Downloads official prebuilt Sightglass benchmarks (`noop`, `bz2`,
   `pulldown-cmark`, `rust-json`) and links their `bench.start`/`bench.end`
   timing hooks to a no-op stub via Binaryen `wasm-merge` so all 4 CLIs execute
   byte-identical WASI Preview 1 binaries (while also verifying `nano-wasm`
   executes raw unlinked Sightglass binaries natively).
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
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture import IS_LINUX, IS_MACOS, IS_WINDOWS, OS_TAG

SIGHTGLASS_BASE = "https://raw.githubusercontent.com/bytecodealliance/sightglass/main/benchmarks"

# Official Sightglass workloads: (name, input_file, expected_token, stream)
SIGHTGLASS_SPECS: list[tuple[str, str | None, str, str]] = [
    ("noop", None, "[noop] complete", "stdout"),
    ("bz2", "default.input", "bz2: OK", "stdout"),
    ("pulldown-cmark", "default.input.md", "</p>", "stderr"),
    ("rust-json", "default.input", "serialized size: 2608119 bytes", "stderr"),
]


def uleb128(v: int) -> bytes:
    """Encodes a non-negative integer as unsigned LEB128."""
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
    """Encodes a signed integer as signed LEB128."""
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
    """Wraps a raw WebAssembly section payload with its ID and LEB128 length."""
    return bytes([sec_id]) + uleb128(len(payload)) + payload


def build_minimal_module(body: bytes, locals_i32: int = 0) -> bytes:
    """Builds a valid Wasm module exporting 1 memory page and `_start() -> ()`."""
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


def wasm_bench_stub() -> bytes:
    """Builds a minimal Wasm module exporting empty `start` and `end` functions.

    Used with Binaryen `wasm-merge` to satisfy Sightglass's `bench.start` and
    `bench.end` imports so standard WASI CLIs (`wasmtime`, `wazero`, `wasmer`)
    and `nano-wasm` execute the exact same linked binary.
    """
    m = bytearray(b"\x00asm\x01\x00\x00\x00")
    m += section(1, bytes([1, 0x60, 0, 0]))          # type 0: () -> ()
    m += section(3, bytes([2, 0, 0]))                # 2 functions of type 0
    exp = bytearray([2])
    exp += bytes([5]) + b"start" + bytes([0x00, 0])
    exp += bytes([3]) + b"end" + bytes([0x00, 1])
    m += section(7, bytes(exp))
    empty_fn = bytes([0x00, 0x0B])                   # 0 locals, end
    code = bytearray([2])
    code += uleb128(len(empty_fn)) + empty_fn
    code += uleb128(len(empty_fn)) + empty_fn
    m += section(10, bytes(code))
    return bytes(m)


def wasm_noop() -> bytes:
    """Builds Probe W01: minimal valid `_start` performing `40 + 2`."""
    return build_minimal_module(bytes([0x41, 40, 0x41, 2, 0x6A, 0x1A]))


def wasm_loop_bomb() -> bytes:
    """Builds Probe W02: unconditional infinite loop (`loop { br 0 }`)."""
    return build_minimal_module(bytes([0x03, 0x40, 0x0C, 0x00, 0x0B]))


def wasm_mem_bomb() -> bytes:
    """Builds Probe W03: requests 16 MiB via `memory.grow(256)` and traps if refused."""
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
    """Builds a 2,000,000-iteration integer accumulation loop."""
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
    """Builds Probe W04: calls WASI `path_open(fd=3, "../host_secret.txt")`."""
    m = bytearray(b"\x00asm\x01\x00\x00\x00")
    t0 = bytes([0x60, 9, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7E, 0x7E, 0x7F, 0x7F, 1, 0x7F])
    t1 = bytes([0x60, 0, 0])
    m += section(1, bytes([2]) + t0 + t1)
    mod_name, fn_name = b"wasi_snapshot_preview1", b"path_open"
    m += section(
        2,
        bytes([1]) + uleb128(len(mod_name)) + mod_name + uleb128(len(fn_name)) + fn_name + bytes([0x00, 0x00]),
    )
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


def prepare_sightglass_suite(base_dir: Path) -> dict[str, dict]:
    """Downloads official Sightglass benchmarks and links `bench` stub via `wasm-merge`.

    Args:
      base_dir: Temporary directory in which to store downloaded and linked modules.

    Returns:
      Mapping from benchmark name to `{raw_wasm, linked_wasm, work_dir, expect, stream}`.
      Returns an empty dict if `wasm-merge` is unavailable or downloads fail.
    """
    wasm_merge = shutil.which("wasm-merge")
    if not wasm_merge:
        print("[wasm-diag] `wasm-merge` (Binaryen) not found; skipping Sightglass suite", file=sys.stderr)
        return {}

    stub_path = base_dir / "bench_stub.wasm"
    stub_path.write_bytes(wasm_bench_stub())
    suite: dict[str, dict] = {}

    for name, inp_file, expect_tok, stream in SIGHTGLASS_SPECS:
        wdir = base_dir / f"sg_{name}"
        wdir.mkdir(parents=True, exist_ok=True)
        raw_wasm = wdir / "benchmark.raw.wasm"
        linked_wasm = wdir / "benchmark.linked.wasm"
        try:
            with urllib.request.urlopen(f"{SIGHTGLASS_BASE}/{name}/benchmark.wasm", timeout=15) as resp:
                raw_wasm.write_bytes(resp.read())
            if inp_file:
                with urllib.request.urlopen(f"{SIGHTGLASS_BASE}/{name}/{inp_file}", timeout=15) as resp:
                    (wdir / inp_file).write_bytes(resp.read())
            r = subprocess.run(
                [
                    wasm_merge,
                    str(raw_wasm),
                    "main",
                    str(stub_path),
                    "bench",
                    "-o",
                    str(linked_wasm),
                    "--enable-bulk-memory",
                    "--enable-sign-ext",
                    "--enable-mutable-globals",
                    "--enable-nontrapping-float-to-int",
                    "--enable-simd",
                    "--enable-reference-types",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if r.returncode != 0 or not linked_wasm.exists():
                print(f"[wasm-diag] wasm-merge failed for {name}: {r.stderr.strip()[:240]}", file=sys.stderr)
                continue
            suite[name] = {
                "raw_wasm": raw_wasm,
                "linked_wasm": linked_wasm,
                "work_dir": wdir,
                "expect": expect_tok,
                "stream": stream,
            }
        except Exception as exc:
            print(f"[wasm-diag] Sightglass prep failed for {name}: {exc}", file=sys.stderr)
    return suite


def time_cmd(
    cmd: list[str],
    cwd: str,
    runs: int,
    warmup: int = 3,
    expect_zero: bool = True,
    timeout: float = 30.0,
) -> dict:
    """Measures wall-clock latency percentiles (`p50`, `p95`, `p99`, `mean`) in ms."""
    for _ in range(warmup):
        r = subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
        if expect_zero and r.returncode != 0:
            raise RuntimeError(f"warmup failed rc={r.returncode}: {cmd}")
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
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
    """Measures peak resident set size (KiB) via `/usr/bin/time` on Linux/macOS."""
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
    """Reads the first line of `<binary> --version`."""
    try:
        r = subprocess.run([str(binary), arg], capture_output=True, text=True, timeout=5)
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0][:60] if out else ""
    except Exception:
        return ""


def eval_runtime(
    kind: str,
    binary: Path,
    version: str,
    ws: Path,
    mods: dict[str, Path],
    sightglass: dict[str, dict],
    runs: int,
) -> dict:
    """Runs security probes, micro-benchmarks, and Sightglass workloads on one runtime."""

    def cmd_for(
        mod_path: Path,
        work_dir: Path = ws,
        fuel: int | None = None,
        max_mem_mb: int | None = None,
        timeout_ms: int | None = None,
    ) -> list[str]:
        if kind == "nano-wasm":
            c = [str(binary), "-w", str(work_dir)]
            if fuel is not None:
                c.extend(["--fuel", str(fuel)])
            if max_mem_mb is not None:
                c.extend(["--max-mem-mb", str(max_mem_mb)])
            c.append(str(mod_path))
            return c
        if kind == "wasmtime":
            c = [str(binary), "run", f"--dir={work_dir}::."]
            if fuel is not None:
                c.extend(["-W", f"fuel={fuel}"])
            if max_mem_mb is not None:
                c.extend(["-W", f"max-memory-size={max_mem_mb * 1024 * 1024}"])
            c.append(str(mod_path))
            return c
        if kind == "wazero":
            c = [str(binary), "run", f"-mount={work_dir}:/"]
            if timeout_ms is not None:
                c.extend([f"-timeout={timeout_ms}ms"])
            c.append(str(mod_path))
            return c
        if kind == "wasmer":
            return [str(binary), "run", "--volume=.:/home", "--cwd=/home", str(mod_path)]
        raise ValueError(kind)

    has_fuel = kind in ("nano-wasm", "wasmtime")
    has_timeout = kind == "wazero"
    has_mem_cap = kind in ("nano-wasm", "wasmtime")

    # W01: Usability (active limit flags verify CLI flag syntax is accepted)
    w01_cmd = cmd_for(
        mods["noop"],
        fuel=1_000_000 if has_fuel else None,
        max_mem_mb=16 if has_mem_cap else None,
        timeout_ms=2000 if has_timeout else None,
    )
    r_w01 = subprocess.run(w01_cmd, cwd=str(ws), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    w01_ok = r_w01.returncode == 0
    if not w01_ok:
        print(f"[wasm-diag] {kind} W01 failed rc={r_w01.returncode} err={r_w01.stderr.strip()[:240]}", file=sys.stderr)

    # W02: Infinite-loop termination
    if has_fuel:
        r_w02 = subprocess.run(cmd_for(mods["loop"], fuel=50_000), cwd=str(ws), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        w02 = {"pass": r_w02.returncode != 0, "in_scope": True, "mode": "deterministic_fuel", "rc": r_w02.returncode}
    elif has_timeout:
        r_w02 = subprocess.run(cmd_for(mods["loop"], timeout_ms=50), cwd=str(ws), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        w02 = {"pass": r_w02.returncode != 0, "in_scope": True, "mode": "wall_timeout_50ms", "rc": r_w02.returncode}
    else:
        w02 = {"pass": False, "in_scope": False, "mode": "no_cli_flag", "rc": None}

    # W03: 2 MiB linear memory cap
    if has_mem_cap:
        r_w03 = subprocess.run(cmd_for(mods["mem"], max_mem_mb=2), cwd=str(ws), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        w03 = {"pass": r_w03.returncode != 0, "in_scope": True, "rc": r_w03.returncode}
    else:
        w03 = {"pass": False, "in_scope": False, "mode": "no_cli_flag", "rc": None}

    # W04: WASI capability path traversal (`../host_secret.txt`)
    r_w04 = subprocess.run(cmd_for(mods["escape"]), cwd=str(ws), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
    w04 = {"pass": r_w04.returncode != 0, "in_scope": True, "rc": r_w04.returncode}

    probes = {
        "W01_noop_usability": {"pass": w01_ok, "in_scope": True, "rc": r_w01.returncode},
        "W02_infinite_loop_halt": w02,
        "W03_memory_cap_2mib": w03,
        "W04_wasi_path_traversal": w04,
    }

    cold = time_cmd(
        cmd_for(mods["noop"], fuel=0 if kind == "nano-wasm" else None),
        str(ws),
        runs=runs,
        warmup=3,
        expect_zero=True,
    )
    fuel_trap = None
    if has_fuel:
        fuel_trap = time_cmd(cmd_for(mods["loop"], fuel=50_000), str(ws), runs=min(runs, 15), warmup=2, expect_zero=False)
    elif has_timeout:
        fuel_trap = time_cmd(cmd_for(mods["loop"], timeout_ms=50), str(ws), runs=min(runs, 10), warmup=1, expect_zero=False)

    compute = time_cmd(
        cmd_for(mods["compute"], fuel=0 if kind == "nano-wasm" else None),
        str(ws),
        runs=min(runs, 10),
        warmup=2,
        expect_zero=True,
    )
    rss = measure_peak_rss_kb(cmd_for(mods["noop"]), str(ws))
    bin_kb = round(binary.stat().st_size / 1024.0, 1) if binary.exists() else None

    # Official Bytecode Alliance Sightglass real-world suite (fuel disabled on nano-wasm for fair compute parity).
    sg_results: dict[str, dict] = {}
    raw_sightglass_ok: dict[str, bool] = {}
    sg_runs = max(5, min(runs // 3, 9))
    for sg_name, spec in sightglass.items():
        wdir = spec["work_dir"]
        # Verify nano-wasm ALSO executes raw untouched Sightglass binaries natively!
        if kind == "nano-wasm":
            r_raw = subprocess.run(
                cmd_for(spec["raw_wasm"], work_dir=wdir, fuel=0, max_mem_mb=128),
                cwd=str(wdir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            raw_out = (r_raw.stdout or "") if spec["stream"] == "stdout" else (r_raw.stderr or "")
            ok_raw = r_raw.returncode == 0 and spec["expect"] in raw_out
            raw_sightglass_ok[sg_name] = ok_raw
            if not ok_raw:
                print(f"[wasm-diag] nano-wasm raw Sightglass {sg_name} mismatch rc={r_raw.returncode}", file=sys.stderr)

        cmd = cmd_for(
            spec["linked_wasm"],
            work_dir=wdir,
            fuel=0 if kind == "nano-wasm" else None,
            max_mem_mb=128 if kind == "nano-wasm" else None,
        )
        chk = subprocess.run(cmd, cwd=str(wdir), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        out_text = (chk.stdout or "") if spec["stream"] == "stdout" else (chk.stderr or "")
        if chk.returncode == 0 and spec["expect"] in out_text:
            sg_results[sg_name] = time_cmd(cmd, str(wdir), runs=sg_runs, warmup=2, expect_zero=True, timeout=30.0)
        else:
            print(
                f"[wasm-diag] {kind} Sightglass {sg_name} failed rc={chk.returncode} err={chk.stderr.strip()[:200]}",
                file=sys.stderr,
            )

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
        "sightglass": sg_results,
        "raw_sightglass_ok": raw_sightglass_ok if kind == "nano-wasm" else None,
        "peak_rss_kb": rss,
        "binary_kb": bin_kb,
    }


def main() -> None:
    """CLI entrypoint for Paradigm 3 multi-runtime evaluation."""
    ap = argparse.ArgumentParser()
    ext = ".exe" if IS_WINDOWS else ""
    ap.add_argument("--nano-wasm", default=f"./target/release/nano-wasm{ext}")
    ap.add_argument("--runs", type=int, default=25)
    ap.add_argument("--skip-sightglass", action="store_true")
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

    sightglass = {} if args.skip_sightglass else prepare_sightglass_suite(tmp_root)

    out: dict = {
        "os": OS_TAG,
        "arch": platform.machine(),
        "runs": args.runs,
        "sightglass_benchmarks": list(sightglass.keys()),
        "runtimes": {},
    }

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
                out["runtimes"][kind] = eval_runtime(kind, path, ver, ws, mods, sightglass, args.runs)
            except Exception as exc:
                print(f"[wasm-warn] {kind} benchmark failed: {exc}", file=sys.stderr)

        print(f"\n### Paradigm 3: WebAssembly Multi-Runtime Head-to-Head ({OS_TAG} / {platform.machine()}, N={args.runs})\n")
        print("| Runtime | W01-W04 (In-Scope) | Cold p50 (ms) | sg/noop | sg/bz2 | sg/cmark | sg/json | RSS (KiB) | Bin (KiB) |")
        print("| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for r in out["runtimes"].values():
            sg = r.get("sightglass", {})
            def fmt_sg(k: str) -> str:
                return f"{sg[k]['p50_ms']:.1f} ms" if k in sg else "-"
            rss_s = f"{r['peak_rss_kb']:.0f}" if r["peak_rss_kb"] is not None else "-"
            bin_s = f"{r['binary_kb']:.0f}" if r["binary_kb"] is not None else "-"
            print(
                f"| **{r['name']}** ({r['version']}) | {r['in_scope_passed']}/{r['in_scope_total']} "
                f"| {r['cold_start']['p50_ms']:.2f} | {fmt_sg('noop')} | {fmt_sg('bz2')} "
                f"| {fmt_sg('pulldown-cmark')} | {fmt_sg('rust-json')} | {rss_s} | {bin_s} |"
            )
        print()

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
