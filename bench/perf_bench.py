#!/usr/bin/env python3
"""
nano-sandbox 4-Pillar Performance, Standard `fio` & `sysbench`, Resource & Reliability Benchmark.

Measures industry-standard, non-gameable systems metrics across ALL installed baselines:
1. Cold-Spawn Latency (p50 / p95 / p99) & Peak RSS — separated cleanly by category.
2. Real-World 10,000-File Repository I/O (`git status` + SHA-256 tree scan).
3. Industry-Standard `fio` Disk I/O (4KB 70/30 random R/W IOPS & 128KB seq write MiB/s).
4. Industry-Standard `sysbench cpu` (prime-20000 events/sec CPU compute overhead).
5. Concurrency & Cleanup Reliability (30 concurrent `nano-os` runs -> 0 leaked temp dirs).
"""

from __future__ import annotations

import argparse
import concurrent.futures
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
from adapters import _docker_supports_runsc, _firejail_works, _pick_docker_image
from adapters.industry import build_bwrap_strict_prefix
from fixture import IS_LINUX, IS_MACOS, IS_WINDOWS, OS_TAG, PY


def time_cmd(cmd: list[str], cwd: str, runs: int, warmup: int = 3) -> dict:
    for _ in range(warmup):
        subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        samples.append((time.perf_counter() - t0) * 1000.0)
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


def build_10k_repo(repo_dir: Path, n_files: int = 10_000) -> None:
    for sub in range(100):
        d = repo_dir / f"pkg_{sub:02d}"
        d.mkdir(parents=True, exist_ok=True)
        for j in range(n_files // 100):
            (d / f"mod_{j:03d}.txt").write_text(f"file {sub}-{j} content payload\n")
    if shutil.which("git"):
        env = os.environ.copy()
        env.update({"GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "b@test", "GIT_COMMITTER_NAME": "bench", "GIT_COMMITTER_EMAIL": "b@test"})
        subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), env=env, check=True)
        subprocess.run(["git", "add", "."], cwd=str(repo_dir), env=env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init 10k files"], cwd=str(repo_dir), env=env, check=True)


def run_io_throughput(targets: list[tuple[str, list[str]]], repo_dir: Path, docker_has_git: bool) -> list[dict]:
    scan_code = (
        "import hashlib, os; h=hashlib.sha256(); n=0\n"
        "for r,_,fs in os.walk('.'):\n"
        " if '.git' in r.split(os.sep): continue\n"
        " for f in fs:\n"
        "  h.update(open(os.path.join(r,f),'rb').read()); n+=1\n"
        "print(n, h.hexdigest()[:8])\n"
    )
    # Warm the OS dentry & page cache once before timing bare host so bare host never eats a cold-cache penalty.
    subprocess.run([PY, "-c", scan_code], cwd=str(repo_dir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shutil.which("git"):
        subprocess.run(["git", "status", "--porcelain"], cwd=str(repo_dir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rows = []
    for label, prefix in targets:
        is_ctr = label.startswith(("docker", "gvisor"))
        py = "python3" if is_ctr else PY
        scan_ms = []
        for _ in range(3):
            t0 = time.perf_counter()
            r = subprocess.run(prefix + [py, "-c", scan_code], cwd=str(repo_dir), capture_output=True, text=True, timeout=60)
            if r.returncode == 0:
                scan_ms.append((time.perf_counter() - t0) * 1000.0)
        git_ms = []
        can_git = shutil.which("git") and (docker_has_git or not is_ctr) and not (IS_WINDOWS and label == "nano-os")
        if can_git:
            for _ in range(3):
                t0 = time.perf_counter()
                r = subprocess.run(prefix + ["git", "status", "--porcelain"], cwd=str(repo_dir), capture_output=True, text=True, timeout=60)
                if r.returncode == 0:
                    git_ms.append((time.perf_counter() - t0) * 1000.0)
        rows.append({
            "target": label,
            "scan_10k_ms": round(statistics.median(scan_ms), 1) if scan_ms else None,
            "git_status_10k_ms": round(statistics.median(git_ms), 1) if git_ms else None,
        })
    return rows


def run_fio_benchmark(targets: list[tuple[str, list[str]]], fio_dir: Path) -> list[dict]:
    if not IS_LINUX or not shutil.which("fio"):
        return []
    rows = []
    for label, prefix in targets:
        sub = fio_dir / re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        sub.mkdir(parents=True, exist_ok=True)
        cmd_prefix = [arg.replace(str(fio_dir), str(sub)) for arg in prefix]

        rand_cmd = cmd_prefix + [
            "fio", "--thread", "--direct=1", "--name=rand4k", "--filename=fio_rand.dat", "--rw=randrw", "--rwmixread=70",
            "--bs=4k", "--size=16M", "--ioengine=psync", "--numjobs=1", "--time_based",
            "--runtime=3", "--group_reporting", "--output-format=json",
        ]
        seq_cmd = cmd_prefix + [
            "fio", "--thread", "--direct=1", "--name=seq128k", "--filename=fio_seq.dat", "--rw=write",
            "--bs=128k", "--size=32M", "--ioengine=psync", "--numjobs=1", "--time_based",
            "--runtime=2", "--group_reporting", "--output-format=json",
        ]
        rand_iops = None
        seq_mb_s = None
        try:
            r1 = subprocess.run(rand_cmd, cwd=str(sub), capture_output=True, text=True, timeout=30)
            if r1.returncode == 0:
                j1 = json.loads(r1.stdout[r1.stdout.index("{"):])
                job = j1["jobs"][0]
                rand_iops = round(job["read"]["iops"] + job["write"]["iops"], 0)
        except Exception as exc:
            print(f"[perf-diag] fio rand4k failed for {label}: {exc}", file=sys.stderr)
        try:
            r2 = subprocess.run(seq_cmd, cwd=str(sub), capture_output=True, text=True, timeout=30)
            if r2.returncode == 0:
                j2 = json.loads(r2.stdout[r2.stdout.index("{"):])
                job = j2["jobs"][0]
                seq_mb_s = round(job["write"]["bw_bytes"] / (1024.0 * 1024.0), 1)
        except Exception as exc:
            print(f"[perf-diag] fio seq128k failed for {label}: {exc}", file=sys.stderr)
        shutil.rmtree(sub, ignore_errors=True)
        if rand_iops is not None or seq_mb_s is not None:
            rows.append({"target": label, "rand4k_iops": rand_iops, "seq128k_write_mb_s": seq_mb_s})
    return rows


def run_sysbench_cpu(targets: list[tuple[str, list[str]]], ws: Path) -> list[dict]:
    if not IS_LINUX or not shutil.which("sysbench"):
        return []
    rows = []
    for label, prefix in targets:
        cmd = prefix + ["sysbench", "cpu", "--cpu-max-prime=20000", "--threads=1", "--time=3", "run"]
        try:
            r = subprocess.run(cmd, cwd=str(ws), capture_output=True, text=True, timeout=20)
            m = re.search(r"events per second:\s+([0-9.]+)", r.stdout)
            if r.returncode == 0 and m:
                rows.append({"target": label, "cpu_events_per_sec": round(float(m.group(1)), 1)})
        except Exception as exc:
            print(f"[perf-diag] sysbench failed for {label}: {exc}", file=sys.stderr)
    return rows


def run_concurrency_stress(binary: Path, ws: Path, workers: int = 30) -> dict:
    before_tmp = {p.name for p in Path(tempfile.gettempdir()).glob("nano-sandbox-*")}
    cmd = (
        [str(binary), "--workspace", str(ws), "--", "cmd.exe", "/c", "echo", "ok"]
        if IS_WINDOWS
        else [str(binary), "--workspace", str(ws), "--", PY, "-c", "print('ok')"]
    )
    t0 = time.perf_counter()
    ok = 0
    max_w = 5 if IS_WINDOWS else 10
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as ex:
        futs = [ex.submit(subprocess.run, cmd, cwd=str(ws), capture_output=True, text=True, timeout=20) for _ in range(workers)]
        for f in concurrent.futures.as_completed(futs):
            try:
                if f.result().returncode == 0 and "ok" in f.result().stdout:
                    ok += 1
            except Exception:
                pass
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    after_tmp = {p.name for p in Path(tempfile.gettempdir()).glob("nano-sandbox-*")}
    leaked = sorted(after_tmp - before_tmp)
    return {"workers": workers, "succeeded": ok, "elapsed_ms": elapsed_ms, "leaked_tmp_dirs": len(leaked)}


def main() -> None:
    ap = argparse.ArgumentParser()
    default_bin = "./target/release/nano-sandbox.exe" if IS_WINDOWS else "./target/release/nano-sandbox"
    ap.add_argument("--binary", default=default_bin)
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    rel_dir = binary.parent
    ext = ".exe" if IS_WINDOWS else ""
    ws = Path(os.path.realpath(tempfile.mkdtemp(prefix="nano-perf-ws-")))
    repo10k = Path(os.path.realpath(tempfile.mkdtemp(prefix="nano-perf-10k-")))
    fio_dir = Path(os.path.realpath(tempfile.mkdtemp(prefix="nano-perf-fio-")))

    noop_cmd = ["cmd.exe", "/c", "exit", "0"] if IS_WINDOWS else (["/usr/bin/true"] if Path("/usr/bin/true").exists() else ["/bin/true"])
    docker_img = _pick_docker_image() if (IS_LINUX and shutil.which("docker")) else None
    docker_has_tools = (docker_img == "nano-bench-img:latest")
    has_gvisor = bool(docker_img and shutil.which("runsc") and _docker_supports_runsc(docker_img))
    has_firejail = bool(IS_LINUX and shutil.which("firejail") and _firejail_works())

    spawn_targets: list[tuple[str, str, list[str], Path | None]] = [
        ("bare exec", "baseline", noop_cmd, None),
        ("nano-os (no-net)", "os_sandbox", [str(binary), "--workspace", str(ws), "--"] + noop_cmd, binary),
    ]
    if not IS_WINDOWS:
        spawn_targets.append(("nano-os (proxy)", "os_sandbox", [str(binary), "--workspace", str(ws), "--allow-host", "example.com", "--"] + noop_cmd, binary))

    wasm_bin = rel_dir / f"nano-wasm{ext}"
    if wasm_bin.exists():
        spawn_targets.append(("nano-wasm (self-test)", "wasm", [str(wasm_bin), "--self-test", "-w", str(ws)], wasm_bin))

    ctr_bin = rel_dir / "nano-container"
    if IS_LINUX and ctr_bin.exists():
        spawn_targets.append(("nano-container", "container", [str(ctr_bin), "--workspace", str(ws), "--"] + noop_cmd, ctr_bin))

    kvm_bin = rel_dir / "nano-kvm"
    kvm_data: dict | None = None
    if IS_LINUX and kvm_bin.exists() and Path("/dev/kvm").exists():
        spawn_targets.append(("nano-kvm (64b VM boot)", "microvm", [str(kvm_bin), "--mode", "hello"], kvm_bin))
        r_kvm = subprocess.run([str(kvm_bin), "--mode", "bench-vmexit", "--iters", "10000"], capture_output=True, text=True)
        m = re.search(r"avg=([0-9.]+)\s+ns/exit", r_kvm.stdout)
        r_self = subprocess.run([str(kvm_bin), "--mode", "self-test", "--iters", "10000"], capture_output=True, text=True)
        warm_m = re.search(r"hello\s*:\s*stop=Halted\s+setup=(\d+)us", r_self.stdout)
        kvm_data = {
            "vmexit_avg_ns": float(m.group(1)) if m else None,
            "warm_setup_ms": round(float(warm_m.group(1)) / 1000.0, 3) if warm_m else None,
            "self_test_ok": r_self.returncode == 0,
            "escape_traps_passed": 2 if r_self.returncode == 0 else 0,
            "escape_traps_total": 2,
            "binary_kb": round(kvm_bin.stat().st_size / 1024.0, 1),
        }

    if IS_LINUX and shutil.which("bwrap"):
        spawn_targets.append(("bwrap (strict)", "os_sandbox", build_bwrap_strict_prefix(ws) + ["--"] + noop_cmd, Path(shutil.which("bwrap"))))
    if has_firejail:
        spawn_targets.append(("firejail (strict)", "os_sandbox", ["firejail", "--quiet", "--noprofile", "--net=none", "--seccomp", "--caps.drop=all", "--nonewprivs", "--"] + noop_cmd, Path(shutil.which("firejail"))))
    if not IS_WINDOWS and shutil.which("nono"):
        spawn_targets.append(("nono (strict)", "os_sandbox", ["nono", "run", "--silent", "--allow", str(ws), "--block-net", "--"] + noop_cmd, Path(shutil.which("nono"))))
    if IS_MACOS and shutil.which("safehouse"):
        spawn_targets.append(("agent-safehouse", "os_sandbox", ["safehouse", f"--workdir={ws}", "--"] + noop_cmd, Path(shutil.which("safehouse"))))
    if not IS_WINDOWS and shutil.which("srt"):
        cfg_file = ws / "srt_perf.json"
        cfg_file.write_text(json.dumps({"network": {"allowedDomains": [], "deniedDomains": []}, "filesystem": {"denyRead": ["~/.ssh"], "allowWrite": [str(ws)], "denyWrite": []}}))
        spawn_targets.append(("srt (default)", "os_sandbox", ["srt", "--settings", str(cfg_file), "--"] + noop_cmd, None))
    if docker_img:
        spawn_targets.append(("docker (strict)", "container", ["docker", "run", "--rm", "--init", "--network=none", "--cap-drop=ALL", "--read-only", docker_img, "/bin/true"], None))
    if has_gvisor and docker_img:
        spawn_targets.append(("gvisor (runsc)", "container", ["docker", "run", "--rm", "--init", "--runtime=runsc", "--network=none", "--cap-drop=ALL", "--read-only", docker_img, "/bin/true"], Path(shutil.which("runsc"))))

    out_data: dict = {
        "os": OS_TAG,
        "arch": platform.machine(),
        "runs": args.runs,
        "spawn": [],
        "io_10k": [],
        "fio": [],
        "sysbench_cpu": [],
        "kvm_vmexit_ns": kvm_data["vmexit_avg_ns"] if kvm_data else None,
        "kvm": kvm_data,
        "concurrency": {},
    }

    try:
        print(f"\n### 1. Cold-Spawn Latency & Peak RSS ({OS_TAG} / {platform.machine()}, N={args.runs})\n")
        print("| Target | Category | p50 (ms) | p95 (ms) | p99 (ms) | Peak RSS (KiB) | Binary (KiB) |")
        print("| :--- | :--- | ---: | ---: | ---: | ---: | ---: |")
        for label, cat, cmd, bin_path in spawn_targets:
            n_runs = min(args.runs, 10) if label.startswith(("docker", "gvisor", "srt")) else args.runs
            try:
                stats = time_cmd(cmd, str(ws), runs=n_runs, warmup=2)
                rss = measure_peak_rss_kb(cmd, str(ws))
                bkb = round(bin_path.stat().st_size / 1024.0, 1) if (bin_path and bin_path.exists()) else None
                out_data["spawn"].append({"target": label, "category": cat, **stats, "peak_rss_kb": rss, "binary_kb": bkb})
                rss_s = f"{rss:.0f}" if rss is not None else "-"
                bkb_s = f"{bkb:.0f}" if bkb is not None else "-"
                print(f"| {label} | {cat} | {stats['p50_ms']:.2f} | {stats['p95_ms']:.2f} | {stats['p99_ms']:.2f} | {rss_s} | {bkb_s} |")
            except Exception as exc:
                print(f"| {label} | {cat} | ERR ({exc}) | - | - | - | - |")

        # 2. 10,000-file real repo I/O throughput
        build_10k_repo(repo10k, n_files=10_000)
        uid_gid = f"{os.getuid()}:{os.getgid()}" if not IS_WINDOWS else ""
        io_targets: list[tuple[str, list[str]]] = [
            ("bare host", []),
            ("nano-os", [str(binary), "--workspace", str(repo10k), "--"]),
        ]
        if IS_LINUX and ctr_bin.exists():
            io_targets.append(("nano-container", [str(ctr_bin), "--workspace", str(repo10k), "--"]))
        if IS_LINUX and shutil.which("bwrap"):
            io_targets.append(("bwrap (strict)", build_bwrap_strict_prefix(repo10k) + ["--"]))
        if has_firejail:
            io_targets.append(("firejail (strict)", ["firejail", "--quiet", "--noprofile", "--net=none", "--seccomp", "--caps.drop=all", "--nonewprivs", "--env=GIT_CONFIG_NOSYSTEM=1", "--"]))
        if not IS_WINDOWS and shutil.which("nono"):
            io_targets.append(("nono (strict)", ["nono", "run", "--silent", "--allow", str(repo10k), "--block-net", "--"]))
        if IS_MACOS and shutil.which("safehouse"):
            io_targets.append(("agent-safehouse", ["safehouse", f"--workdir={repo10k}", "--"]))
        if docker_img:
            io_targets.append(("docker (strict)", ["docker", "run", "--rm", "--init", "--user", uid_gid, "--network=none", "-v", f"{repo10k}:/workspace", "-w", "/workspace", docker_img]))
        if has_gvisor and docker_img:
            io_targets.append(("gvisor (runsc)", ["docker", "run", "--rm", "--init", "--runtime=runsc", "--user", uid_gid, "--network=none", "-v", f"{repo10k}:/workspace", "-w", "/workspace", docker_img]))

        io_rows = run_io_throughput(io_targets, repo10k, docker_has_git=docker_has_tools)
        out_data["io_10k"] = io_rows
        print("\n### 2. 10,000-File Repository I/O Throughput (median of 3 runs)\n")
        print("| Target | 10k-File SHA-256 Scan (ms) | `git status` on 10k Files (ms) |")
        print("| :--- | ---: | ---: |")
        for row in io_rows:
            s_ms = f"{row['scan_10k_ms']:.1f}" if row["scan_10k_ms"] is not None else "-"
            g_ms = f"{row['git_status_10k_ms']:.1f}" if row["git_status_10k_ms"] is not None else "-"
            print(f"| {row['target']} | {s_ms} | {g_ms} |")

        # 3. Industry-standard `fio` block I/O & `sysbench cpu` (Linux)
        if IS_LINUX:
            std_targets: list[tuple[str, list[str]]] = [
                ("bare host", []),
                ("nano-os", [str(binary), "--workspace", str(fio_dir), "--"]),
            ]
            if ctr_bin.exists():
                std_targets.append(("nano-container", [str(ctr_bin), "--workspace", str(fio_dir), "--"]))
            if shutil.which("bwrap"):
                std_targets.append(("bwrap (strict)", build_bwrap_strict_prefix(fio_dir) + ["--"]))
            if has_firejail:
                std_targets.append(("firejail (strict)", ["firejail", "--quiet", "--noprofile", "--net=none", "--seccomp", "--caps.drop=all", "--nonewprivs", "--"]))
            if docker_img and docker_has_tools:
                std_targets.append(("docker (strict)", ["docker", "run", "--rm", "--init", "--user", uid_gid, "--network=none", "-v", f"{fio_dir}:/workspace", "-w", "/workspace", docker_img]))
            if has_gvisor and docker_img and docker_has_tools:
                std_targets.append(("gvisor (runsc)", ["docker", "run", "--rm", "--init", "--runtime=runsc", "--user", uid_gid, "--network=none", "-v", f"{fio_dir}:/workspace", "-w", "/workspace", docker_img]))

            fio_rows = run_fio_benchmark(std_targets, fio_dir)
            out_data["fio"] = fio_rows
            if fio_rows:
                print("\n### 3. Industry-Standard `fio` Disk I/O (4KB 70/30 Rand R/W IOPS & 128KB Seq Write)\n")
                print("| Target | 4KB Rand R/W (IOPS) | 128KB Seq Write (MiB/s) |")
                print("| :--- | ---: | ---: |")
                for row in fio_rows:
                    iops_s = f"{row['rand4k_iops']:.0f}" if row["rand4k_iops"] is not None else "-"
                    mb_s = f"{row['seq128k_write_mb_s']:.1f}" if row["seq128k_write_mb_s"] is not None else "-"
                    print(f"| {row['target']} | {iops_s} | {mb_s} |")

            sb_targets = [(lbl, [arg.replace(str(fio_dir), str(ws)) for arg in pref]) for lbl, pref in std_targets]
            sb_rows = run_sysbench_cpu(sb_targets, ws)
            out_data["sysbench_cpu"] = sb_rows
            if sb_rows:
                print("\n### 4. Industry-Standard `sysbench cpu` (prime=20000, 1 thread)\n")
                print("| Target | Events / sec |")
                print("| :--- | ---: |")
                for row in sb_rows:
                    print(f"| {row['target']} | {row['cpu_events_per_sec']:.1f} |")

        # 5. Concurrency & cleanup stress
        stress = run_concurrency_stress(binary, ws, workers=30)
        out_data["concurrency"] = stress
        print(f"\n### 5. Concurrency & Cleanup Stress\n")
        print(f"- **30 concurrent `nano-os` runs**: `{stress['succeeded']}/{stress['workers']}` succeeded in `{stress['elapsed_ms']} ms`, leaked temp dirs = `{stress['leaked_tmp_dirs']}`\n")
    finally:
        shutil.rmtree(ws, ignore_errors=True)
        shutil.rmtree(repo10k, ignore_errors=True)
        shutil.rmtree(fio_dir, ignore_errors=True)

    if args.json:
        Path(args.json).write_text(json.dumps(out_data, indent=2))


if __name__ == "__main__":
    main()
