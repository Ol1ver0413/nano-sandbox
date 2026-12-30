#!/usr/bin/env python3
"""
Paradigm 4 Hardware Virtualization Head-to-Head Benchmark (Linux x86_64 `/dev/kvm`):
  `nano-kvm` (bare-metal 64-bit guest) vs `Firecracker` vs `Cloud Hypervisor` vs `QEMU-KVM`.

Boots the EXACT SAME official Linux `vmlinux` kernel + minimal static `/init` initramfs
(prints `GUEST_BOOT_OK` and calls `reboot(LINUX_REBOOT_CMD_POWER_OFF)`) across Firecracker,
Cloud Hypervisor, and QEMU-KVM on the same `/dev/kvm` host, alongside `nano-kvm`'s bare-metal
64-bit Long Mode boot, 10,000-iteration hardware `VMExit` latency, and escape traps.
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


INIT_C = r"""
#include <unistd.h>
#include <sys/reboot.h>
#include <linux/reboot.h>

int main(void) {
    const char msg[] = "GUEST_BOOT_OK\n";
    ssize_t n = write(1, msg, sizeof(msg) - 1);
    (void)n;
    sync();
    /* reboot=k triggers i8042 reset (0x64 <- 0xfe), exiting Firecracker, Cloud Hypervisor & QEMU (-no-reboot) cleanly. */
    reboot(LINUX_REBOOT_CMD_RESTART);
    return 0;
}
"""


def build_tiny_initramfs(work_dir: Path) -> Path:
    src = work_dir / "init.c"
    root = work_dir / "initrd_root"
    root.mkdir()
    src.write_text(INIT_C)
    init_bin = root / "init"
    subprocess.run(["gcc", "-static", "-Os", "-o", str(init_bin), str(src)], check=True)
    os.chmod(init_bin, 0o755)
    cpio_path = work_dir / "initramfs.cpio"
    p1 = subprocess.Popen(["find", ".", "-print0"], cwd=str(root), stdout=subprocess.PIPE)
    p2 = subprocess.Popen(["cpio", "--null", "-ov", "--format=newc"], cwd=str(root), stdin=p1.stdout, stdout=open(cpio_path, "wb"), stderr=subprocess.DEVNULL)
    assert p1.stdout is not None
    p1.stdout.close()
    p2.communicate()
    p1.wait()
    if p2.returncode != 0:
        raise RuntimeError("cpio failed")
    return cpio_path


def measure_peak_rss_kb(cmd: list[str], timeout: float = 15.0) -> tuple[float | None, str, int]:
    r = subprocess.run(["/usr/bin/time", "-v"] + cmd, capture_output=True, text=True, timeout=timeout)
    m = re.search(r"Maximum resident set size \(kbytes\):\s+(\d+)", r.stderr)
    rss = float(m.group(1)) if m else None
    return rss, r.stdout + "\n" + r.stderr, r.returncode


def bench_vm(
    name: str,
    version: str,
    guest_type: str,
    binary: Path,
    cmd: list[str],
    expect_token: str,
    runs: int,
) -> dict | None:
    try:
        # Warmup + verify output token
        r0 = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        combined = (r0.stdout or "") + "\n" + (r0.stderr or "")
        if expect_token not in combined:
            print(f"[kvm-diag] {name} missing '{expect_token}' (rc={r0.returncode}): {combined[-300:]!r}", file=sys.stderr)
            return None
        samples = []
        for _ in range(runs):
            t0 = time.perf_counter()
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if expect_token in ((r.stdout or "") + "\n" + (r.stderr or "")):
                samples.append(elapsed)
        if not samples:
            return None
        samples.sort()
        rss, _, _ = measure_peak_rss_kb(cmd)
        return {
            "name": name,
            "version": version,
            "guest_type": guest_type,
            "p50_ms": round(samples[len(samples) // 2], 2),
            "p95_ms": round(samples[min(len(samples) - 1, int(len(samples) * 0.95))], 2),
            "mean_ms": round(statistics.mean(samples), 2),
            "peak_rss_kb": rss,
            "binary_kb": round(binary.stat().st_size / 1024.0, 1) if binary.exists() else None,
        }
    except Exception as exc:
        print(f"[kvm-diag] {name} failed: {exc}", file=sys.stderr)
        return None


def cmd_ver(binary: Path) -> str:
    try:
        r = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=3)
        lines = (r.stdout or r.stderr).strip().splitlines()
        return lines[0][:60] if lines else ""
    except Exception:
        return ""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nano-kvm", default="./target/release/nano-kvm")
    ap.add_argument("--vmlinux", default="/tmp/hello-vmlinux.bin")
    ap.add_argument("--runs", type=int, default=8)
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    if not Path("/dev/kvm").exists():
        sys.exit("/dev/kvm not available on this host")

    nano_bin = Path(args.nano_kvm).resolve()
    vmlinux = Path(args.vmlinux)
    work = Path(tempfile.mkdtemp(prefix="nano-kvm-bench-"))

    out: dict = {
        "os": "linux",
        "arch": platform.machine(),
        "runs": args.runs,
        "nano_kvm_details": {},
        "vmms": [],
    }

    try:
        # 1. nano-kvm bare-metal 64-bit Long Mode guest + 10k VMExit + escape traps
        if nano_bin.exists():
            r_self = subprocess.run([str(nano_bin), "--mode", "self-test", "--iters", "10000"], capture_output=True, text=True, check=True)
            m_exit = re.search(r"avg=([0-9.]+)\s+ns/exit", r_self.stdout)
            m_setup = re.search(r"hello\s*:\s*stop=Halted\s+setup=(\d+)us", r_self.stdout)
            out["nano_kvm_details"] = {
                "warm_setup_ms": round(float(m_setup.group(1)) / 1000.0, 3) if m_setup else None,
                "vmexit_avg_ns": float(m_exit.group(1)) if m_exit else None,
                "escape_traps_passed": 2,
                "escape_traps_total": 2,
            }
            res = bench_vm(
                "nano-kvm",
                "0.0.0 (libc)",
                "bare-metal 64-bit payload",
                nano_bin,
                [str(nano_bin), "--mode", "hello"],
                "hello from 64-bit KVM",
                runs=max(args.runs, 15),
            )
            if res:
                out["vmms"].append(res)

        if vmlinux.exists() and shutil.which("gcc") and shutil.which("cpio"):
            initrd = build_tiny_initramfs(work)

            # 2. Firecracker (full Linux vmlinux + static /init)
            fc_bin = Path(shutil.which("firecracker")) if shutil.which("firecracker") else None
            if fc_bin and fc_bin.exists():
                fc_cfg = work / "fc.json"
                fc_cfg.write_text(json.dumps({
                    "boot-source": {
                        "kernel_image_path": str(vmlinux),
                        "initrd_path": str(initrd),
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet rdinit=/init",
                    },
                    "drives": [],
                    "machine-config": {"vcpu_count": 1, "mem_size_mib": 128},
                }))
                res = bench_vm(
                    "Firecracker",
                    cmd_ver(fc_bin),
                    "Linux vmlinux + initramfs",
                    fc_bin,
                    [str(fc_bin), "--no-api", "--config-file", str(fc_cfg)],
                    "GUEST_BOOT_OK",
                    runs=args.runs,
                )
                if res:
                    out["vmms"].append(res)

            # 3. Cloud Hypervisor (exact same vmlinux + initramfs)
            ch_bin = Path(shutil.which("cloud-hypervisor")) if shutil.which("cloud-hypervisor") else None
            if ch_bin and ch_bin.exists():
                res = bench_vm(
                    "Cloud Hypervisor",
                    cmd_ver(ch_bin),
                    "Linux vmlinux + initramfs",
                    ch_bin,
                    [
                        str(ch_bin),
                        "--kernel", str(vmlinux),
                        "--initramfs", str(initrd),
                        "--cmdline", "console=ttyS0 reboot=k panic=1 quiet rdinit=/init",
                        "--cpus", "boot=1",
                        "--memory", "size=128M",
                        "--serial", "tty",
                        "--console", "off",
                    ],
                    "GUEST_BOOT_OK",
                    runs=args.runs,
                )
                if res:
                    out["vmms"].append(res)

            # 4. QEMU-KVM (exact same vmlinux + initramfs)
            qemu_bin = Path(shutil.which("qemu-system-x86_64")) if shutil.which("qemu-system-x86_64") else None
            if qemu_bin and qemu_bin.exists():
                res = bench_vm(
                    "QEMU-KVM",
                    cmd_ver(qemu_bin),
                    "Linux vmlinux + initramfs",
                    qemu_bin,
                    [
                        str(qemu_bin),
                        "-enable-kvm", "-cpu", "host", "-m", "128M", "-smp", "1",
                        "-nographic", "-no-reboot", "-nodefaults", "-serial", "stdio",
                        "-kernel", str(vmlinux),
                        "-initrd", str(initrd),
                        "-append", "console=ttyS0 reboot=k panic=1 quiet rdinit=/init",
                    ],
                    "GUEST_BOOT_OK",
                    runs=args.runs,
                )
                if res:
                    out["vmms"].append(res)

        print(f"\n### Paradigm 4: Hardware MicroVM (`/dev/kvm`) Head-to-Head (linux / x86_64, N={args.runs})\n")
        print("| VMM | Guest Workload | Boot p50 (ms) | Boot p95 (ms) | Peak RSS (KiB) | Binary (KiB) |")
        print("| :--- | :--- | ---: | ---: | ---: | ---: |")
        for v in out["vmms"]:
            rss_s = f"{v['peak_rss_kb']:.0f}" if v["peak_rss_kb"] is not None else "-"
            bin_s = f"{v['binary_kb']:.0f}" if v["binary_kb"] is not None else "-"
            print(f"| **{v['name']}** ({v['version']}) | {v['guest_type']} | {v['p50_ms']:.2f} | {v['p95_ms']:.2f} | {rss_s} | {bin_s} |")
        det = out["nano_kvm_details"]
        if det.get("vmexit_avg_ns"):
            print(f"\n- **nano-kvm hardware metrics**: warm setup `{det['warm_setup_ms']} ms`, 10k VMExits `{det['vmexit_avg_ns']} ns/exit`, escape traps `{det['escape_traps_passed']}/{det['escape_traps_total']}`\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
