# nano-sandbox

**A clean, modular, production-grade Rust implementation of all four sandbox isolation paradigms — Process OS (`nano-os`), Linux Container (`nano-container`), WebAssembly (`nano-wasm`), and Hardware MicroVM (`nano-kvm`) — backed by reproducible 3-OS industry benchmarks.**

![Four Isolation Paradigms](docs/assets/arch-paradigms.svg)

---

## Executive Summary (3-OS CI Verified)

Every number below is measured live on GitHub Actions (`ubuntu-24.04` x86_64 with `/dev/kvm`, `macos-latest` arm64, `windows-latest` x64) and committed in [`bench/data/`](bench/data/).

| Paradigm | Crate & LOC | Security (In-Scope) | Live Industry Benchmark | Honest Engineering Trade-off |
| :--- | :--- | :--- | :--- | :--- |
| **1. Process OS** | `crates/nano-os`<br>(~2,620 LOC · 3-OS) | **28/28** Linux · **26/26** macOS · **17/17** Win<br>(`14/14` / `13/13` / `9/9` AEB-aligned) | **2.3 ms** Linux / **11.4 ms** macOS cold start<br>Native `fio` (**8,544 IOPS**) & `sysbench` (**1,439 ev/s**) | Shares host OS kernel (does not stop unknown kernel 0-days); Windows NTFS ACL scan adds ~8× overhead (`4.66 s` vs `0.55 s`). |
| **2. Linux Container** | `crates/nano-container`<br>(~830 LOC · `libc`) | **28/28** Linux (`14/14` AEB)<br>6 namespaces · `pivot_root` · PID 1 | **4.4 ms** cold start (**37×** vs Docker `160 ms`, **45×** vs gVisor `195 ms`); `git status` **23.9 ms** (**21×** vs gVisor `494 ms`) | Reuses host read-only `/usr` (no OCI image registry); still shares host kernel unlike gVisor Sentry. |
| **3. WebAssembly VM** | `crates/nano-wasm`<br>(~1,290 LOC · `wasmi`) | **4/4** across Linux / macOS / Win<br>Fuel · 2 MiB mem cap · WASI `../` | **Official Sightglass**: `sg/noop` **1.3 ms** (**7.1×** vs `wasmtime`, **24×** vs `wasmer`), **1.5 MiB** bin, **3.1 MiB** RSS | Pure interpreter: ties Go `wazero` on Linux Sightglass (`197` vs `215 ms` mean), but `wasmtime`/`wasmer` JIT win heavy compute **4×–5×**. |
| **4. Hardware MicroVM** | `crates/nano-kvm`<br>(~1,580 LOC · `libc`) | **2/2** MMIO / IO-port traps<br>Full VT-x / AMD-V + EPT boundary | **Same Linux PVH `vmlinux+initrd`**: **109 ms** p50 (**66 MiB** RSS, **411 KiB** bin) vs Cloud Hypervisor `136 ms`, QEMU `212 ms`, Firecracker `221 ms` | Minimal PVH + 16550A UART + i8042 reset (no `virtio-blk`/`virtio-net` device stack); production VMMs carry full device emulation. |

---

## Quick Start

```bash
cargo build --workspace --release

# 1. Process OS Sandbox (Linux / macOS / Windows)
./target/release/nano-sandbox --workspace ./my-repo -- python3 -c "print('safe')"
./target/release/nano-sandbox --workspace ./my-repo --allow-host api.anthropic.com --timeout 60 -- git status

# 2. Linux Container (6 namespaces + pivot_root + PID 1 + Seccomp-BPF)
./target/release/nano-container --workspace ./my-repo -- python3 -c "import os; print(os.uname().nodename)"

# 3. WebAssembly + WASI Preview 1 & Native Sightglass (Linux / macOS / Windows)
./target/release/nano-wasm --self-test
./target/release/nano-wasm --workspace ./work --fuel 5000000 --max-mem-mb 64 ./benchmark.wasm

# 4. Hardware MicroVM (/dev/kvm, Linux x86_64) — bare-metal probes OR real Linux PVH kernel boot
./target/release/nano-kvm --mode self-test --iters 10000
./target/release/nano-kvm --mode linux --kernel ./vmlinux --initrd ./initramfs.cpio
```

---

## 1. Security vs. Latency Pareto Frontier (Linux & macOS)

To avoid rigged single-score comparisons that penalize tools for layers they never promise, security probes are organized into **4 orthogonal capability domains** (`D1_core`, `D2_kernel`, `D3_env`, `D4_limits`) plus an explicit **`agent-escape-bench` (AEB) aligned subset**. Domains outside a competitor's documented scope are marked **`OOS`** (Out of Scope) and excluded from its denominator.

![Security vs Latency Pareto Frontier](docs/assets/eval-pareto.svg)

![4-Domain Security Capability Matrix](docs/assets/eval-security-matrix.svg)

**Key verified findings:**
- **Fair competitor tuning**: `docker (strict)` runs with `--cap-drop=ALL --security-opt no-new-privileges --network=none --init --pids-limit --memory` and real `docker kill` teardown on `P27`; `bwrap (strict)` uses a minimal RO rootfs (`/usr` + `--tmpfs /home /tmp`, never `--ro-bind / /`); `firejail (strict)` adds `--seccomp.block-secondary`; `gvisor` runs `--runtime=runsc`; `safehouse (strict)` appends explicit Seatbelt denies.
- **Real architectural differences**: Even in strict mode, container runtimes (`Docker`, `gVisor`, `bwrap`, `firejail`) do not protect workspace trust-handoff subpaths (`P28`: `.vscode`/`.cursor`/`.envrc`/`.git/hooks`); `Docker (runc)` allows 32-bit x86 `int 0x80` ABI bypass (`P18`); `nono v0.84.0` fails `U03` (`git status` returns `EACCES` on `/etc/gitconfig`) on both Linux and macOS.

---

## 2. Real-World I/O (`10k-File Repo`), Standard `fio`, `sysbench` & Reliability

![Performance, 10k-File Repo I/O, fio & sysbench](docs/assets/eval-perf-io.svg)

- **Zero VFS tax for OS & namespace sandboxes**: `nano-os` (**8,544 IOPS**, `224.8 MiB/s` seq write, `1,439 ev/s` `sysbench cpu`) and `nano-container` (**8,396 IOPS**, `224.5 MiB/s`, `1,438 ev/s`) match bare-metal throughput within measurement noise.
- **The gVisor `O_DIRECT` & metadata trade-off**: Under `fio --direct=1`, gVisor Sentry ignores `O_DIRECT` on Gofer mounts and serves 16 MiB from RAM cache (`~111k IOPS`). Under real metadata-heavy coding workloads (`10k-file SHA-256 scan` and `git status`), gVisor is **5.1× slower** (`1,361 ms` vs `267 ms` bare) and **26.7× slower** (`494 ms` vs `18.5 ms` bare).
- **Concurrency & Windows trade-offs**: Concurrency stress (`30` parallel workers) succeeded **30/30** on Linux & macOS and **29/30** on Windows Server CI (transient AppContainer spawn contention), with **0 leaked temp dirs** on all three platforms. On Windows, per-run NTFS ACL propagation makes the 10k-file scan **8.4× slower** (`4.66 s` vs `0.55 s` bare).

---

## 3. Official Sightglass (Wasm) & Same-Kernel 4-VMM Linux PVH (`/dev/kvm`)

![Official Sightglass Wasm & 4-VMM Same-Kernel Linux PVH](docs/assets/eval-wasm-kvm.svg)

- **Paradigm 3 (`nano-wasm` vs `wasmtime v52.0.1` vs `wazero v1.12.0` vs `wasmer v7.6.0`)**:
  - All four engines execute **byte-identical official Bytecode Alliance Sightglass** benchmarks (`noop`, `bz2`, `pulldown-cmark`, `rust-json`) across Linux, macOS, and Windows (linked via Binaryen `wasm-merge`; `nano-wasm` also passes **4/4 raw untouched Sightglass modules natively** via built-in `bench.start`/`bench.end` hooks).
  - **Linux Sightglass p50**: `nano-wasm` wins cold `sg/noop` at **`1.31 ms`** (**7.1×** faster than `wasmtime` `9.33 ms`, **24.5×** vs `wasmer` `32.14 ms`) with **`3.1 MiB`** RSS and **`1.5 MiB`** binary (vs `65.6 MiB` `wasmtime` / `217.1 MiB` `wasmer`). On heavy compute (`bz2` / `pulldown-cmark` / `rust-json` mean), Cranelift JIT (`wasmtime` `44 ms`, `wasmer` `54 ms`) leads by **3.6×–4.5×**, while pure-interpreter `nano-wasm` (`197 ms`) edges out Go's `wazero` (`215 ms`).
- **Paradigm 4 (`nano-kvm` vs `Cloud Hypervisor v55.0` vs `QEMU-KVM 8.2.2` vs `Firecracker v1.19.0`)**:
  - All four VMMs boot the **exact same official PVH `vmlinux-x86_64` + static C `/init` `initramfs.cpio`** in `128 MiB` RAM on `/dev/kvm`.
  - **`nano-kvm (Linux PVH)`** boots in **`108.96 ms` p50** (`116.01 ms` p95, **`66.3 MiB`** RSS, **`411 KiB`** binary) vs `Cloud Hypervisor` (`136.0 ms`, `69.9 MiB`), `QEMU-KVM` (`212.4 ms`, `150.5 MiB`), and `Firecracker` (`220.7 ms`, `58.6 MiB`).
  - Bare-metal 64-bit hardware floor: `8.95 ms` cold boot (`0.77 ms` warm setup), `8,288 ns/VMExit` over 10k exits, and `2/2` fail-closed MMIO/I/O-port escape traps.

---

## 4. Enforcement Architecture & Source Map

![nano-os Interception Pipeline & nano-kvm VMExit Loop](docs/assets/arch-defense-kvm.svg)

Every module uses Google-style docstrings (`Summary`, `Args`, `Returns`, `Errors`, `Safety`) for bottom-up infra study. See **[`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md)** for the full chapter-by-chapter walkthrough.

| Crate | Modules | What It Teaches |
| :--- | :--- | :--- |
| **`crates/nano-os`** | `main`, `policy`, `env`, `limits`, `proxy`, `linux`, `macos`, `windows` | Canonical workspace bounds, trust-handoff locks, anti-SSRF proxy, Landlock + Seccomp + `SCM_RIGHTS` netns, Seatbelt `sandbox_init`, Windows AppContainer + Job Objects |
| **`crates/nano-container`** | `main`, `rootfs`, `seccomp`, `linux` | 6 unprivileged Linux namespaces, real `pivot_root` + `umount2(MNT_DETACH)`, PID 1 zombie reaper, cgroup v2 / `setrlimit`, arch-checked Seccomp-BPF |
| **`crates/nano-wasm`** | `main`, `wasi`, `runtime` | Complete capability-checked WASI Preview 1 host (dangling-symlink rejection, bounded FDs/stdio, zero-alloc `random_get`), Sightglass `bench` hooks, deterministic fuel & memory caps |
| **`crates/nano-kvm`** | `main`, `guest`, `kvm`, `linux_boot` | Raw `/dev/kvm` ioctls, 64-bit Long Mode paging & escape traps, streaming PVH ELF64 loader (`hvm_start_info`), IRQCHIP/PIT2, 16550A COM1 UART, fast i8042 reset, `SIGUSR1` watchdog |

---

## Honest Limitations & Scope Boundaries

1. **Shared Host Kernel (`nano-os` & `nano-container`)**: Both share the host OS kernel. Known syscall/ABI/IPC escapes are blocked, but unknown host kernel 0-days require hardware virtualization (`nano-kvm` / Firecracker / Cloud Hypervisor) or a userspace kernel (`gVisor`).
2. **Minimal Device Model (`nano-kvm`)**: `nano-kvm` boots real Linux `vmlinux + initramfs` via PVH + 16550A UART + i8042 reset (`411 KiB` binary), intentionally omitting `virtio-blk`/`virtio-fs`/`virtio-net` so the entire VMM stays readable in ~1,580 LOC.
3. **Interpreter Compute Ceiling (`nano-wasm`)**: `wasmi` eliminates JIT compiler attack surface and shrinks the binary to `1.5 MiB`, at the cost of **4×–7× slower** sustained CPU throughput compared to `wasmtime`'s Cranelift JIT.
4. **Platform Constraints**: Windows AppContainer pays NTFS ACL propagation latency on large trees (`4.66 s` on 10k files) and lacks POSIX `RLIMIT_FSIZE`; macOS Seatbelt does not allow blocking `setsid()` via BPF (mitigated by parent process-group sweeps).
5. **Reproducibility**: All benchmark scripts (`bench/run_bench.py`, `bench/perf_bench.py`, `bench/wasm_bench.py`, `bench/kvm_bench.py`), raw JSON datasets (`bench/data/*.json`), and deterministic SVG renderer (`bench/render_charts.py`) are committed in this repository.
