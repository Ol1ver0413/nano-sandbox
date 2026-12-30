# nano-sandbox

**A clean, modular, production-grade Rust implementation of all four sandbox isolation paradigms — Process OS (`nano-os`), Linux Container (`nano-container`), WebAssembly (`nano-wasm`), and Hardware MicroVM (`nano-kvm`) — benchmarked strictly within each paradigm's own peer group using industry-recognized suites.**

![Four Isolation Paradigms](docs/assets/arch-paradigms.svg)

---

## Why 4 Separate Tracks (No Apples-to-Oranges Mixing)

Comparing a process-level OS sandbox against a container runtime or a hardware MicroVM in one flat leaderboard is misleading: they isolate at different layers of the stack and solve different threat models.

**`nano-sandbox` ships 4 independent Rust crates and evaluates each one strictly against its own peers on the recognized benchmarks for that category:**

| Track & Crate | Peer Group Compared Against | Industry Benchmarks Run | Headline Live Result (3-OS CI) |
| :--- | :--- | :--- | :--- |
| **Track 1 · Process OS**<br>`crates/nano-os` | **Linux**: `srt`, `nono`, `bwrap`, `firejail`<br>**macOS**: `agent-safehouse`, `srt`, `nono`<br>**Win**: AppContainer vs bare host | `agent-escape-bench` (AEB) aligned + 4-domain `OOS` matrix · Cold Start · 10k-file Git repo · **`fio --direct=1`** · **`sysbench cpu`** | **100%** in-scope on all 3 OSes (`28/28` · `26/26` · `17/17`); **2.3 ms** Linux / **11.4 ms** macOS cold start; bare-metal `fio` (**8,544 IOPS**) & `sysbench` (**1,439 ev/s**) |
| **Track 2 · Linux Container**<br>`crates/nano-container` | **Linux**: `Docker 28 (runc strict --init)` · `Google gVisor (runsc)` | Container escape suite (`28/28` · `14/14` AEB) · Cold Start · 10k `git status` · **`fio --direct=1`** · **`sysbench cpu`** | **4.4 ms** cold start (**37×** vs Docker `160 ms`, **45×** vs gVisor `195 ms`); `git status` **23.9 ms** (**21×** vs gVisor `494 ms`); honest note: gVisor stops host 0-days |
| **Track 3 · WebAssembly VM**<br>`crates/nano-wasm` | **3-OS**: `wasmtime v52.0.1` · `wazero v1.12.0` · `wasmer v7.6.0` | **Official Bytecode Alliance `sightglass`** (`noop`, `bz2`, `pulldown-cmark`, `rust-json`) · `W01–W04` fuel/memory/WASI probes | `sg/noop` **1.3 ms** (**7.1×** vs `wasmtime`, **24×** vs `wasmer`), **1.5 MiB** bin, **4/4** caps; Cranelift JIT wins heavy compute **4×–5×** (`nano-wasm` ties `wazero`) |
| **Track 4 · Hardware MicroVM**<br>`crates/nano-kvm` | **Linux `/dev/kvm`**: `Cloud Hypervisor v55` · `QEMU-KVM 8.2` · `Firecracker v1.19` | **Same-kernel Linux PVH** (`vmlinux + initramfs`, 128 MiB RAM) boot & RSS · Bare-metal `VMExit` & MMIO/IO traps | **109.0 ms** Linux PVH boot (**66 MiB** RSS · **411 KiB** bin) vs CH `136 ms`, QEMU `212 ms`, Firecracker `221 ms`; bare-metal floor **8.95 ms** / **8.3 µs/VMExit** |

---

## Quick Start

```bash
cargo build --workspace --release

# Track 1 · Process OS Sandbox (Linux / macOS / Windows)
./target/release/nano-sandbox --workspace ./my-repo -- git status --short
./target/release/nano-sandbox --workspace ./my-repo --allow-host api.anthropic.com --timeout 60 -- python3 agent.py

# Track 2 · Linux Container Runtime (6 namespaces + pivot_root + PID 1 + Seccomp-BPF)
./target/release/nano-container --workspace ./my-repo -- python3 -c "import os; print(os.uname().nodename)"

# Track 3 · WebAssembly + WASI Preview 1 & Native Sightglass (Linux / macOS / Windows)
./target/release/nano-wasm --self-test
./target/release/nano-wasm --workspace ./work --fuel 5000000 --max-mem-mb 64 ./benchmark.wasm

# Track 4 · Hardware MicroVM (/dev/kvm, Linux x86_64) — bare-metal probes OR real Linux PVH boot
./target/release/nano-kvm --mode self-test --iters 10000
./target/release/nano-kvm --mode linux --kernel ./vmlinux --initrd ./initramfs.cpio
```

---

## Track 1 — Process OS Sandbox (`crates/nano-os`)

**What it is**: Native OS process confinement with zero VM and zero container daemon — Linux Landlock LSM + arch-checked Seccomp-BPF + User/Mount/Net NS (`SCM_RIGHTS` proxy), macOS in-process Seatbelt `sandbox_init()`, and Windows zero-admin AppContainer + Job Objects.

**Benchmarks run (OS peers ONLY)**:
1. **Security**: 32-probe deterministic escape suite aligned to `safety-research/agent-escape-bench` (AEB), split across 4 orthogonal domains (`D1` FS/Net, `D2` Kernel/IPC, `D3` Env, `D4` Limits) with competitor non-goals explicitly marked **`OOS`** + `U01–U03` usability gates.
2. **Performance**: Cold-start p50 (`N=30`), 10k-file Git repo scan & `git status`, standard **`fio --direct=1`**, **`sysbench cpu`**, and 30-worker concurrency stress.

![Track 1 Process OS Sandboxes Bar and Line Comparison](docs/assets/eval-os.svg)

| Platform & OS Peer | In-Scope Security | AEB Subset | `U03 git` | Cold Start p50 | 10k Scan / `git` | Peak RSS |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: |
| **Linux · `nano-os`** | **28/28 (100%)** | **14/14** | OK | **2.29 ms** | **165 / 21.9 ms** | **2.2 MiB** |
| Linux · `bwrap (strict)` | 17/18 (94% · `D2/D4 OOS`) | 14/14 | OK | 6.56 ms | 156 / 26.4 ms | 2.1 MiB |
| Linux · `nono v0.84 (strict)` | 12/21 (57% · `D3/D4 OOS`) | 8/14 | **FAIL** | 25.88 ms | 200 / FAIL | 19.7 MiB |
| Linux · `firejail (strict)` | 16/21 (76% · `D3/D4 OOS`) | 12/14 | OK | 38.56 ms | 180 / 39.0 ms | 3.3 MiB |
| Linux · `Anthropic srt (strict)` | 21/21 (100% · `D3/D4 OOS`) | 10/14 | OK | 296.51 ms | — | 81.7 MiB |
| **macOS · `nano-os`** | **26/26 (100%)** | **13/13** | OK | **11.41 ms** | **248 / 50.1 ms** | **1.7 MiB** |
| macOS · `nono v0.84 (strict)` | 12/19 (63% · `D3/D4 OOS`) | 8/13 | **FAIL** | 99.36 ms | 309 / FAIL | 14.2 MiB |
| macOS · `Anthropic srt (strict)` | 16/19 (84% · `D3/D4 OOS`) | 9/13 | OK | 143.48 ms | — | 73.8 MiB |
| macOS · `agent-safehouse (strict)` | 17/19 (90% · `D3/D4 OOS`) | 10/13 | OK | 880.64 ms | 1,131 / 1,017 ms | 6.7 MiB |
| **Windows · `nano-os` (AppContainer)** | **17/17 (100%)** | **9/9** | OK | **35.96 ms** | **4,656 ms** *(0.55 s bare)* | — |

- **Linux `fio` & `sysbench` parity**: `nano-os` measures **8,544 IOPS** (`224.8 MiB/s` seq write) and **1,439 ev/s** `sysbench cpu` vs bare host **8,144 IOPS** (`226.1 MiB/s`) and **1,441 ev/s** — zero VFS or compute tax.
- **Honest Track 1 trade-offs**: Shares the host OS kernel (does not stop unknown kernel 0-days); Windows per-run NTFS ACL propagation makes the 10k-file scan **8.4× slower** (`4.66 s` vs `0.55 s` bare) and saw `29/30` concurrency on Windows CI (`30/30` Linux/macOS, `0` leaked temp dirs on all 3 OSes).

---

## Track 2 — Linux Container Runtime (`crates/nano-container`)

**What it is**: Daemonless Linux container runtime (~830 LOC pure `libc`) implementing 6 unprivileged namespaces (`USER|MOUNT|PID|UTS|IPC|NET`), real `pivot_root` + `umount2("/.oldroot", MNT_DETACH)`, fresh `/proc`, PID 1 init reaper, fail-closed `setrlimit`/cgroup v2, and arch-checked Seccomp-BPF.

**Benchmarks run (Linux container peers ONLY)**:
1. **Security**: Full 4-domain (`28/28`) + AEB (`14/14`) container escape suite, with Docker hardened (`--cap-drop=ALL --security-opt no-new-privileges --network=none --init --pids-limit --memory`) and gVisor (`--runtime=runsc`).
2. **Performance**: Industry-standard container trio (**Cold Start** + **`fio --direct=1`** + **`sysbench cpu`**) + **10k-file Git repo metadata test**.

![Track 2 Linux Container Runtimes Comparison](docs/assets/eval-container.svg)

| Linux Container Peer | In-Scope Security | AEB Subset | Cold Start p50 | 10k Scan / `git` | `fio 4K` (`--direct=1`) | `sysbench cpu` | Stops Host 0-Day? |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | :---: |
| **`nano-container`** | **28/28 (100%)** | **14/14** | **4.35 ms** | **160 / 23.9 ms** | **8,396 IOPS** | **1,438 ev/s** | No (shared kernel) |
| **`Docker 28 (runc strict --init)`** | 26/28 (93%) | 14/14 | 159.73 ms | 361 / 175.9 ms | 8,227 IOPS | 1,440 ev/s | No (shared kernel) |
| **`Docker + gVisor (runsc)`** | 27/28 (96%) | 14/14 | 194.85 ms | 1,361 / 494.0 ms | *ignores O_DIRECT* | 1,414 ev/s | **Yes (Sentry kernel)** |

- **Key container trade-offs**: `nano-container` eliminates daemon IPC and OCI image layers for **37× faster startup** than Docker and **21× faster `git status`** than gVisor, while sealing workspace trust-handoff paths (`P28`) and 32-bit ABI bypass (`P18`). Conversely, `Docker` brings full OCI image distribution, and `gVisor` pays its `5.1× / 21×` metadata tax specifically to defend against **unknown host-kernel 0-days**.

---

## Track 3 — WebAssembly Capability Sandbox (`crates/nano-wasm`)

**What it is**: Cross-platform (`Linux / macOS / Windows`) WASI Preview 1 capability sandbox (~1,290 LOC) built on `wasmi`, with dangling-symlink rejection, bounded FDs/stdio, zero-alloc `random_get`, deterministic fuel metering, linear memory caps, and native Sightglass `bench.start`/`bench.end` hooks.

**Benchmarks run (Wasm runtimes ONLY)**:
1. **Official Bytecode Alliance `sightglass` Suite**: Byte-identical `noop`, `bz2`, `pulldown-cmark`, and `rust-json` modules (linked via Binaryen `wasm-merge` across all 4 CLIs; `nano-wasm` also verified **4/4** on raw untouched Sightglass binaries).
2. **Wasm Security & Footprint**: `W01` usability, `W02` infinite-loop fuel/timeout, `W03` 2 MiB linear memory cap, `W04` WASI `../` escape, Peak RSS, and binary size.

## Track 4 — Hardware MicroVM (`crates/nano-kvm`)

**What it is**: Zero-external-VMM-crate Linux `/dev/kvm` hypervisor (~1,580 LOC pure `libc`) implementing both a 64-bit bare-metal Long Mode teaching engine (`VMExit` & MMIO/IO escape traps) and **modern PVH direct Linux boot** (streaming ELF64 `vmlinux` + `initramfs`, `KVM_CREATE_IRQCHIP` + `PIT2`, 16550A COM1 UART, fast i8042 reset, `SIGUSR1` watchdog).

**Benchmarks run (KVM MicroVMs ONLY)**:
1. **Same-Kernel Linux PVH Boot**: All 4 VMMs boot the **exact same official PVH `vmlinux-x86_64` + static C `/init` `initramfs.cpio`** in `128 MiB` RAM on `/dev/kvm`.
2. **Bare-Metal Hardware Floor**: `nano-kvm` warm VM setup (`0.77 ms`), 10k `VMExit` cost (`8.3 µs/exit`), and `2/2` hardware escape traps.

![Tracks 3 and 4 Official Sightglass Wasm and 4-VMM Same-Kernel Linux PVH](docs/assets/eval-wasm-kvm.svg)

| Track 3 · Wasm Engine (Linux x86_64) | `W01–W04` | `sg/noop` | `sg/bz2` | `sg/cmark` | `sg/json` | Peak RSS | Binary |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`nano-wasm` (`wasmi` interp)** | **4/4** | **1.31 ms** | 164.0 ms | 214.2 ms | 214.2 ms | **3.1 MiB** | **1.5 MiB** |
| **`wasmtime v52.0.1` (Cranelift JIT)** | **4/4** | 9.33 ms | **33.4 ms** | **33.9 ms** | 64.9 ms | 18.5 MiB | 65.6 MiB |
| **`wasmer v7.6.0` (Cranelift JIT)** | 2/2 (`W02/03 OOS`) | 32.14 ms | 34.1 ms | 65.1 ms | **64.0 ms** | 75.3 MiB | 217.1 MiB |
| **`wazero v1.12.0` (Go compiler)** | 3/3 (`W03 OOS`) | 7.45 ms | 165.0 ms | 264.2 ms | 214.8 ms | 5.4 MiB | 5.4 MiB |

| Track 4 · KVM VMM (`/dev/kvm` Linux) | Guest Workload | Boot p50 | Boot p95 | Peak RSS | Binary |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`nano-kvm (Linux PVH)`** | **Same `vmlinux + initramfs` (128 MiB)** | **108.96 ms** | **116.01 ms** | 66.3 MiB | **411 KiB** |
| **`Cloud Hypervisor v55.0`** | Same `vmlinux + initramfs` (128 MiB) | 136.04 ms | 141.96 ms | 69.9 MiB | 7.4 MiB |
| **`QEMU-KVM 8.2.2`** | Same `vmlinux + initramfs` (128 MiB) | 212.37 ms | 217.47 ms | 150.5 MiB | 25.2 MiB |
| **`Firecracker v1.19.0`** | Same `vmlinux + initramfs` (128 MiB) | 220.70 ms | 225.16 ms | **58.6 MiB** | 3.8 MiB |
| *`nano-kvm (bare-metal floor)`* | *64-bit payload (2 MiB · no kernel)* | *8.95 ms* | *10.98 ms* | *2.2 MiB* | *411 KiB* |

- **Honest Track 3 & 4 trade-offs**: `nano-wasm` leads cold start (`7.1×` vs `wasmtime`) and footprint (`42×` smaller binary), while `wasmtime`/`wasmer` JIT dominate heavy compute (`3.6×–4.5×` Linux, `6×–7×` macOS arm64). `nano-kvm` boots the exact same Linux kernel faster than production VMMs in `411 KiB` because it omits `virtio-blk`/`virtio-fs`/`virtio-net` device stacks to stay textbook-readable.

---

## Architecture, Security Matrix Appendix & Study Guide

![nano-os Interception Pipeline and nano-kvm VMExit Loop](docs/assets/arch-defense-kvm.svg)

<details>
<summary><b>View Full 4-Domain Security Capability Matrix (All Tracks & OSes)</b></summary>

![4-Domain Security Capability Matrix](docs/assets/eval-security-matrix.svg)

</details>

Every crate follows consistent **Google-style docstrings** (`Summary`, `Args`, `Returns`, `Errors`, `Safety`). Read **[`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md)** for the chapter-by-chapter bottom-up walkthrough, including the `nano-kvm` `730.9 ms → 109.0 ms` profiling postmortem and Sightglass runtime analysis. All raw CI JSONs live in [`bench/data/`](bench/data/).
