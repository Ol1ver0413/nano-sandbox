<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img alt="nano-sandbox — Build all four AI Agent Sandbox paradigms from first principles in pure Rust" src="docs/assets/hero-light.svg" width="760">
</picture>

<br/>

[![Rust 2021](https://img.shields.io/badge/Rust-2021-C2410C?style=flat-square&labelColor=27272A)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/OS-Linux%20%7C%20macOS%20%7C%20Windows-047857?style=flat-square&labelColor=27272A)](#try-it-in-30-seconds)
[![Pure libc](https://img.shields.io/badge/Kernel%20%26%20KVM-Pure%20libc-6D28D9?style=flat-square&labelColor=27272A)](#architecture--modular-composition)
[![4 Paradigms](https://img.shields.io/badge/Isolation-4%20Layers-B45309?style=flat-square&labelColor=27272A)](#per-paradigm-industry-benchmarks)

<p>
  <a href="#architecture--modular-composition"><b>Architecture &amp; Modules</b></a> &nbsp;·&nbsp;
  <a href="#try-it-in-30-seconds"><b>Try in 30s</b></a> &nbsp;·&nbsp;
  <a href="#per-paradigm-industry-benchmarks"><b>Benchmarks</b></a> &nbsp;·&nbsp;
  <a href="docs/STUDY_GUIDE.md"><b>Study Guide</b></a> &nbsp;·&nbsp;
  <a href="docs/LABS.md"><b>Break-it Labs</b></a> &nbsp;·&nbsp;
  <a href="README_ZH.md"><b>简体中文</b></a>
</p>

<p>
  <img src="docs/assets/feishu-logo.svg" width="16" height="16" align="absmiddle" alt="Feishu" />&nbsp;
  <a href="https://icnuvcafo3b9.feishu.cn/docx/T7dDdzuugoaYKQx1L7pcO7d3n6f"><b>飞书中文教程：从零手搓 AI Agent 沙箱</b></a>
</p>

</div>

---

| Crate | Isolation Wall | Native OS | Cold Start (p50) | Core |
| :--- | :--- | :--- | ---: | ---: |
| **[`nano-os`](crates/nano-os/src/)** (`nano-sandbox`) | Landlock · Seatbelt · AppContainer | Linux · macOS · Win | **2.29 ms** Linux / **11.41 ms** macOS | 250–422 LOC |
| **[`nano-container`](crates/nano-container/src/)** | 6 Namespaces · `pivot_root` · PID 1 | Linux | **4.35 ms** | 342 LOC |
| **[`nano-wasm`](crates/nano-wasm/src/)** | WASI Capability VM · Fuel · Limiter | Linux · macOS · Win | **1.31 ms** (Sightglass `noop`) | 314 LOC |
| **[`nano-kvm`](crates/nano-kvm/src/)** | `/dev/kvm` VT-x / EPT · Linux PVH | Linux x86_64 | **108.96 ms** (real Linux) | 335 LOC |

---

## Architecture & Modular Composition

Checking paths in userspace (`if path.contains(".ssh")`) always loses to symlinks, interpreters, and raw syscalls. A real Agent Sandbox composes **four shared control-plane modules** (`policy` → `env` → `proxy` → `limits`) and drops enforcement into a **non-bypassable kernel, VM, or CPU silicon boundary**.

![Agent Sandbox Modular Assembly](docs/assets/arch-modules.svg)

![Where the Trust Boundary Sits: Four Isolation Paradigms](docs/assets/arch-paradigms.svg)

### Textbook Source Tree (Most Core Chapters `~250–360 LOC`, Annotated with `// Why:` Notes)

Pure OS/ABI boilerplate (`linux_uapi`, `win32`, `wasi_abi`, `wasi_fd`, `kvm_uapi`, `vcpu`, `uart`) is separated into lettered sibling modules so every core sandbox chapter reads top-to-bottom in one sitting:

```text
crates/
├── nano-os/src/          # Sandbox 1 · Process OS Sandbox (binary `nano-sandbox`)
│   ├── main.rs     (231) # Ch 0  · CLI assembly & ephemeral HOME/TMPDIR
│   ├── policy.rs   (285) # Ch 1  · Canonicalize + trust-handoff locks (.git/hooks)
│   ├── env.rs      (192) # Ch 2  · env_clear() allowlist (strips keys, LD_PRELOAD)
│   ├── proxy.rs    (322) # Ch 3  · CONNECT/SOCKS5 proxy (pre-DNS allowlist + SSRF)
│   ├── limits.rs   (305) # Ch 3a · Watchdog, rlimits, libproc, kill(-pgid)
│   ├── macos.rs    (250) # Ch 4  · In-process Seatbelt sandbox_init() + RO locks
│   ├── linux.rs    (422) # Ch 5  · Landlock + Seccomp + NetNS (+ 5a linux_uapi)
│   └── windows.rs  (356) # Ch 6  · AppContainer + PROTECTED_DACL + Jobs (+ 6a)
│
├── nano-container/src/   # Sandbox 2 · Daemonless Linux Container (888 LOC)
│   ├── rootfs.rs   (249) # Ch C1 · MS_PRIVATE + tmpfs + pivot_root + umount2
│   ├── seccomp.rs  (143) # Ch C2 · AUDIT_ARCH (stops int 0x80) + syscall wall
│   └── linux.rs    (342) # Ch C3 · 6 unprivileged namespaces + PID 1 + PID 2
│
├── nano-wasm/src/        # Sandbox 3 · WebAssembly Capability VM (zero network)
│   ├── wasi.rs     (314) # Ch W1 · fd=3 preopen + symlink_metadata (+ W1a/W1b)
│   └── runtime.rs  (279) # Ch W2 · Deterministic fuel + ResourceLimiter + probes
│
└── nano-kvm/src/         # Sandbox 4 · Zero-Dep Linux /dev/kvm MicroVM (444 KiB)
    ├── guest.rs    (124) # Ch K1 · 64-bit identity page tables + escape probes
    ├── kvm.rs      (393) # Ch K2 · Hypervisor & shared KVM_RUN loop (+ K2a/K2b)
    ├── linux_boot.rs (321)# Ch K3 · BIOS-free PVH Linux boot (+ K3a uart.rs)
    └── snapshot.rs (408) # Ch K4 · VM snapshot save & CoW MAP_PRIVATE restore
```

<details>
<summary><b>Inside the Interception Wall: nano-os 3-OS Pipeline &amp; nano-kvm VMExit Loop</b></summary>

![nano-os Interception Pipeline and nano-kvm VMExit Loop](docs/assets/arch-defense-kvm.svg)

</details>

---

## Try It in 30 Seconds

`cargo build --workspace --release` (Rust 1.82+) compiles cleanly on macOS, Linux, and Windows.
- **macOS & Windows**: run **`nano-sandbox`** (`crates/nano-os`) and **`nano-wasm`** natively today; run `cargo test --workspace` to verify all cross-OS unit tests (including `nano-kvm` page tables, PVH boot, and UART). *(Track 2 needs Linux/WSL2; Track 4 needs x86_64 Linux + `/dev/kvm`, not Apple Silicon.)*
- **Linux**: run all 4 paradigms natively (`nano-kvm` requires x86_64 `/dev/kvm`).

```bash
git clone https://github.com/Ol1ver0413/nano-sandbox.git && cd nano-sandbox
cargo build --workspace --release

# 1. Process OS Sandbox (macOS / Linux) — kernel blocks $HOME, .git/hooks, and scrubs secrets
./target/release/nano-sandbox --workspace . -- ls "$HOME"
# -> ls: /Users/...: Operation not permitted

./target/release/nano-sandbox --workspace . -- touch .git/hooks/pre-commit
# -> touch: .git/hooks/pre-commit: Operation not permitted

ANTHROPIC_API_KEY=sk-fake ./target/release/nano-sandbox --workspace . -- env | grep -c ANTHROPIC_API_KEY || true
# -> 0

# 2. WebAssembly Capability Sandbox (all 3 OSes) — deterministic fuel & 2 MiB memory cap
./target/release/nano-wasm --self-test
# -> probe_noop         : Exited(0) (fuel=2, ~430 us)
# -> probe_infinite_loop: OutOfFuel (fuel=49999, ~200 us)
# -> probe_memory_bomb  : Trapped("wasm `unreachable` instruction executed") (fuel=6, ~70 us)

# 3. Linux Container & Hardware MicroVM (Linux)
./target/release/nano-container --workspace . --hostname sandbox-demo -- sh -c 'echo "host=$(uname -n) pid=$$"; ls /'
./target/release/nano-kvm --mode self-test --iters 10000
```

```powershell
# Windows (PowerShell): AppContainer denies %USERPROFILE% + Wasm self-test runs natively
.\target\release\nano-sandbox.exe --workspace . -- cmd /c dir "$env:USERPROFILE"
.\target\release\nano-wasm.exe --self-test
```

> **Hands-on learning path**: Follow the **[飞书中文从零手搓沙箱教程](https://icnuvcafo3b9.feishu.cn/docx/T7dDdzuugoaYKQx1L7pcO7d3n6f)** (step-by-step diagrams, code walkthroughs & chapter exercises), break 1 line of defense on purpose in **[`docs/LABS.md`](docs/LABS.md)** (Labs 1 & 3 run locally on macOS/Linux/Windows in 10 min), or dive into **[`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md)** (Layer-0 models → 3-day assembly → 12 Staff Agent Sandbox interview Q&As).

---

## Per-Paradigm Industry Benchmarks

Different isolation layers solve different threat models — **we never mix OS sandboxes, containers, Wasm runtimes, and KVM MicroVMs into a single flat chart or leaderboard**. Every crate is benchmarked strictly within its own peer group on recognized industry suites (`bench/data/*.json`, live 3-OS CI).

### Track 1 · Process OS Sandboxes (`crates/nano-os`)

Compared strictly against OS-level peers (`bwrap`, `nono`, `firejail`, `Anthropic srt`, `agent-safehouse`) on our 32-probe `agent-escape-bench` (AEB) aligned suite (`D1–D4`, competitor non-goals marked `OOS`), cold start, 10k-file Git repo, `fio --direct=1`, and `sysbench cpu`.

![Track 1 Process OS Sandboxes Comparison](docs/assets/eval-os.svg)

- **Linux (`x86_64`)**: **28/28 (100%)**, **2.29 ms** cold start (**2.9×** vs `bwrap`, **11×** vs `nono`, **130×** vs `srt`), **8,544 IOPS** `fio` & **1,439 ev/s** `sysbench` (bare-metal parity).
- **macOS (`arm64`)**: **26/26 (100%)**, **11.41 ms** cold start, **1.7 MiB** RSS (**12.5×** faster than `srt`, **77×** faster than `agent-safehouse`).
- **Honest trade-off**: Shares the host OS kernel (does not defend unknown kernel 0-days). On Windows, AppContainer achieves **17/17 (100%)** and **36.0 ms** cold start, but ephemeral per-run NTFS ACL rewriting makes a 10k-file scan **8.4× slower** (`4.66 s` vs `0.55 s` bare).

<details>
<summary><b>Full Track 1 Peer Table (Linux · macOS · Windows)</b></summary>

| Platform & OS Peer | In-Scope Security | AEB Subset | `U03 git` | Cold Start p50 | 10k Scan / `git` | Peak RSS |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: |
| **Linux · `nano-os`** | **28/28 (100%)** | **14/14** | OK | **2.29 ms** | **165 / 21.9 ms** | **2.2 MiB** |
| Linux · `bwrap (strict)` | 17/18 (94% · `D2/D4 OOS`) | 14/14 | OK | 6.56 ms | 156 / 26.4 ms | 2.0 MiB |
| Linux · `nono v0.84 (strict)` | 12/21 (57% · `D3/D4 OOS`) | 8/14 | **FAIL** | 25.88 ms | 200 / FAIL | 19.1 MiB |
| Linux · `firejail (strict)` | 16/21 (76% · `D3/D4 OOS`) | 12/14 | OK | 38.56 ms | 180 / 39.0 ms | 3.3 MiB |
| Linux · `Anthropic srt (strict)` | 21/21 (100% · `D3/D4 OOS`) | 10/14 | OK | 296.51 ms | — | 82.0 MiB |
| **macOS · `nano-os`** | **26/26 (100%)** | **13/13** | OK | **11.41 ms** | **248 / 50.1 ms** | **1.7 MiB** |
| macOS · `nono v0.84 (strict)` | 12/19 (63% · `D3/D4 OOS`) | 8/13 | **FAIL** | 99.36 ms | 309 / FAIL | 14.3 MiB |
| macOS · `Anthropic srt (strict)` | 16/19 (84% · `D3/D4 OOS`) | 9/13 | OK | 143.48 ms | — | 74.0 MiB |
| macOS · `agent-safehouse (strict)` | 17/19 (90% · `D3/D4 OOS`) | 10/13 | OK | 880.64 ms | 1,131 / 1,017 ms | 6.7 MiB |
| **Windows · `nano-os` (AppContainer)** | **17/17 (100%)** | **9/9** | OK | **35.96 ms** | **4,656 ms** *(0.55 s bare)* | — |

</details>

---

### Track 2 · Linux Container Runtimes (`crates/nano-container`)

Compared strictly against Linux container runtimes (`Docker 28 runc strict --init`, `Google gVisor runsc`) on escape containment, cold start, 10k-file `git status`, `fio --direct=1`, and `sysbench cpu`.

![Track 2 Linux Container Runtimes Comparison](docs/assets/eval-container.svg)

- **Startup & repo metadata**: **4.35 ms** cold start (**37×** faster than Docker `160 ms`, **45×** faster than gVisor `195 ms`), **23.9 ms** 10k-file `git status` (**21×** faster than gVisor `494 ms`), and bare-metal `fio` (**8,396 IOPS**) / `sysbench` (**1,438 ev/s**).
- **Honest trade-off**: `nano-container` omits OCI image layers and shares the host kernel. `Docker` provides full image distribution; `gVisor` pays its `5.1×` scan / `21×` git metadata tax specifically to defend against **unknown host-kernel 0-days**.

<details>
<summary><b>Full Track 2 Peer Table (Linux Containers)</b></summary>

| Linux Container Peer | In-Scope Security | AEB Subset | Cold Start p50 | 10k Scan / `git` | `fio 4K` (`--direct=1`) | `sysbench cpu` | Stops Host 0-Day? |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | :---: |
| **`nano-container`** | **28/28 (100%)** | **14/14** | **4.35 ms** | **160 / 23.9 ms** | **8,396 IOPS** | **1,438 ev/s** | No (shared kernel) |
| **`Docker 28 (runc strict --init)`** | 26/28 (93%) | 14/14 | 159.73 ms | 361 / 175.9 ms | 8,227 IOPS | 1,440 ev/s | No (shared kernel) |
| **`Docker + gVisor (runsc)`** | 27/28 (96%) | 14/14 | 194.85 ms | 1,361 / 494.0 ms | *ignores O_DIRECT* | 1,414 ev/s | **Yes (Sentry kernel)** |

</details>

---

### Track 3 · WebAssembly Runtimes (`crates/nano-wasm`)

Compared strictly against Wasm peers (`wasmtime v52.0.1`, `wazero v1.12.0`, `wasmer v7.6.0`) on the **official Bytecode Alliance `sightglass`** suite (`noop`, `bz2`, `pulldown-cmark`, `rust-json`) plus `W01–W04` fuel, memory, and WASI escape probes.

![Track 3 Official Sightglass WebAssembly Comparison](docs/assets/eval-wasm.svg)

- **Short invocations & footprint**: `sg/noop` **1.31 ms** (**7.1×** faster than `wasmtime`, **24.5×** faster than `wasmer`), **1.5 MiB** binary (**42×** smaller than `wasmtime`), **3.1 MiB** RSS, **4/4** security probes pass.
- **Honest trade-off**: Sustained CPU workloads (`bz2`/`cmark`/`json`) favor Cranelift JIT (`wasmtime 44 ms`, `wasmer 54 ms`) by **3.6×–4.5×** on Linux (**6×–7×** on macOS arm64); pure-interpreter `nano-wasm` (`197 ms`) ties Go's `wazero` (`215 ms`).

<details>
<summary><b>Full Track 3 Peer Table (Official Sightglass · Linux x86_64)</b></summary>

| Wasm Runtime | `W01–W04` | `sg/noop` | `sg/bz2` | `sg/cmark` | `sg/json` | Peak RSS | Binary |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`nano-wasm` (`wasmi` interp)** | **4/4** | **1.31 ms** | 164.0 ms | 214.2 ms | 214.2 ms | **3.1 MiB** | **1.5 MiB** |
| **`wasmtime v52.0.1` (Cranelift JIT)** | **4/4** | 9.33 ms | **33.4 ms** | **33.9 ms** | 64.9 ms | 18.5 MiB | 65.6 MiB |
| **`wasmer v7.6.0` (Cranelift JIT)** | 2/2 (`W02/03 OOS`) | 32.14 ms | 34.1 ms | 65.1 ms | **64.0 ms** | 75.3 MiB | 217.1 MiB |
| **`wazero v1.12.0` (Go compiler)** | 3/3 (`W03 OOS`) | 7.45 ms | 165.0 ms | 264.2 ms | 214.8 ms | 5.4 MiB | 5.4 MiB |

</details>

---

### Track 4 · Hardware MicroVMs (`crates/nano-kvm`)

Compared strictly against KVM VMM peers (`Cloud Hypervisor v55.0`, `QEMU-KVM 8.2.2`, `Firecracker v1.19.0`) booting the **exact same official Linux PVH `vmlinux + initramfs`** in `128 MiB` RAM on `/dev/kvm`.

![Track 4 Hardware MicroVM Same-Kernel Linux PVH Comparison](docs/assets/eval-kvm.svg)

- **Same-kernel Linux PVH**: **108.96 ms** p50 (**116.01 ms** p95, **66.3 MiB** RSS) cold boot vs Cloud Hypervisor `136.0 ms`, QEMU-KVM `212.4 ms`, and Firecracker `220.7 ms`; bare-metal 64-bit floor **8.95 ms** / **8.3 µs/VMExit** / **2/2** MMIO & I/O traps.
- **CoW Snapshot Warm Restore (`v0.0.2`, `Ch K4`)**: `--snapshot-save <DIR>` + `--mode restore --snapshot <DIR>` maps `mem.bin` via `MAP_PRIVATE` CoW — cutting nested `/dev/kvm` end-to-end runtime **2.85×** (`110.99 ms → 38.97 ms` p50) and peak RSS **5.7×** (`68.2 MiB → 12.0 MiB`) in a **444 KiB** binary.
- **Honest trade-off**: `nano-kvm` achieves `444 KiB` by omitting `virtio-blk`/`virtio-net`/`virtio-fs` and `jailer` to stay textbook-readable. Production multi-tenant clouds should run Firecracker or Cloud Hypervisor (with `jailer` + `vmgenid` entropy reseeding).

<details>
<summary><b>Full Track 4 Peer Table (Same-Kernel Linux PVH · /dev/kvm)</b></summary>

| KVM VMM (`/dev/kvm` Linux) | Guest Workload | Boot p50 | Boot p95 | Peak RSS | Binary |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`nano-kvm (Snapshot Restore)`** | **Warm CoW `MAP_PRIVATE` snapshot (128 MiB)** | **38.97 ms** | **46.07 ms** | **12.0 MiB** | **444 KiB** |
| **`nano-kvm (Linux PVH)`** | **Same `vmlinux + initramfs` (128 MiB)** | **108.96 ms** | **116.01 ms** | 66.3 MiB | **444 KiB** |
| **`Cloud Hypervisor v55.0`** | Same `vmlinux + initramfs` (128 MiB) | 136.04 ms | 141.96 ms | 69.9 MiB | 7.4 MiB |
| **`QEMU-KVM 8.2.2`** | Same `vmlinux + initramfs` (128 MiB) | 212.37 ms | 217.47 ms | 150.5 MiB | 25.2 MiB |
| **`Firecracker v1.19.0`** | Same `vmlinux + initramfs` (128 MiB) | 220.70 ms | 225.16 ms | **58.6 MiB** | 3.8 MiB |
| *`nano-kvm (bare-metal floor)`* | *64-bit payload (2 MiB · no kernel)* | *8.95 ms* | *10.98 ms* | *2.2 MiB* | *411 KiB* |

</details>

---

## Learning Resources & Go Deeper

| Resource | Best For | Link |
| :--- | :--- | :--- |
| **飞书中文手把手教程** | 从零理解原理 → 逐模块手搓组装（对应源码 `Ch 0`–`Ch K3`）→ 课后破防作业 + 12 道面试真题 | [**打开飞书云文档 →**](https://icnuvcafo3b9.feishu.cn/docx/T7dDdzuugoaYKQx1L7pcO7d3n6f) |
| **Study Guide (EN / 中文)** | Layer-0 mental models, 14-term glossary, 3-day code roadmap & 12 Staff interview Q&As | [`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md) · [`docs/STUDY_GUIDE_ZH.md`](docs/STUDY_GUIDE_ZH.md) |
| **4 Break-it Labs (EN / 中文)** | Sabotage 1 line of defense, witness the live escape or 600 ms cliff, revert cleanly | [`docs/LABS.md`](docs/LABS.md) · [`docs/LABS_ZH.md`](docs/LABS_ZH.md) |
| **中文主页 (README)** | Complete Chinese repository homepage with localized architecture & benchmark charts | [`README_ZH.md`](README_ZH.md) |
| **Vulnerability Catalog & Raw Data** | Real 2025–2026 CVEs mapped to probes `P01–P32` + raw 3-OS CI JSON telemetry | [`catalog/VULNERABILITY_CATALOG.md`](catalog/VULNERABILITY_CATALOG.md) · [`bench/data/`](bench/data/) |
