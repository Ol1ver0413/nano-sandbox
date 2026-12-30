# nano-sandbox

**A clean, modular, production-grade Rust implementation and hands-on textbook of all four Agent Sandbox isolation paradigms — Process OS (`nano-os`), Linux Container (`nano-container`), WebAssembly (`nano-wasm`), and Hardware MicroVM (`nano-kvm`) — benchmarked strictly within each paradigm's own peer group using industry-recognized suites.**

[Try in 30s](#try-it-in-30-seconds) · [6 Building Blocks](#how-an-agent-sandbox-is-assembled-6-building-blocks) · [4-Track Benchmarks](#why-4-separate-tracks-no-apples-to-oranges-mixing) · [Study Guide & 12 Interview Q&As](docs/STUDY_GUIDE.md) · [4 Break-it Labs](docs/LABS.md) · [Vulnerability Catalog](catalog/VULNERABILITY_CATALOG.md)

![Four Isolation Paradigms](docs/assets/arch-paradigms.svg)

---

## Try It in 30 Seconds

`cargo build --workspace --release` compiles all four crates cleanly on macOS, Linux, and Windows (Linux-only tracks compile as thin informative stubs on other OSes). Note that `crates/nano-os` builds the binary named `nano-sandbox`.

### What Runs Natively on Your Machine Right Now

| Your OS | Runs Natively Today | Kernel / Hardware Boundary | Linux-Only Tracks |
| :--- | :--- | :--- | :--- |
| **macOS** | `nano-sandbox` (`crates/nano-os`), `nano-wasm` | Seatbelt `sandbox_init()` + `wasmi` WASI | `nano-container`: Linux VM · `nano-kvm`: needs **x86_64 Linux + `/dev/kvm`** *(not runnable on Apple Silicon; run `cargo test -p nano-kvm` locally)* |
| **Linux** | All 4 (`nano-sandbox`, `nano-container`, `nano-wasm`, `nano-kvm`*) | Landlock + Seccomp + 6 NS + `pivot_root` + WASI + `/dev/kvm` | *`nano-kvm` requires x86_64 with `/dev/kvm` |
| **Windows** | `nano-sandbox` (`crates/nano-os`), `nano-wasm` | AppContainer + Job Objects + `wasmi` WASI | `nano-container`: WSL2/Linux · `nano-kvm`: x86_64 Linux with `/dev/kvm` |

### Build & Watch Kernel / VM Isolation Fire (from the repo root)

```bash
cargo build --workspace --release
```

**1. Track 1 — Process OS Sandbox (`crates/nano-os` → binary `nano-sandbox`, macOS / Linux / Windows)**

```bash
# macOS / Linux: host kernel denies reading $HOME (e.g. ~/.ssh) outside --workspace .
./target/release/nano-sandbox --workspace . -- ls "$HOME"
# -> ls: /Users/...: Operation not permitted

# Kernel blocks tampering with .git/hooks even inside a writable workspace (trust-handoff lock)
./target/release/nano-sandbox --workspace . -- touch .git/hooks/pre-commit
# -> touch: .git/hooks/pre-commit: Operation not permitted

# Inherited secrets are scrubbed by allowlist before exec (prints 0)
ANTHROPIC_API_KEY=sk-fake ./target/release/nano-sandbox --workspace . -- env | grep -c ANTHROPIC_API_KEY || true

# Inspect compiled policy (and generated Seatbelt SBPL on macOS) without executing
./target/release/nano-sandbox --explain --workspace . -- true
```

```powershell
# Windows (PowerShell): AppContainer denies host %USERPROFILE% and .git\hooks writes
.\target\release\nano-sandbox.exe --workspace . -- cmd /c dir "$env:USERPROFILE"
.\target\release\nano-sandbox.exe --workspace . -- cmd /c "echo x > .git\hooks\pre-commit"
```

**2. Track 3 — WebAssembly Capability Sandbox (`crates/nano-wasm`, macOS / Linux / Windows)**

```bash
# Runs 3 built-in binary probes (zero external .wasm files required):
# watches deterministic fuel halt an infinite loop and ResourceLimiter trap a 16 MiB memory bomb
./target/release/nano-wasm --self-test
# -> probe_noop         : Exited(0) (fuel=2, ~430 us)
# -> probe_infinite_loop: OutOfFuel (fuel=49999, ~200 us)
# -> probe_memory_bomb  : Trapped("wasm `unreachable` instruction executed") (fuel=6, ~70 us)
```

**3. Track 2 & Track 4 — Linux Container & Hardware MicroVM (Linux)**

```bash
# Track 2 (Linux): isolated UTS hostname, PID 1 reaper, detached host root (pivot_root), fresh /proc
./target/release/nano-container --workspace . --hostname sandbox-demo -- \
  sh -c 'echo "host=$(uname -n) pid=$$"; ls /; ls /proc | grep -E "^[0-9]+$"'

# Track 4 (Linux x86_64 + /dev/kvm): boots 64-bit Ring-0 guest, times 10k VMExits, verifies MMIO/IO traps
./target/release/nano-kvm --mode self-test --iters 10000
```

> **New to sandboxes?** Skip the benchmark tables below for now → run **Labs 1 & 3** in **[`docs/LABS.md`](docs/LABS.md)** (10 minutes natively on macOS, Linux, or Windows), then read **[`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md)** starting from the plain-English Layer-0 mental models.

---

## How an Agent Sandbox Is Assembled (6 Building Blocks)

Whether you are learning sandbox internals for the first time, building Agent Infra in production, or preparing for Agent Sandbox engineering interviews, every real sandbox composes the same **6 functional building blocks** before choosing a kernel/VM enforcement wall:

| Building Block | Plain-English Goal (What Goes Wrong Without It) | Agent Infra Mechanism | Textbook Module (`~220–360 LOC` core) |
| :--- | :--- | :--- | :--- |
| **1. Workspace & Trust-Handoff Fence** | Agent reads `~/.ssh` or writes `.git/hooks` / `.claude/settings.json` for delayed host RCE | Canonical paths + symlink/dangling-symlink rejection + RO carve-outs inside RW workspace | [`nano-os/policy.rs`](crates/nano-os/src/policy.rs) · [`nano-container/rootfs.rs`](crates/nano-container/src/rootfs.rs) · [`nano-wasm/wasi.rs`](crates/nano-wasm/src/wasi.rs) |
| **2. Secret & Env Scrubbing** | Agent runs `env` to steal `API_KEY` or injects `LD_PRELOAD` / `DYLD_*` | `env_clear()` allowlist (never blocklist) + zero ambient WASI env | [`nano-os/env.rs`](crates/nano-os/src/env.rs) · [`nano-wasm/wasi.rs`](crates/nano-wasm/src/wasi.rs) |
| **3. Zero-Direct-Egress Network Broker** | Agent exfiltrates repo or hits cloud metadata `169.254.169.254` via SSRF / DNS rebinding | Isolate network + host HTTP/SOCKS5 proxy (pre-DNS allowlist + post-DNS private-IP block) | [`nano-os/proxy.rs`](crates/nano-os/src/proxy.rs) · [`nano-os/linux.rs`](crates/nano-os/src/linux.rs) (`SCM_RIGHTS`) |
| **4. Resource Caps & Orphan Reaping** | Infinite loop, memory bomb, or fork bomb leaves background processes alive after exit | Wall-clock watchdog, `setrlimit`/`libproc`/Job Objects, PID 1 reaper, Wasm fuel + limiter | [`nano-os/limits.rs`](crates/nano-os/src/limits.rs) · [`nano-container/linux.rs`](crates/nano-container/src/linux.rs) · [`nano-wasm/runtime.rs`](crates/nano-wasm/src/runtime.rs) · [`nano-kvm/vcpu.rs`](crates/nano-kvm/src/vcpu.rs) |
| **5. Enforcement Wall (4 Assemblies)** | Userspace `if` checks are always bypassed; enforcement must live in kernel, VM, or silicon | Assemble blocks onto **OS LSM/MAC**, **Linux NS+`pivot_root`**, **Wasm VM**, or **KVM VT-x** | [`nano-os`](crates/nano-os/src/) · [`nano-container`](crates/nano-container/src/) · [`nano-wasm`](crates/nano-wasm/src/) · [`nano-kvm`](crates/nano-kvm/src/) |
| **6. Adversarial Eval & Break-it Labs** | Proving defenses aren't paper walls and don't break `git` / builds | 32-probe escape suite + `fio`/`sysbench`/Sightglass/same-kernel PVH + 4 Break-it Labs | [`bench/`](bench/) · [`docs/LABS.md`](docs/LABS.md) · [`catalog/VULNERABILITY_CATALOG.md`](catalog/VULNERABILITY_CATALOG.md) |

Pure OS/ABI boilerplate (`linux_uapi.rs`, `win32.rs`, `wasi_abi.rs`, `wasi_fd.rs`, `kvm_uapi.rs`, `vcpu.rs`, `uart.rs`) is cleanly separated from every core engine so you can read each sandbox mechanism top-to-bottom in one sitting.

> **Production Cloud Scale-Out (Beyond Local Single-Host):** Multi-tenant cloud Agent Infra extends these 6 blocks with two operational layers: **(1) CoW / Snapshot Workspaces** (`overlayfs`, APFS clones, git worktrees, or MicroVM `userfaultfd` snapshots for <10 ms warm restores and clean diff review instead of mutating live host folders) and **(2) Credential-Injecting Proxy & Supervisor Hardening** (injecting API tokens at the host proxy so the sandbox holds zero secrets, and confining the VMM/supervisor itself with Firecracker `jailer` or seccomp).

---

## Why 4 Separate Tracks (No Apples-to-Oranges Mixing)

Comparing a process-level OS sandbox against a container runtime or a hardware MicroVM in one flat leaderboard is misleading: they isolate at different layers of the stack and solve different threat models.

**`nano-sandbox` ships 4 independent Rust crates and evaluates each one strictly against its own peers on the recognized benchmarks for that category:**

| Track & Crate | Peer Group Compared Against | Industry Benchmarks Run | Headline Live Result (3-OS CI) |
| :--- | :--- | :--- | :--- |
| **Track 1 · Process OS**<br>`crates/nano-os` (`nano-sandbox`) | **Linux**: `srt`, `nono`, `bwrap`, `firejail`<br>**macOS**: `agent-safehouse`, `srt`, `nono`<br>**Win**: AppContainer vs bare host | `agent-escape-bench` (AEB) aligned + 4-domain `OOS` matrix · Cold Start · 10k-file Git repo · **`fio --direct=1`** · **`sysbench cpu`** | **100%** in-scope on all 3 OSes (`28/28` · `26/26` · `17/17`); **2.3 ms** Linux / **11.4 ms** macOS cold start; bare-metal `fio` (**8,544 IOPS**) & `sysbench` (**1,439 ev/s**) |
| **Track 2 · Linux Container**<br>`crates/nano-container` | **Linux**: `Docker 28 (runc strict --init)` · `Google gVisor (runsc)` | Container escape suite (`28/28` · `14/14` AEB) · Cold Start · 10k `git status` · **`fio --direct=1`** · **`sysbench cpu`** | **4.4 ms** cold start (**37×** vs Docker `160 ms`, **45×** vs gVisor `195 ms`); `git status` **23.9 ms** (**21×** vs gVisor `494 ms`); honest note: gVisor stops host 0-days |
| **Track 3 · WebAssembly VM**<br>`crates/nano-wasm` | **3-OS**: `wasmtime v52.0.1` · `wazero v1.12.0` · `wasmer v7.6.0` | **Official Bytecode Alliance `sightglass`** (`noop`, `bz2`, `pulldown-cmark`, `rust-json`) · `W01–W04` fuel/memory/WASI probes | `sg/noop` **1.3 ms** (**7.1×** vs `wasmtime`, **24×** vs `wasmer`), **1.5 MiB** bin, **4/4** caps; Cranelift JIT wins heavy compute **4×–5×** (`nano-wasm` ties `wazero`) |
| **Track 4 · Hardware MicroVM**<br>`crates/nano-kvm` | **Linux `/dev/kvm`**: `Cloud Hypervisor v55` · `QEMU-KVM 8.2` · `Firecracker v1.19` | **Same-kernel Linux PVH** (`vmlinux + initramfs`, 128 MiB RAM) boot & RSS · Bare-metal `VMExit` & MMIO/IO traps | **109.0 ms** Linux PVH boot (**66 MiB** RSS · **411 KiB** bin) vs CH `136 ms`, QEMU `212 ms`, Firecracker `221 ms`; bare-metal floor **8.95 ms** / **8.3 µs/VMExit** |

> **Metric legend**: `AEB` = probes mapped to `safety-research/agent-escape-bench` · `D1–D4` = 4 orthogonal attack domains (FS/Net, Kernel/IPC, Env, Limits) · `OOS` = Out of Scope (a competitor's stated non-goal is excluded from its denominator) · `U03 git` = real `git status` usability gate inside the sandbox · `sg/*` = official Sightglass modules · `PVH` = BIOS-free direct Linux kernel boot. Escape probes `P01–P32` live in [`catalog/VULNERABILITY_CATALOG.md`](catalog/VULNERABILITY_CATALOG.md) (`U01–U03` / `W01–W04` live in `bench/`).

---

## Track 1 — Process OS Sandbox (`crates/nano-os`)

**What it is**: Native OS process confinement with zero VM and zero container daemon — Linux Landlock LSM + arch-checked Seccomp-BPF + User/Mount/Net NS (`SCM_RIGHTS` proxy), macOS in-process Seatbelt `sandbox_init()`, and Windows zero-admin AppContainer + Job Objects.

**Benchmarks run (OS peers ONLY)**:
1. **Security**: 32-probe deterministic escape suite aligned to `agent-escape-bench` (AEB), split across `D1–D4` with competitor non-goals marked `OOS` + `U01–U03` usability gates.
2. **Performance**: Cold-start p50 (`N=30`), 10k-file Git repo scan & `git status`, standard **`fio --direct=1`**, **`sysbench cpu`**, and 30-worker concurrency stress.

![Track 1 Process OS Sandboxes Bar and Line Comparison](docs/assets/eval-os.svg)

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

- **Linux `fio` & `sysbench` parity**: `nano-os` measures **8,544 IOPS** (`224.8 MiB/s` seq write) and **1,439 ev/s** `sysbench cpu` vs bare host **8,144 IOPS** (`226.1 MiB/s`) and **1,441 ev/s** — zero VFS or compute tax.
- **Honest Track 1 trade-offs**: Shares the host OS kernel (does not stop unknown kernel 0-days); Windows per-run NTFS ACL propagation makes the 10k-file scan **8.4× slower** (`4.66 s` vs `0.55 s` bare) and saw `29/30` concurrency on Windows CI (`30/30` Linux/macOS, `0` leaked temp dirs on all 3 OSes).

---

## Track 2 — Linux Container Runtime (`crates/nano-container`)

**What it is**: Daemonless Linux container runtime (~844 LOC pure `libc`) implementing 6 unprivileged namespaces (`USER|MOUNT|PID|UTS|IPC|NET`), real `pivot_root` + `umount2("/.oldroot", MNT_DETACH)`, fresh `/proc`, PID 1 init reaper, fail-closed `setrlimit`/cgroup v2, and arch-checked Seccomp-BPF.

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

## Tracks 3 & 4 — WebAssembly VM (`nano-wasm`) & Hardware MicroVM (`nano-kvm`)

![Tracks 3 and 4 Official Sightglass Wasm and 4-VMM Same-Kernel Linux PVH](docs/assets/eval-wasm-kvm.svg)

### Track 3 — WebAssembly Capability Sandbox (`crates/nano-wasm`)

**What it is**: Cross-platform (`Linux / macOS / Windows`) WASI Preview 1 capability sandbox (~300 LOC core capability chapter + modular ABI/FD shims) built on `wasmi`, with dangling-symlink rejection, bounded FDs/stdio, zero-alloc `random_get`, deterministic fuel metering, linear memory caps, and native Sightglass `bench.start`/`bench.end` hooks.

**Benchmarks run (Wasm runtimes ONLY)**: Official Bytecode Alliance **`sightglass`** (`noop`, `bz2`, `pulldown-cmark`, `rust-json`, byte-identical across all 4 CLIs via Binaryen `wasm-merge`; `nano-wasm` also passes **4/4** on raw untouched Sightglass binaries) + `W01–W04` security probes.

| Track 3 · Wasm Engine (Linux x86_64) | `W01–W04` | `sg/noop` | `sg/bz2` | `sg/cmark` | `sg/json` | Peak RSS | Binary |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`nano-wasm` (`wasmi` interp)** | **4/4** | **1.31 ms** | 164.0 ms | 214.2 ms | 214.2 ms | **3.1 MiB** | **1.5 MiB** |
| **`wasmtime v52.0.1` (Cranelift JIT)** | **4/4** | 9.33 ms | **33.4 ms** | **33.9 ms** | 64.9 ms | 18.5 MiB | 65.6 MiB |
| **`wasmer v7.6.0` (Cranelift JIT)** | 2/2 (`W02/03 OOS`) | 32.14 ms | 34.1 ms | 65.1 ms | **64.0 ms** | 75.3 MiB | 217.1 MiB |
| **`wazero v1.12.0` (Go compiler)** | 3/3 (`W03 OOS`) | 7.45 ms | 165.0 ms | 264.2 ms | 214.8 ms | 5.4 MiB | 5.4 MiB |

- **Honest Track 3 trade-off**: `nano-wasm` leads cold start (`7.1×` vs `wasmtime`) and footprint (`42×` smaller binary), while `wasmtime`/`wasmer` Cranelift JIT dominate sustained CPU compute (`3.6×–4.5×` Linux, `6×–7×` macOS arm64).

### Track 4 — Hardware MicroVM (`crates/nano-kvm`)

**What it is**: Zero-external-VMM-crate Linux `/dev/kvm` hypervisor (~326 LOC core hypervisor loop + modular UAPI/vCPU/PVH/UART chapters) implementing both a 64-bit bare-metal Long Mode teaching engine (`VMExit` & MMIO/IO escape traps) and **modern PVH direct Linux boot** (streaming ELF64 `vmlinux` + `initramfs`, `KVM_CREATE_IRQCHIP` + `PIT2`, 16550A COM1 UART, fast i8042 reset, `SIGUSR1` watchdog).

**Benchmarks run (KVM MicroVMs ONLY)**: All 4 VMMs boot the **exact same official PVH `vmlinux-x86_64` + static C `/init` `initramfs.cpio`** in `128 MiB` RAM on `/dev/kvm`, plus bare-metal `VMExit` (`8.3 µs/exit`) and `2/2` hardware traps.

| Track 4 · KVM VMM (`/dev/kvm` Linux) | Guest Workload | Boot p50 | Boot p95 | Peak RSS | Binary |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`nano-kvm (Linux PVH)`** | **Same `vmlinux + initramfs` (128 MiB)** | **108.96 ms** | **116.01 ms** | 66.3 MiB | **411 KiB** |
| **`Cloud Hypervisor v55.0`** | Same `vmlinux + initramfs` (128 MiB) | 136.04 ms | 141.96 ms | 69.9 MiB | 7.4 MiB |
| **`QEMU-KVM 8.2.2`** | Same `vmlinux + initramfs` (128 MiB) | 212.37 ms | 217.47 ms | 150.5 MiB | 25.2 MiB |
| **`Firecracker v1.19.0`** | Same `vmlinux + initramfs` (128 MiB) | 220.70 ms | 225.16 ms | **58.6 MiB** | 3.8 MiB |
| *`nano-kvm (bare-metal floor)`* | *64-bit payload (2 MiB · no kernel)* | *8.95 ms* | *10.98 ms* | *2.2 MiB* | *411 KiB* |

- **Honest Track 4 trade-off**: `nano-kvm` boots the exact same Linux kernel faster than production VMMs in `411 KiB` because it intentionally omits `virtio-blk`/`virtio-fs`/`virtio-net` device stacks to stay textbook-readable.

---

## Architecture, Study Guide, Labs & Security Matrix

![nano-os Interception Pipeline and nano-kvm VMExit Loop](docs/assets/arch-defense-kvm.svg)

- **[`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md)** — Complete bottom-up textbook: 6 building blocks → 3-day code assembly roadmap → `nano-kvm` `730.9 ms → 109.0 ms` profiling postmortem → **12 high-frequency Agent Sandbox & Infra interview questions** mapped to exact source files.
- **[`docs/LABS.md`](docs/LABS.md)** — **4 five-minute Break-it Labs** (sabotage 1 line of defense, watch the live escape or 600 ms boot collapse, then restore the fix). Labs 1 & 3 work natively on macOS, Linux, and Windows.
- **[`catalog/VULNERABILITY_CATALOG.md`](catalog/VULNERABILITY_CATALOG.md)** — Real-world 2025–2026 sandbox CVEs mapped to deterministic probes; raw 3-OS CI datasets live in [`bench/data/`](bench/data/).

<details>
<summary><b>View Full 4-Domain Security Capability Matrix (All Tracks & OSes)</b></summary>

![4-Domain Security Capability Matrix](docs/assets/eval-security-matrix.svg)

</details>
