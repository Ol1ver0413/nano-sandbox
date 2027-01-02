# Agent Sandbox Engineering Study Guide

> **Language**: **English** · [简体中文](STUDY_GUIDE_ZH.md)

A bottom-up textbook for three readers at once:
- **Beginners**: understand *why* userspace checks fail and what 6 building blocks make a real sandbox.
- **Agent Infra Engineers**: trace how those 6 blocks assemble cleanly onto OS kernels, Linux containers, WebAssembly VMs, and hardware KVM MicroVMs.
- **Agent Sandbox Interview Candidates**: master the 12 core systems-design & security questions asked in production sandbox teams — every answer anchored to exact code and measured benchmarks.

![Agent Sandbox Modular Assembly](assets/arch-modules.svg)

![Four Isolation Paradigms](assets/arch-paradigms.svg)

---

## Part 1 — Why AI Agents Need a Sandbox & The 6 Building Blocks

### Why AI Agents Need a Sandbox
Traditional software executes deterministic code written and reviewed ahead of time. An AI Agent generates and runs arbitrary shell or Python commands on the fly—one prompt injection in a repo README or one hallucinated command gives an unconfined agent full access to your `~/.ssh`, cloud API keys, `.git/hooks`, and network. A sandbox shrinks the blast radius to `--workspace` behind a non-bypassable OS, VM, or CPU silicon boundary.

![Why AI Agents Need a Sandbox](assets/why-sandbox.svg)

### Why Userspace `if`-Checks Always Fail
Checking a command string or path in application code (`if path.contains(".ssh")`) tries to outguess untrusted code at the same privilege level it runs in. Untrusted code trivially defeats string filters via:
- Path indirection (`symlink`, hardlink, `..`, relative traversal, TOCTOU rename swaps).
- Dynamic language execution (`python3 -c 'open("/Users/.../.ssh/id_rsa")'` hides the path completely).
- Direct raw syscalls (`openat(2)`, `socket(2)`, 32-bit `int 0x80` syscall numbers).

A real sandbox stops guessing and drops enforcement into a boundary the untrusted process cannot bypass: **Host OS Kernel LSM/MAC**, **Linux Namespaces + `pivot_root`**, **Capability VM (Wasm)**, or **CPU Silicon Virtualization (VT-x / AMD-V + EPT)**.

### Layer-0 Plain-English Mental Models (Read This First If You Are New)

Before touching any syscall or Rust file, lock in the 4 isolation walls in plain English:
1. **Track 1 · OS Sandbox (`nano-os`)**: The process runs directly on your host OS, but before `exec` we hand the kernel an immutable rule list ("only write inside `--workspace`, block `.git/hooks`, deny network"). Every time the process opens a file or socket, the **host OS kernel** checks those rules and returns `EACCES` / `EPERM`.
2. **Track 2 · Linux Container (`nano-container`)**: Still shares the host Linux kernel, but gives the process its own private view of the OS — its own root filesystem (`/` swapped via `pivot_root`), its own PID tree (`PID 1` + `PID 2`), its own hostname, and an empty network namespace.
3. **Track 3 · WebAssembly VM (`nano-wasm`)**: The untrusted code never makes OS syscalls at all. It executes inside a software virtual machine whose entire memory is a bounds-checked flat byte array (`linear memory`); the ONLY way it touches files or prints text is by calling explicit Rust host functions we register (WASI capabilities).
4. **Track 4 · Hardware MicroVM (`nano-kvm`)**: Your CPU's virtualization silicon (Intel VT-x / AMD-V) runs a **second, independent Linux kernel** inside an isolated slice of RAM. Whenever that guest kernel touches an I/O port or unmapped memory address, the CPU pauses the guest (`VMExit`) and hands control to our Rust `match` loop.

### Micro-Glossary (14 Core Terms Used Throughout This Guide)

| Term | Plain-English Meaning |
| :--- | :--- |
| **LSM / MAC** | Linux Security Module / Mandatory Access Control (e.g. Landlock, macOS Seatbelt) — kernel rules a process cannot drop or bypass. |
| **SBPL** | Sandbox Profile Language — macOS Seatbelt's Lisp-like policy syntax (`(deny default)`), where the **last matching rule wins**. |
| **Seccomp-BPF** | A tiny bytecode filter loaded into the Linux kernel that inspects every syscall number & CPU architecture before execution. |
| **Namespace & `pivot_root`** | Linux kernel views that isolate mounts/PIDs/network; `pivot_root` swaps `/` to a fresh `tmpfs`, and `umount2(MNT_DETACH)` drops the old host root. |
| **`SCM_RIGHTS`** | A Unix-domain-socket trick to pass an open file descriptor (here, a loopback `TcpListener`) across Linux network namespaces. |
| **TOCTOU** | *Time-of-Check to Time-of-Use* — a race where an attacker swaps a checked file with a symlink right before the kernel opens it. |
| **`setsid` / `pgid`** | Detaches a child from your terminal and makes it a process-group leader (`pgid == pid`), so `kill(-pgid, SIGKILL)` sweeps all descendants. |
| **`setrlimit` / `RLIMIT`** | POSIX per-process kernel caps on file size (`RLIMIT_FSIZE`), memory (`RLIMIT_AS`), or process count (`RLIMIT_NPROC`). |
| **`ioctl`** | Generic OS device-control syscall used here to configure Linux interfaces (`SIOCSIFFLAGS`) and drive `/dev/kvm` (`KVM_RUN`). |
| **DACL / AppContainer** | Windows NTFS Discretionary Access Control List + zero-capability sandbox SID enforced by the Windows kernel. |
| **WASI Linear Memory & Preopen** | Wasm guests pass strings as `(ptr, len)` byte offsets in a flat array; preopened `fd = 3` is the sole directory handle granted (`--workspace`). |
| **PVH** | Modern BIOS-free Linux direct-boot protocol used by Firecracker, Cloud Hypervisor, and `nano-kvm` to boot in ~100–220 ms. |
| **VMExit & EPT** | Hardware trap out of a KVM guest into our VMM loop (`VMExit`), and CPU hardware page tables locking guest RAM (`Extended Page Tables`). |
| **`P01`–`P32`** | Deterministic escape probes documented in [`catalog/VULNERABILITY_CATALOG.md`](../catalog/VULNERABILITY_CATALOG.md). |

### The 6 Functional Building Blocks of an Agent Sandbox

Every production AI coding agent sandbox solves the same six engineering problems:

| # | Building Block | Concrete Threat Stopped | Where It Lives in `nano-sandbox` |
| :-: | :--- | :--- | :--- |
| **1** | **Workspace & Trust-Handoff Fence** | Reading `~/.ssh` or poisoning `.git/hooks`, `.claude`, `.cursor`, `.vscode`, `.envrc` inside a writable repo | `nano-os/src/policy.rs`, `nano-container/src/rootfs.rs`, `nano-wasm/src/wasi.rs` |
| **2** | **Allowlist Env & Secret Scrubbing** | Leaking `AWS_*` / `ANTHROPIC_API_KEY` or hijacking loaders via `LD_PRELOAD` / `DYLD_*` / `BASH_ENV` | `nano-os/src/env.rs`, `nano-wasm/src/wasi.rs` |
| **3** | **Zero-Direct-Egress Network Broker** | Exfiltrating source code to arbitrary hosts or hitting cloud metadata `169.254.169.254` / localhost via DNS rebinding | `nano-os/src/proxy.rs`, `nano-os/src/linux.rs` (`CLONE_NEWNET` + `SCM_RIGHTS`) |
| **4** | **Resource Caps & Orphan Reaping** | Infinite loops, memory bombs, fork bombs, and background daemons surviving after agent exit | `nano-os/src/limits.rs`, `nano-container/src/linux.rs` (PID 1), `nano-wasm/src/runtime.rs` (Fuel+Limiter), `nano-kvm/src/vcpu.rs` (`KvmWatchdog`) |
| **5** | **Kernel / VM / Silicon Enforcement** | Enforcing blocks 1–4 where untrusted code cannot forge or hook the check | `macos.rs` / `linux.rs` / `windows.rs` · `nano-container` · `nano-wasm` · `nano-kvm` |
| **6** | **Adversarial Verification** | Detecting silent regressions (e.g., forgetting `umount2`, `store.limiter`, or `AUDIT_ARCH`) | `bench/run_bench.py`, [`docs/LABS.md`](LABS.md), [`catalog/VULNERABILITY_CATALOG.md`](../catalog/VULNERABILITY_CATALOG.md) |

### Local Test Baseline (Works on All 3 OSes)
Before reading code, verify your workspace compiles with zero warnings and passes all cross-platform unit tests (including `nano-kvm`'s page-table, PVH, and UART encoders even on macOS/Windows):

```bash
RUSTFLAGS="-D warnings" cargo test --workspace
cargo build --workspace --release
```

---

## Part 2 — Step-by-Step Build Guide for All 4 Sandboxes

Each of the four sandboxes has its own standalone build guide below — matching Chapters 2–5 of the Feishu coursebook 1-to-1. Pure OS/ABI boilerplate (`5a`, `6a`, `W1a/W1b`, `K2a/K2b`, `K3a`) lives in sibling files so **every core chapter reads top-to-bottom in ~220–360 lines**.

### Sandbox 1 — Process OS Sandbox (`crates/nano-os` → binary `nano-sandbox`)

![Process OS Sandbox Flow](assets/flow-os.svg)

Read the building blocks first (`Ch 0 → Ch 3a`), then read your host OS engine (`Ch 4`, `5`, or `6`), then compare the other two:

1. **Ch 0 — Assembly Entrypoint (`crates/nano-os/src/main.rs`, 231 LOC)**: `run_cli()` — parses flags, creates an ephemeral per-run `sandbox_tmp` (`HOME`/`TMPDIR`), prints `--explain`, and dispatches to the native OS engine.
2. **Ch 1 — Policy & Trust-Handoff (`crates/nano-os/src/policy.rs`, 285 LOC)**: `canonicalize_clean()` (never parses untrusted `.git` `gitdir:` pointers, stopping `P08`), `Policy::protected_paths()` (locks `.git/hooks`, `.git/config`, `.claude`, `.cursor`, `.vscode`, `.envrc`), and `Policy::is_host_allowed()` + `normalize_request_host()`.
3. **Ch 2 — Env Scrubber (`crates/nano-os/src/env.rs`, 192 LOC)**: `build_clean_env()` + `FORBIDDEN_PASSTHROUGH` — why `env_clear()` + allowlist beats denylists.
4. **Ch 3 — Host-Side Allowlist Proxy (`crates/nano-os/src/proxy.rs`, 322 LOC)**: `ProxyHandle::start_loopback()`, `spawn_on_listener()`, `handle_socks5()`, `handle_http()`, `connect_authorized()`, `is_forbidden_ip()` — validates hostnames **before** DNS and blocks loopback, RFC1918, `169.254.169.254`, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) **after** DNS.
5. **Ch 3a — Unix Limits & Orphan Reaping (`crates/nano-os/src/limits.rs`, 305 LOC)**: `apply_child_rlimits()`, `wait_with_lifecycle()`, `check_macos_pgrp_limits()` (`setsid()` + `kill(-pgid, SIGKILL)` guarantees zero surviving grandchildren; `libproc` `ri_phys_footprint` compensates for XNU ignoring `RLIMIT_AS`).
6. **Ch 4 / 5 / 6 — Native Kernel Enforcement Walls**:
   - **Ch 4 — macOS Seatbelt (`crates/nano-os/src/macos.rs`, 250 LOC)**: `generate_sbpl()`, `run()` — in-process `sandbox_init()` in `pre_exec`, `(deny file-link)`, and trailing last-rule-wins `(deny file-write*)` carve-outs.
   - **Ch 5 — Linux Landlock + Seccomp + NetNS (`crates/nano-os/src/linux.rs`, 422 LOC; UAPI/IPC in `linux_uapi.rs` `Ch 5a`)**: `run()` → `child_exec()` → `setup_namespaces()` (`CLONE_NEWNET` + 8-byte aligned `SCM_RIGHTS` listener handoff) → `apply_landlock()` (ABI v1–v6, omitting device/FIFO/UNIX-socket creation bits) → `build_seccomp_bpf()` (first-instruction `AUDIT_ARCH` check) → `verify_status()`.
   - **Ch 6 — Windows AppContainer + Job Objects (`crates/nano-os/src/windows.rs`, 356 LOC; FFI in `win32.rs` `Ch 6a`)**: `run()` → `AppContainerGuard` (ephemeral zero-capability SID + `PROTECTED_DACL` 3-pass read-only carve-outs) → `create_job_object()` → `spawn_in_appcontainer()` (spawns `CREATE_SUSPENDED` internally) → `AssignProcessToJobObject` strictly before `ResumeThread`.

- **Sandbox 1 Checkpoint**:
  - Run `./target/release/nano-sandbox --explain --workspace . -- true` and trace every line back to `policy.rs` / `macos.rs`.
  - Complete **[Lab 1 in `docs/LABS.md`](LABS.md#lab-1--nano-os-track-1-process-os-sandbox)** (works on macOS, Linux, and Windows).
  - Run `python3 bench/run_bench.py --binary ./target/release/nano-sandbox --no-industry` (Python stdlib only, ~10 s) to execute all local escape probes.

---

### Sandbox 2 — Linux Container Runtime (`crates/nano-container`, 888 LOC pure libc)

![Linux Container Runtime Flow](assets/flow-container.svg)

What Docker / `runc` actually builds underneath — in four focused files:
1. **Ch C0 — CLI (`main.rs`, 154 LOC)**: `run_cli()`, `ContainerConfig`.
2. **Ch C1 — Rootfs & `pivot_root` (`rootfs.rs`, 249 LOC)**: `setup_and_pivot()` — `MS_PRIVATE` propagation lock, minimal `tmpfs` root with RO `/usr`/`/etc`/`/dev` binds, RO workspace trust-handoff remounts, real `pivot_root` + `umount2("/.oldroot", MNT_DETACH)` (closing `chroot` host-root leaks), and fresh `/proc`.
3. **Ch C2 — Seccomp-BPF (`seccomp.rs`, 143 LOC)**: `build_filter()`, `apply()` — `AUDIT_ARCH` check (blocking 32-bit `int 0x80` syscall bypass) + blocking `io_uring`, `ptrace`, `bpf`, `unshare`, `mount`, `TIOCSTI`, and sockets.
4. **Ch C3 — Namespace & PID 1 Orchestration (`linux.rs`, 342 LOC)**: `run()` → `ns_helper()` (6 unprivileged namespaces: `USER|MOUNT|PID|UTS|IPC|NET`) → `container_pid1()` (reaps zombies; kernel atomically destroys entire PID namespace when PID 1 exits) → `exec_payload()` (`PID 2` applies `setrlimit` + Seccomp + `execvpe`).

- **Sandbox 2 Checkpoint (Linux)**:
  - Complete **[Lab 2 (`nano-container`)](LABS.md#lab-2--nano-container-track-2-linux-container-runtime)**.
  - *Cross-track comparison*: Compare `nano-os/src/linux.rs:build_seccomp_bpf()` vs. `nano-container/src/seccomp.rs:build_filter()` — why does `nano-os` conditionally allow loopback `AF_INET` sockets while `nano-container` unconditionally denies `SYS_socket`?

---

### Sandbox 3 — WebAssembly Capability VM (`crates/nano-wasm`, 1,460 LOC, all 3 OSes)

![WebAssembly Capability Sandbox Flow](assets/flow-wasm.svg)

Capability isolation without OS syscalls:
1. **Ch W0 — CLI & Built-In Probes (`main.rs`, 194 LOC)**: `run_cli()` and `--self-test` harness.
2. **Ch W1 — Capability WASI Boundary (`wasi.rs`, 314 LOC; ABI in `wasi_abi.rs` `Ch W1a`; FD I/O & libc shims in `wasi_fd.rs` `Ch W1b`)**:
   - `HostState` + `register_wasi()` (5-line assembly ToC).
   - `resolve_workspace_path()`: uses `symlink_metadata()` (never `exists()`) to reject **dangling symlinks** escaping `--workspace` on `O_CREAT`.
   - Unsigned `guest_ptr(i32) -> usize`, bounded `MAX_OPEN_FDS = 64`, `MAX_STDIO_BYTES = 16 MiB`, unified 8 KiB stack scratch buffers, zero host env vars, and **structural zero network** (no socket imports exist).
3. **Ch W2 — Fuel & Memory Limiter Runtime (`runtime.rs`, 279 LOC)**: `run_module()`, `store.limiter(...)`, deterministic `wasmi` fuel metering, and hand-assembled `probe_noop`, `probe_infinite_loop`, `probe_memory_bomb`.

- **Sandbox 3 Checkpoint (macOS / Linux / Windows)**:
  - Complete **[Lab 3 (`nano-wasm`)](LABS.md#lab-3--nano-wasm-track-3-webassembly-capability-sandbox)**.

---

### Sandbox 4 — Hardware MicroVM From Raw `/dev/kvm` (`crates/nano-kvm`, 1,644 LOC)

![Hardware MicroVM Flow](assets/flow-kvm.svg)

Read in true chapter order (`K0 → K1 → K2 → K3`):
1. **Ch K0 — CLI (`main.rs`, 228 LOC)**: `run_cli()` — bare-metal teaching modes (`--mode self-test`, `escape-probe`) vs. `--mode linux` PVH boot.
2. **Ch K1 — Guest RAM & 64-Bit Page Tables (`guest.rs`, 124 LOC)**: `write_long_mode_page_tables()` (`PML4 → PDPT → PD` 2 MiB identity map) and hand-encoded x86_64 machine code payloads testing `VMExit` latency and fail-closed MMIO/I/O-port traps.
3. **Ch K2 — Hypervisor Assembly & `KVM_RUN` Loop (`kvm.rs`, 335 LOC; UAPI/RAII in `kvm_uapi.rs` `Ch K2a`; vCPU & Watchdog in `vcpu.rs` `Ch K2b`)**:
   - `run_guest()` (2 MiB bare-metal Long Mode VM with fail-closed `KVM_EXIT_MMIO`/`KVM_EXIT_IO` traps).
   - `run_linux_pvh()` (128 MiB `MADV_HUGEPAGE` RAM, `IRQCHIP` + `PIT2`, PVH boot, COM1 UART, fast i8042 reset, `SIGUSR1` `KvmWatchdog`).
4. **Ch K3 — PVH Direct Linux Boot & 16550A Serial (`linux_boot.rs`, 321 LOC; UART in `uart.rs` `Ch K3a`)**:
   - `load_pvh_linux_from_files()` streams `PT_LOAD` segments directly from `File` into guest RAM (zero ~45 MiB heap duplication), reads `XEN_ELFNOTE_PHYS32_ENTRY`, and encodes the 56-byte `hvm_start_info` + E820 RAM map + `initramfs` module.
   - `Uart16550` (`uart.rs`) emulates COM1 (`0x3F8..=0x3FF`) with named 16550A registers and unit tests runnable on all 3 OSes.
5. **Ch K4 — VM Snapshot Save & CoW Warm Restore (`snapshot.rs`, 408 LOC)**:
   - Captures a booted Linux PVH guest on COM1 marker `NANO_SNAPSHOT_READY` into `mem.bin` + `state.bin` (IRQCHIP, PIT2, `kvmclock`, `REGS`/`SREGS`, `XSAVE`/`XCRS`, `LAPIC`, `MSRS`, `VCPU_EVENTS`, `MP_STATE`, `Uart16550`) and restores via zero-copy CoW `MAP_PRIVATE` (`restore_linux_snapshot()`), sharing the exact same `run_linux_loop()` with cold boot (`111 ms / 68 MiB → 39 ms / 12 MiB` on nested `/dev/kvm`).

- **Sandbox 4 Checkpoint**:
  - **macOS / Windows**: Run `cargo test -p nano-kvm` to execute the page-table, PVH struct, and `Uart16550` tests locally.
  - **Linux x86_64 (`/dev/kvm`)**: Run `./target/release/nano-kvm --mode self-test --iters 10000`, then complete **[Lab 4 in `docs/LABS.md`](LABS.md#lab-4--nano-kvm-track-4-hardware-microvm-vmm)**.

---

## Part 3 — Real-World Performance Case Studies

![nano-os Interception Pipeline and nano-kvm VMExit Loop](assets/arch-defense-kvm.svg)

### Case Study A: Cutting MicroVM Linux Boot 6.7× (`730.9 ms / 109 MiB → 109.0 ms / 66.3 MiB`)
Modern MicroVMs (`Firecracker`, `Cloud Hypervisor`, `nano-kvm`) skip legacy 16-bit BIOS and real-mode `bzImage` setup via **PVH (`CONFIG_PVH=y`) direct boot**: the VMM loads uncompressed ELF64 `vmlinux`, places `hvm_start_info` in low RAM (`0x7000`), and enters 32-bit flat protected mode (`CR0.PE=1, PG=0`, `EBX = &hvm_start_info`).

Our first working PVH boot on GitHub Actions `/dev/kvm` took `730.9 ms` and `109 MiB` RSS. Profiling uncovered three classic VMM bugs:
1. **~595 ms lost in `kb_wait()` (`IN 0x64`)**: Returning floating-bus `0xFF` left `I8042_STR_IBF` (`bit 1`) stuck HIGH, forcing Linux `reboot=k` to spin **65,536×** across the hardware `VMExit` boundary. Returning `0x00` cut ~600 ms immediately (reproducible in Lab 4!).
2. **~45 MiB wasted RSS**: `std::fs::read(vmlinux)` kept an uncompressed kernel copy on the host heap during `KVM_RUN`. Streaming `PT_LOAD` segments directly from `File` (`linux_boot.rs`) dropped RSS from `109 MiB` to `66.3 MiB`.
3. **CMOS RTC polling (`IN 0x71`) & EPT faults**: Returning `0x00` on port `0x71` clears `RTC_UIP`/`RTC_VRT`, while `MADV_HUGEPAGE` (`kvm_uapi.rs`) reduces nested EPT violations.

![Track 4 Hardware MicroVM Same-Kernel Linux PVH](assets/eval-kvm.svg)

### Case Study B: Sightglass Wasm — Interpreter vs. JIT Trade-Off

![Track 3 Official Sightglass Wasm Runtimes](assets/eval-wasm.svg)

Running official Bytecode Alliance **Sightglass** (`noop`, `bz2`, `pulldown-cmark`, `rust-json`) across `nano-wasm`, `wasmtime`, `wazero`, and `wasmer` quantifies the classic VM trade-off:
- **Short-lived tool calls (`sg/noop`)**: `nano-wasm` (`1.31 ms`, `3.1 MiB` RSS, `1.5 MiB` bin) beats `wasmtime` (`9.33 ms`) by **7.1×** and `wasmer` (`32.14 ms`) by **24.5×** because it skips Cranelift JIT initialization.
- **Sustained CPU compute (`bz2`/`cmark`/`json`)**: Cranelift JIT amortizes compile time and wins **3.6×–4.5×** on Linux (`44 ms` vs `197 ms` mean) and **6×–7×** on macOS arm64, while `nano-wasm` stays on par with Go's `wazero` (`215 ms` Linux).

---

## Part 4 — Agent Infra Selection & 12 Sandbox Interview Questions

### Choosing the Right Paradigm in Production

| Agent Workload | Recommended Paradigm | Why |
| :--- | :--- | :--- |
| Local AI coding agent (`git`, `cargo`, `pytest`, `npm`) | **Track 1 · `nano-os`** | Millisecond cold start, bare-metal 10k-file `fio`/`git` I/O, native 3-OS security |
| Linux CI build / short-lived multi-tenant tool runner | **Track 2 · `nano-container`** | Isolated `/proc` & rootfs, atomic PID 1 reaping, ~4.4 ms startup (37× faster than Docker) |
| Untrusted user plugins, formatters, short serverless tools | **Track 3 · `nano-wasm`** | Cross-OS determinism, exact instruction fuel & byte memory caps, structural zero network |
| Untrusted multi-tenant code defending host kernel 0-days | **Track 4 · `nano-kvm` / Firecracker / Cloud Hypervisor** (or **gVisor**) | Independent guest Ring-0 kernel + hardware VT-x/EPT (or Sentry user-space kernel) |

### 12 High-Frequency Agent Sandbox & Infra Interview Questions

Each question reflects real production incidents (2025–2026) and Staff-level systems follow-ups, mapped directly to code you can inspect in this repo:

1. **Why is "allow writes only inside the workspace" still vulnerable to host RCE?**
   *Trust-handoff escape*: Workspaces contain files host developer tools execute *unsandboxed* after the agent exits (`.git/hooks`, `.git/config`, `.claude`, `.cursor`, `.vscode`, `.envrc`). Even absent paths must be locked read-only before launch. *Staff follow-up*: a static denylist cannot cover build scripts (`Makefile`, `build.rs`, `package.json`), so cloud Agent Infra isolates writes in **CoW worktrees / snapshots** and gates promotion behind human or CI diff review.
   → Reference code: `nano-os/src/policy.rs` · [Lab 1](LABS.md#lab-1--nano-os-track-1-process-os-sandbox).

2. **How do you block DNS Rebinding and cloud metadata SSRF (`169.254.169.254`) in an egress proxy?**
   Validate the requested domain against the allowlist **before** resolving, resolve DNS once inside the host proxy, reject loopback, RFC1918, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`), IPv6 ULA (`fc00::/7`, covering AWS IPv6 IMDS `fd00:ec2::254`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) on **every** resolved IP, and dial the validated `SocketAddr` directly. *Staff follow-up*: in dual-stack cloud VPCs also block NAT64 (`64:ff9b::/96`), remember opaque `CONNECT` tunnels cannot inspect inner HTTP `Host` headers (CDN domain fronting), and upgrade this broker into a **credential-injecting proxy** so the sandbox never holds API keys at all.
   → Reference code: `nano-os/src/proxy.rs:connect_authorized()`, `is_forbidden_ip()`.

3. **On Linux, why isn't setting `HTTP_PROXY` enough to force traffic through your allowlist proxy?**
   A sandboxed process can simply unset `HTTP_PROXY` and call `connect()` to an external IP directly. The fix is isolating the child inside `CLONE_NEWNET` (only `lo`, zero external routes) and passing a loopback `TcpListener` fd back to the host proxy via `SCM_RIGHTS` — structurally impossible to bypass without `SECCOMP_RET_USER_NOTIF` TOCTOU. *Staff follow-up*: fail closed on Ubuntu 24.04+ when AppArmor restricts unprivileged userns (never silently fall back to host networking); multi-tenant cloud fleets enforce egress via `veth` + `nftables`/eBPF (`cgroup_skb`) or `AF_VSOCK` / bind-mounted `AF_UNIX` proxies.
   → Reference code: `nano-os/src/linux.rs:setup_namespaces()`, `nano-os/src/linux_uapi.rs:send_handshake()`.

4. **Why is `chroot` insecure for containers, and why is `pivot_root` alone still not enough?**
   `chroot` leaves the old root reachable via open directory fds / `..` traversal; `pivot_root` requires a `MS_REC | MS_PRIVATE` propagation lock first and swaps the host root onto `/.oldroot` — leaving the entire host disk mounted until `umount2("/.oldroot", MNT_DETACH)` detaches it (modern `runc` uses `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` to avoid creating `/.oldroot`). *Critical Staff caveat*: `MNT_DETACH` is lazy and **does not revoke already-open file descriptors** pointing to the old root (`CVE-2024-21626` class) — always set `O_CLOEXEC` / `close_range()` before `exec`.
   → Reference code: `nano-container/src/rootfs.rs:setup_and_pivot()` · [Lab 2](LABS.md#lab-2--nano-container-track-2-linux-container-runtime).

5. **How does a Linux container guarantee zero surviving background orphan processes after timeout?**
   Fork a dedicated **container PID 1** inside `CLONE_NEWPID` that spawns the untrusted payload as `PID 2` and reaps adopted zombies. When `PID 1` exits or receives `SIGKILL` from the host namespace's watchdog (note: PID 1 ignores uncaught signals sent from *inside* its own PID namespace), the kernel atomically kills every process in the namespace. *Staff follow-up*: production OCI runtimes pair this with **cgroup v2 `cgroup.kill`** / `cgroup.freeze` + `cgroup.events` (`populated 0`) for race-free teardown even outside a PID namespace.
   → Reference code: `nano-container/src/linux.rs:container_pid1()`.

6. **What are the 32-bit `int 0x80` and `x32` ABI Seccomp-BPF bypasses, and how do you stop them?**
   Linux x86_64 kernels accept legacy 32-bit syscalls (`int 0x80`, `AUDIT_ARCH_I386`) where syscall numbers differ completely, so a BPF filter must assert `seccomp_data.arch == AUDIT_ARCH_X86_64` on instruction 0. *Classic Staff kill-shot*: checking `AUDIT_ARCH_X86_64` alone **does not stop the `x32` ABI** (`nr | 0x40000000`, which still reports `AUDIT_ARCH_X86_64` on `CONFIG_X86_X32_ABI=y` kernels) — a production denylist must also reject `nr >= 0x40000000`, and production runtimes prefer **default-deny syscall allowlists** over denylists.
   → Reference code: `nano-os/src/linux.rs:build_seccomp_bpf()`, `nano-container/src/seccomp.rs:build_filter()`.

7. **Why do `RLIMIT_AS`/`RLIMIT_NPROC` fail at scale on Linux, and why do macOS and Windows need different primitives?**
   On Linux, `RLIMIT_AS` caps *virtual* address space (breaking V8/Go/JVM guard pages) per process, while `RLIMIT_NPROC` is per *host UID* (breaking concurrent sandboxes) — production Linux **must** use **cgroup v2** (`memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max`). On macOS, XNU silently ignores `RLIMIT_AS` for `mmap`, so physical footprint must be monitored via `libproc` `ri_phys_footprint` (noting polling is slightly racy and a child calling `setsid()` can leave the pgid). On Windows, spawning `CREATE_SUSPENDED` prevents a child from forking grandchildren before `AssignProcessToJobObject`.
   → Reference code: `nano-os/src/limits.rs`, `nano-os/src/windows.rs`.

8. **Why use `symlink_metadata()` instead of `Path::exists()` in WASI `O_CREAT`, and what production race still remains?**
   A **dangling symlink** inside the workspace (`link -> /etc/pwned`) makes `exists()` return `false`, tricking naive code into falling back to `parent.canonicalize()` and letting `O_CREAT` write outside the workspace. `symlink_metadata()` catches the symlink entry itself and rejects it. *Staff follow-up*: check-then-open still has a **TOCTOU symlink-swap race** if another process shares the directory — production runtimes eliminate it via Linux `openat2(dirfd, rel, RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` + `O_NOFOLLOW` or `cap-std` component-wise `openat` traversal.
   → Reference code: `nano-wasm/src/wasi.rs:resolve_workspace_path()`.

9. **Can deterministic Wasm instruction fuel metering alone stop a DoS attack?**
   No. Fuel counts *instructions*, not bytes: a single `memory.grow(65535)` opcode costs ~1 fuel while requesting 4 GiB, and fuel does not bound **hostcall wall-clock time**, **JIT compile bombs**, or `table.grow`. Production runtimes pair a memory + `table_elements` limiter (`ResourceLimiter`) and bounded host stdio/FD buffers with **epoch interruption** (low-overhead wall-clock preemption in JIT engines like Wasmtime) and AOT/bounded compilation.
   → Reference code: `nano-wasm/src/runtime.rs:run_module()` · [Lab 3](LABS.md#lab-3--nano-wasm-track-3-webassembly-capability-sandbox).

10. **Why can a 10k-file Git repo differ by an order of magnitude across OS sandboxes, gVisor, and Windows AppContainer?**
    Every filesystem boundary has a physics cost: Linux Landlock / macOS Seatbelt run inline inside the host kernel VFS (zero extra hop); gVisor intercepts every `stat()`/`open()` through its user-space Sentry + Gofer IPC (paying a large metadata tax in exchange for stopping host kernel 0-days; newer gVisor DirectFS narrows this, just as MicroVMs trade `virtio-fs` FUSE tax vs `virtio-blk` ext4); ephemeral Windows AppContainer pays for per-run SID creation + recursive `O(N)` NTFS DACL rewrite/revoke (avoided in prod via persistent workspace SIDs or Hyper-V).

11. **How do MicroVMs (e.g. Firecracker, Cloud Hypervisor) boot Linux in ~100–220 ms — and how do cloud platforms get <10 ms?**
    Cold boot uses BIOS-free **PVH (`CONFIG_PVH=y`) direct boot** (or x86_64 `boot_params` zero-page): loading uncompressed ELF64 `vmlinux` directly into guest RAM, writing `hvm_start_info` + E820 map + `initramfs`, and entering protected mode at `XEN_ELFNOTE_PHYS32_ENTRY`. *Staff production pillars*: **(a) `jailer` isolation** sandboxes the host VMM process itself (`chroot`/seccomp/unprivileged UID/cgroups) because device emulation is the #1 VM-escape target; **(b) Snapshot Restore** achieves <10 ms warm starts via CoW `mmap` + `userfaultfd` demand paging + **`vmgenid`/CSPRNG reseeding** so cloned VMs never reuse RNG state.
    → Reference code: `nano-kvm/src/linux_boot.rs:load_pvh_linux_from_files()`, `nano-kvm/src/snapshot.rs`.

12. **How can a single unemulated legacy I/O port byte (`IN 0x64`) add hundreds of milliseconds to MicroVM boot-to-exit latency?**
    In the **`reboot=k` shutdown/reset phase**, Linux calls `kb_wait()`, polling port `0x64` up to 65,536× waiting for `I8042_STR_IBF` (`bit 1`) to clear. Returning floating-bus `0xFF` keeps `bit 1` HIGH and triggers 65,536 hardware `VMExit` round-trips (adding ~100–150 ms on bare metal and ~550–600 ms on nested KVM). Returning `0x00` exits on read #1 — and keeping the emulated device surface minimal is equally a core security invariant.
    → Reference code: `nano-kvm/src/kvm.rs:run_linux_pvh()` · [Lab 4](LABS.md#lab-4--nano-kvm-track-4-hardware-microvm-vmm).
