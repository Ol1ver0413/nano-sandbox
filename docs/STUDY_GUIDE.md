# nano-sandbox Engineering Study Guide

This guide explains how AI agent sandboxes work from first principles, how the four major isolation paradigms differ at the kernel and hardware level, why real-world sandboxes broke in 2025–2026, and how every module in this workspace is built and evaluated fairly against industry runtimes.

---

## 1. What a Sandbox Actually Is

A common misconception is that sandboxing an AI coding agent means parsing shell strings or writing `if path.startswith(workspace)` checks in application code. Application-level checks fail predictably: shells expand variables, compilers invoke sub-processes, Python scripts call `open()` or `ctypes`, and symbolic links resolve outside the checked prefix.

A real sandbox stops guessing in userspace and moves enforcement to a **lower privilege layer** that untrusted code cannot bypass. Regardless of how obfuscated a payload is, reading `~/.ssh/id_ed25519` or opening a TCP socket requires trapping into the OS kernel (`openat` / `connect`) or triggering a hardware `VMExit` into a hypervisor.

![Where the Trust Boundary Sits Across Four Paradigms](assets/arch-paradigms.svg)

| Dimension | Process OS (`nano-os`) | Linux Container (`nano-container`) | WebAssembly (`nano-wasm`) | MicroVM (`nano-kvm`) |
| :--- | :--- | :--- | :--- | :--- |
| **Enforcement layer** | Host OS kernel (Landlock / Seatbelt / AppContainer) | Host Linux kernel (6 NS + `pivot_root` + Seccomp) | Userspace capability VM + WASI table | CPU hardware virtualization (VT-x / AMD-V + EPT) |
| **Shared host kernel?** | Yes | Yes (Linux only) | Yes, mediated by host | No (independent guest Ring 0) |
| **Measured cold start (Linux p50)** | `1.90 ms` (`2.66 ms` proxy) | `3.13 ms` | `1.28 ms` (`noop.wasm`) | `6.61 ms` bare-metal (`0.65 ms` warm) / `184 ms` Firecracker Linux |
| **Peak RSS (Linux)** | `2.3 MiB` | `2.2 MiB` | `3.2 MiB` | `2.1 MiB` (`nano-kvm`) / `59.6 MiB` Firecracker |
| **Runs arbitrary host binaries?** | Yes (`git`, `python`, `cargo`) | Yes (Linux ELF) | No (`.wasm` modules only) | Yes (inside guest kernel image) |
| **Stops host kernel 0-days?** | No | No | Shrinks syscall surface sharply | Yes (hardware ring boundary) |

---

## 2. Shared Control Plane (`crates/nano-os/src/`)

Before invoking any OS-specific kernel API, three zero-dependency shared modules eliminate the highest-frequency cross-platform failure modes.

### 2.1 Path Canonicalization & Trust-Handoff Protection (`policy.rs`)

1. **Kernel canonicalization**: `fs::canonicalize()` resolves symlinks (such as macOS `/var` -> `/private/var`) via the OS before generating rules. On Windows, `canonicalize_clean()` strips the verbatim `\\?\` prefix for ordinary drive paths so Win32 ACL APIs and child tools agree.
2. **Never parse untrusted `.git` pointers (`P08`)**: Some wrappers read `.git` files (`gitdir: /path`) to support worktrees automatically; a forged `.git` file pointing to `~/.ssh` tricks the wrapper into granting host access (`nono` GHSA-7cwr). `nano-os` never follows paths read from untrusted workspace files.
3. **Trust-handoff carve-outs (`P09`, `P10`, `P28`)**: Even when writes stay inside the workspace, files such as `.git/hooks`, `.git/config`, `.claude`, `.cursor`, `.vscode`, and `.envrc` are later executed **unsandboxed** by host developer tools. Protecting the entire directory (and stubbing absent targets on Linux/Windows) blocks both absent-file creation (CVE-2026-25725) and rename-swap attacks (`mv .claude .claude_bak && mkdir .claude`).

### 2.2 Allowlist-Only Environment Scrubbing (`env.rs`)

Starting from `env_clear()` eliminates secret leakage whenever new API tokens appear. `build_clean_env()` sets an immutable system-only `PATH` (`P12`), redirects `HOME`/`TMPDIR`/`USERPROFILE` to an ephemeral per-run directory (`P32`), sets `GIT_CONFIG_NOSYSTEM=1` so `git status` works cleanly under strict Landlock, and rejects execution-hijack variables (`BASH_ENV`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `JAVA_TOOL_OPTIONS`, `NODE_OPTIONS`, `SANDBOX_RUNTIME`) even if explicitly requested (`P02`, `P11`, `P24`).

### 2.3 Pre-DNS Allowlist & Anti-SSRF Proxy (`proxy.rs`)

- **Empty allowlist = deny all (`P13`)**: Eliminates empty-list fail-open (CVE-2025-66479).
- **Allowlist BEFORE DNS (`P15`)**: Validates and canonicalizes hostnames before calling `to_socket_addrs()`, stopping DNS-label exfiltration (`nono` GHSA-gcpc) and parser differentials (`P16`: NUL bytes, trailing/double dots, obfuscated integer IPs).
- **Post-DNS anti-SSRF (`P29`)**: Blocks loopback, RFC1918 private subnets, CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.169.254`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`), with a 128-connection concurrency cap.

---

## 3. Kernel & Hardware Enforcement Across All Four Paradigms

![nano-os Interception Pipeline and nano-kvm VMExit Loop](assets/arch-defense-kvm.svg)

### 3.1 Paradigm 1: `crates/nano-os` (Linux · macOS · Windows)

- **Linux (`linux.rs` + `limits.rs`)**: Unprivileged User/Mount/Net namespaces + RO bind mounts (with `StubGuard` for absent files) + TOCTOU-free `SCM_RIGHTS` loopback proxy fd handoff (avoiding `SECCOMP_RET_USER_NOTIF` memory races, `P14`) + Landlock ABI v1–v6 default-deny allowlist (`LANDLOCK_ACCESS_FS_REFER`, `/proc/self` only) + architecture-pinned Seccomp-BPF (first instruction checks `seccomp_data.arch`, blocking 32-bit `int 0x80` `P18`, `io_uring` `P19`, `ptrace`, `setsid` `P27`, `TIOCSTI` `P23`) + pre-`exec` `/proc/self/status` verification (`NoNewPrivs: 1`, `Seccomp: 2`).
- **macOS (`macos.rs` + `limits.rs`)**: Single-threaded proxy bind followed by in-process `sandbox_init()` inside `pre_exec` (no `/usr/bin/sandbox-exec` fork overhead; `13.5 ms` p50, `1.7 MiB` RSS), `(deny default)` with last-rule-wins protected-path denies and `(deny file-link)`, stripped Mach IPC surface (excluding `SecurityServer`, `launchservicesd`, `pasteboard.1`), and on-demand `libproc` process-group memory/proc watchdog.
- **Windows (`windows.rs`)**: Zero-admin ephemeral AppContainer (`CapabilityCount = 0`), minimal workspace/tmp NTFS ACEs, two-step `PROTECTED_DACL_SECURITY_INFORMATION` read-only locks on trust-handoff paths restored atomically on `Drop`, and Job Objects (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit`, `JobMemoryLimit`, `JOB_OBJECT_UILIMIT_*`).

### 3.2 Paradigm 2: `crates/nano-container` (Linux)

Containers are Linux-native compositions of kernel primitives (on macOS/Windows, Docker Desktop runs a hidden Linux VM first). `nano-container` (~450 LOC `libc`) calls `unshare` across 6 namespaces (`USER|NS|PID|UTS|IPC|NET`), forks real **PID 1**, mounts a PID-scoped `/proc` *before* detaching the old root (satisfying `fs_fully_visible()`), swaps `/` via `SYS_pivot_root` + `umount2("/.oldroot", MNT_DETACH)` + `rmdir("/.oldroot")`, and runs the payload as PID 2 under Seccomp-BPF while PID 1 reaps zombies atomically.

### 3.3 Paradigm 3: `crates/nano-wasm` (3-OS Capability VM)

Instead of intercepting native syscalls after the fact, WebAssembly compiles code to bounds-checked bytecode whose only side effects are host functions explicitly registered in the linker (`wasi.rs`). Zero network imports exist; `path_open` accepts only preopened `fd = 3` (`--workspace`) after rejecting `..` and symlinks escaping canonical root; `store.set_fuel(N)` and `StoreLimitsBuilder::memory_size()` halt CPU loops and `memory.grow` bombs deterministically across Linux, macOS, and Windows.

### 3.4 Paradigm 4: `crates/nano-kvm` (Linux x86_64 `/dev/kvm`)

To stop host kernel 0-days, guest execution must move into hardware `VMX non-root` / `SVM` with Extended Page Tables (EPT/NPT). `nano-kvm` (~420 LOC pure `libc`) maps 2 MiB guest physical RAM, constructs 64-bit Long Mode identity page tables (`PML4 -> PDPT -> PD` 2 MiB pages, intentionally leaving `0x0040_0000` unbacked for MMIO trap tests), configures `KVM_SET_CPUID2` + 64-bit TSS, and runs a fail-closed `KVM_RUN` loop (`0x3F8` serial, `0x3F9` benchmark counter, immediate `BlockedMmio` / `BlockedIoPort` exit on any unauthorized access).

---

## 4. Benchmark Methodology & Reading the Results

![Isolation vs Cold-Start Pareto Frontier](assets/eval-pareto.svg)

![Scope-Aware Security Containment Matrix](assets/eval-security-matrix.svg)

![Systems Performance and Storage I/O](assets/eval-perf-io.svg)

![Paradigms 3 and 4 Multi-Competitor Comparison](assets/eval-wasm-kvm.svg)

### Methodology Rules (Avoiding Rigged Benchmarks)

1. **Scope-aware evaluation**: Security probes are partitioned into 4 orthogonal domains (`D1 Core`, `D2 Kernel/IPC`, `D3 Env`, `D4 Limits`) with conceptual mapping to `safety-research/agent-escape-bench`. Tools are never penalized on domains outside their documented scope (`srt`, `nono`, `safehouse`, `bwrap` have `OOS` clearly marked).
2. **Hardened competitor configurations**: Every strict baseline uses its real recommended flags (`docker --init`, `bwrap` minimal rootfs without `--ro-bind / /`, `firejail --seccomp.block-secondary`, `safehouse --append-profile`, `gVisor --runtime=runsc`).
3. **Standard systems workloads**: Alongside 10,000-file repository scanning and `git status`, Linux CI runs industry-standard `fio --direct=1` (4KB 70/30 random R/W IOPS & 128KB sequential write) and `sysbench cpu` (prime=20000) with dentry-cache warmup before timing `bare host`.
4. **Honest trade-off reporting**:
   - **gVisor `O_DIRECT` behavior**: Sentry ignores `O_DIRECT` on Gofer mounts (running buffered `fio` in memory), while real 10k-file metadata scans are `5.0×` slower (`953 ms`) and `git status` is `17×` slower (`409 ms`).
   - **Wasm interpreter vs JIT**: `nano-wasm` (`wasmi`) leads cold start (`1.28 ms`), RSS (`3.1 MiB`), and binary size (`1.5 MiB` vs `65.6 MiB` `wasmtime` / `217 MiB` `wasmer`), while JIT runtimes (`wazero`, `wasmtime`) win sustained compute (`compute_2m`).
   - **KVM bare-metal vs Linux kernel**: `nano-kvm` (`6.6 ms`) measures the minimal VMM + EPT hardware floor without a Linux kernel; `Firecracker v1.19.0` (`184 ms`, `59.6 MiB` RSS), `Cloud Hypervisor v55.0` (`119 ms` on ACPI power-off, `71.9 MiB` RSS), and `QEMU-KVM 8.2.2` (`176 ms`, `146.8 MiB` RSS) boot a full Linux PVH `vmlinux + initramfs`.
   - **Windows NTFS ACL propagation**: Per-run recursive NTFS ACL setup on 10,000 files takes `5.29 s` vs `0.51 s` bare; caching a stable AppContainer SID per long-lived workspace amortizes this cost to zero in production.
