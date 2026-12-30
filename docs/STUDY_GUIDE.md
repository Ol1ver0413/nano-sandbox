# nano-sandbox Engineering Study Guide

This guide explains how AI agent sandboxes work from first principles, how the four major isolation paradigms differ at the kernel and hardware level, why real-world sandboxes broke in 2025–2026, and how every module in this workspace is built and measured.

---

## 1. What a Sandbox Actually Is

A common misconception is that sandboxing an AI coding agent means parsing shell commands or adding `if path.startswith(workspace)` checks in application code. Application-level checks fail predictably: shells expand variables, compilers invoke sub-processes, Python scripts call `open()` or `ctypes`, and symbolic links resolve outside the checked prefix.

A real sandbox stops guessing in userspace and moves enforcement to a **lower privilege layer** that the untrusted process cannot bypass:

- **Userspace `if` check**: tries to predict whether code intends to touch `~/.ssh/id_ed25519`.
- **Kernel or hardware boundary**: regardless of how obfuscated the code is, reading a file or opening a socket requires a trap into the OS kernel (or a hardware `VMExit` into a hypervisor). That boundary enforces a non-bypassable policy right at the resource boundary.

![Four Sandbox Isolation Paradigms](assets/arch-four-paradigms.svg)

| Dimension | Process OS (`nano-os`) | Container (`nano-container`) | WebAssembly (`nano-wasm`) | MicroVM (`nano-kvm`) |
| :--- | :--- | :--- | :--- | :--- |
| **Enforcement layer** | Host OS kernel (LSM / Seatbelt / AppContainer) | Host Linux kernel (6 namespaces + `pivot_root` + Seccomp) | Userspace bytecode VM + WASI capability table | CPU hardware virtualization (Intel VT-x / AMD-V + EPT) |
| **Shared kernel?** | Yes | Yes (Linux only) | Yes, mediated by VM host | No (independent guest kernel) |
| **Measured cold start (Linux p50)** | `2.27 ms` (`3.43 ms` proxy) | `3.95 ms` | `1.13 ms` | `6.00 ms` (`0.60 ms` warm VM setup) |
| **Peak RSS (Linux)** | `2.2 MiB` | `2.1 MiB` | `3.2 MiB` | `2.1 MiB` |
| **Runs arbitrary host binaries?** | Yes (`git`, `python`, `cargo`) | Yes (Linux ELF) | No (`.wasm` modules only) | Yes (inside guest kernel image) |
| **Stops host kernel 0-days?** | No | No | Reduces syscall surface sharply | Yes (hardware ring boundary) |

---

## 2. Shared Control Plane (`crates/nano-os/src/`)

Before invoking any OS-specific kernel API, three shared modules eliminate the highest-frequency cross-platform failure modes.

### 2.1 Policy Canonicalization & Trust-Handoff Carve-Outs (`policy.rs`)

1. **Kernel canonicalization, never lexical strings**: `fs::canonicalize()` resolves symlinks (such as macOS `/var` -> `/private/var`) via the OS before any rule is generated. On Windows, `canonicalize_clean()` strips the verbatim `\\?\` prefix for standard drive paths so child tools and Win32 ACL APIs stay consistent.
2. **Never parse untrusted `.git` pointers (`P08`)**: Some wrappers inspect `.git` files (`gitdir: /path/to/host`) to support worktrees automatically. If an attacker writes a forged `.git` file pointing to `~/.ssh`, the wrapper grants access to the target directory (`nono` GHSA-7cwr). `nano-os` never follows paths read from untrusted workspace files.
3. **Trust-handoff protection (`P09`, `P10`, `P28`)**: Even when writes are confined strictly to the workspace, certain files inside the workspace are executed **unsandboxed** later by the developer's host tools:
   - `.git/hooks` and `.git/config` (`core.fsmonitor`, `core.sshCommand`)
   - `.claude`, `.cursor`, `.vscode` (IDE and agent hook definitions)
   - `.envrc` (`direnv` auto-executed on `cd`)
   Protecting the entire directory (not only individual files) prevents both creating absent files (CVE-2026-25725) and rename-swap attacks (`mv .claude .claude_bak && mkdir .claude`).

### 2.2 Allowlist-Only Environment Scrubbing (`env.rs`)

Inheriting `std::env::vars()` and attempting to delete a denylist of secrets fails whenever a new token name or runtime hook variable appears. `build_clean_env()` starts from an empty map (`env_clear()`), sets an immutable system-only `PATH` (`P12`), redirects `HOME`/`TMPDIR`/`USERPROFILE` to an ephemeral per-run directory (`P32`), sets `GIT_CONFIG_NOSYSTEM=1` (preventing Landlock `EACCES` on absent `/etc/gitconfig`) and `GIT_CEILING_DIRECTORIES`, and rejects execution-hijack variables (`BASH_ENV`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `JAVA_TOOL_OPTIONS`, `NODE_OPTIONS`, `SANDBOX_RUNTIME`) even if explicitly requested via `--env` (`P02`, `P11`, `P24`).

### 2.3 Pre-DNS Allowlist & Anti-SSRF Proxy (`proxy.rs`)

Network isolation is where subtle parser differentials cause severe escapes:
- **Empty allowlist = deny all (`P13`)**: An empty `--allow-host` list never fails open (fixing CVE-2025-66479).
- **Allowlist BEFORE DNS (`P15`)**: `connect_authorized()` validates and canonicalizes the requested hostname *before* calling `to_socket_addrs()`, eliminating DNS-label exfiltration (`nono` GHSA-gcpc).
- **Strict host canonicalization (`P16`)**: Rejects NUL bytes (`attacker.com\0.allowed.com`), trailing/double dots (`allowed.com.`, `allowed..com`), non-ASCII, and obfuscated numeric IPs (`0x7f000001`, `2130706433`).
- **Post-DNS anti-SSRF check (`P29`)**: Rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.169.254`), IPv6 ULA/link-local, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
- **Connection cap**: An atomic `MAX_CONCURRENT_CONNS = 128` guard prevents thread exhaustion from inside the sandbox.

---

## 3. Paradigm 1: Cross-Platform OS Sandbox (`crates/nano-os`)

![nano-os 3-OS Kernel Enforcement Layers](assets/arch-nano-os-layers.svg)

### 3.1 Linux (`linux.rs` + `limits.rs`)

Linux has no single unified sandbox syscall; `nano-os` composes five complementary primitives directly through `libc`:
1. **Unprivileged User + Mount (+ Net) Namespaces**: Sets up `uid_map`/`gid_map`, marks `/` `MS_REC | MS_PRIVATE`, and places read-only bind-mounts over `.git/hooks`, `.git/config`, `.claude`, `.cursor`, `.vscode`, and `.envrc` (creating temporary empty stubs via `StubGuard` when absent so creation returns `EROFS` and rename-swap returns `EBUSY`).
2. **TOCTOU-free `SCM_RIGHTS` Proxy Bridge (`P14`)**: Landlock ABI v4 TCP rules filter by port only, not destination IP (`nono` GHSA-6hww). Rather than using `SECCOMP_RET_USER_NOTIF` (which suffers from multi-threaded memory TOCTOU races, `nono` GHSA-vwvh), the child enters an empty `CLONE_NEWNET` (only `lo`, zero external routes), binds a loopback `TcpListener`, passes the file descriptor to the host parent over a `socketpair` via `SCM_RIGHTS`, and drops its own handle. The host proxy runs `accept()` on that fd in the host network namespace.
3. **Landlock LSM (ABI v1–v6)**: Default-deny filesystem allowlist granting read-only access to minimal system directories and `/proc/self` only (excluding `/dev/shm` and sibling `/proc/<pid>`, `P30`), read-write to workspace and `sandbox_tmp`, and `LANDLOCK_ACCESS_FS_REFER` (`P07`).
4. **Architecture-Checked Static Seccomp-BPF**: First BPF instruction verifies `seccomp_data.arch == NATIVE_ARCH` and kills mismatches (`RET_KILL`), eliminating 32-bit `int 0x80` / x32 ABI bypasses (`P18`, `nono` GHSA-vhq2). Unconditionally blocks `io_uring_*` (`P19`), `ptrace`/`process_vm_*`, `unshare`/`setns`/`bpf`/`keyctl`/`mount`, `setsid` (closing grandchild process-group escape, `P27`), `ioctl(TIOCSTI|TIOCLINUX)` (`P23`), and all disallowed socket domains (`AF_UNIX`, `SOCK_DGRAM`, `P15`/`P17`).
5. **Fail-Closed Verification & Lifecycle**: Verifies `NoNewPrivs: 1` and `Seccomp: 2` in `/proc/self/status` before `execvpe` (`P24`), sets `PR_SET_PDEATHSIG(SIGKILL)`, applies `setrlimit`, and sweeps `-child_pid` on exit or timeout.

### 3.2 macOS (`macos.rs` + `limits.rs`)

1. **In-Process `sandbox_init()` Fast Path**: Binds the loopback proxy listener while single-threaded, then invokes `setsid()`, `apply_child_rlimits()`, and `libSystem`'s `sandbox_init()` directly inside `pre_exec` before `execvp` — eliminating `/usr/bin/sandbox-exec` process spawn and temp-file overhead (`~11 ms` p50, `1.7 MiB` RSS).
2. **`(deny default)` + Last-Rule-Wins Ordering**: Never starts from `(allow default)`. Grants `file-read-metadata` on ancestor directories without exposing `$HOME` data, allows read-only system trees (including `/Library/Apple` and Xcode/CLT developer binaries so `/usr/bin/git` and `python3` run cleanly without `xcrun` shims), and places mandatory `(deny file-write* ...)` carve-outs **last** plus `(deny file-link)` (`P07`, `srt#957`).
3. **Minimal Mach Surface**: Excludes `com.apple.SecurityServer` (Keychain, `P03`), `com.apple.coreservices.launchservicesd` (`open` escape, `P21`), and `com.apple.pasteboard.1` (clipboard, `P31`).
4. **Honest XNU Resource Enforcement**: Because macOS has no cgroups and XNU ignores `RLIMIT_AS` for `mmap` allocations, `limits.rs` pairs kernel `RLIMIT_FSIZE` with an on-demand `libproc` (`proc_listpids(PROC_PGRP_ONLY)` + `proc_pid_rusage` `ri_phys_footprint`) process-group watchdog when `--max-mem-mb` or `--max-procs` is passed.

### 3.3 Windows (`windows.rs`)

1. **Ephemeral AppContainer**: Creates a per-run AppContainer profile (`CreateAppContainerProfile`) and launches the child suspended with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (`CapabilityCount = 0`). The Windows Security Reference Monitor (`SeAccessCheck`) blocks all outbound network sockets and all `%USERPROFILE%` reads by default.
2. **Minimal NTFS ACLs & Protected RO DACLs**: Grants RW ACEs only to `workspace`, `sandbox_tmp`, and `--rw`. For protected trust-handoff paths (`.git\hooks`, `.git\config`, `.claude`, `.cursor`, `.vscode`, `.envrc`), breaks workspace inheritance with `PROTECTED_DACL_SECURITY_INFORMATION`, revokes the inherited RW ACE cleanly, and grants read-only (`RX`). On `Drop`, every temporary ACE is revoked and inheritance is restored (`UNPROTECTED_DACL_SECURITY_INFORMATION`) before `DeleteAppContainerProfile`.
3. **Windows Job Objects**: Assigns the suspended child to a Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (atomic process-tree teardown on exit or `--timeout`), `ActiveProcessLimit`, `JobMemoryLimit`, and `JOB_OBJECT_UILIMIT_*` (blocking clipboard snooping `P31` and UI shatter in the kernel).

---

## 4. Paradigm 2: Linux Container From Scratch (`crates/nano-container`)

Why are containers Linux-native? Because a "container" is not a hypervisor — it is a composition of Linux kernel features (`namespaces`, `pivot_root`, `cgroups`, `seccomp`). On macOS and Windows, Docker Desktop actually runs a hidden Linux VM first.

`crates/nano-container` implements the full container runtime loop in ~450 lines of `libc` Rust:
1. `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET)` + `uid_map`/`gid_map` + `sethostname()`.
2. `fork()` so the child becomes real **PID 1** inside its own PID namespace.
3. Assembles an ephemeral `tmpfs` minimal rootfs (preserving merged-`/usr` symlinks on Ubuntu 24.04), mounts a PID-scoped `/proc` *before* detaching the old root (satisfying the Linux kernel's `fs_fully_visible()` rule), swaps `/` with `SYS_pivot_root`, and calls `umount2("/.oldroot", MNT_DETACH)` + `rmdir("/.oldroot")` so host `/` is completely unreachable (avoiding `bwrap` CVE-2026-87766).
4. Forks the payload as **PID 2** under `rlimit` / optional `cgroup v2` (`memory.max`, `pids.max`) and architecture-checked Seccomp-BPF, while PID 1 runs a real zombie reaper loop (`waitpid(-1, ...)`). When PID 1 exits or times out, the kernel atomically reaps every process in the PID namespace.

---

## 5. Paradigm 3: WebAssembly Capability Sandbox (`crates/nano-wasm`)

WebAssembly takes a fundamentally different approach: instead of letting arbitrary native machine code ask the OS kernel for syscalls and filtering them afterward, code compiles to portable Wasm bytecode whose linear memory is bounds-checked and whose **only** side effects are host functions explicitly registered in the linker (`wasi.rs`).

- **Structural zero-network**: No socket import exists in the WASI table; network escape cannot even be expressed.
- **Capability filesystem**: `path_open` accepts only preopened directory `fd = 3` (`--workspace`), rejecting absolute paths, `..`, NUL bytes, and symlinks resolving outside canonical `workspace`.
- **Deterministic CPU & memory caps**: `store.set_fuel(N)` halts an infinite loop (`loop { br 0 }`) in microseconds (`74 µs` Linux, `256 µs` macOS, `225 µs` Windows), and `StoreLimitsBuilder::memory_size()` rejects `memory.grow` bombs at exact byte granularity (`16 µs` Linux).

---

## 6. Paradigm 4: Hardware MicroVM via `/dev/kvm` (`crates/nano-kvm`)

![nano-kvm Hardware Virtualization Architecture](assets/arch-kvm-vmexit.svg)

To defend against host kernel 0-days, the guest must execute inside its own hardware-enforced privilege ring (`VMX non-root` on Intel VT-x / `SVM` on AMD-V) with Extended Page Tables (EPT/NPT) restricting physical RAM access in silicon.

`crates/nano-kvm` builds a working 64-bit Long Mode x86_64 VMM in ~420 lines of pure `libc` Rust:
1. Opens `/dev/kvm`, verifies `KVM_API_VERSION == 12`, creates a VM (`KVM_CREATE_VM`), and maps 2 MiB of anonymous host memory as guest physical RAM (`0x0000_0000..0x0020_0000`) via `KVM_SET_USER_MEMORY_REGION`.
2. Writes a real 64-bit identity paging hierarchy (`PML4` at `0x1000` -> `PDPT` at `0x2000` -> `PD` at `0x3000` with 2 MiB `PS` pages), including an intentionally unbacked mapping at `0x0040_0000` to test MMIO trapping.
3. Configures host-supported CPUID features (`KVM_GET_SUPPORTED_CPUID` -> `KVM_SET_CPUID2`) so the vCPU advertises `LM` and `PAE`, then programs 64-bit Long Mode `CR0`/`CR3`/`CR4`/`EFER`, `CS.l = 1`, `TR` 64-bit TSS, and `RIP`/`RSP`.
4. Runs `ioctl(vcpu, KVM_RUN)` in a fail-closed dispatch loop: allows only serial port `0x3F8` and benchmark port `0x3F9`, and immediately terminates the guest on any unmapped `KVM_EXIT_MMIO` (`0x0040_0000`) or unauthorized I/O port (`0x0064`).

On `ubuntu-24.04` nested virtualization CI, `nano-kvm` boots in `0.60 ms` warm (`6.00 ms` end-to-end process p50) and measures `8,829 ns/exit` across 10,001 real hardware `VMExit` round-trips — empirically illustrating why VM I/O virtualization (VirtioFS / VirtioNet) carries a per-trap hardware cost that OS sandboxes do not pay.

---

## 7. Benchmark Methodology & Reading the Results

![Cross-Repository Security Containment](assets/eval-security.svg)

![Cold-Spawn Latency Comparison](assets/eval-latency.svg)

![10,000-File Repo I/O and Peak Memory Footprint](assets/eval-io-memory.svg)

Key architectural takeaways from the verified 3-OS dataset (`bench/data/*.json`):

1. **Deny-list vs. allow-list reads**: On both Linux and macOS, `srt (default)` allows reads everywhere except explicitly listed paths (`~/.ssh`, `~/.aws`), missing custom secret paths (`16/28` Linux, `11/26` macOS). Adding explicit `denyRead` raises `srt (strict)` to `21/28` Linux and `16/26` macOS, while default-deny allowlists (`nano-os`, `nano-container`) block all ungranted host reads automatically.
2. **Runtime overhead follows implementation stack**: Pure-Rust kernel wrappers (`nano-os` `2.27 ms` / `2.2 MiB` RSS; `nano-container` `3.95 ms` / `2.1 MiB` RSS) start ~70–135x faster and use ~12–37x less memory than container daemons (`docker` `155.8 ms` / `26.5 MiB` RSS) or Node.js-hosted wrappers (`srt` `313.6 ms` / `80.9 MiB` RSS), and ~70x faster on macOS than shell-assembled profiles (`agent-safehouse` `811.3 ms`).
3. **Filesystem I/O stays near native for OS & container sandboxes**: Reading and SHA-256 hashing 10,000 files takes `176 ms` in `nano-os` and `166 ms` in `nano-container` on Linux (vs `376 ms` in `docker`), because Landlock and bind mounts operate directly inside the host VFS without FUSE or VirtioFS crossings.
4. **Windows NTFS ACL trade-off**: On Windows, `nano-os` passes `17/17` security probes and spawns `cmd.exe` in `46.1 ms`, but propagating per-run NTFS ACLs across a 10,000-file repository takes `5.18 s` (vs `0.71 s` bare). Measuring and reporting this honestly highlights a real systems trade-off between ephemeral per-run SIDs and cached workspace SIDs on NTFS.
