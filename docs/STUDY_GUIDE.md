# Bottom-Up Sandbox Engineering Study Guide

This guide walks through how **all four sandbox isolation paradigms** work from first principles, maps every defense directly to the source files in `crates/`, and explains the concrete engineering lessons uncovered by our live 3-OS benchmarks.

![Four Isolation Paradigms](assets/arch-paradigms.svg)

---

## 1. First Principle: Why `if`-Checks Always Fail

Checking paths or commands in userspace (`if path.contains(".ssh")`) tries to outsmart untrusted code at the application layer. A real sandbox stops guessing and drops the enforcement wall into a layer the untrusted process cannot bypass:

1. **Host OS Kernel LSM / MAC (`nano-os`)** — Landlock + Seccomp-BPF (Linux), Seatbelt `sandbox_init` (macOS), AppContainer + Job Objects (Windows).
2. **Linux Kernel Namespaces + `pivot_root` (`nano-container`)** — isolated mount tree, PID 1 init reaper, detached host root, network/IPC/UTS namespaces.
3. **Capability Virtual Machine (`nano-wasm`)** — WebAssembly linear memory bounds, deterministic instruction fuel, and zero ambient authority WASI Preview 1.
4. **CPU Silicon Virtualization (`nano-kvm`)** — Intel VT-x / AMD-V + Extended Page Tables (EPT) running an independent Ring-0 guest kernel.

---

## 2. Chapter-by-Chapter Code Reading Roadmap

Every crate is organized as a linear sequence of chapters with Google-style docstrings (`Summary`, `Args`, `Returns`, `Errors`, `Safety`).

### Track A — Process OS Sandbox (`crates/nano-os/src/`, ~2,620 LOC)
1. **`policy.rs`**: Kernel `canonicalize_clean()` (never parses untrusted `.git` `gitdir:` pointers, blocking `P08`), mandatory read-only trust-handoff subpaths (`.git/hooks`, `.git/config`, `.claude`, `.cursor`, `.vscode`, `.envrc`), and strict hostname normalization.
2. **`env.rs`**: `env_clear()` allowlist scrubbing secrets (`AWS_*`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`) and interpreter injection variables (`LD_PRELOAD`, `DYLD_*`, `BASH_ENV`, `JAVA_TOOL_OPTIONS`).
3. **`proxy.rs`**: Dual HTTP `CONNECT` + SOCKS5 host broker that validates the allowlist **before** DNS resolution and rejects private/loopback/link-local/IPv4-mapped IPv6 addresses (`169.254.169.254`, `::ffff:127.0.0.1`) **after** DNS resolution.
4. **`limits.rs`**: Hard wall-clock watchdogs, `setrlimit`, macOS `libproc` process-group memory/count monitoring (`ri_phys_footprint`), and `kill(-pgid, SIGKILL)` orphan cleanup.
5. **`linux.rs` / `macos.rs` / `windows.rs`**: Native kernel enforcement engines — Linux `CLONE_NEWNET` + 8-byte aligned `SCM_RIGHTS` listener handoff + Landlock ABI v1–v6 + arch-checked Seccomp-BPF; macOS in-process `(deny default)` Seatbelt; Windows ephemeral AppContainer + `PROTECTED_DACL` + Job Objects.

### Track B — Linux Container Runtime (`crates/nano-container/src/`, ~830 LOC)
1. **`rootfs.rs`**: `MS_PRIVATE` propagation lock, ephemeral `tmpfs` root with minimal RO `/usr`/`/etc`/`/dev` binds, fail-closed RO locks on workspace trust-handoff subpaths, real `pivot_root` + `umount2("/.oldroot", MNT_DETACH)` (closes `chroot` / `bwrap` host-root leaks), and fresh `/proc`.
2. **`seccomp.rs`**: First-instruction `AUDIT_ARCH` verification (kills 32-bit `int 0x80` ABI bypass `P18`) + blocks `io_uring`, `ptrace`, `bpf`, `unshare`, `mount`, `TIOCSTI`, and sockets.
3. **`linux.rs`**: 6 unprivileged namespaces (`USER|MOUNT|PID|UTS|IPC|NET`), container **PID 1** zombie reaper (kernel atomically kills the entire PID namespace when PID 1 exits), fail-closed `setrlimit`, and optional delegated `cgroup v2`.

### Track C — Capability WebAssembly Sandbox (`crates/nano-wasm/src/`, ~1,290 LOC)
1. **`wasi.rs`**: Auditable WASI Preview 1 host without opaque third-party layers:
   - `resolve_workspace_path` uses `symlink_metadata()` (never `exists()`) to reject **dangling symlinks** escaping `--workspace` on `O_CREAT`.
   - Unsigned `guest_ptr(i32) -> usize` + checked arithmetic eliminates negative-pointer wrap/panic bugs.
   - Resource bounds (`MAX_OPEN_FDS = 64`, `MAX_STDIO_BYTES = 16 MiB`, stack-buffered `fd_write`, zero-alloc in-place `random_get`) block 1-instruction host OOM DoS.
   - Native Bytecode Alliance Sightglass `bench.start` / `bench.end` timing hooks.
2. **`runtime.rs`**: Deterministic `wasmi` fuel metering (`--fuel`), byte-granular `ResourceLimiter` (`--max-mem-mb`), and hand-assembled WAT-annotated security probes.

### Track D — Hardware MicroVM VMM (`crates/nano-kvm/src/`, ~1,580 LOC)
1. **`guest.rs`**: 64-bit identity-mapped paging (`PML4 -> PDPT -> PD`, 2 MiB pages) and bare-metal payloads testing `VMExit` latency (`OUT 0x3F9`) and fail-closed MMIO/I/O-port traps.
2. **`linux_boot.rs`**: Zero-dependency **PVH direct Linux boot** loader (`XEN_ELFNOTE_PHYS32_ENTRY` + 56-byte `hvm_start_info` + E820 RAM map + `initramfs` module) streaming `PT_LOAD` segments directly from `File` into guest RAM (zero ~45 MiB heap duplication) + minimal 16550A COM1 UART (`0x3F8..=0x3FF`).
3. **`kvm.rs`**: Raw `/dev/kvm` ioctls (`KVM_CREATE_VM`, `KVM_CREATE_IRQCHIP`, `KVM_CREATE_PIT2`, `KVM_SET_CPUID2`, `KVM_RUN`), typed `#[repr(C)]` `KvmRunIo`/`KvmRunMmio` views, and a `SIGUSR1`-interruptible wall-clock watchdog (`KvmWatchdog`).

---

## 3. Deep Dive: Inside PVH Linux Boot & How We Cut Boot Latency 6.7×

![nano-os Interception Pipeline & nano-kvm VMExit Loop](assets/arch-defense-kvm.svg)

Modern MicroVMs (`Firecracker`, `Cloud Hypervisor`, and `nano-kvm`) skip legacy 16-bit BIOS and real-mode `bzImage` setup by using the **PVH (`CONFIG_PVH=y`) direct-boot contract**:

1. The VMM parses the uncompressed ELF64 `vmlinux`, streams `PT_LOAD` segments directly into guest RAM (`128 MiB`, `MADV_HUGEPAGE`), and reads the 32-bit physical entry address from ELF note `XEN_ELFNOTE_PHYS32_ENTRY` (`n_type = 18`).
2. The VMM writes a 56-byte `hvm_start_info` struct (`magic = 0x336ec578`), a 2-entry E820 RAM map, the kernel cmdline, and an `hvm_modlist_entry` pointing to `initramfs.cpio` into low RAM (`< 1 MiB`), then enters 32-bit flat protected mode (`CR0.PE = 1, PG = 0`) with `EBX = &hvm_start_info`.
3. The Linux kernel's PVH stub enables 64-bit Long Mode itself, mounts `initramfs`, runs `/init`, prints over emulated COM1 (`0x3F8`), and exits cleanly via i8042 reset (`OUT 0x64, 0xFE`).

### Engineering Case Study: From `730.9 ms / 109 MiB` Down to `109.0 ms / 66.3 MiB`
Our very first working PVH boot on GitHub Actions `/dev/kvm` took `730.9 ms` and `109 MiB` RSS (vs Firecracker `221 ms / 59 MiB` and Cloud Hypervisor `136 ms / 70 MiB`). Profiling uncovered three textbook VMM pitfalls:
- **~595 ms lost in `kb_wait()` (`IN 0x64`)**: Returning floating-bus `0xFF` on `IN 0x64` left `I8042_STR_IBF` (`bit 1`) stuck HIGH, forcing Linux's `reboot=k` path to spin **65,536×** before issuing `0xFE`. Returning `0x00` cut ~600 ms instantly.
- **~45 MiB wasted RSS**: `std::fs::read(vmlinux)` held a heap copy of the uncompressed kernel throughout `KVM_RUN`. Streaming `PT_LOAD` segments directly from `File` dropped RSS from `109 MiB` to `66.3 MiB`.
- **CMOS RTC polling (`IN 0x71`) & EPT page faults**: Returning `0x00` on port `0x71` clears `RTC_UIP`/`RTC_VRT` so Linux skips slow RTC loops, while `MADV_HUGEPAGE` cuts nested EPT violations.

---

## 4. Deep Dive: Reading Sightglass (Interpreter vs. JIT Trade-Off)

![Sightglass Wasm & 4-VMM Same-Kernel Linux PVH](assets/eval-wasm-kvm.svg)

Running the official Bytecode Alliance **Sightglass** suite (`noop`, `bz2`, `pulldown-cmark`, `rust-json`) across `nano-wasm`, `wasmtime`, `wazero`, and `wasmer` illustrates the fundamental runtime design trade-off:
- **Short-lived invocations (`sg/noop`)**: `nano-wasm` (`1.31 ms`, `3.1 MiB` RSS, `1.5 MiB` binary) beats `wasmtime` (`9.33 ms`) by **7.1×** and `wasmer` (`32.14 ms`) by **24.5×** because it executes bytecode directly without initializing a Cranelift JIT compiler pipeline.
- **Sustained CPU workloads (`bz2`, `pulldown-cmark`, `rust-json`)**: Once execution lasts tens of milliseconds, Cranelift JIT amortizes compile time and wins by **3.6×–4.5×** on Linux (`44 ms` vs `197 ms` mean) and **6×–7×** on macOS arm64. Pure-interpreter `nano-wasm` (`197 ms` Linux) remains competitive with Go's `wazero` (`215 ms` Linux) while shipping in a 42× smaller binary than `wasmtime`.

---

## 5. Choosing the Right Paradigm for Your Workload

| Workload | Recommended Paradigm | Why |
| :--- | :--- | :--- |
| Local AI coding agent (`git`, `cargo`, `pytest`, `npm`) | **`nano-os`** | Millisecond start, zero VFS overhead on 10k-file repos, native 3-OS security |
| Linux CI build / multi-tenant tool runner | **`nano-container`** | Isolated `/proc` & rootfs, atomic PID 1 cleanup, ~4 ms startup (37× faster than Docker) |
| Untrusted user plugins, formatters, short tool calls | **`nano-wasm`** | Cross-OS determinism, exact instruction fuel & byte memory caps, structural zero network |
| Untrusted multi-tenant code defending host kernel 0-days | **`nano-kvm`** / **Firecracker** / **Cloud Hypervisor** | Hardware VT-x / EPT boundary with dedicated guest Linux kernel |
