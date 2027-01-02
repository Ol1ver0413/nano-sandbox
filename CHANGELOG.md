# Changelog

All notable changes to `nano-sandbox` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.1] - 2026-12-31

Initial public release of `nano-sandbox` — building all four AI Agent Sandbox paradigms from first principles in pure Rust.

### Added
- **`nano-os` (`nano-sandbox`)**: Cross-platform process-level OS sandbox using Linux Landlock + Seccomp + NetNS, macOS Seatbelt (`sandbox_init`), and Windows AppContainer + Job Objects, with shared `policy`, `env`, `proxy`, and `limits` modules.
- **`nano-container`**: Daemonless Linux container runtime in pure `libc` (6 unprivileged namespaces, `MS_PRIVATE` + `tmpfs` + `pivot_root` + `umount2`, PID 1 zombie reaper, and Seccomp-BPF with `AUDIT_ARCH` enforcement).
- **`nano-wasm`**: Deterministic WebAssembly + WASI Preview 1 capability sandbox with Fuel instruction metering, `ResourceLimiter` memory caps, and symlink-safe workspace path confinement.
- **`nano-kvm`**: Zero-external-VMM-crate x86_64 `/dev/kvm` MicroVM hypervisor supporting both 64-bit bare-metal escape probes and BIOS-less PVH direct Linux `vmlinux` + `initramfs` boot (COM1 16550A UART, fast `IN 0x64 -> 0x00` i8042 reset, `SIGUSR1` watchdog).
- **Per-paradigm Benchmarks & Break-it Labs**: Cross-OS CI benchmark harnesses (`bench/`), 32-probe escape suite, Sightglass Wasm evaluation, KVM multi-VMM head-to-head (`Firecracker`, `Cloud Hypervisor`, `QEMU-KVM`), vulnerability catalog (`catalog/VULNERABILITY_CATALOG.md`), and bilingual Study Guides & Break-it Labs (`docs/`).
