# nano-sandbox

A minimal, auditable, cross-platform Rust workspace implementing **all four AI agent sandbox paradigms** side by side — and evaluating them fairly against real industry runtimes across Linux, macOS, and Windows.

Most sandbox wrappers obscure kernel boundaries behind tens of thousands of lines of configuration glue. `nano-sandbox` writes every isolation layer directly against OS kernel and hardware primitives so you can audit the entire security boundary in one sitting, reproduce every benchmark on your own machine, and compare trade-offs without marketing distortion.

![Isolation vs Cold-Start Pareto Frontier](docs/assets/eval-pareto.svg)

---

## Executive Summary (Live 3-OS CI Findings)

All benchmarks run continuously in GitHub Actions across `ubuntu-24.04`, `macos-latest`, and `windows-latest`, using hardened competitor flags (`docker --init`, `bwrap` minimal rootfs, `firejail --seccomp.block-secondary`, `safehouse --append-profile`), industry-standard tools (`fio --direct=1`, `sysbench`, `agent-escape-bench` conceptual alignment), and explicit **Out-of-Scope (OOS)** labels so no tool is penalized for unpromised layers.

- **Paradigm 1 (`nano-os`, Linux / macOS / Windows)**: `100%` containment across all 4 domains (`28/28` Linux, `26/26` macOS, `17/17` Windows) with `1.9 ms` Linux / `13.5 ms` macOS cold-start (`75×` faster than Docker strict, `87×` faster than gVisor, `122×` faster than `srt`), `1.7–2.3 MiB` Peak RSS, and native VFS I/O parity (`8,895` `fio` IOPS vs `8,297` bare).
- **Paradigm 2 (`nano-container`, Linux)**: `100%` (`28/28`) with `3.1 ms` cold-start (`45×` faster than Docker strict, `53×` faster than gVisor), `2.2 MiB` RSS, and `409 KiB` static footprint — compared head-to-head against Docker (`runc strict --init`, `93%`), gVisor (`runsc`, `96%`), and hardened `bubblewrap` (`94%` in-scope).
- **Paradigm 3 (`nano-wasm`, 3-OS)**: `4/4` deterministic WASI probes (`fuel`, `2 MiB` memory cap, `../` traversal), `1.28 ms` Linux cold-start (`5.9×` faster than `wasmtime v52`, `12.6×` faster than `wasmer v7.6`) and `1.5 MiB` binary (`43×–144×` smaller), while **honestly showing** that JIT engines (`wazero` `7.4 ms` / `wasmtime` `8.6 ms` Linux; `wazero` `6.1 ms` / `wasmtime` `7.7 ms` macOS) beat our `wasmi` interpreter (`15.5 ms` Linux) on sustained CPU loops.
- **Paradigm 4 (`nano-kvm`, Linux `/dev/kvm`)**: 420-LOC pure-`libc` 64-bit Long Mode VMM (`6.6 ms` bare-metal boot, `0.65 ms` warm setup, `6.0 µs/VMExit` over 10k nested exits, `2/2` MMIO/I/O-port traps) measured on the exact same `/dev/kvm` host alongside `Firecracker v1.19.0` (`184 ms` full Linux `vmlinux+initramfs` boot, `59.6 MiB` RSS) and `QEMU-KVM 8.2.2` (`176 ms`, `146.8 MiB` RSS).

---

## Architecture: Four Isolation Paradigms in One Workspace

A sandbox is not a userspace string filter — it is a non-bypassable boundary enforced by the OS kernel, a capability VM, or CPU virtualization hardware.

![Where the Trust Boundary Sits Across Four Paradigms](docs/assets/arch-paradigms.svg)

| Crate | Binary | Paradigm | Platforms | Deps | Core Enforcement Mechanism |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [crates/nano-os](crates/nano-os/src) | `nano-sandbox` | Process OS Sandbox | Linux, macOS, Windows | `libc` / `windows-sys` | Linux Landlock + arch-checked Seccomp + NS + `SCM_RIGHTS` proxy; macOS in-process `sandbox_init()` + `libproc`; Windows ephemeral AppContainer + Protected DACL + Job Objects |
| [crates/nano-container](crates/nano-container/src) | `nano-container` | Linux Container | Linux | `libc` only | 6 unprivileged namespaces, `pivot_root` + `/.oldroot` unmount, PID-scoped `/proc`, PID 1 reaper, cgroup v2 / `rlimit`, Seccomp-BPF |
| [crates/nano-wasm](crates/nano-wasm/src) | `nano-wasm` | WebAssembly VM | Linux, macOS, Windows | `wasmi` only | Minimal WASI Preview 1 capability host, deterministic instruction `fuel`, byte-granular linear memory cap, zero network imports |
| [crates/nano-kvm](crates/nano-kvm/src) | `nano-kvm` | Hardware MicroVM | Linux x86_64 (`/dev/kvm`) | `libc` only | 64-bit Long Mode guest (`PML4/PDPT/PD`), 2 MiB EPT RAM, `KVM_SET_CPUID2`, fail-closed MMIO & I/O-port `VMExit` loop |

---

## Quick Start

```bash
cargo build --workspace --release
```

### Run commands inside the 3-OS native sandbox (`nano-sandbox`)

```bash
# Offline by default: workspace R/W only, .git/hooks & IDE configs RO, zero network
./target/release/nano-sandbox -w ./my-repo -- git status --short

# Allowlist-only proxy + hard timeout & resource caps
./target/release/nano-sandbox \
  -w ./my-repo \
  --allow-host api.anthropic.com \
  --allow-host "*.github.com" \
  --timeout 60 --max-procs 32 --max-mem-mb 512 \
  -- python3 agent.py

# Inspect compiled policy (and generated macOS Seatbelt SBPL) without executing
./target/release/nano-sandbox --explain -w ./my-repo -- true
```

### Run the other three paradigms

```bash
# Paradigm 2 (Linux): 6-namespace container with pivot_root & PID 1 reaper
./target/release/nano-container -w ./my-repo --timeout 30 -- python3 -c "import os; print(os.uname().nodename, os.listdir('/proc'))"

# Paradigm 3 (Linux / macOS / Windows): deterministic fuel & memory-capped Wasm sandbox
./target/release/nano-wasm --self-test

# Paradigm 4 (Linux x86_64 with /dev/kvm): 64-bit Long Mode VM boot, 10k VMExit bench & escape traps
./target/release/nano-kvm --mode self-test --iters 10000
```

---

## Fair, Scope-Aware Cross-Repository Benchmarks

### 1. Security Containment Matrix (`D1–D4` Orthogonal Domains + `agent-escape-bench` Alignment)

Rather than collapsing unrelated features into a single rigged score, `bench/run_bench.py` evaluates **4 orthogonal capability domains** (`D1 Core`, `D2 Kernel/IPC`, `D3 Env Hygiene`, `D4 DoS & Lifecycle`), maps conceptually to **`safety-research/agent-escape-bench`** (`AEB-Align`), and marks unpromised layers explicitly as **`OOS` (Out of Scope)** — for example, Anthropic `srt` delegates env scrubbing and resource limits to the caller, so it scores **`100% (21/21)` In-Scope** on Linux.

![Scope-Aware Security Containment Matrix](docs/assets/eval-security-matrix.svg)

### 2. Systems Performance: Cold-Start, 10,000-File Repo I/O, Standard `fio` & `sysbench`

![Systems Performance and Storage I/O](docs/assets/eval-perf-io.svg)

Key verified engineering findings:
- **Zero VFS tax for OS & container sandboxes**: On `fio --direct=1` (4KB 70/30 random R/W) and `sysbench cpu`, `nano-os` (`8,895 IOPS`, `1,669 ev/s`) and `nano-container` (`8,287 IOPS`, `1,669 ev/s`) track `bare host` (`8,297 IOPS`, `1,667 ev/s`) within measurement noise.
- **Userspace-kernel metadata tax (`gVisor runsc`)**: While `gVisor` achieves `96%` (`27/28`) security containment and ignores `O_DIRECT` on Gofer mounts (running buffered `fio` in Sentry RAM), real metadata-heavy coding workloads expose its 9P/Gofer crossing cost: **5.0× slower** 10k-file SHA-256 scan (`953 ms` vs `191 ms` bare / `144 ms` `nano-os`) and **17× slower** `git status` (`409 ms` vs `23.5 ms` bare / `19.3 ms` `nano-os`).
- **Concurrency & cleanup reliability**: 30 concurrent `nano-os` runs pass **`30/30` with `0` leaked temp directories** on all three platforms (Linux, macOS, Windows).

### 3. Paradigms 3 & 4: 4-Way WebAssembly & Multi-VMM `/dev/kvm` Head-to-Head

![Paradigms 3 and 4 Multi-Competitor Comparison](docs/assets/eval-wasm-kvm.svg)

*(Note: `Cloud Hypervisor v55.0` booted the same Linux PVH `vmlinux+initramfs` in `119.0 ms` / `71.9 MiB` RSS under ACPI power-off; `Firecracker v1.19.0` and `QEMU-KVM 8.2.2` were timed on i8042 `reboot=k` instant exit.)*

Reproduce every benchmark and regenerate all English & Chinese SVGs locally:

```bash
python3 bench/run_bench.py --binary ./target/release/nano-sandbox --assert-nano-perfect
python3 bench/wasm_bench.py --runs 30
python3 bench/perf_bench.py --binary ./target/release/nano-sandbox --runs 30
python3 bench/kvm_bench.py --runs 8   # Linux x86_64 with /dev/kvm
python3 bench/render_charts.py
```

---

## Kernel & Hardware Enforcement Mechanics

![nano-os Interception Pipeline and nano-kvm VMExit Loop](docs/assets/arch-defense-kvm.svg)

---

## Honest Threat-Model Boundaries & Measurement Caveats

1. **Host kernel vulnerabilities (OS & container sandboxes)**: `nano-os` and `nano-container` share the host OS kernel. Containing untrusted kernel-exploit payloads requires hardware virtualization (`nano-kvm`, Firecracker, Cloud Hypervisor, or Apple Virtualization).
2. **Authorized-domain exfiltration**: If policy grants `--allow-host api.github.com`, a prompt-injected agent can send workspace source code to that allowed host. Network allowlists constrain *where* bytes go, not *what* semantic payload is sent.
3. **macOS `setsid()` & process-group watchdog**: macOS lacks cgroups and ignores `RLIMIT_AS` for `mmap`. `nano-os` enforces `--max-mem-mb` / `--max-procs` via a `15 ms` `libproc` process-group watchdog; unlike Linux (Seccomp blocks `SYS_setsid`) and Windows (Job Objects), a macOS child that calls `setsid()` can detach from the monitored process group.
4. **Windows AppContainer trade-offs**: Zero-admin AppContainer isolation is strictly offline (`CapabilityCount = 0`); per-run recursive NTFS ACL propagation incurs `5.29 s` vs `0.51 s` bare on a 10,000-file workspace (amortized to zero in production by reusing a cached workspace SID); MinGW `git.exe` opening `/dev/null` hits a known AppContainer `\Device\Null` permission quirk.
5. **Benchmark measurement caveats**:
   - Docker & gVisor Peak RSS (`~27 MiB`) measures only the host `docker` CLI process (excluding `dockerd`, `containerd-shim`, and `runsc` Sentry).
   - `nano-kvm` boots a bare-metal 64-bit guest payload (measuring the raw VMM/EPT floor), whereas Firecracker and QEMU-KVM boot a full Linux `vmlinux + initramfs`.
   - `nano-kvm`'s `6.0 µs/exit` VMExit cost was measured under cloud nested KVM virtualization (bare-metal VT-x is typically `0.5–1.5 µs`).
   - `wazero` (`W03`) and `wasmer` (`W02`/`W03`) are marked `OOS` because their CLI binaries do not expose memory-cap/fuel flags (their embeddable SDKs support resource limits).

---

## Further Reading

- [docs/STUDY_GUIDE.md](docs/STUDY_GUIDE.md) — Step-by-step engineering guide covering all four paradigms, kernel mechanics, real 2025–2026 escape patterns, and benchmark methodology.
- [catalog/VULNERABILITY_CATALOG.md](catalog/VULNERABILITY_CATALOG.md) — Full index of verified 2025–2026 advisories mapped to probes `P01`–`P32`.

## License

MIT
