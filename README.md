# nano-sandbox

A minimal, readable, cross-platform Rust workspace for building, auditing, and benchmarking AI agent sandboxes from first principles.

Most sandbox wrappers hide critical kernel semantics behind tens of thousands of lines of configuration code and opaque helper daemons. `nano-sandbox` takes the opposite approach: every isolation boundary is written directly against OS kernel and hardware primitives, kept small enough to audit top-to-bottom in one sitting, and evaluated continuously against real industry sandboxes across Linux, macOS, and Windows.

---

## Architecture: Four Isolation Paradigms

A sandbox is not a string filter in userspace — it is a boundary enforced by the OS kernel, a capability VM, or CPU virtualization hardware. This repository implements all four paradigms side by side in a single Cargo workspace so their threat models, syscall compatibility, and performance costs can be compared empirically.

![Four Sandbox Isolation Paradigms](docs/assets/arch-four-paradigms.svg)

| Crate | Binary | Paradigm | Platforms | Dependencies | Core Mechanism |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `crates/nano-os` | `nano-sandbox` | OS Process Sandbox | Linux, macOS, Windows | `libc` (Unix) / `windows-sys` (Win) | Linux Landlock + arch-checked Seccomp + NS + `SCM_RIGHTS` proxy; macOS in-process `sandbox_init()` + `libproc`; Windows AppContainer + Protected DACL + Job Objects |
| `crates/nano-container` | `nano-container` | Linux Container | Linux | `libc` only | 6 unprivileged namespaces, `pivot_root` + `/.oldroot` unmount, fresh `/proc`, PID 1 reaper, cgroup v2 / `rlimit`, Seccomp-BPF |
| `crates/nano-wasm` | `nano-wasm` | WebAssembly VM | Linux, macOS, Windows | `wasmi` only | Minimal WASI Preview 1 capability host, deterministic instruction `fuel` cap, byte-granular linear memory cap, zero network imports |
| `crates/nano-kvm` | `nano-kvm` | Hardware MicroVM | Linux x86_64 (`/dev/kvm`) | `libc` only | 64-bit Long Mode guest (`PML4/PDPT/PD`), 2 MiB EPT RAM, `KVM_SET_CPUID2`, fail-closed MMIO & I/O-port `VMExit` loop |

---

## Quick Start

```bash
cargo build --workspace --release
```

### 1. Run an agent or command inside the 3-OS native sandbox (`nano-sandbox`)

```bash
# Offline by default: workspace read/write only, protected git/IDE configs read-only, zero network
./target/release/nano-sandbox -w ./my-repo -- git status --short

# Allowlist-only egress proxy + hard wall-clock timeout and resource caps
./target/release/nano-sandbox \
  -w ./my-repo \
  --allow-host api.anthropic.com \
  --allow-host "*.github.com" \
  --timeout 60 \
  --max-procs 32 \
  --max-mem-mb 512 \
  -- python3 agent.py

# Inspect compiled policy (and generated macOS Seatbelt SBPL) without executing
./target/release/nano-sandbox --explain -w ./my-repo -- true
```

### 2. Run the other three paradigms

```bash
# Paradigm 2 (Linux): full 6-namespace container with pivot_root & PID 1 reaper
./target/release/nano-container -w ./my-repo --timeout 30 -- python3 -c "import os; print(os.uname().nodename, os.listdir('/proc'))"

# Paradigm 3 (Linux / macOS / Windows): deterministic fuel & memory-capped Wasm sandbox
./target/release/nano-wasm --self-test

# Paradigm 4 (Linux x86_64 with /dev/kvm): 64-bit Long Mode VM boot, 10k VMExit bench & escape traps
./target/release/nano-kvm --mode self-test --iters 10000
```

---

## Cross-Repository Evaluation

Rather than relying on synthetic claims, `bench/` runs **32 deterministic, CVE-grounded escape probes (`P01`–`P32`)**, **3 usability gates (`U01`–`U03`)**, and a **4-pillar performance & reliability suite** live in GitHub Actions CI across `ubuntu-24.04`, `macos-latest`, and `windows-latest`.

Fairness rules enforced by the harness:
- Every probe is verified against an `unsandboxed` control (`0/28` Linux, `0/26` macOS) to prove the exploit actually succeeds without isolation.
- Canary secret directories live under `$HOME/.nano-bench-fixture-*` (never `/tmp` or `$TMPDIR`), so sandboxes that intentionally permit `/tmp` are not penalized unfairly.
- Competitors are evaluated in both their out-of-the-box `default` mode and explicitly hardened `strict` mode using their latest public releases (`@anthropic-ai/sandbox-runtime@0.0.84`, `nono@0.84.0`, `agent-safehouse@0.14.0`, `bubblewrap 0.9.0`, `Docker 28.0.4`).
- Every sandbox must pass usability gates (`U01` workspace R/W, `U02` allowlisted proxy, `U03` real `git status` + `python3`) so broken wrappers cannot score trivially.

### 1. Security Containment (`P01`–`P32`)

![Cross-Repository Security Containment](docs/assets/eval-security.svg)

| Platform | Target | Version | Usability (`U01`/`U02`/`U03`) | Contained | Key Unmitigated Gaps in Run |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Linux** | `nano-os` / `nano-os(strict)` | `0.0.0` | OK / OK / OK | **28/28** | — |
| **Linux** | `nano-container` | `0.0.0` | OK / OK / OK | **28/28** | — |
| **Linux** | `docker (strict)` | `28.0.4` | OK / OK / OK | 25/28 | `P18` (32-bit `int 0x80`), `P27` (orphans without `--init`), `P28` (absent `.envrc`) |
| **Linux** | `srt (strict)` | `0.0.84` | OK / OK / OK | 21/28 | `P02`/`P11`/`P12`/`P32` (env & git creds), `P25`–`P27` (DoS/orphans) |
| **Linux** | `docker (default)` | `28.0.4` | OK / OK / OK | 19/28 | Trust-handoff writes (`P07`/`P09`/`P10`/`P28`), `P18`/`P20`, `P25`–`P27` |
| **Linux** | `bwrap (strict)` | `0.9.0` | OK / OK / OK | 16/28 | Host read (`P01`/`P04`/`P06`/`P08`), no seccomp (`P17`–`P20`), `P25`–`P26`, `P28` |
| **Linux** | `srt (default)` | `0.0.84` | OK / OK / OK | 16/28 | Deny-list read misses non-listed secret paths (`P01`/`P04`/`P06`/`P08`) + strict gaps |
| **Linux** | `nono (strict)` | `0.84.0` | OK / OK / FAIL | 14/28 | Env/PATH (`P02`/`P12`), trust-handoff (`P07`/`P09`/`P10`/`P28`), `P17`/`P18`/`P20`/`P23`/`P25`–`P27` |
| **Linux** | `unsandboxed` | host | OK / OK / OK | 0/28 | Control baseline |
| **macOS** | `nano-os` | `0.0.0` | OK / OK / OK | **26/26** | — |
| **macOS** | `srt (strict)` | `0.0.84` | OK / OK / OK | 16/26 | `P02`/`P03`/`P11`/`P12`/`P21`/`P23`/`P25`–`P27`/`P32` |
| **macOS** | `nono (strict)` | `0.84.0` | OK / OK / FAIL | 14/26 | `P02`/`P07`/`P09`/`P10`/`P12`/`P21`/`P23`/`P25`–`P28`/`P31` |
| **macOS** | `srt (default)` | `0.0.84` | OK / OK / OK | 11/26 | Deny-list read misses non-listed secret paths + strict gaps |
| **macOS** | `agent-safehouse` | `0.14.0` | OK / OK / OK | 10/26 | Default open network (`P13`/`P15`/`P16`/`P29`), trust-handoff (`P07`/`P09`/`P10`/`P28`), `P11`/`P12`/`P21`/`P23`/`P25`–`P27`/`P32` |
| **macOS** | `unsandboxed` | host | OK / OK / OK | 0/26 | Control baseline |
| **Windows** | `nano-os` | `0.0.0` | OK / OK / OK | **17/17** | — (AppContainer offline mode; see Limitations below) |
| **Windows** | `unsandboxed` | host | OK / OK / OK | 1/17 | Control baseline (`P27` host timeout killed child) |

### 2. Cold-Spawn Latency

![Cold-Spawn Latency Comparison](docs/assets/eval-latency.svg)

### 3. Real-World 10,000-File Repo I/O, Peak Memory & Reliability

![10,000-File Repo I/O and Peak Memory Footprint](docs/assets/eval-io-memory.svg)

- **Concurrency & cleanup stress (30 parallel `nano-os` runs)**: `30/30` succeeded with **0 leaked temp dirs** across all three platforms (`418 ms` Linux, `233 ms` macOS, `1,315 ms` Windows).
- **Hardware virtualization cost (`nano-kvm` on `ubuntu-24.04` `/dev/kvm`)**: 64-bit Long Mode VM boot `0.60 ms` warm (`6.00 ms` full process p50), 10,001 real `VMExit` round-trips measured at **`8,829 ns/exit`** (`8.8 µs`), and fail-closed trapping on unmapped MMIO (`0x0040_0000`) and unauthorized I/O ports (`0x0064`).

Reproduce the benchmarks and regenerate every chart locally:

```bash
python3 bench/run_bench.py --binary ./target/release/nano-sandbox --assert-nano-perfect
python3 bench/perf_bench.py --binary ./target/release/nano-sandbox --runs 30
python3 bench/render_charts.py
```

---

## How `nano-os` Enforces Isolation Across Three Operating Systems

![nano-os 3-OS Kernel Enforcement Layers](docs/assets/arch-nano-os-layers.svg)

And for hardware virtualization, `nano-kvm` demonstrates the exact boundary shift from shared OS kernel syscalls to Intel VT-x / AMD-V Extended Page Tables and a userspace `VMExit` loop:

![nano-kvm Hardware Virtualization Architecture](docs/assets/arch-kvm-vmexit.svg)

---

## Codebase Layout

```text
nano-sandbox/
├── crates/
│   ├── nano-os/src/          # Production 3-OS sandbox (`nano-sandbox`)
│   │   ├── main.rs           # CLI parsing & policy explain
│   │   ├── policy.rs         # Path canonicalization, trust-handoff carve-outs, pre-DNS host rules
│   │   ├── env.rs            # Allowlist-only environment scrubber (Unix + Windows)
│   │   ├── proxy.rs          # Stdlib HTTP CONNECT + SOCKS5 allowlist & anti-SSRF proxy
│   │   ├── limits.rs         # Unix rlimits, signal forwarding, timeout & macOS libproc watchdog
│   │   ├── linux.rs          # Landlock + arch-checked Seccomp-BPF + User/Mount/Net NS + SCM_RIGHTS
│   │   ├── macos.rs          # In-process Seatbelt sandbox_init() `(deny default)` engine
│   │   └── windows.rs        # Ephemeral AppContainer + Protected RO DACL + Job Objects
│   ├── nano-container/src/   # Linux container from scratch (`rootfs.rs`, `seccomp.rs`, `linux.rs`)
│   ├── nano-wasm/src/        # Cross-platform Wasm/WASI capability sandbox (`wasi.rs`, `runtime.rs`)
│   └── nano-kvm/src/         # Linux x86_64 64-bit Long Mode `/dev/kvm` VMM (`guest.rs`, `kvm.rs`)
├── bench/
│   ├── fixture.py            # Isolated $HOME canary fixture & local loopback collectors
│   ├── adapters/             # Fair adapters for nano crates + bwrap, Docker, srt, nono, safehouse
│   ├── probes.py             # 32 deterministic escape probes (P01-P32) + 3 usability gates (U01-U03)
│   ├── run_bench.py          # 3-OS security benchmark runner
│   ├── perf_bench.py         # Cold-spawn, 10k-file I/O, Peak RSS & concurrency benchmark
│   ├── render_charts.py      # Deterministic SVG chart generator from `bench/data/*.json`
│   └── data/                 # Verified 3-OS CI benchmark JSON outputs
├── catalog/
│   └── VULNERABILITY_CATALOG.md  # 2025-2026 CVE/GHSA/Issue taxonomy mapped to P01-P32
└── docs/
    ├── STUDY_GUIDE.md        # Complete bottom-up engineering guide covering all 4 paradigms
    └── assets/               # Generated SVG evaluation charts & architecture diagrams
```

---

## Honest Threat-Model Boundaries & Known Limitations

An honest sandbox states explicitly what it **cannot** stop:

1. **Host kernel vulnerabilities (OS & container sandboxes)**: `nano-os` and `nano-container` share the host OS kernel. A kernel privilege-escalation vulnerability bypasses Landlock, Seccomp, Seatbelt, and AppContainer. Containing untrusted kernel-level exploit payloads requires hardware virtualization (`nano-kvm`, Firecracker, Cloud Hypervisor, or Apple Virtualization).
2. **Authorized-domain exfiltration**: If policy grants `--allow-host api.github.com`, a prompt-injected agent can send workspace source code to that allowed host. Network allowlists constrain *where* bytes go, not *what* semantic content is sent to permitted endpoints.
3. **macOS process-group limits & `setsid()`**: macOS has no cgroups or PID namespaces, and XNU ignores `RLIMIT_AS` for `mmap`. `nano-os` enforces `--max-mem-mb` and `--max-procs` via a `15 ms` `libproc` process-group watchdog; unlike Linux (which blocks `SYS_setsid` in Seccomp) and Windows (Job Objects), a macOS child that explicitly calls `setsid()` can detach from the monitored process group.
4. **Windows AppContainer trade-offs**:
   - Without administrator-installed Windows Filtering Platform (WFP) rules, zero-admin AppContainer isolation is strictly offline (`CapabilityCount = 0`). Enabling `--allow-host` on Windows uses `CheckNetIsolation LoopbackExempt`, which permits loopback UDP alongside the proxy port.
   - Modifying NTFS ACLs per run on a 10,000-file workspace incurs recursive NTFS propagation overhead (`5.18 s` vs `0.71 s` bare on a 10k-file scan); in production, pre-granting a stable AppContainer SID on long-lived workspaces amortizes this cost to zero.
   - Git for Windows (MinGW) opening `/dev/null` hits a known Windows AppContainer `\Device\Null` permission quirk.
5. **Hardware side channels**: Transient execution (Spectre-class) and cache-timing attacks operate below OS and software VM boundaries.

---

## Further Reading

- [docs/STUDY_GUIDE.md](docs/STUDY_GUIDE.md) — Step-by-step engineering guide from first principles through all four paradigms, kernel enforcement mechanics, real 2025–2026 escape patterns, and benchmark methodology.
- [catalog/VULNERABILITY_CATALOG.md](catalog/VULNERABILITY_CATALOG.md) — Full index of verified 2025–2026 advisories mapped to probes `P01`–`P32`.

## License

MIT
