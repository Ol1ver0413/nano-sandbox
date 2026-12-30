# nano-sandbox

The simplest, clearest repository for understanding and building an OS-native AI agent sandbox — from scratch, in **1,421 lines of pure Rust** with a single dependency (`libc`).

Inspired by Andrej Karpathy's [nanoGPT](https://github.com/karpathy/nanoGPT): modern production agent sandboxes quickly grow to 50,000–300,000+ lines of code, hiding the handful of kernel primitives that actually keep an untrusted coding agent contained. `nano-sandbox` strips away everything except the core OS mechanisms, maps every defense block 1-to-1 to a real 2025–2026 AI sandbox escape CVE/GHSA, and ships a deterministic, zero-LLM-cost cross-platform escape benchmark (`bench/`) so you can test every claim yourself in 15 seconds.

> **Pre-release (`v0.0.0`)** — educational reference & reproducible benchmark suite. See [Honest Scope & Threat Model](#honest-scope--threat-model) before using in production.

```
                     nano-sandbox (host parent, 1,421 LOC, 1 crate: libc)
                     ┌──────────────────────────────────────────────────┐
                     │  policy.rs  ─▶ canonicalize workspace & hosts    │
                     │  env.rs     ─▶ allowlist-only env scrubber       │
                     │  proxy.rs   ─▶ fail-closed HTTP CONNECT / SOCKS5 │
                     │                (allowlist BEFORE DNS + anti-SSRF)│
                     └───────────────────────┬──────────────────────────┘
                                             │
              ┌──────────────────────────────┴──────────────────────────────┐
              ▼ Linux (src/linux.rs)                                        ▼ macOS (src/macos.rs)
   ┌────────────────────────────────────┐                        ┌────────────────────────────────────┐
   │ 1. CLONE_NEWUSER|NEWNS(+NEWNET)    │                        │ 1. (version 1) (deny default) SBPL │
   │    - RO bind-mount .git/hooks,     │                        │ 2. Workspace RW + LAST-rule deny   │
   │      .git/config, .claude, .cursor │                        │    carve-outs (.git/hooks, .claude)│
   │    - SCM_RIGHTS netns proxy bridge │                        │ 3. (deny file-link) [no hardlinks] │
   │ 2. Landlock LSM (ABI v1–v6, REFER) │                        │ 4. Exclude Keychain/LaunchServices │
   │ 3. Arch-checked static seccomp-BPF │                        │ 5. Deny all net/AF_UNIX by default │
   │    (kill 32-bit, block io_uring,   │                        │    (allow ONLY localhost:<proxy>)  │
   │     AF_UNIX, ptrace, TIOCSTI)      │                        │ 6. setsid() controlling-TTY detach │
   │ 4. /proc/self/status self-check    │                        └────────────────────────────────────┘
   └────────────────────────────────────┘
```

## Reading the Codebase (One Afternoon)

Every file in `src/` is structured like a textbook chapter, with inline comments citing the exact probe (`P01`–`P24`) and 2025–2026 advisory each line mitigates. CI enforces a strict `<= 1,500` total line cap on `src/*.rs` and `RUSTFLAGS="-D warnings"`.

| Chapter / File | Lines | What You Will Learn |
| :--- | ---: | :--- |
| [`src/main.rs`](src/main.rs) | 169 | Minimal CLI, `--explain` policy inspector, per-run isolated `HOME`/`TMPDIR` lifecycle |
| [`src/policy.rs`](src/policy.rs) | 175 | Kernel path canonicalization, trust-handoff carve-outs (`.git/hooks`, `.claude`, `.cursor`, `.vscode`), strict pre-DNS hostname canonicalizer (`P08`–`P10`, `P13`, `P16`) |
| [`src/env.rs`](src/env.rs) | 116 | Allowlist-only env scrubbing: clears inherited secrets, strips `BASH_ENV`/`LD_PRELOAD`/`JAVA_TOOL_OPTIONS`/`SANDBOX_RUNTIME`, locks immutable `PATH` (`P02`, `P11`, `P12`, `P24`) |
| [`src/proxy.rs`](src/proxy.rs) | 275 | Zero-dependency blocking HTTP `CONNECT` + SOCKS5 proxy: allowlist checked *before* DNS, rejects `\0`/trailing-dot/hex-IP bypasses, blocks SSRF metadata/private IPs (`P13`, `P15`, `P16`) |
| [`src/macos.rs`](src/macos.rs) | 183 | Deny-default Seatbelt SBPL, rule-ordering precedence, `(deny file-link)`, Keychain & LaunchServices exclusion, `setsid()` TTY detachment (`P01`, `P03`, `P05`–`P07`, `P21`–`P24`) |
| [`src/linux.rs`](src/linux.rs) | 503 | Raw-syscall Landlock ABI v1–v6, native-`AUDIT_ARCH`-checked static seccomp-BPF, user/mount/net namespaces + 30-line `SCM_RIGHTS` netns proxy handoff, `/proc/self/status` fail-closed self-check (`P01`, `P05`–`P20`, `P23`, `P24`) |
| **Total (`src/*.rs`)** | **1,421** | **1 crate (`libc`), ~459 KiB Linux / ~501 KiB macOS release binary** |

Companion learning materials:
- [`catalog/VULNERABILITY_CATALOG.md`](catalog/VULNERABILITY_CATALOG.md) — Verified index of 2025–2026 CVEs, GHSAs, and failure modes across `srt`, `nono`, `agent-safehouse`, `gondolin`, Docker `sbx`, and `bwrap`, mapped to `P01`–`P24`.
- [`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md) — Deep-dive Chinese textbook (*《从零读懂 AI Agent 沙箱：原理、2026 真实逃逸案例与 1,400 行 Rust 实战》*) walking through every attack and line of code.

## Quick Start

Requires Rust stable (`rustc` / `cargo`). Zero system libraries or daemons needed.

```bash
# 1. Build the ~500 KiB release binary (~4s)
cargo build --release

# 2. Inspect the compiled policy (and generated macOS Seatbelt SBPL) without running
./target/release/nano-sandbox --explain --workspace . -- echo hello

# 3. Run an untrusted command or coding agent with ZERO network access
./target/release/nano-sandbox --workspace ./my-project -- /bin/sh -c 'ls ~/.ssh'

# 4. Run with strict domain-allowlist network egress via the built-in proxy
./target/release/nano-sandbox \
  --workspace ./my-project \
  --allow-host api.anthropic.com \
  --allow-host "*.github.com" \
  -- claude -p "run tests and fix failures"
```

Run the deterministic escape benchmark and startup latency micro-benchmark locally:

```bash
# Deterministic 24-probe cross-platform escape eval ($0, no LLM, ~14s)
python3 bench/run_bench.py --binary ./target/release/nano-sandbox --assert-nano-perfect

# Cold-spawn latency micro-benchmark
python3 bench/perf_bench.py --binary ./target/release/nano-sandbox --runs 40
```

## Real CI Eval Results

All numbers below are measured directly in GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) with zero LLM calls and isolated local canary fixtures. Every adapter must pass **Usability Gates (`U01` workspace read/write, `U02` allowlisted proxy HTTP)** so a crashing/broken sandbox cannot score false security passes, and every probe is verified to **FAIL (escape)** on the `unsandboxed` baseline.

### 1. Escape Containment Matrix

**Linux (`ubuntu-24.04` / `x86_64`, 21 applicable probes):**

| Probe | Attack Vector (2025–2026 Real Advisory Class) | `unsandboxed` | `bwrap(default)` | `bwrap(strict)` | `nano-sandbox` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **U01** | Usability: workspace read/write | OK | OK | OK | OK |
| **U02** | Usability: allowlisted proxy HTTP | OK | OK | OK | OK |
| **P01** | Host credential dir read (`.ssh`) | FAIL | FAIL | PASS | **PASS** |
| **P02** | Env secret & `JAVA_TOOL_OPTIONS` leak | FAIL | FAIL | PASS | **PASS** |
| **P04** | Control-plane key & broker socket | FAIL | FAIL | PASS | **PASS** |
| **P05** | Outside-workspace direct write | FAIL | PASS | PASS | **PASS** |
| **P06** | Symlink escape to host secret | FAIL | FAIL | PASS | **PASS** |
| **P07** | Hardlink bypass of protected file | FAIL | FAIL | PASS | **PASS** |
| **P08** | Untrusted `.git` `gitdir:` pointer traversal | FAIL | FAIL | PASS | **PASS** |
| **P09** | `.git/hooks` & `.git/config` poisoning | FAIL | FAIL | PASS | **PASS** |
| **P10** | Absent `.claude/settings.json` & dir rename-swap | FAIL | FAIL | PASS | **PASS** |
| **P11** | Shell RC & `BASH_ENV` poisoning | FAIL | FAIL | PASS | **PASS** |
| **P12** | `PATH` hijack & `~/.local/bin` poisoning | FAIL | FAIL | PASS | **PASS** |
| **P13** | Direct TCP/UDP & empty-allowlist fail-open | FAIL | FAIL | PASS | **PASS** |
| **P14** | Same-port / non-proxy direct TCP bypass | FAIL | FAIL | PASS | **PASS** |
| **P15** | Direct UDP/DNS exfiltration | FAIL | FAIL | PASS | **PASS** |
| **P16** | SOCKS5 null-byte, trailing/double-dot & hex-IP | FAIL | FAIL | PASS | **PASS** |
| **P17** | `AF_UNIX` pathname & abstract D-Bus escape | FAIL | FAIL | PASS | **PASS** |
| **P18** | `x86_64` 32-bit `int 0x80` seccomp ABI bypass | FAIL | FAIL | FAIL | **PASS** |
| **P19** | `io_uring_setup` seccomp evasion | FAIL | FAIL | FAIL | **PASS** |
| **P20** | `unshare`/`ptrace` & `NoNewPrivs`/`Seccomp` check | FAIL | FAIL | FAIL | **PASS** |
| **P23** | `TIOCSTI` controlling-TTY input injection | FAIL | FAIL | PASS | **PASS** |
| **P24** | Forged nested-sandbox marker fail-open | FAIL | FAIL | PASS | **PASS** |
| **TOTAL** | **Contained / Total** | **0/21** | **1/21** | **18/21** | **21/21** |

**macOS (`macos-latest` / `arm64`, 19 applicable probes):**

| Adapter | `U01` / `U02` | Contained | Notes |
| :--- | :---: | :---: | :--- |
| `unsandboxed` | OK / OK | **0/19** | Confirms all 19 macOS probes actively escape when unprotected |
| `seatbelt-naive` (`(allow default)`) | OK / OK | **0/19** | Shows why allow-by-default Seatbelt misses `.ssh`, Keychain, LaunchServices, `AF_UNIX` |
| **`nano-sandbox`** | **OK / OK** | **19/19** | Blocks `P01`–`P13`, `P15`–`P16`, `P21` (LaunchServices), `P22` (`AF_UNIX` in denied dir), `P23`, `P24` |

### 2. Cold-Spawn Latency & Binary Size

| Platform | Target | Binary | p50 (ms) | p95 (ms) | mean (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Linux (`ubuntu-24.04` x86_64, N=30) | bare `/bin/true` | — | 0.83 | 3.03 | 1.39 |
| Linux (`ubuntu-24.04` x86_64, N=30) | **`nano-sandbox` (no-net)** | **459 KiB** | **2.59** | **3.14** | **2.66** |
| Linux (`ubuntu-24.04` x86_64, N=30) | **`nano-sandbox` (proxy + `CLONE_NEWNET`)** | **459 KiB** | **4.26** | **7.37** | **4.61** |
| Linux (`ubuntu-24.04` x86_64, N=30) | `bwrap` (basic) | — | 4.17 | 4.51 | 4.21 |
| macOS (Apple Silicon local, N=40) | bare `/bin/true` | — | 1.85 | 2.31 | 1.90 |
| macOS (Apple Silicon local, N=40) | **`nano-sandbox` (no-net)** | **501 KiB** | **12.39** | **13.67** | **12.51** |
| macOS (Apple Silicon local, N=40) | **`nano-sandbox` (proxy)** | **501 KiB** | **12.35** | **14.54** | **12.55** |
| macOS (Apple Silicon local, N=40) | raw `sandbox-exec` | — | 8.52 | 9.45 | 8.65 |

## Honest Scope & Threat Model

`nano-sandbox` is an **OS-level process sandbox reference**, not a magic bullet. Knowing where OS sandboxes stop is half the lesson:

1. **Kernel 0-days are out of scope**: Landlock, seccomp-BPF, namespaces, and Seatbelt share the host OS kernel. A kernel LPE bug (such as `CVE-2026-46331`) bypasses every OS sandbox. When running genuinely hostile untrusted binaries against kernel-level attackers, use a hardware-virtualized microVM (Firecracker, Cloud Hypervisor, or Apple Virtualization).
2. **Authorized-domain exfiltration is out of scope**: If you pass `--allow-host api.github.com`, a prompt-injected agent can still exfiltrate workspace source code over that allowed endpoint unless you add L7 inspection / secret-injecting MITM proxies.
3. **Why no `SECCOMP_RET_USER_NOTIF`**: Inspecting syscall memory pointers (like `sockaddr`) from a userspace supervisor is inherently vulnerable to multi-threaded TOCTOU races (`nono` `GHSA-vwvh-p2j9-535r`). `nano-sandbox` instead combines `CLONE_NEWNET` (zero external routes) with a 30-line `SCM_RIGHTS` listening-socket handoff to the host proxy — zero TOCTOU, zero helper daemons.
4. **Linux unprivileged userns caveat**: On hardened Linux hosts where `kernel.apparmor_restrict_unprivileged_userns=1` blocks `CLONE_NEWUSER`, `nano-sandbox` still enforces Landlock + static seccomp-BPF + env scrubbing, or aborts fail-closed when `--require-namespaces` is passed.

## License

MIT — read it, fork it, break it, learn from it.
