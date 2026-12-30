# nano-sandbox

The simplest, clearest repository for understanding and building an OS-native AI agent sandbox — from scratch, in ~1,500 lines of pure Rust.

> **Status: `0.0.0` (Work in Progress — Pre-release)**

Inspired by Andrej Karpathy's [nanoGPT](https://github.com/karpathy/nanoGPT): every line is written to be read, audited, and learned from in an afternoon, and every defense block maps 1-to-1 to a real 2025–2026 AI agent sandbox escape vulnerability verified in `bench/`.

## What this repository contains

- `src/` — Pure Rust OS-native sandbox (`<= 1,500` lines total): Linux Landlock + architecture-checked seccomp-BPF, macOS deny-default Seatbelt SBPL, fail-closed loopback HTTP/SOCKS5 allowlist proxy, environment scrubber, and mandatory trust-handoff write masks.
- `catalog/` — Verified catalog of real 2025–2026 AI agent sandbox escapes, CVEs, GHSAs, and failure modes across `srt`, `nono`, `agent-safehouse`, `gondolin`, Docker `sbx`, and `bwrap`.
- `bench/` — Deterministic, zero-LLM-cost cross-platform (Linux + macOS) escape probe suite & adapter matrix.
- `docs/` — Companion learning guide (also published as a Feishu study guide).

## Honest Scope & Threat Model

`nano-sandbox` is an **educational OS-level process sandbox reference**, not a kernel-0day-proof hypervisor.

- **Defends against**: accidental or prompt-injected host reads (`.ssh`, `.env`, Keychain), workspace write escapes (symlinks/hardlinks), host persistence poisoning (`.git/hooks`, `.claude/settings.json`, `~/.local/bin`), credential exfiltration (raw TCP/UDP, DNS tunnels, SOCKS5 null-byte bypasses), and known Linux/macOS IPC & seccomp escapes (`AF_UNIX`/D-Bus, `io_uring`, 32-bit `int 0x80`, LaunchServices).
- **Does NOT defend against**: kernel 0-day exploits or hardware side channels (use a microVM such as Firecracker or Apple Virtualization when you need hardware-enforced kernel isolation).
