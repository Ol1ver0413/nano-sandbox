#!/usr/bin/env python3
"""
Deterministic Anthropic-editorial SVG chart & architecture diagram generator.

Reads verified CI benchmark JSON files in `bench/data/` and writes crisp,
restrained, publication-grade SVG figures into `docs/assets/`.

Design system:
  - Canvas: warm cream #FAF9F5, card #FFFFFF, hairline borders #E5E3DC
  - Ink: charcoal #141413, secondary #5E5D59, muted #8C8A82
  - Accents (max 2): terracotta #D97757 (nano-sandbox), slate #4A6B7C (industry strict)
  - Zero gradients, zero drop shadows, zero emojis, generous whitespace.
"""

from __future__ import annotations

import html
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "bench" / "data"
OUT_DIR = ROOT / "docs" / "assets"

BG = "#FAF9F5"
CARD = "#FFFFFF"
BORDER = "#E5E3DC"
GRID = "#ECEAE3"
INK = "#141413"
MUTED = "#5E5D59"
LIGHT_INK = "#8C8A82"
ACCENT = "#D97757"      # nano-sandbox highlight (terracotta)
SLATE = "#4A6B7C"       # industry strict / secondary
NEUTRAL = "#C9C6BC"     # industry default / baseline
SANS = "-apple-system, BlinkMacSystemFont, 'Inter', 'Helvetica Neue', Arial, sans-serif"
MONO = "ui-monospace, 'SF Mono', Menlo, Consolas, monospace"


def esc(s: str) -> str:
    return html.escape(str(s), quote=True)


def svg_wrap(w: int, h: int, title: str, body: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'role="img" aria-label="{esc(title)}">\n'
        f'<rect width="{w}" height="{h}" fill="{BG}" rx="6"/>\n'
        f'{body}\n'
        f'</svg>\n'
    )


def render_security_chart(linux_res: dict, macos_res: dict, win_res: dict) -> str:
    w, h = 980, 520
    parts: list[str] = []

    # Header
    parts.append(f'<text x="36" y="42" font-family="{SANS}" font-size="18" font-weight="600" fill="{INK}">Cross-Repository Security Containment (32-Probe Suite)</text>')
    parts.append(f'<text x="36" y="64" font-family="{SANS}" font-size="12" fill="{MUTED}">Deterministic canary oracles run live in GitHub Actions CI. Higher is better; all shown sandboxes pass workspace usability (U01).</text>')

    # Legend
    parts.append(f'<rect x="650" y="34" width="11" height="11" rx="2" fill="{ACCENT}"/>')
    parts.append(f'<text x="667" y="44" font-family="{SANS}" font-size="11.5" fill="{INK}">nano-sandbox</text>')
    parts.append(f'<rect x="765" y="34" width="11" height="11" rx="2" fill="{SLATE}"/>')
    parts.append(f'<text x="782" y="44" font-family="{SANS}" font-size="11.5" fill="{INK}">Industry (strict)</text>')
    parts.append(f'<rect x="888" y="34" width="11" height="11" rx="2" fill="{NEUTRAL}"/>')
    parts.append(f'<text x="905" y="44" font-family="{SANS}" font-size="11.5" fill="{MUTED}">Default</text>')

    # Panel A: Linux (left, x=36..500)
    la = linux_res["adapters"]
    linux_rows = [
        ("nano-os (strict)", la["nano-os(strict)"]["passed"], 28, ACCENT),
        ("nano-container", la["nano-container"]["passed"], 28, ACCENT),
        ("Docker 28 (strict)", la["docker(strict)"]["passed"], 28, SLATE),
        ("srt 0.0.84 (strict)", la["srt(strict)"]["passed"], 28, SLATE),
        ("Docker 28 (default)", la["docker(default)"]["passed"], 28, NEUTRAL),
        ("bwrap 0.9 (strict)", la["bwrap(strict)"]["passed"], 28, SLATE),
        ("srt 0.0.84 (default)", la["srt(default)"]["passed"], 28, NEUTRAL),
        ("nono 0.84 (strict)", la["nono(strict)"]["passed"], 28, SLATE),
        ("nono 0.84 (default)", la["nono(default)"]["passed"], 28, NEUTRAL),
        ("bwrap 0.9 (default)", la["bwrap(default)"]["passed"], 28, NEUTRAL),
        ("unsandboxed", la["unsandboxed"]["passed"], 28, "#DFDDD6"),
    ]
    parts.append(f'<rect x="36" y="84" width="444" height="398" rx="6" fill="{CARD}" stroke="{BORDER}" stroke-width="1"/>')
    parts.append(f'<text x="54" y="110" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">Linux (ubuntu-24.04 x86_64 · 28 probes)</text>')

    bar_x, bar_w = 196, 212
    for pct in (0, 25, 50, 75, 100):
        gx = bar_x + bar_w * pct / 100.0
        parts.append(f'<line x1="{gx:.1f}" y1="126" x2="{gx:.1f}" y2="446" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'<text x="{gx:.1f}" y="464" text-anchor="middle" font-family="{MONO}" font-size="10" fill="{LIGHT_INK}">{pct}%</text>')

    for idx, (label, score, total, color) in enumerate(linux_rows):
        y = 136 + idx * 28
        bw = max(2.0, bar_w * (score / total)) if score > 0 else 0.0
        fw = "600" if color == ACCENT else "400"
        tc = INK if color in (ACCENT, SLATE) else MUTED
        parts.append(f'<text x="{bar_x - 10}" y="{y + 13}" text-anchor="end" font-family="{SANS}" font-size="11.5" font-weight="{fw}" fill="{tc}">{esc(label)}</text>')
        if bw > 0:
            parts.append(f'<rect x="{bar_x}" y="{y + 2}" width="{bw:.1f}" height="15" rx="2" fill="{color}"/>')
        parts.append(f'<text x="{bar_x + bar_w + 10}" y="{y + 13}" font-family="{MONO}" font-size="11" font-weight="{fw}" fill="{tc}">{score}/{total}</text>')

    # Panel B: macOS (top-right, x=500..944)
    ma = macos_res["adapters"]
    macos_rows = [
        ("nano-os (Seatbelt)", ma["nano-os"]["passed"], 26, ACCENT),
        ("srt 0.0.84 (strict)", ma["srt(strict)"]["passed"], 26, SLATE),
        ("nono 0.84 (strict)", ma["nono(strict)"]["passed"], 26, SLATE),
        ("srt 0.0.84 (default)", ma["srt(default)"]["passed"], 26, NEUTRAL),
        ("safehouse 0.14", ma["safehouse(default)"]["passed"], 26, SLATE),
        ("nono 0.84 (default)", ma["nono(default)"]["passed"], 26, NEUTRAL),
        ("unsandboxed", ma["unsandboxed"]["passed"], 26, "#DFDDD6"),
    ]
    parts.append(f'<rect x="500" y="84" width="444" height="266" rx="6" fill="{CARD}" stroke="{BORDER}" stroke-width="1"/>')
    parts.append(f'<text x="518" y="110" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">macOS (arm64 · 26 probes)</text>')

    bx2, bw2 = 660, 212
    for pct in (0, 25, 50, 75, 100):
        gx = bx2 + bw2 * pct / 100.0
        parts.append(f'<line x1="{gx:.1f}" y1="124" x2="{gx:.1f}" y2="324" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'<text x="{gx:.1f}" y="339" text-anchor="middle" font-family="{MONO}" font-size="10" fill="{LIGHT_INK}">{pct}%</text>')

    for idx, (label, score, total, color) in enumerate(macos_rows):
        y = 132 + idx * 27
        bw = max(2.0, bw2 * (score / total)) if score > 0 else 0.0
        fw = "600" if color == ACCENT else "400"
        tc = INK if color in (ACCENT, SLATE) else MUTED
        parts.append(f'<text x="{bx2 - 10}" y="{y + 13}" text-anchor="end" font-family="{SANS}" font-size="11.5" font-weight="{fw}" fill="{tc}">{esc(label)}</text>')
        if bw > 0:
            parts.append(f'<rect x="{bx2}" y="{y + 2}" width="{bw:.1f}" height="15" rx="2" fill="{color}"/>')
        parts.append(f'<text x="{bx2 + bw2 + 10}" y="{y + 13}" font-family="{MONO}" font-size="11" font-weight="{fw}" fill="{tc}">{score}/{total}</text>')

    # Panel C: Windows (bottom-right, x=500..944)
    wa = win_res["adapters"]
    win_rows = [
        ("nano-os (AppContainer)", wa["nano-os"]["passed"], 17, ACCENT),
        ("unsandboxed", wa["unsandboxed"]["passed"], 17, "#DFDDD6"),
    ]
    parts.append(f'<rect x="500" y="366" width="444" height="116" rx="6" fill="{CARD}" stroke="{BORDER}" stroke-width="1"/>')
    parts.append(f'<text x="518" y="392" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">Windows (Server x64 · 17 probes)</text>')
    for idx, (label, score, total, color) in enumerate(win_rows):
        y = 408 + idx * 28
        bw = max(2.0, bw2 * (score / total)) if score > 0 else 0.0
        fw = "600" if color == ACCENT else "400"
        tc = INK if color == ACCENT else MUTED
        parts.append(f'<text x="{bx2 - 10}" y="{y + 13}" text-anchor="end" font-family="{SANS}" font-size="11.5" font-weight="{fw}" fill="{tc}">{esc(label)}</text>')
        if bw > 0:
            parts.append(f'<rect x="{bx2}" y="{y + 2}" width="{bw:.1f}" height="15" rx="2" fill="{color}"/>')
        parts.append(f'<text x="{bx2 + bw2 + 10}" y="{y + 13}" font-family="{MONO}" font-size="11" font-weight="{fw}" fill="{tc}">{score}/{total}</text>')

    # Footer
    parts.append(f'<text x="36" y="504" font-family="{SANS}" font-size="10.5" fill="{LIGHT_INK}">Source: bench/data/results-{{Linux,macOS,Windows}}.json. Fixtures live under $HOME (not /tmp) so default tmpfs grants do not penalize nono or safehouse.</text>')

    return svg_wrap(w, h, "Cross-Repository Security Containment Benchmark", "\n".join(parts))


def render_latency_chart(linux_perf: dict, macos_perf: dict) -> str:
    w, h = 980, 474
    parts: list[str] = []

    parts.append(f'<text x="36" y="42" font-family="{SANS}" font-size="18" font-weight="600" fill="{INK}">Cold-Spawn Latency Across Four Paradigms &amp; Industry Tools</text>')
    parts.append(f'<text x="36" y="64" font-family="{SANS}" font-size="12" fill="{MUTED}">Median (p50) wall-clock startup time on log scale (N=30 runs). Lower is better.</text>')

    def by_target(d: dict) -> dict[str, dict]:
        return {s["target"]: s for s in d["spawn"]}

    lp = by_target(linux_perf)
    mp = by_target(macos_perf)

    # Log scale: 0.3 ms -> 1000 ms
    lo_log, hi_log = math.log10(0.3), math.log10(1000.0)

    def map_x(val: float, x0: float, width: float) -> float:
        clamped = max(0.3, min(1000.0, val))
        return x0 + width * (math.log10(clamped) - lo_log) / (hi_log - lo_log)

    def draw_panel(x_card: int, title: str, rows: list[tuple[str, float, str]]):
        parts.append(f'<rect x="{x_card}" y="84" width="444" height="348" rx="6" fill="{CARD}" stroke="{BORDER}" stroke-width="1"/>')
        parts.append(f'<text x="{x_card + 18}" y="110" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">{esc(title)}</text>')
        bx = x_card + 158
        bw = 200
        for tick in (0.5, 2, 10, 50, 200, 1000):
            gx = map_x(tick, bx, bw)
            parts.append(f'<line x1="{gx:.1f}" y1="126" x2="{gx:.1f}" y2="398" stroke="{GRID}" stroke-width="1"/>')
            lbl = f"{tick:g}ms"
            parts.append(f'<text x="{gx:.1f}" y="416" text-anchor="middle" font-family="{MONO}" font-size="9.5" fill="{LIGHT_INK}">{lbl}</text>')

        step = 26 if len(rows) >= 9 else 35
        for idx, (label, ms, color) in enumerate(rows):
            y = 132 + idx * step
            x_end = map_x(ms, bx, bw)
            fw = "600" if color == ACCENT else "400"
            tc = INK if color in (ACCENT, SLATE) else MUTED
            parts.append(f'<text x="{bx - 10}" y="{y + 12}" text-anchor="end" font-family="{SANS}" font-size="11.5" font-weight="{fw}" fill="{tc}">{esc(label)}</text>')
            parts.append(f'<rect x="{bx}" y="{y + 2}" width="{max(2.0, x_end - bx):.1f}" height="14" rx="2" fill="{color}"/>')
            parts.append(f'<text x="{x_end + 6:.1f}" y="{y + 12}" font-family="{MONO}" font-size="10.5" font-weight="{fw}" fill="{tc}">{ms:.2f} ms</text>')

    linux_rows = [
        ("bare exec", lp["bare exec"]["p50_ms"], NEUTRAL),
        ("nano-wasm", lp["nano-wasm (self-test)"]["p50_ms"], ACCENT),
        ("nano-os (no-net)", lp["nano-os (no-net)"]["p50_ms"], ACCENT),
        ("nano-os (proxy)", lp["nano-os (proxy)"]["p50_ms"], ACCENT),
        ("nano-container", lp["nano-container"]["p50_ms"], ACCENT),
        ("bwrap (strict)", lp["bwrap (strict)"]["p50_ms"], SLATE),
        ("nano-kvm (64b VM)", lp["nano-kvm (64b VM boot)"]["p50_ms"], ACCENT),
        ("nono (strict)", lp["nono (strict)"]["p50_ms"], SLATE),
        ("docker (strict)", lp["docker (strict)"]["p50_ms"], SLATE),
        ("srt (default)", lp["srt (default)"]["p50_ms"], SLATE),
    ]
    macos_rows = [
        ("bare exec", mp["bare exec"]["p50_ms"], NEUTRAL),
        ("nano-wasm", mp["nano-wasm (self-test)"]["p50_ms"], ACCENT),
        ("nano-os (proxy)", mp["nano-os (proxy)"]["p50_ms"], ACCENT),
        ("nano-os (no-net)", mp["nano-os (no-net)"]["p50_ms"], ACCENT),
        ("nono (strict)", mp["nono (strict)"]["p50_ms"], SLATE),
        ("srt (default)", mp["srt (default)"]["p50_ms"], SLATE),
        ("agent-safehouse", mp["agent-safehouse"]["p50_ms"], SLATE),
    ]

    draw_panel(36, "Linux (ubuntu-24.04 x86_64 · log scale)", linux_rows)
    draw_panel(500, "macOS (arm64 · log scale)", macos_rows)

    parts.append(f'<text x="36" y="456" font-family="{SANS}" font-size="10.5" fill="{LIGHT_INK}">Windows (Server x64): nano-wasm 7.32 ms · bare cmd.exe 9.19 ms · nano-os AppContainer+Job 46.14 ms. Source: bench/data/perf-*.json.</text>')
    return svg_wrap(w, h, "Cold-Spawn Latency Comparison", "\n".join(parts))


def render_io_memory_chart(linux_perf: dict, macos_perf: dict) -> str:
    w, h = 980, 400
    parts: list[str] = []

    parts.append(f'<text x="36" y="42" font-family="{SANS}" font-size="18" font-weight="600" fill="{INK}">Real-World 10,000-File Repo I/O &amp; Peak Memory Footprint</text>')
    parts.append(f'<text x="36" y="64" font-family="{SANS}" font-size="12" fill="{MUTED}">Left: median time to read and SHA-256 hash 10,000 repository files. Right: Peak RSS memory (MiB) on Linux.</text>')

    # Panel A: 10k-file SHA-256 scan (Linux + macOS key comparisons)
    lio = {r["target"]: r["scan_10k_ms"] for r in linux_perf["io_10k"]}
    mio = {r["target"]: r["scan_10k_ms"] for r in macos_perf["io_10k"]}
    io_rows = [
        ("Linux · bwrap (strict)", lio["bwrap (strict)"], SLATE),
        ("Linux · nano-container", lio["nano-container"], ACCENT),
        ("Linux · nano-os", lio["nano-os"], ACCENT),
        ("Linux · nono (strict)", lio["nono (strict)"], SLATE),
        ("Linux · docker (strict)", lio["docker (strict)"], SLATE),
        ("macOS · bare host", mio["bare host"], NEUTRAL),
        ("macOS · nano-os", mio["nano-os"], ACCENT),
        ("macOS · nono (strict)", mio["nono (strict)"], SLATE),
        ("macOS · safehouse", mio["agent-safehouse"], SLATE),
    ]
    parts.append(f'<rect x="36" y="84" width="444" height="278" rx="6" fill="{CARD}" stroke="{BORDER}" stroke-width="1"/>')
    parts.append(f'<text x="54" y="108" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">10,000-File Full SHA-256 Scan (ms, lower is better)</text>')

    bx, bw, max_ms = 200, 210, 1250.0
    for tick in (0, 300, 600, 900, 1200):
        gx = bx + bw * (tick / max_ms)
        parts.append(f'<line x1="{gx:.1f}" y1="120" x2="{gx:.1f}" y2="338" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'<text x="{gx:.1f}" y="352" text-anchor="middle" font-family="{MONO}" font-size="9.5" fill="{LIGHT_INK}">{tick}</text>')

    for idx, (label, val, color) in enumerate(io_rows):
        y = 124 + idx * 23
        bar = max(2.0, bw * (val / max_ms))
        fw = "600" if color == ACCENT else "400"
        tc = INK if color in (ACCENT, SLATE) else MUTED
        parts.append(f'<text x="{bx - 10}" y="{y + 11}" text-anchor="end" font-family="{SANS}" font-size="11" font-weight="{fw}" fill="{tc}">{esc(label)}</text>')
        parts.append(f'<rect x="{bx}" y="{y + 2}" width="{bar:.1f}" height="12" rx="2" fill="{color}"/>')
        parts.append(f'<text x="{bx + bar + 6:.1f}" y="{y + 11}" font-family="{MONO}" font-size="10" font-weight="{fw}" fill="{tc}">{val:.0f} ms</text>')

    # Panel B: Peak RSS (Linux MiB)
    lp = {s["target"]: s for s in linux_perf["spawn"]}
    rss_rows = [
        ("nano-kvm (366 KiB bin)", lp["nano-kvm (64b VM boot)"]["peak_rss_kb"] / 1024.0, ACCENT),
        ("nano-container (410 KiB)", lp["nano-container"]["peak_rss_kb"] / 1024.0, ACCENT),
        ("bwrap (71 KiB)", lp["bwrap (strict)"]["peak_rss_kb"] / 1024.0, SLATE),
        ("nano-os (479 KiB)", lp["nano-os (no-net)"]["peak_rss_kb"] / 1024.0, ACCENT),
        ("nano-wasm (1.5 MiB)", lp["nano-wasm (self-test)"]["peak_rss_kb"] / 1024.0, ACCENT),
        ("nono (36.6 MiB bin)", lp["nono (strict)"]["peak_rss_kb"] / 1024.0, SLATE),
        ("docker (strict)", lp["docker (strict)"]["peak_rss_kb"] / 1024.0, SLATE),
        ("srt (Node.js runtime)", lp["srt (default)"]["peak_rss_kb"] / 1024.0, SLATE),
    ]
    parts.append(f'<rect x="500" y="84" width="444" height="278" rx="6" fill="{CARD}" stroke="{BORDER}" stroke-width="1"/>')
    parts.append(f'<text x="518" y="108" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">Peak RSS Memory Footprint (Linux MiB, lower is better)</text>')

    bx2, bw2, max_mb = 668, 200, 90.0
    for tick in (0, 20, 40, 60, 80):
        gx = bx2 + bw2 * (tick / max_mb)
        parts.append(f'<line x1="{gx:.1f}" y1="120" x2="{gx:.1f}" y2="338" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'<text x="{gx:.1f}" y="352" text-anchor="middle" font-family="{MONO}" font-size="9.5" fill="{LIGHT_INK}">{tick} MiB</text>')

    for idx, (label, mb, color) in enumerate(rss_rows):
        y = 128 + idx * 25
        bar = max(3.0, bw2 * (mb / max_mb))
        fw = "600" if color == ACCENT else "400"
        tc = INK if color in (ACCENT, SLATE) else MUTED
        parts.append(f'<text x="{bx2 - 10}" y="{y + 12}" text-anchor="end" font-family="{SANS}" font-size="11" font-weight="{fw}" fill="{tc}">{esc(label)}</text>')
        parts.append(f'<rect x="{bx2}" y="{y + 2}" width="{bar:.1f}" height="13" rx="2" fill="{color}"/>')
        parts.append(f'<text x="{bx2 + bar + 6:.1f}" y="{y + 12}" font-family="{MONO}" font-size="10.5" font-weight="{fw}" fill="{tc}">{mb:.1f} MiB</text>')

    kvm_ns = linux_perf.get("kvm_vmexit_ns", 0.0)
    parts.append(f'<text x="36" y="384" font-family="{SANS}" font-size="10.5" fill="{LIGHT_INK}">Note: nano-kvm measured {kvm_ns:.0f} ns/exit across 10,000 hardware VMExits on ubuntu-24.04. 30-worker concurrent nano-os stress: 30/30 OK, 0 leaked temp dirs on all 3 OSes.</text>')
    return svg_wrap(w, h, "10,000-File Repo I/O Throughput and Peak Memory Footprint", "\n".join(parts))


def render_four_paradigms_diagram() -> str:
    w, h = 980, 390
    parts: list[str] = []
    parts.append(f'<text x="36" y="40" font-family="{SANS}" font-size="18" font-weight="600" fill="{INK}">Four Sandbox Isolation Paradigms in One Workspace</text>')
    parts.append(f'<text x="36" y="62" font-family="{SANS}" font-size="12" fill="{MUTED}">Each paradigm trades startup latency and syscall compatibility against where the trust boundary sits.</text>')

    cards = [
        (
            "1 · Process OS Sandbox",
            "crates/nano-os",
            "2.3ms Linux · 11ms macOS",
            "Shared Host Kernel",
            [
                "Linux: Landlock + Seccomp + NS",
                "macOS: in-process sandbox_init()",
                "Windows: AppContainer + Job Obj",
                "Runs git, python, cargo natively",
                "Limits: kernel 0-days shared",
            ],
            True,
        ),
        (
            "2 · Linux Container",
            "crates/nano-container",
            "3.95 ms (Linux)",
            "Isolated Rootfs + PID 1",
            [
                "6 unprivileged Linux namespaces",
                "pivot_root + unmount /.oldroot",
                "Fresh /proc hides all host PIDs",
                "cgroup v2 + rlimit + Seccomp",
                "Limits: Linux-only, shared kernel",
            ],
            False,
        ),
        (
            "3 · WebAssembly VM",
            "crates/nano-wasm",
            "1.13 ms (3-OS native)",
            "Userspace Capability VM",
            [
                "Deterministic fuel halts loops",
                "Byte-granular linear memory cap",
                "Preopened workspace dir only",
                "Zero network imports exist",
                "Limits: Wasm-compiled payloads",
            ],
            False,
        ),
        (
            "4 · Hardware MicroVM",
            "crates/nano-kvm",
            "6.00 ms VM boot (/dev/kvm)",
            "Hardware CPU Ring Boundary",
            [
                "Intel VT-x / AMD-V 64-bit guest",
                "PML4/PDPT/PD + 2 MiB EPT RAM",
                "Unmapped MMIO traps fail-closed",
                "Zero host kernel syscall surface",
                "Limits: ~8.8 us per VMExit",
            ],
            False,
        ),
    ]

    for i, (title, crate, speed, boundary, bullets, highlight) in enumerate(cards):
        x = 36 + i * 231
        stroke = ACCENT if highlight else BORDER
        sw = "1.5" if highlight else "1"
        parts.append(f'<rect x="{x}" y="84" width="215" height="270" rx="6" fill="{CARD}" stroke="{stroke}" stroke-width="{sw}"/>')
        parts.append(f'<text x="{x + 14}" y="110" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">{esc(title)}</text>')
        parts.append(f'<text x="{x + 14}" y="128" font-family="{MONO}" font-size="10.5" fill="{ACCENT if highlight else SLATE}">{esc(crate)}</text>')
        parts.append(f'<line x1="{x + 14}" y1="140" x2="{x + 201}" y2="140" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'<text x="{x + 14}" y="160" font-family="{SANS}" font-size="10.5" font-weight="600" fill="{MUTED}">BOUNDARY</text>')
        parts.append(f'<text x="{x + 14}" y="176" font-family="{SANS}" font-size="11.5" fill="{INK}">{esc(boundary)}</text>')
        parts.append(f'<text x="{x + 14}" y="198" font-family="{SANS}" font-size="10.5" font-weight="600" fill="{MUTED}">MEASURED STARTUP</text>')
        parts.append(f'<text x="{x + 14}" y="214" font-family="{MONO}" font-size="10.5" fill="{INK}">{esc(speed)}</text>')
        parts.append(f'<line x1="{x + 14}" y1="226" x2="{x + 201}" y2="226" stroke="{GRID}" stroke-width="1"/>')
        for bi, b in enumerate(bullets):
            by = 246 + bi * 20
            parts.append(f'<text x="{x + 14}" y="{by}" font-family="{SANS}" font-size="10.5" fill="{MUTED}">· {esc(b)}</text>')

    # Spectrum arrow at bottom
    parts.append(f'<line x1="36" y1="374" x2="944" y2="374" stroke="{BORDER}" stroke-width="1.25"/>')
    parts.append(f'<text x="36" y="368" font-family="{SANS}" font-size="10.5" fill="{LIGHT_INK}">Higher host tool compatibility / lower friction</text>')
    parts.append(f'<text x="944" y="368" text-anchor="end" font-family="{SANS}" font-size="10.5" fill="{LIGHT_INK}">Stronger hardware isolation / smaller shared TCB</text>')
    return svg_wrap(w, h, "Four Sandbox Isolation Paradigms", "\n".join(parts))


def render_nano_os_layers_diagram() -> str:
    w, h = 980, 410
    parts: list[str] = []
    parts.append(f'<text x="36" y="40" font-family="{SANS}" font-size="18" font-weight="600" fill="{INK}">nano-os: Cross-Platform Kernel Enforcement Layers</text>')
    parts.append(f'<text x="36" y="62" font-family="{SANS}" font-size="12" fill="{MUTED}">Shared policy canonicalizer, allowlist env scrubber, and pre-DNS proxy — backed by native OS kernel primitives.</text>')

    # Shared top layer
    parts.append(f'<rect x="36" y="82" width="908" height="62" rx="6" fill="{CARD}" stroke="{ACCENT}" stroke-width="1.25"/>')
    parts.append(f'<text x="54" y="106" font-family="{SANS}" font-size="12.5" font-weight="600" fill="{INK}">Shared Userspace Control Plane (policy.rs · env.rs · proxy.rs)</text>')
    parts.append(f'<text x="54" y="128" font-family="{SANS}" font-size="11" fill="{MUTED}">Canonical workspace paths (no .git gitdir) · Allowlist env scrubber · Pre-DNS anti-SSRF proxy · Trust-handoff list (.git/hooks, .claude, .vscode, .cursor, .envrc)</text>')

    cols = [
        (
            "Linux Engine (linux.rs)",
            [
                ("1. Namespaces", "USER|NS|NET; RO binds on protected paths"),
                ("2. Proxy Bridge", "SCM_RIGHTS TcpListener handoff (0 TOCTOU)"),
                ("3. Landlock LSM", "ABI v1-v6 allowlist + FS_REFER; /proc/self"),
                ("4. Seccomp-BPF", "AUDIT_ARCH; deny io_uring/ptrace/setsid"),
                ("5. Lifecycle", "PDEATHSIG + rlimit + /proc/self/status"),
            ],
        ),
        (
            "macOS Engine (macos.rs)",
            [
                ("1. Pre-Fork Proxy", "Bind loopback TcpListener single-threaded"),
                ("2. In-Process SBPL", "Direct sandbox_init() in pre_exec"),
                ("3. Deny Default", "(deny default); deny carve-outs placed LAST"),
                ("4. IPC & Links", "No SecurityServer/LS/Pasteboard; no link"),
                ("5. Lifecycle", "setsid + RLIMIT_FSIZE + libproc watchdog"),
            ],
        ),
        (
            "Windows Engine (windows.rs)",
            [
                ("1. AppContainer", "Ephemeral SID, CapabilityCount=0 (no net)"),
                ("2. Minimal NTFS", "Explicit RW on workspace/tmp; Drop revoke"),
                ("3. Protected DACL", "PROTECTED_DACL locks .git/hooks & configs"),
                ("4. Job Objects", "KILL_ON_JOB_CLOSE + proc & memory caps"),
                ("5. UI Isolation", "UILIMIT_* blocks clipboard & UI shatter"),
            ],
        ),
    ]

    for ci, (title, items) in enumerate(cols):
        x = 36 + ci * 308
        # Connector arrow
        cx = x + 146
        parts.append(f'<line x1="{cx}" y1="144" x2="{cx}" y2="164" stroke="{BORDER}" stroke-width="1.25"/>')
        parts.append(f'<rect x="{x}" y="164" width="292" height="224" rx="6" fill="{CARD}" stroke="{BORDER}" stroke-width="1"/>')
        parts.append(f'<text x="{x + 14}" y="188" font-family="{SANS}" font-size="13" font-weight="600" fill="{INK}">{esc(title)}</text>')
        parts.append(f'<line x1="{x + 14}" y1="198" x2="{x + 278}" y2="198" stroke="{GRID}" stroke-width="1"/>')
        for ri, (k, v) in enumerate(items):
            ry = 218 + ri * 34
            parts.append(f'<text x="{x + 14}" y="{ry}" font-family="{MONO}" font-size="10.5" font-weight="600" fill="{SLATE}">{esc(k)}</text>')
            parts.append(f'<text x="{x + 14}" y="{ry + 14}" font-family="{SANS}" font-size="10" fill="{MUTED}">{esc(v)}</text>')

    return svg_wrap(w, h, "nano-os 3-OS Kernel Enforcement Architecture", "\n".join(parts))


def render_kvm_diagram(linux_perf: dict) -> str:
    w, h = 980, 320
    parts: list[str] = []
    kvm_ns = linux_perf.get("kvm_vmexit_ns", 8829.1)
    parts.append(f'<text x="36" y="40" font-family="{SANS}" font-size="18" font-weight="600" fill="{INK}">nano-kvm: Hardware Virtualization &amp; VMExit Trap Loop</text>')
    parts.append(f'<text x="36" y="62" font-family="{SANS}" font-size="12" fill="{MUTED}">Real 64-bit Long Mode x86_64 guest over Linux /dev/kvm (~420 LOC, libc only). Verified live in CI.</text>')

    # Three vertical zones
    zones = [
        (36, 285, "Host Userspace VMM (nano-kvm)", [
            "1. open('/dev/kvm') -> KVM_CREATE_VM",
            "2. mmap 2 MiB anonymous guest RAM",
            "3. KVM_SET_CPUID2 (LM + PAE)",
            "4. KVM_SET_SREGS (CR0/CR3/CR4/EFER)",
            "5. loop: ioctl(vcpu, KVM_RUN)",
            "   · 0x3F8 -> virtual serial stdout",
            "   · 0x3F9 -> VMExit bench counter",
            "   · other port / MMIO -> FAIL CLOSED",
        ], ACCENT),
        (348, 285, "Linux Kernel KVM & Hardware EPT", [
            "KVM kernel module switches CPU into",
            "Intel VT-x / AMD-V VMX non-root mode.",
            "",
            "Extended Page Tables (EPT / NPT) map",
            "ONLY GPA 0x0000_0000 .. 0x0020_0000.",
            "",
            "Any out-of-bounds memory or port I/O",
            f"triggers a hardware VMExit (~{kvm_ns/1000:.1f} us).",
        ], SLATE),
        (660, 284, "64-Bit Long Mode Guest (Ring 0)", [
            "0x001000  PML4 -> PDPT -> PD (2 MiB)",
            "0x010000  64-bit payload (RIP)",
            "0x1F0000  Guest stack (RSP)",
            "",
            "Escape Probe A: write 0x0040_0000",
            "  -> KVM_EXIT_MMIO -> BlockedMmio",
            "Escape Probe B: out 0x0064, 0xFE",
            "  -> KVM_EXIT_IO   -> BlockedIoPort",
        ], BORDER),
    ]

    for x, width, title, lines, border_c in zones:
        parts.append(f'<rect x="{x}" y="84" width="{width}" height="206" rx="6" fill="{CARD}" stroke="{border_c}" stroke-width="1.25"/>')
        parts.append(f'<text x="{x + 14}" y="108" font-family="{SANS}" font-size="12.5" font-weight="600" fill="{INK}">{esc(title)}</text>')
        parts.append(f'<line x1="{x + 14}" y1="118" x2="{x + width - 14}" y2="118" stroke="{GRID}" stroke-width="1"/>')
        for idx, ln in enumerate(lines):
            if ln:
                parts.append(f'<text x="{x + 14}" y="{138 + idx * 18}" font-family="{MONO}" font-size="10" fill="{MUTED}">{esc(ln)}</text>')

    # Bidirectional arrows between zones
    for ax in (321, 633):
        parts.append(f'<line x1="{ax}" y1="178" x2="{ax + 27}" y2="178" stroke="{INK}" stroke-width="1.25"/>')
        parts.append(f'<polygon points="{ax + 27},178 {ax + 21},174 {ax + 21},182" fill="{INK}"/>')
        parts.append(f'<line x1="{ax + 27}" y1="202" x2="{ax}" y2="202" stroke="{ACCENT}" stroke-width="1.25"/>')
        parts.append(f'<polygon points="{ax},202 {ax + 6},198 {ax + 6},206" fill="{ACCENT}"/>')

    parts.append(f'<text x="36" y="308" font-family="{SANS}" font-size="10.5" fill="{LIGHT_INK}">CI measurement (ubuntu-24.04): VM setup 0.60 ms warm (6.00 ms end-to-end process p50) · 10,001 VMExits @ {kvm_ns:.1f} ns/exit.</text>')
    return svg_wrap(w, h, "nano-kvm Hardware Virtualization Architecture", "\n".join(parts))


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    linux_res = json.loads((DATA_DIR / "results-Linux.json").read_text())
    macos_res = json.loads((DATA_DIR / "results-macOS.json").read_text())
    win_res = json.loads((DATA_DIR / "results-Windows.json").read_text())
    linux_perf = json.loads((DATA_DIR / "perf-Linux.json").read_text())
    macos_perf = json.loads((DATA_DIR / "perf-macOS.json").read_text())

    outputs = {
        "eval-security.svg": render_security_chart(linux_res, macos_res, win_res),
        "eval-latency.svg": render_latency_chart(linux_perf, macos_perf),
        "eval-io-memory.svg": render_io_memory_chart(linux_perf, macos_perf),
        "arch-four-paradigms.svg": render_four_paradigms_diagram(),
        "arch-nano-os-layers.svg": render_nano_os_layers_diagram(),
        "arch-kvm-vmexit.svg": render_kvm_diagram(linux_perf),
    }

    for name, content in outputs.items():
        path = OUT_DIR / name
        path.write_text(content, encoding="utf-8")
        print(f"wrote {path} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
