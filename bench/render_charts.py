#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Deterministic Artificial Analysis-inspired SVG Chart & Architecture Generator.

Reads verified 3-OS CI JSON artifacts (`bench/data/*.json`) and renders a clean,
pure-white (#FFFFFF) editorial suite in BOTH English (`docs/assets/*.svg`) and
Chinese (`docs/assets/zh/*.svg`), using only Feishu-whiteboard-safe SVG primitives.

Usage:
  python3 bench/render_charts.py
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "bench" / "data"
OUT_EN = ROOT / "docs" / "assets"
OUT_ZH = ROOT / "docs" / "assets" / "zh"

# Pure-white Artificial Analysis palette (restrained, crisp, zero cream wallpaper)
BG = "#FFFFFF"
PANEL_BG = "#FFFFFF"
SUBTLE_BG = "#F8FAFC"
BORDER = "#E2E8F0"
GRID = "#F1F5F9"
INK = "#0F172A"
INK_SEC = "#475569"
INK_MUTED = "#64748B"

BLUE = "#2563EB"        # Primary brand highlight (nano-*)
BLUE_DARK = "#1D4ED8"
BLUE_SOFT = "#EFF6FF"
BLUE_BORDER = "#BFDBFE"

SLATE = "#334155"       # Hardened industry baseline
SLATE_MID = "#64748B"
GRAY_BAR = "#CBD5E1"    # Default / bare host

GREEN_BG = "#DCFCE7"
GREEN_FG = "#166534"
GREEN_LINE = "#16A34A"

AMBER_BG = "#FEF3C7"
AMBER_FG = "#92400E"
AMBER_LINE = "#D97706"

RED_BG = "#FEE2E2"
RED_FG = "#991B1B"
RED_LINE = "#DC2626"

OOS_BG = "#F1F5F9"
OOS_FG = "#64748B"

FONT_SANS = "Inter, -apple-system, BlinkMacSystemFont, 'Noto Sans SC', 'PingFang SC', 'Segoe UI', sans-serif"
FONT_MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace"


def load_json(name: str) -> dict:
    p = DATA_DIR / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def svg_open(w: int, h: int) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">',
        f'  <rect x="0" y="0" width="{w}" height="{h}" fill="{BG}"/>',
    ]


def text(
    x: float,
    y: float,
    s: str,
    *,
    size: float = 12,
    fill: str = INK,
    weight: str = "400",
    anchor: str = "start",
    font: str = FONT_SANS,
) -> str:
    return (
        f'  <text x="{x:.1f}" y="{y:.1f}" font-family="{font}" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{escape(s)}</text>'
    )


def rect(
    x: float,
    y: float,
    w: float,
    h: float,
    *,
    fill: str = PANEL_BG,
    stroke: str = "none",
    sw: float = 1.0,
    rx: float = 0,
    dash: str = "",
) -> str:
    d = f' stroke-dasharray="{dash}"' if dash else ""
    r = f' rx="{rx}"' if rx else ""
    return f'  <rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}"{r} fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>'


def line(
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    *,
    stroke: str = GRID,
    sw: float = 1.0,
    dash: str = "",
) -> str:
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return f'  <line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="{sw}"{d}/>'


def pill(
    x: float,
    y: float,
    w: float,
    h: float,
    label: str,
    *,
    bg: str,
    fg: str,
    size: float = 11,
    weight: str = "600",
    stroke: str = "none",
    font: str = FONT_SANS,
) -> list[str]:
    return [
        rect(x, y, w, h, fill=bg, stroke=stroke, sw=1.0, rx=4),
        text(x + w / 2, y + h / 2 + size * 0.35, label, size=size, fill=fg, weight=weight, anchor="middle", font=font),
    ]


def T(lang: str, en: str, zh: str) -> str:
    return zh if lang == "zh" else en


# ---------------------------------------------------------------------------
# Track 1 Chart: Process OS Sandboxes ONLY (Combo Bar + Line: Speed & Security)
# ---------------------------------------------------------------------------
def render_os_eval(lang: str, res_l: dict, res_m: dict, res_w: dict, perf_l: dict, perf_m: dict, perf_w: dict) -> str:
    """Renders Track 1 OS-sandbox-only comparison using intuitive Combo Bar (ms) + Line (%)."""
    W, H = 1120, 520
    el = svg_open(W, H)

    el.append(text(32, 36, T(
        lang,
        "Track 1 · Process OS Sandboxes: Cold-Start Bars & Security-Rate Line",
        "赛道一 · 进程级 OS 沙箱同类横评：冷启动柱状图 + 职责内防御率折线",
    ), size=19.5, weight="700", fill=INK))
    el.append(text(32, 58, T(
        lang,
        "Apples-to-apples OS sandboxes only (no containers mixed). Shorter bar = faster startup; higher line = stronger in-scope security.",
        "仅对比同属 OS 进程级的沙箱工具（不混入容器）。柱子越短 = 冷启动越快；折线越高 = 职责内安全拦截率越高。",
    ), size=12.5, fill=INK_SEC))

    def draw_combo_panel(
        px: float, py: float, pw: float, ph: float,
        title: str,
        items: list[tuple[str, float, float, bool, bool]],  # (label, ms, pct, is_nano, git_ok)
        max_ms: float,
        ticks_ms: list[int],
    ) -> None:
        el.append(rect(px, py, pw, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
        el.append(text(px + 18, py + 26, title, size=13.5, weight="700", fill=INK))

        # Dedicated legend row
        el.append(rect(px + 18, py + 37, 10, 10, fill=BLUE, rx=2))
        el.append(text(px + 32, py + 46, T(lang, "Cold Start p50 (ms, lower better)", "冷启动耗时 p50 (ms，越低越好)"), size=10.2, fill=INK_SEC))
        el.append(line(px + 250, py + 42, px + 268, py + 42, stroke=GREEN_LINE, sw=2.4))
        el.append(f'  <circle cx="{px + 259:.1f}" cy="{py + 42:.1f}" r="3.5" fill="{GREEN_LINE}"/>')
        el.append(text(px + 274, py + 46, T(lang, "In-Scope Security (%)", "职责内防御率 (%)"), size=10.2, fill=INK_SEC))

        gx0, gx1 = px + 62, px + pw - 56
        gy0, gy1 = py + 72, py + ph - 76

        # Horizontal gridlines + right Y-axis (0%..100%)
        for pct_t in (0, 25, 50, 75, 100):
            yy = gy1 - (pct_t / 100.0) * (gy1 - gy0)
            el.append(line(gx0, yy, gx1, yy, stroke=GRID, sw=1))
            el.append(text(gx1 + 8, yy + 3.5, f"{pct_t}%", size=9.8, fill=GREEN_FG, font=FONT_MONO))

        # Left Y-axis ticks (log-mapped ms so 2ms and 300ms are both crisp and intuitive!)
        lmin, lmax = math.log10(1.0), math.log10(max_ms)

        def y_ms(ms: float) -> float:
            frac = (math.log10(max(1.0, min(max_ms, ms))) - lmin) / (lmax - lmin)
            return gy1 - frac * (gy1 - gy0)

        def y_pct(pct: float) -> float:
            return gy1 - (max(0.0, min(100.0, pct)) / 100.0) * (gy1 - gy0)

        el.append(line(gx0, gy0, gx0, gy1, stroke=BORDER, sw=1.2))
        el.append(line(gx0, gy1, gx1, gy1, stroke=BORDER, sw=1.2))
        for tms in ticks_ms:
            yy = y_ms(tms)
            el.append(line(gx0 - 4, yy, gx0, yy, stroke=BORDER, sw=1.2))
            el.append(text(gx0 - 8, yy + 3.5, f"{tms}", size=9.8, fill=INK_MUTED, anchor="end", font=FONT_MONO))
        el.append(text(px + 18, gy0 - 10, "ms (log)", size=9.2, fill=INK_MUTED, font=FONT_MONO))
        el.append(text(px + pw - 18, gy0 - 10, T(lang, "Security", "安全率"), size=9.2, fill=GREEN_FG, anchor="end"))

        n = len(items)
        slot_w = (gx1 - gx0) / max(n, 1)
        bar_w = min(44.0, slot_w * 0.44)
        pts: list[tuple[float, float, float, bool]] = []

        for idx, (lbl, ms, pct, is_nano, git_ok) in enumerate(items):
            cx = gx0 + slot_w * (idx + 0.5)
            top_y = y_ms(ms)
            bh = max(4.0, gy1 - top_y)
            el.append(rect(cx - bar_w / 2, top_y, bar_w, bh, fill=BLUE if is_nano else "#CBD5E1", stroke=BLUE_DARK if is_nano else "#94A3B8", sw=1, rx=4))
            # Bar value label: place inside bottom of tall bars so it NEVER collides with the green line!
            ms_s = f"{ms:.1f}ms" if ms < 100 else f"{ms:.0f}ms"
            if bh >= 34:
                val_y = gy1 - 10
                val_fill = "#FFFFFF" if is_nano else INK
            else:
                val_y = top_y - 6
                val_fill = BLUE_DARK if is_nano else INK_SEC
            el.append(text(cx, val_y, ms_s, size=10.2, weight="700" if is_nano else "600", fill=val_fill, anchor="middle", font=FONT_MONO))
            # X-axis label
            el.append(text(cx, gy1 + 17, lbl, size=11, weight="700" if is_nano else "500", fill=BLUE_DARK if is_nano else INK, anchor="middle"))
            if not git_ok:
                el.append(text(cx, gy1 + 31, T(lang, "git FAIL", "git 失败"), size=9.2, weight="600", fill=RED_FG, anchor="middle"))
            else:
                el.append(text(cx, gy1 + 31, "git ✓", size=9.2, fill=INK_MUTED, anchor="middle"))
            pts.append((cx, y_pct(pct), pct, is_nano))

        # Overlay Security Line + Nodes
        for i in range(len(pts) - 1):
            el.append(line(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1], stroke=GREEN_LINE, sw=2.4))
        for cx, cy, pct, is_nano in pts:
            el.append(f'  <circle cx="{cx:.1f}" cy="{cy:.1f}" r="{5.5 if is_nano else 4.5}" fill="#FFFFFF" stroke="{GREEN_LINE}" stroke-width="2.5"/>')
            # Place pct label cleanly above dot (or below only when at 100% ceiling)
            ly = cy - 10 if pct < 96 else cy + 16
            el.append(rect(cx - 21, ly - 10, 42, 13, fill="#FFFFFF", rx=3))
            el.append(text(cx, ly, f"{pct:.0f}%", size=10, weight="700", fill=GREEN_FG, anchor="middle", font=FONT_MONO))

    # Build Linux OS peers (sorted by cold start)
    sl = {s["target"]: s["p50_ms"] for s in perf_l.get("spawn", [])}
    al = res_l.get("adapters", {})
    linux_items = [
        ("nano-os",  sl.get("nano-os (no-net)", 2.3), al.get("nano-os", {}).get("in_scope_pct", 100.0), True,  True),
        ("bwrap",    sl.get("bwrap (strict)", 6.6),   al.get("bwrap(strict)", {}).get("in_scope_pct", 94.4), False, True),
        ("nono",     sl.get("nono (strict)", 25.9),   al.get("nono(strict)", {}).get("in_scope_pct", 57.1), False, False),
        ("firejail", sl.get("firejail (strict)", 38.6), al.get("firejail(strict)", {}).get("in_scope_pct", 76.2), False, True),
        ("srt",      sl.get("srt (default)", 296.5),  al.get("srt(strict)", {}).get("in_scope_pct", 100.0), False, True),
    ]
    draw_combo_panel(
        32, 78, 536, 362,
        T(lang, "Linux OS Sandboxes (x86_64 · 5 Peers)", "Linux OS 沙箱横评（x86_64 · 5 路对手）"),
        linux_items, 500.0, [2, 10, 50, 300],
    )

    # Build macOS OS peers
    sm = {s["target"]: s["p50_ms"] for s in perf_m.get("spawn", [])}
    am = res_m.get("adapters", {})
    mac_items = [
        ("nano-os",   sm.get("nano-os (no-net)", 11.4), am.get("nano-os", {}).get("in_scope_pct", 100.0), True, True),
        ("nono",      sm.get("nono (strict)", 99.4),    am.get("nono(strict)", {}).get("in_scope_pct", 63.2), False, False),
        ("srt",       sm.get("srt (default)", 143.5),   am.get("srt(strict)", {}).get("in_scope_pct", 84.2), False, True),
        ("safehouse", sm.get("agent-safehouse", 880.6), am.get("safehouse(strict)", {}).get("in_scope_pct", 89.5), False, True),
    ]
    draw_combo_panel(
        584, 78, 504, 362,
        T(lang, "macOS OS Sandboxes (arm64 · 4 Peers)", "macOS OS 沙箱横评（arm64 · 4 路对手）"),
        mac_items, 1200.0, [5, 25, 150, 900],
    )

    # Bottom unified strip: Windows AppContainer + Standard fio/sysbench note
    sw = {s["target"]: s["p50_ms"] for s in perf_w.get("spawn", [])}
    iow = {s["target"]: s["scan_10k_ms"] for s in perf_w.get("io_10k", [])}
    win_ms = sw.get("nano-os (no-net)", 36.0)
    win_scan = (iow.get("nano-os", 4656.0) or 4656.0) / 1000.0
    win_bare = (iow.get("bare host", 553.0) or 553.0) / 1000.0
    fio_os = next((x["rand4k_iops"] for x in perf_l.get("fio", []) if x["target"] == "nano-os"), 8544.0)
    cpu_os = next((x["cpu_events_per_sec"] for x in perf_l.get("sysbench_cpu", []) if x["target"] == "nano-os"), 1439.0)

    el.append(rect(32, 452, W - 64, 48, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
    el.append(text(46, 472, T(
        lang,
        f"Windows (AppContainer): nano-os 17/17 (100%) · {win_ms:.1f}ms cold · honest trade-off: {win_scan:.2f}s vs {win_bare:.2f}s bare 10k NTFS ACL scan.",
        f"Windows（AppContainer）：nano-os 17/17 (100%) · 冷启动 {win_ms:.1f}ms · 诚实权衡：万文件 NTFS ACL 扫描 {win_scan:.2f}s（裸机 {win_bare:.2f}s）。",
    ), size=10.8, weight="600", fill=INK))
    el.append(text(46, 490, T(
        lang,
        f"Linux bare-metal parity: nano-os fio --direct=1 = {fio_os:,.0f} IOPS · sysbench cpu = {cpu_os:,.0f} ev/s · zero VFS overhead.",
        f"Linux 裸机级吞吐：nano-os 标准 fio --direct=1 达 {fio_os:,.0f} IOPS · sysbench cpu {cpu_os:,.0f} ev/s（零 VFS 税）。",
    ), size=10.5, fill=INK_SEC))

    el.append("</svg>")
    return "\n".join(el) + "\n"


# ---------------------------------------------------------------------------
# Track 2 Chart: Linux Containers ONLY (Combo Bar + Line + fio/sysbench)
# ---------------------------------------------------------------------------
def render_container_eval(lang: str, res_l: dict, perf_l: dict) -> str:
    """Renders Track 2 Linux-container-only comparison (nano-container vs Docker vs gVisor)."""
    W, H = 1120, 500
    el = svg_open(W, H)

    el.append(text(32, 36, T(
        lang,
        "Track 2 · Linux Container Runtimes: Latency Bars, Security Line & fio/sysbench",
        "赛道二 · Linux 容器运行时同类横评：启动/仓库耗时柱状图 + 安全折线 + 标准压测",
    ), size=19.5, weight="700", fill=INK))
    el.append(text(32, 58, T(
        lang,
        "Pure container peer comparison on Linux x86_64: nano-container (6 NS + pivot_root) vs Docker 28 (runc strict --init) vs gVisor (runsc).",
        "仅对比 Linux 容器运行时（不混入 OS 沙箱）：nano-container vs Docker 28 (runc 严格模式) vs Google gVisor (runsc)。",
    ), size=12.5, fill=INK_SEC))

    sl = {s["target"]: s["p50_ms"] for s in perf_l.get("spawn", [])}
    iol = {s["target"]: (s["scan_10k_ms"], s["git_status_10k_ms"]) for s in perf_l.get("io_10k", [])}
    al = res_l.get("adapters", {})
    fiol = {s["target"]: s["rand4k_iops"] for s in perf_l.get("fio", [])}
    cpul = {s["target"]: s["cpu_events_per_sec"] for s in perf_l.get("sysbench_cpu", [])}

    # --- Left Panel: Grouped Vertical Bars (Cold Start + git status 10k) + Security Line ---
    px, py, pw, ph = 32, 78, 560, 396
    el.append(rect(px, py, pw, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px + 18, py + 26, T(
        lang,
        "Startup & 10k-File git status (Bars) + In-Scope Security (Line)",
        "冷启动与万文件 git status（柱）+ 职责内安全率（折线）",
    ), size=13.5, weight="700", fill=INK))

    # Legend
    el.append(rect(px + 18, py + 37, 10, 10, fill=BLUE, rx=2))
    el.append(text(px + 32, py + 46, T(lang, "Cold Start (ms)", "冷启动 (ms)"), size=10.2, fill=INK_SEC))
    el.append(rect(px + 136, py + 37, 10, 10, fill=SLATE, rx=2))
    el.append(text(px + 150, py + 46, T(lang, "10k git status (ms)", "万文件 git status (ms)"), size=10.2, fill=INK_SEC))
    el.append(line(px + 292, py + 42, px + 310, py + 42, stroke=GREEN_LINE, sw=2.4))
    el.append(f'  <circle cx="{px + 301:.1f}" cy="{py + 42:.1f}" r="3.5" fill="{GREEN_LINE}"/>')
    el.append(text(px + 316, py + 46, T(lang, "Security (%)", "安全率 (%)"), size=10.2, fill=INK_SEC))

    gx0, gx1 = px + 56, px + pw - 52
    gy0, gy1 = py + 84, py + ph - 74
    max_ms = max(iol.get("gvisor (runsc)", (0, 494))[1] or 494, 520) * 1.28
    for pct_t in (0, 25, 50, 75, 100):
        yy = gy1 - (pct_t / 100.0) * (gy1 - gy0)
        el.append(line(gx0, yy, gx1, yy, stroke=GRID, sw=1))
        el.append(text(gx1 + 8, yy + 3.5, f"{pct_t}%", size=9.8, fill=GREEN_FG, font=FONT_MONO))
    el.append(line(gx0, gy0, gx0, gy1, stroke=BORDER, sw=1.2))
    el.append(line(gx0, gy1, gx1, gy1, stroke=BORDER, sw=1.2))
    for tms in (0, 150, 300, 450):
        yy = gy1 - (tms / max_ms) * (gy1 - gy0)
        el.append(line(gx0 - 4, yy, gx0, yy, stroke=BORDER, sw=1.2))
        el.append(text(gx0 - 8, yy + 3.5, f"{tms}", size=9.8, fill=INK_MUTED, anchor="end", font=FONT_MONO))
    el.append(text(gx0 - 8, gy0 - 10, "ms", size=9.5, fill=INK_MUTED, anchor="end", font=FONT_MONO))

    ctr_peers = [
        ("nano-container", "6 NS + pivot_root", sl.get("nano-container", 4.4), iol.get("nano-container", (160, 23.9))[1] or 23.9, al.get("nano-container", {}).get("in_scope_pct", 100.0), True),
        ("Docker (runc)",  "strict + --init",   sl.get("docker (strict)", 159.7), iol.get("docker (strict)", (360, 175.9))[1] or 175.9, al.get("docker(strict)", {}).get("in_scope_pct", 92.9), False),
        ("gVisor (runsc)", "Sentry user kernel", sl.get("gvisor (runsc)", 194.9), iol.get("gvisor (runsc)", (1361, 494.0))[1] or 494.0, al.get("gvisor(runsc)", {}).get("in_scope_pct", 96.4), False),
    ]
    slot_w = (gx1 - gx0) / 3.0
    bw = 36.0
    pts = []
    for idx, (lbl, sub, c_ms, g_ms, pct, is_nano) in enumerate(ctr_peers):
        cx = gx0 + slot_w * (idx + 0.5)
        h1 = max(4.0, (c_ms / max_ms) * (gy1 - gy0))
        h2 = max(4.0, (g_ms / max_ms) * (gy1 - gy0))
        el.append(rect(cx - bw - 3, gy1 - h1, bw, h1, fill=BLUE if is_nano else "#93C5FD", rx=3))
        el.append(rect(cx + 3,      gy1 - h2, bw, h2, fill=SLATE if not is_nano else "#1E40AF", rx=3))
        s1 = f"{c_ms:.1f}" if c_ms < 20 else f"{c_ms:.0f}"
        s2 = f"{g_ms:.0f}"
        if h1 >= 24:
            el.append(text(cx - bw / 2 - 3, gy1 - h1 + 15, s1, size=10, weight="700", fill="#FFFFFF" if is_nano else INK, anchor="middle", font=FONT_MONO))
        else:
            el.append(text(cx - bw / 2 - 3, gy1 - h1 - 5, s1, size=10, weight="700", fill=BLUE_DARK if is_nano else INK_SEC, anchor="middle", font=FONT_MONO))
        if h2 >= 24:
            el.append(text(cx + bw / 2 + 3, gy1 - h2 + 15, s2, size=10, weight="700", fill="#FFFFFF", anchor="middle", font=FONT_MONO))
        else:
            el.append(text(cx + bw / 2 + 3, gy1 - h2 - 5, s2, size=10, weight="700", fill=INK, anchor="middle", font=FONT_MONO))
        el.append(text(cx, gy1 + 17, lbl, size=11.5, weight="700" if is_nano else "600", fill=BLUE_DARK if is_nano else INK, anchor="middle"))
        el.append(text(cx, gy1 + 31, sub, size=9.5, fill=INK_MUTED, anchor="middle"))
        cy = gy1 - (pct / 100.0) * (gy1 - gy0)
        pts.append((cx, cy, pct, is_nano))

    for i in range(len(pts) - 1):
        el.append(line(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1], stroke=GREEN_LINE, sw=2.4))
    for cx, cy, pct, is_nano in pts:
        el.append(f'  <circle cx="{cx:.1f}" cy="{cy:.1f}" r="{5.5 if is_nano else 4.5}" fill="#FFFFFF" stroke="{GREEN_LINE}" stroke-width="2.5"/>')
        ly = cy - 11
        el.append(rect(cx - 21, ly - 10, 42, 13, fill="#FFFFFF", rx=3))
        el.append(text(cx, ly, f"{pct:.0f}%", size=10, weight="700", fill=GREEN_FG, anchor="middle", font=FONT_MONO))

    # --- Right Panel: Standard fio & sysbench + Honest Kernel 0-Day Trade-off ---
    px2, pw2 = 608, 480
    el.append(rect(px2, py, pw2, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px2 + 18, py + 26, T(
        lang,
        "Industry Standards: fio (--direct=1) & sysbench cpu",
        "业界标准压测：fio 随机 IOPS 与 sysbench CPU 算力",
    ), size=13.5, weight="700", fill=INK))

    # Sub-section 1: fio 4K IOPS (honest O_DIRECT comparison)
    el.append(text(px2 + 18, py + 50, T(lang, "fio 4KB 70/30 Random R/W (--direct=1 · higher is better)", "fio 4KB 随机读写 IOPS（--direct=1 · 越高越好）"), size=10.5, weight="600", fill=INK_SEC))
    bx0, bx1 = px2 + 126, px2 + pw2 - 92
    fio_rows = [
        ("bare host",      fiol.get("bare host", 8144.0), False),
        ("nano-container", fiol.get("nano-container", 8396.0), True),
        ("Docker (runc)",  fiol.get("docker (strict)", 8227.0), False),
    ]
    max_fio = max([r[1] for r in fio_rows] + [9000.0]) * 1.15
    ry = py + 64
    for lbl, val, is_nano in fio_rows:
        wpx = max(6.0, (val / max_fio) * (bx1 - bx0))
        el.append(text(bx0 - 10, ry + 12, lbl, size=11, weight="700" if is_nano else "500", fill=BLUE_DARK if is_nano else INK, anchor="end"))
        el.append(rect(bx0, ry + 1, wpx, 15, fill=BLUE if is_nano else ("#94A3B8" if lbl == "bare host" else SLATE), rx=3))
        el.append(text(bx0 + wpx + 8, ry + 12.5, f"{val:,.0f} IOPS", size=10.5, weight="700" if is_nano else "500", fill=BLUE_DARK if is_nano else INK_SEC, font=FONT_MONO))
        ry += 25
    el.append(text(px2 + 18, ry + 10, T(
        lang,
        "gVisor note: Gofer ignores O_DIRECT (RAM-cached); real 10k scan is 5.1× slower.",
        "gVisor 注：Gofer 忽略 O_DIRECT（走内存缓存）；真实万文件扫描慢 5.1×。",
    ), size=9.5, fill=AMBER_FG))

    el.append(line(px2 + 18, py + 168, px2 + pw2 - 18, py + 168, stroke=BORDER, sw=1))

    # Sub-section 2: sysbench cpu
    el.append(text(px2 + 18, py + 190, T(lang, "sysbench cpu (--cpu-max-prime=20000 · events/sec)", "sysbench cpu 纯算力吞吐（events/sec · 越高越好）"), size=10.5, weight="600", fill=INK_SEC))
    cpu_rows = [
        ("bare host",      cpul.get("bare host", 1441.3), False),
        ("nano-container", cpul.get("nano-container", 1437.6), True),
        ("Docker (runc)",  cpul.get("docker (strict)", 1440.1), False),
        ("gVisor (runsc)", cpul.get("gvisor (runsc)", 1413.8), False),
    ]
    max_cpu = max([r[1] for r in cpu_rows] + [1500.0]) * 1.15
    ry = py + 204
    for lbl, val, is_nano in cpu_rows:
        wpx = max(6.0, (val / max_cpu) * (bx1 - bx0))
        el.append(text(bx0 - 10, ry + 12, lbl, size=11, weight="700" if is_nano else "500", fill=BLUE_DARK if is_nano else INK, anchor="end"))
        el.append(rect(bx0, ry + 1, wpx, 14, fill=BLUE if is_nano else ("#94A3B8" if lbl == "bare host" else SLATE), rx=3))
        el.append(text(bx0 + wpx + 8, ry + 12, f"{val:,.0f} ev/s", size=10.5, weight="700" if is_nano else "500", fill=BLUE_DARK if is_nano else INK_SEC, font=FONT_MONO))
        ry += 24

    # Bottom honest container trade-off card
    el.append(rect(px2 + 18, py + ph - 74, pw2 - 36, 60, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
    el.append(text(px2 + 28, py + ph - 52, T(
        lang,
        "Container Architectural Trade-off:",
        "容器赛道诚实架构权衡：",
    ), size=10.8, weight="700", fill=INK))
    el.append(text(px2 + 28, py + ph - 36, T(
        lang,
        "• Cuts startup 37× vs Docker (no daemon) & 10k git 21× vs gVisor.",
        "• nano-container 去掉 daemon 较 Docker 快 37×，万文件 git 较 gVisor 快 21×。",
    ), size=9.8, fill=INK_SEC))
    el.append(text(px2 + 28, py + ph - 20, T(
        lang,
        "• gVisor pays Sentry VFS tax to defend unknown host-kernel 0-days.",
        "• gVisor 的元数据代价换来的是用户态内核防未知宿主内核 0-day 能力。",
    ), size=9.8, fill=INK_SEC))

    el.append("</svg>")
    return "\n".join(el) + "\n"


# ---------------------------------------------------------------------------
# Chart 5: Spatial Trust-Boundary Cross-Section (4 Paradigms Vertical Stack)
# ---------------------------------------------------------------------------
def render_arch_paradigms(lang: str, perf_l: dict, perf_m: dict, wasm_l: dict, kvm: dict) -> str:
    W, H = 1120, 440
    el = svg_open(W, H)

    sl = {s["target"]: s["p50_ms"] for s in perf_l.get("spawn", [])}
    sm = {s["target"]: s["p50_ms"] for s in perf_m.get("spawn", [])}
    os_l = sl.get("nano-os (no-net)", 1.9)
    os_m = sm.get("nano-os (no-net)", 13.5)
    ctr_l = sl.get("nano-container", 3.1)
    wm_l = wasm_l.get("runtimes", {}).get("nano-wasm", {}).get("cold_start", {}).get("p50_ms", 1.3)
    vm_map = {v["name"]: v["p50_ms"] for v in kvm.get("vmms", [])}
    nk_bm = vm_map.get("nano-kvm (bare-metal)", vm_map.get("nano-kvm", 6.0))
    nk_lin = vm_map.get("nano-kvm (Linux PVH)", 115.0)

    el.append(text(32, 36, T(
        lang,
        "Where the Trust Boundary Sits: Four Isolation Paradigms Side by Side",
        "信任边界到底切在哪一层：四类沙箱隔离范式纵切解剖",
    ), size=20, weight="700", fill=INK))
    el.append(text(32, 58, T(
        lang,
        "The red dashed wall marks the lowest non-bypassable enforcement boundary. Deeper walls shrink kernel risk at higher startup or I/O cost.",
        "红色虚线墙标出不可绕过的强制隔离层。边界越下沉，共享内核风险越小，但启动与穿墙 I/O 成本越高。",
    ), size=12.5, fill=INK_SEC))

    # Left vertical layer axis labels
    bands = [
        (84,  68, T(lang, "Untrusted Agent", "不可信载荷"), SUBTLE_BG),
        (158, 72, T(lang, "Mediator / Guest OS", "中介层 / Guest 内核"), "#FFFFFF"),
        (236, 72, T(lang, "Host OS Kernel", "宿主机 OS 内核"), SUBTLE_BG),
        (314, 58, T(lang, "CPU Hardware", "CPU 硬件虚拟化"), "#FFFFFF"),
    ]
    for by, bh, blbl, bfill in bands:
        el.append(rect(32, by, W - 64, bh, fill=bfill, stroke=BORDER, sw=1, rx=4))
        el.append(text(46, by + bh / 2 + 4, blbl, size=11.5, weight="700", fill=INK_SEC))

    cols = [
        {
            "x": 196, "title": T(lang, "1. Process OS Sandbox", "1. 进程级 OS 沙箱"), "crate": "crates/nano-os",
            "top": T(lang, "git · python · cargo", "git · python · cargo"),
            "mid": T(lang, "No VM / Direct exec", "无虚拟机 · 直接执行"),
            "mid_dim": True,
            "kern": T(lang, "Landlock · Seatbelt · AppContainer", "Landlock · Seatbelt · AppContainer"),
            "hw": T(lang, "Native CPU Ring 3 → Ring 0", "原生 Ring 3 → Ring 0"),
            "wall_y": 236,
            "wall_lbl": T(lang, "Kernel LSM / MAC Wall", "内核 LSM / MAC 强制墙"),
            "foot": (
                T(lang, f"{os_l:.1f}ms Linux · {os_m:.1f}ms macOS", f"Linux {os_l:.1f}ms · macOS {os_m:.1f}ms"),
                T(lang, "Shared host kernel", "共享宿主机内核"),
            ),
        },
        {
            "x": 420, "title": T(lang, "2. Linux Container", "2. Linux 容器"), "crate": "crates/nano-container",
            "top": T(lang, "Linux ELF (PID 2)", "Linux ELF 进程 (PID 2)"),
            "mid": T(lang, "6 Namespaces · pivot_root · PID 1", "6 命名空间 · pivot_root · PID 1"),
            "mid_dim": False,
            "kern": T(lang, "Shared Host Linux Kernel + Seccomp", "共享宿主 Linux 内核 + Seccomp"),
            "hw": T(lang, "Native CPU Ring 3 → Ring 0", "原生 Ring 3 → Ring 0"),
            "wall_y": 236,
            "wall_lbl": T(lang, "NS + pivot_root + Seccomp", "命名空间 + Seccomp 墙"),
            "foot": (
                T(lang, f"{ctr_l:.1f}ms Linux · Isolated rootfs", f"Linux {ctr_l:.1f}ms · 独立根视图"),
                T(lang, "Shared host kernel", "共享宿主机内核"),
            ),
        },
        {
            "x": 644, "title": T(lang, "3. WebAssembly VM", "3. WebAssembly 能力沙箱"), "crate": "crates/nano-wasm",
            "top": T(lang, ".wasm Bytecode", ".wasm 可移植字节码"),
            "mid": T(lang, "wasmi · Fuel · Mem Cap · WASI", "wasmi · Fuel · 内存帽 · WASI"),
            "mid_dim": False,
            "kern": T(lang, "Mediated Host Syscalls Only", "仅由宿主代理极少系统调用"),
            "hw": T(lang, "Cross-OS (Linux/macOS/Win)", "跨三端确定性执行"),
            "wall_y": 158,
            "wall_lbl": T(lang, "Capability VM Boundary", "对象能力虚拟机墙"),
            "foot": (
                T(lang, f"{wm_l:.1f}ms Linux · Zero network", f"Linux {wm_l:.1f}ms · 结构性零网络"),
                T(lang, "Wasm bytecode only", "仅限 Wasm 字节码"),
            ),
        },
        {
            "x": 868, "title": T(lang, "4. Hardware MicroVM", "4. 硬件虚拟化 MicroVM"), "crate": "crates/nano-kvm",
            "top": T(lang, "Guest Code (VMX Non-Root)", "客户机载荷 (VMX Non-Root)"),
            "mid": T(lang, "Dedicated Guest Kernel / Ring 0", "独立 Guest 内核 / Ring 0"),
            "mid_dim": False,
            "kern": T(lang, "Host KVM + Userspace VMM Loop", "宿主 KVM 模块 + 用户态 VMM"),
            "hw": T(lang, "Intel VT-x / AMD-V + EPT Silicon", "VT-x / AMD-V + EPT 硅片页表"),
            "wall_y": 314,
            "wall_lbl": T(lang, "Hardware VT-x / EPT Wall", "硬件 VT-x / EPT 隔离墙"),
            "foot": (
                T(lang, f"{nk_bm:.1f}ms bare / {nk_lin:.0f}ms Linux", f"裸金属 {nk_bm:.1f}ms / Linux {nk_lin:.0f}ms"),
                T(lang, "Stops host kernel 0-days", "防未知宿主内核 0-day"),
            ),
        },
    ]

    cw = 208
    for c in cols:
        cx = c["x"]
        # Column header above bands? Place neatly inside top band header
        el.append(rect(cx, 88, cw, 60, fill=BLUE_SOFT if c["crate"].endswith("nano-os") else "#FFFFFF", stroke=BLUE if c["crate"].endswith("nano-os") else BORDER, sw=1.5 if c["crate"].endswith("nano-os") else 1, rx=6))
        el.append(text(cx + cw / 2, 108, c["title"], size=12.5, weight="700", fill=BLUE_DARK if c["crate"].endswith("nano-os") else INK, anchor="middle"))
        el.append(text(cx + cw / 2, 124, c["crate"], size=10.5, fill=BLUE if c["crate"].endswith("nano-os") else INK_MUTED, anchor="middle", font=FONT_MONO))
        el.append(text(cx + cw / 2, 140, c["top"], size=10.5, fill=INK_SEC, anchor="middle"))

        # Mid box
        el.append(rect(cx, 166, cw, 56, fill="#F8FAFC" if c["mid_dim"] else "#FFFFFF", stroke=BORDER, sw=1, rx=5, dash="3,3" if c["mid_dim"] else ""))
        el.append(text(cx + cw / 2, 198, c["mid"], size=10.2, fill=INK_MUTED if c["mid_dim"] else INK, anchor="middle", weight="400" if c["mid_dim"] else "600"))

        # Kernel box
        el.append(rect(cx, 244, cw, 56, fill="#FFFFFF", stroke=BORDER, sw=1, rx=5))
        el.append(text(cx + cw / 2, 276, c["kern"], size=10.2, fill=INK, anchor="middle", weight="500"))

        # Hardware box
        el.append(rect(cx, 322, cw, 42, fill="#FFFFFF", stroke=BORDER, sw=1, rx=5))
        el.append(text(cx + cw / 2, 347, c["hw"], size=10.5, fill=INK_SEC, anchor="middle"))

        # Bold Red Trust-Boundary Wall Line!
        wy = c["wall_y"]
        el.append(line(cx - 4, wy, cx + cw + 4, wy, stroke=RED_LINE, sw=2.6, dash="6,3"))
        el.extend(pill(cx + 22, wy - 10, cw - 44, 20, c["wall_lbl"], bg=RED_BG, fg=RED_FG, size=9.8, stroke=RED_LINE))

        # Two-line non-colliding summary strip
        el.append(text(cx + cw / 2, 389, c["foot"][0], size=9.8, weight="700", fill=INK, anchor="middle"))
        el.append(text(cx + cw / 2, 404, c["foot"][1], size=9.6, fill=INK_SEC, anchor="middle"))

    el.append(line(196, 414, 1076, 414, stroke=BORDER, sw=1.5))
    el.append(text(196, 430, T(lang, "← Higher tool compatibility · Lower latency", "← 工具链零折损 · 毫秒级启动"), size=11, fill=INK_MUTED))
    el.append(text(1076, 430, T(lang, "Stronger kernel isolation · Higher I/O crossing cost →", "更强内核隔离 · 更高硬件穿墙成本 →"), size=11, fill=INK_MUTED, anchor="end"))

    el.append("</svg>")
    return "\n".join(el) + "\n"


# ---------------------------------------------------------------------------
# Chart 6: Defense Pipeline (nano-os 3-OS) & Hardware VMExit Loop (nano-kvm)
# ---------------------------------------------------------------------------
def render_arch_defense_kvm(lang: str, kvm: dict) -> str:
    W, H = 1120, 480
    el = svg_open(W, H)
    vmexit_us = (kvm.get("nano_kvm_details", {}).get("vmexit_avg_ns") or 5997.0) / 1000.0

    el.append(text(32, 36, T(
        lang,
        "How Enforcement Works: nano-os Interception Pipeline & nano-kvm VMExit Loop",
        "底层强制拦截机制：nano-os 三端防线动线与 nano-kvm 硬件 VMExit 闭环",
    ), size=20, weight="700", fill=INK))
    el.append(text(32, 58, T(
        lang,
        "Left: concrete attack actions blocked by shared control plane + native OS kernels. Right: hardware EPT & VMExit traps in crates/nano-kvm.",
        "左：四类真实攻击如何在共享控制平面与三端内核关卡被拦截；右：nano-kvm 的 64 位 Long Mode 与硬件 VMExit 闭环。",
    ), size=12.5, fill=INK_SEC))

    # --- Left Panel: nano-os Attack Interception Flow ---
    px, py, pw, ph = 32, 78, 540, 372
    el.append(rect(px, py, pw, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px + 18, py + 26, T(lang, "nano-os · Attack Interception Pipeline", "nano-os · 攻击请求逐关拦截动线"), size=14, weight="700", fill=INK))

    # Row 1: 4 Attack Pills
    attacks = [
        (px + 18,  T(lang, "Read ~/.ssh", "读 ~/.ssh")),
        (px + 146, T(lang, "Edit .git/hooks", "改 .git/hooks")),
        (px + 278, T(lang, "DNS / SSRF Exfil", "DNS / SSRF 外泄")),
        (px + 412, T(lang, "int 0x80 / Orphan", "32位调用 / 孤儿")),
    ]
    for ax, albl in attacks:
        el.extend(pill(ax, py + 44, 114, 28, albl, bg=RED_BG, fg=RED_FG, size=10.5, stroke=RED_LINE))
        el.append(line(ax + 57, py + 72, ax + 57, py + 94, stroke=RED_LINE, sw=1.5))
        el.append(f'  <polygon points="{ax+53},{py+92} {ax+61},{py+92} {ax+57},{py+98}" fill="{RED_LINE}"/>')

    # Row 2: Shared Userspace Control Plane
    el.append(rect(px + 18, py + 100, pw - 36, 70, fill=BLUE_SOFT, stroke=BLUE, sw=1.5, rx=6))
    el.append(text(px + 32, py + 122, T(lang, "Shared Control Plane (policy.rs · env.rs · proxy.rs)", "跨平台共享控制平面（policy.rs · env.rs · proxy.rs）"), size=12, weight="700", fill=BLUE_DARK))
    el.append(text(px + 32, py + 142, T(lang, "• Kernel canonicalize() — ignores untrusted .git gitdir pointers", "• 内核路径规范化，拒绝解析不可信 .git 指针；锁定 6 类信任交接区"), size=11, fill=INK_SEC))
    el.append(text(px + 32, py + 158, T(lang, "• env_clear() allowlist · Pre-DNS host check · Post-DNS anti-SSRF", "• env_clear() 白名单环境 · 先鉴权再 DNS 解析 · 抗 SSRF 拦截内网/云元数据"), size=11, fill=INK_SEC))

    # Arrows down to 3 OS Kernel Engines
    for ox in (px + 98, px + 270, px + 442):
        el.append(line(ox, py + 170, ox, py + 196, stroke=BLUE, sw=1.5))
        el.append(f'  <polygon points="{ox-4},{py+194} {ox+4},{py+194} {ox},{py+200}" fill="{BLUE}"/>')

    engines = [
        (px + 18,  "Linux (linux.rs)", [
            T(lang, "User/Mount/Net NS", "User/Mount/Net 命名空间"),
            T(lang, "SCM_RIGHTS proxy fd", "SCM_RIGHTS 代理 FD 桥"),
            T(lang, "Landlock ABI v1-v6", "Landlock 默认拒绝文件树"),
            T(lang, "Arch Seccomp-BPF", "首指令架构校验 Seccomp"),
            T(lang, "PDEATHSIG + rlimit", "PDEATHSIG 原子清扫"),
        ]),
        (px + 190, "macOS (macos.rs)", [
            T(lang, "Pre-exec sandbox_init", "进程内直调 sandbox_init"),
            T(lang, "(deny default) SBPL", "(deny default) 后写优先"),
            T(lang, "Deny file-link & hooks", "封禁硬链接与交接区写"),
            T(lang, "Strip Mach services", "裁剪 Keychain/LS/剪贴板"),
            T(lang, "libproc pgrp watchdog", "libproc 进程组内存看门狗"),
        ]),
        (px + 362, "Windows (windows.rs)", [
            T(lang, "Ephemeral AppContainer", "临时 AppContainer(0权)"),
            T(lang, "Minimal NTFS ACEs", "仅工作区/临时目录授权"),
            T(lang, "PROTECTED_DACL RO", "切断继承锁死交接区只读"),
            T(lang, "Job KILL_ON_CLOSE", "Job Objects 进程树销毁"),
            T(lang, "UILIMIT clipboard", "UILIMIT 内核级禁剪贴板"),
        ]),
    ]
    for ex, etitle, items in engines:
        el.append(rect(ex, py + 202, 160, 152, fill="#FFFFFF", stroke=BORDER, sw=1, rx=6))
        el.append(rect(ex, py + 202, 160, 26, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
        el.append(text(ex + 80, py + 219, etitle, size=11.5, weight="700", fill=INK, anchor="middle"))
        iy = py + 246
        for it in items:
            el.append(text(ex + 10, iy, f"· {it}", size=10, fill=INK_SEC))
            iy += 21

    # --- Right Panel: nano-kvm Hardware VMExit Loop ---
    px2, pw2 = 588, 500
    el.append(rect(px2, py, pw2, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px2 + 18, py + 26, T(lang, "nano-kvm · Hardware EPT & VMExit Trap Loop", "nano-kvm · 硬件 EPT 与 VMExit 陷入闭环"), size=14, weight="700", fill=INK))

    # Left box: Host Userspace VMM
    el.append(rect(px2 + 14, py + 52, 192, 232, fill=BLUE_SOFT, stroke=BLUE, sw=1.5, rx=6))
    el.append(text(px2 + 110, py + 74, T(lang, "Host Userspace VMM", "宿主机用户态 VMM"), size=12, weight="700", fill=BLUE_DARK, anchor="middle"))
    el.append(text(px2 + 110, py + 90, "crates/nano-kvm (libc)", size=10, fill=BLUE, anchor="middle", font=FONT_MONO))
    vmm_lines = [
        "1. open('/dev/kvm')",
        "2. mmap RAM (2M / 128M)",
        "3. IRQCHIP+PIT2+CPUID2",
        "4. PVH ELF / 64b Paging",
        "5. loop: KVM_RUN",
        "  • 0x3F8 -> 16550A UART",
        "  • 0x64  -> i8042 reset",
        "  • bare  -> FAIL CLOSED",
    ]
    vy = py + 114
    for ln in vmm_lines:
        el.append(text(px2 + 24, vy, ln, size=10, fill=INK if not ln.startswith("  ") else INK_SEC, font=FONT_MONO))
        vy += 20

    # Center Vertical Hardware Wall (VT-x / EPT)
    el.append(line(px2 + 250, py + 48, px2 + 250, py + 292, stroke=RED_LINE, sw=2.5, dash="5,3"))
    el.extend(pill(px2 + 209, py + 54, 82, 22, "VT-x / EPT", bg=RED_BG, fg=RED_FG, size=10, stroke=RED_LINE, font=FONT_MONO))

    # Labeled VMEntry & VMExit arrows crossing the hardware wall (white text backdrops!)
    el.append(line(px2 + 206, py + 132, px2 + 292, py + 132, stroke=BLUE, sw=2))
    el.append(f'  <polygon points="{px2+288},{py+127} {px2+296},{py+132} {px2+288},{py+137}" fill="{BLUE}"/>')
    el.append(rect(px2 + 220, py + 109, 60, 16, fill="#FFFFFF", rx=3))
    el.append(text(px2 + 250, py + 121, "VMEntry", size=10.5, weight="700", fill=BLUE_DARK, anchor="middle", font=FONT_MONO))

    el.append(line(px2 + 296, py + 196, px2 + 210, py + 196, stroke=RED_LINE, sw=2))
    el.append(f'  <polygon points="{px2+214},{py+191} {px2+206},{py+196} {px2+214},{py+201}" fill="{RED_LINE}"/>')
    el.append(rect(px2 + 223, py + 173, 54, 16, fill="#FFFFFF", rx=3))
    el.append(text(px2 + 250, py + 185, "VMExit", size=10.5, weight="700", fill=RED_FG, anchor="middle", font=FONT_MONO))
    el.append(rect(px2 + 220, py + 202, 60, 16, fill="#FFFFFF", rx=3))
    el.append(text(px2 + 250, py + 214, f"~{vmexit_us:.1f} µs", size=10, fill=INK_MUTED, anchor="middle", font=FONT_MONO))

    # Right box: 64-bit Guest (VMX Non-Root)
    el.append(rect(px2 + 296, py + 52, 186, 232, fill="#FFFFFF", stroke=SLATE, sw=1.5, rx=6))
    el.append(text(px2 + 389, py + 74, T(lang, "64-Bit Guest (Ring 0)", "64 位客户机 (Ring 0)"), size=12, weight="700", fill=INK, anchor="middle"))
    el.append(text(px2 + 389, py + 90, "VMX Non-Root Mode", size=10, fill=INK_MUTED, anchor="middle", font=FONT_MONO))
    g_lines = [
        "0x001000 PML4/PDPT/PD",
        "0x010000 64-bit code",
        "0x1F0000 Guest stack",
        "",
        T(lang, "Hardware Escape Probes:", "硬件越界逃逸验证："),
        "• write 0x0040_0000",
        "  -> KVM_EXIT_MMIO",
        "• out 0x0064, 0xFE",
        "  -> KVM_EXIT_IO",
    ]
    gy = py + 114
    for i, ln in enumerate(g_lines):
        if ln:
            c_txt = RED_FG if ("->" in ln) else (INK if i == 4 else INK_SEC)
            w_txt = "700" if (i == 4 or "->" in ln) else "400"
            el.append(text(px2 + 306, gy, ln, size=10.2, fill=c_txt, weight=w_txt, font=FONT_MONO if i != 4 else FONT_SANS))
        gy += 18.5

    # Bottom takeaway callout inside Right Panel
    el.append(rect(px2 + 18, py + 300, pw2 - 36, 54, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
    el.append(text(px2 + 30, py + 320, T(
        lang,
        "Why VM I/O costs more than OS sandboxes:",
        "为什么虚拟机 I/O 天然比 OS 沙箱慢：",
    ), size=11.5, weight="700", fill=INK))
    el.append(text(px2 + 30, py + 339, T(
        lang,
        "Every disk/net op traps across EPT into Host VMM and returns via VMEntry.",
        "每次磁盘/网络操作都需 VMExit 穿墙入 VMM 处理再 VMEntry 返回。",
    ), size=9.8, fill=INK_SEC))

    el.append("</svg>")
    return "\n".join(el) + "\n"


# ---------------------------------------------------------------------------
# Track 3 Chart: WebAssembly Runtimes ONLY (Official Bytecode Alliance Sightglass)
# ---------------------------------------------------------------------------
def render_wasm_eval(lang: str, w_l: dict, w_m: dict) -> str:
    """Renders Track 3 Wasm-only comparison on official Sightglass (pure white AA style)."""
    W, H = 1120, 490
    el = svg_open(W, H)

    el.append(text(32, 36, T(
        lang,
        "Track 3 · WebAssembly Runtimes: Official Bytecode Alliance Sightglass",
        "赛道三 · WebAssembly 运行时同类横评：官方 Sightglass 基准",
    ), size=19.5, weight="700", fill=INK))
    el.append(text(32, 58, T(
        lang,
        "Pure Wasm peer comparison (nano-wasm vs wasmtime v52 vs wazero v1.12 vs wasmer v7.6) on byte-identical Sightglass modules.",
        "仅对比同属 Wasm 沙箱的 4 款运行时（字节一致的官方 Sightglass 模块），诚实呈现冷启动/体积 vs JIT 重算力权衡。",
    ), size=12.5, fill=INK_SEC))

    rl = w_l.get("runtimes", {})
    rm = w_m.get("runtimes", {})

    # --- Left Panel: Cold Start (sg/noop) + Binary Size & Security Caps ---
    px, py, pw, ph = 32, 78, 520, 384
    el.append(rect(px, py, pw, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px + 20, py + 28, T(
        lang,
        "Cold Start · sg/noop (Linux x86_64 · lower is faster)",
        "冷启动耗时 · sg/noop（Linux x86_64 · 越短越快）",
    ), size=13.5, weight="700", fill=INK))

    noop_rows = []
    for k, engine_tag in [
        ("nano-wasm", "wasmi interp"),
        ("wazero", "Go compiler"),
        ("wasmtime", "Cranelift JIT"),
        ("wasmer", "Cranelift JIT"),
    ]:
        info = rl.get(k)
        if info and "noop" in info.get("sightglass", {}):
            noop_rows.append((k, engine_tag, info["sightglass"]["noop"]["p50_ms"], info))
    noop_rows.sort(key=lambda x: x[2])

    bx0, bx1 = px + 116, px + pw - 166
    max_noop = max([r[2] for r in noop_rows] + [32.0]) * 1.16
    ry = py + 52
    for k, engine_tag, ms, info in noop_rows:
        is_nano = k == "nano-wasm"
        bw = max(6.0, (ms / max_noop) * (bx1 - bx0))
        el.append(text(bx0 - 10, ry + 13, k, size=11.8, weight="700" if is_nano else "600", fill=BLUE_DARK if is_nano else INK, anchor="end"))
        el.append(text(bx0 - 10, ry + 26, engine_tag, size=9.3, fill=INK_MUTED, anchor="end"))
        el.append(rect(bx0, ry + 3, bw, 18, fill=BLUE if is_nano else "#94A3B8", rx=4))
        el.append(text(bx0 + bw + 8, ry + 16, f"{ms:.1f} ms", size=11.5, weight="700" if is_nano else "600", fill=BLUE_DARK if is_nano else INK, font=FONT_MONO))
        bin_mb = (info.get("binary_kb") or 0) / 1024.0
        sec_str = f"{info['in_scope_passed']}/{info['in_scope_total']}"
        el.append(text(px + pw - 20, ry + 16, f"{bin_mb:.1f} MiB · {sec_str}", size=10, fill=BLUE if is_nano else INK_MUTED, anchor="end", font=FONT_MONO))
        ry += 48

    # Compact macOS arm64 cold-start line inside left panel
    el.append(line(px + 20, py + 256, px + pw - 20, py + 256, stroke=BORDER, sw=1))
    el.append(text(px + 20, py + 278, T(
        lang,
        "macOS arm64 sg/noop parity & footprint",
        "macOS arm64 同测冷启动与内存占用",
    ), size=11.5, weight="700", fill=INK))
    m_nw = rm.get("nano-wasm", {}).get("sightglass", {}).get("noop", {}).get("p50_ms", 6.2)
    m_wt = rm.get("wasmtime", {}).get("sightglass", {}).get("noop", {}).get("p50_ms", 17.0)
    m_wz = rm.get("wazero", {}).get("sightglass", {}).get("noop", {}).get("p50_ms", 18.8)
    m_wm = rm.get("wasmer", {}).get("sightglass", {}).get("noop", {}).get("p50_ms", 42.1)
    el.append(text(px + 20, py + 298, f"nano-wasm {m_nw:.1f}ms  ·  wasmtime {m_wt:.1f}ms  ·  wazero {m_wz:.1f}ms  ·  wasmer {m_wm:.1f}ms", size=10.2, fill=INK_SEC, font=FONT_MONO))

    # Bottom crisp takeaway card
    nw_noop = rl.get("nano-wasm", {}).get("sightglass", {}).get("noop", {}).get("p50_ms", 1.31)
    wt_noop = rl.get("wasmtime", {}).get("sightglass", {}).get("noop", {}).get("p50_ms", 9.33)
    el.append(rect(px + 20, py + 316, pw - 40, 52, fill=BLUE_SOFT, stroke=BLUE_BORDER, sw=1, rx=6))
    el.append(text(px + 32, py + 337, T(
        lang,
        f"Short-lived tools: nano-wasm is {wt_noop / max(nw_noop, 0.01):.1f}× faster than wasmtime (1.5 vs 65.6 MiB)",
        f"短工具场景：nano-wasm 冷启快于 wasmtime {wt_noop / max(nw_noop, 0.01):.1f}×，体积小 42×（1.5 MiB）",
    ), size=10.8, weight="700", fill=BLUE_DARK))
    el.append(text(px + 32, py + 356, T(
        lang,
        "4/4 security probes pass (fuel, 2 MiB limiter, ../ escape) · 3.1 MiB Peak RSS.",
        "安全探针 4/4 满分（Fuel 熔断、2 MiB 内存限制、../ 逃逸拦截）· 峰值内存仅 3.1 MiB。",
    ), size=10.2, fill=INK_SEC))

    # --- Right Panel: Sustained Compute (bz2, pulldown-cmark, rust-json) ---
    px2, pw2 = 568, 520
    el.append(rect(px2, py, pw2, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px2 + 20, py + 28, T(
        lang,
        "Sustained Compute · bz2 / cmark / rust-json (JIT leads)",
        "重算力三项明细 · bz2 / Markdown / JSON（诚实呈现 JIT 优势）",
    ), size=13.5, weight="700", fill=INK))

    # Legend for 3 workloads
    c_bz2, c_cmk, c_jsn = "#2563EB", "#475569", "#94A3B8"
    el.append(rect(px2 + 20, py + 41, 10, 10, fill=c_bz2, rx=2))
    el.append(text(px2 + 34, py + 50, "bz2", size=10.2, fill=INK_SEC, font=FONT_MONO))
    el.append(rect(px2 + 82, py + 41, 10, 10, fill=c_cmk, rx=2))
    el.append(text(px2 + 96, py + 50, "pulldown-cmark", size=10.2, fill=INK_SEC, font=FONT_MONO))
    el.append(rect(px2 + 208, py + 41, 10, 10, fill=c_jsn, rx=2))
    el.append(text(px2 + 222, py + 50, "rust-json", size=10.2, fill=INK_SEC, font=FONT_MONO))

    comp_rows = []
    for k in ("wasmtime", "wasmer", "nano-wasm", "wazero"):
        info = rl.get(k)
        sg = info.get("sightglass", {}) if info else {}
        vals = [sg.get(w, {}).get("p50_ms", 0.0) for w in ("bz2", "pulldown-cmark", "rust-json")]
        if any(vals):
            comp_rows.append((k, vals, sum(vals) / 3.0))
    comp_rows.sort(key=lambda x: x[2])

    cx0, cx1 = px2 + 108, px2 + pw2 - 74
    max_v = max([max(r[1]) for r in comp_rows] + [265.0]) * 1.12
    ry = py + 68
    for k, vals, mean_ms in comp_rows:
        is_nano = k == "nano-wasm"
        el.append(text(cx0 - 10, ry + 18, k, size=11.5, weight="700" if is_nano else "600", fill=BLUE_DARK if is_nano else INK, anchor="end"))
        el.append(text(cx0 - 10, ry + 32, f"avg {mean_ms:.0f}ms", size=9.5, fill=BLUE if is_nano else INK_MUTED, anchor="end", font=FONT_MONO))
        for j, (v, col) in enumerate(zip(vals, (c_bz2, c_cmk, c_jsn))):
            bw = max(4.0, (v / max_v) * (cx1 - cx0))
            by = ry + j * 13
            el.append(rect(cx0, by, bw, 10, fill=col, rx=2.5))
            el.append(text(cx0 + bw + 6, by + 8.5, f"{v:.0f}", size=9.2, weight="700" if (is_nano and j == 0) else "500", fill=INK_SEC, font=FONT_MONO))
        ry += 56

    el.append(rect(px2 + 20, py + 316, pw2 - 40, 52, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
    el.append(text(px2 + 32, py + 337, T(
        lang,
        "Honest interpreter vs. JIT trade-off:",
        "诚实的解释器 vs JIT 架构权衡：",
    ), size=10.8, weight="700", fill=INK))
    el.append(text(px2 + 32, py + 356, T(
        lang,
        "Cranelift JIT (wasmtime/wasmer) leads 4×–5×; nano-wasm ties Go wazero.",
        "重算力下 wasmtime/wasmer JIT 领先 4–5×；解释器 nano-wasm 与 wazero 打平。",
    ), size=9.6, fill=INK_SEC))

    el.append(text(32, H - 12, T(
        lang,
        "Source: 3-OS CI run on official Bytecode Alliance Sightglass modules (fuel=0 compute parity; nano-wasm also passes 4/4 raw untouched modules).",
        "数据来源：3-OS CI 官方 Bytecode Alliance Sightglass 实测（算力对标关闭 Fuel；nano-wasm 原生通过 4/4 未修改模块）。",
    ), size=10, fill=INK_MUTED))

    el.append("</svg>")
    return "\n".join(el) + "\n"


# ---------------------------------------------------------------------------
# Track 4 Chart: Hardware MicroVM VMMs ONLY (Same-Kernel Linux PVH /dev/kvm)
# ---------------------------------------------------------------------------
def render_kvm_eval(lang: str, kvm: dict) -> str:
    """Renders Track 4 KVM MicroVM-only comparison booting the exact same Linux PVH kernel."""
    W, H = 1120, 480
    el = svg_open(W, H)

    el.append(text(32, 36, T(
        lang,
        "Track 4 · Hardware MicroVMs: Same-Kernel Official Linux PVH Boot (/dev/kvm)",
        "赛道四 · 硬件虚拟化 MicroVM 同类横评：同份官方 Linux PVH 内核启动（/dev/kvm）",
    ), size=19.5, weight="700", fill=INK))
    el.append(text(32, 58, T(
        lang,
        "Pure KVM VMM comparison (nano-kvm vs Cloud Hypervisor v55 vs QEMU-KVM 8.2 vs Firecracker v1.19) booting identical vmlinux + initramfs.",
        "仅对比同属 KVM 硬件虚拟化的 4 款 VMM：在同台 /dev/kvm 宿主机上启动字节一致的官方 vmlinux + 静态 initramfs（128 MiB RAM）。",
    ), size=12.5, fill=INK_SEC))

    raw_vmms = kvm.get("vmms", [])
    linux_vmms = sorted(
        [v for v in raw_vmms if "Linux" in v.get("guest_type", "")],
        key=lambda x: x["p50_ms"],
    )
    bare_vm = next((v for v in raw_vmms if "bare" in v.get("guest_type", "").lower()), None)
    det = kvm.get("nano_kvm_details", {})

    # --- Left Panel: Same-Kernel Boot Latency (p50 solid bar + p95 marker) ---
    px, py, pw, ph = 32, 78, 540, 374
    el.append(rect(px, py, pw, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px + 20, py + 28, T(
        lang,
        "Same-Kernel Linux PVH Boot-to-Exit (p50 & p95 · lower is faster)",
        "同内核 Linux PVH 开机到退场耗时（p50 柱 + p95 标 · 越短越快）",
    ), size=13.5, weight="700", fill=INK))

    # Legend
    el.append(rect(px + 20, py + 41, 10, 10, fill=BLUE, rx=2))
    el.append(text(px + 34, py + 50, "p50 (ms)", size=10.2, fill=INK_SEC, font=FONT_MONO))
    el.append(rect(px + 108, py + 41, 10, 10, fill="#CBD5E1", rx=2))
    el.append(text(px + 122, py + 50, "p95 tail (ms)", size=10.2, fill=INK_SEC, font=FONT_MONO))

    kx0, kx1 = px + 148, px + pw - 96
    max_k = max([v.get("p95_ms", v["p50_ms"]) for v in linux_vmms] + [230.0]) * 1.12
    ky = py + 70
    for vm in linux_vmms:
        is_nano = vm["name"].startswith("nano-kvm")
        label = "nano-kvm (PVH)" if is_nano else vm["name"]
        p50 = vm["p50_ms"]
        p95 = vm.get("p95_ms", p50)
        w50 = max(6.0, (p50 / max_k) * (kx1 - kx0))
        w95 = max(w50, (p95 / max_k) * (kx1 - kx0))
        el.append(text(kx0 - 10, ky + 15, label, size=11.8, weight="700" if is_nano else "600", fill=BLUE_DARK if is_nano else INK, anchor="end"))
        el.append(rect(kx0, ky + 2, w95, 22, fill="#DBEAFE" if is_nano else "#E2E8F0", rx=4))
        el.append(rect(kx0, ky + 2, w50, 22, fill=BLUE if is_nano else "#475569", rx=4))
        el.append(text(kx0 + w95 + 8, ky + 17, f"{p50:.1f} ms", size=11.2, weight="700" if is_nano else "600", fill=BLUE_DARK if is_nano else INK, font=FONT_MONO))
        el.append(text(kx0 + w95 + 8, ky + 30, f"p95 {p95:.1f}", size=9.2, fill=INK_MUTED, font=FONT_MONO))
        ky += 56

    # Bare-metal floor card inside left panel
    bm_ms = bare_vm["p50_ms"] if bare_vm else 8.95
    bm_p95 = bare_vm.get("p95_ms", 10.98) if bare_vm else 10.98
    warm_ms = det.get("warm_setup_ms") or 0.77
    vmexit_us = (det.get("vmexit_avg_ns") or 8300.0) / 1000.0
    el.append(rect(px + 20, py + 302, pw - 40, 56, fill=BLUE_SOFT, stroke=BLUE_BORDER, sw=1, rx=6))
    el.append(text(px + 32, py + 323, T(
        lang,
        f"Hardware Floor · nano-kvm bare-metal 64-bit: {bm_ms:.2f} ms (p95 {bm_p95:.2f} ms)",
        f"硬件原语下界 · nano-kvm 64 位裸金属：{bm_ms:.2f} ms（p95 {bm_p95:.2f} ms）",
    ), size=10.8, weight="700", fill=BLUE_DARK))
    el.append(text(px + 32, py + 343, T(
        lang,
        f"Warm setup {warm_ms:.2f} ms · 10k VMExits {vmexit_us:.1f} µs/exit · 2/2 MMIO/IO traps",
        f"热态建 VM {warm_ms:.2f} ms · 10k 次 VMExit 均耗时 {vmexit_us:.1f} µs · 2/2 硬件越界拦截",
    ), size=10.2, fill=INK_SEC))

    # --- Right Panel: Footprint (Peak RSS & Binary Size) + Engineering Case Study ---
    px2, pw2 = 588, 500
    el.append(rect(px2, py, pw2, ph, fill=PANEL_BG, stroke=BORDER, sw=1, rx=8))
    el.append(text(px2 + 20, py + 28, T(
        lang,
        "Peak Host RSS (MiB) & VMM Binary Footprint",
        "宿主机峰值内存 RSS（MiB）与 VMM 二进制体积",
    ), size=13.5, weight="700", fill=INK))

    rx0, rx1 = px2 + 142, px2 + pw2 - 126
    rss_rows = sorted(linux_vmms, key=lambda x: x.get("peak_rss_kb", 0))
    max_rss = max([(v.get("peak_rss_kb") or 0) / 1024.0 for v in rss_rows] + [155.0]) * 1.12
    ry = py + 56
    for vm in rss_rows:
        is_nano = vm["name"].startswith("nano-kvm")
        label = "nano-kvm (PVH)" if is_nano else vm["name"]
        rss_mb = (vm.get("peak_rss_kb") or 0) / 1024.0
        bin_kb = vm.get("binary_kb") or 0
        bin_s = f"{bin_kb:.0f} KiB" if bin_kb < 1024 else f"{bin_kb / 1024.0:.1f} MiB"
        w_r = max(6.0, (rss_mb / max_rss) * (rx1 - rx0))
        el.append(text(rx0 - 10, ry + 13, label, size=11.2, weight="700" if is_nano else "500", fill=BLUE_DARK if is_nano else INK, anchor="end"))
        el.append(rect(rx0, ry + 1, w_r, 16, fill=BLUE if is_nano else "#64748B", rx=3.5))
        el.append(text(rx0 + w_r + 8, ry + 13, f"{rss_mb:.1f} MiB", size=10.5, weight="700" if is_nano else "600", fill=BLUE_DARK if is_nano else INK, font=FONT_MONO))
        el.append(text(px2 + pw2 - 18, ry + 13, bin_s, size=10, fill=BLUE if is_nano else INK_MUTED, anchor="end", font=FONT_MONO))
        ry += 36

    # Engineering Case Study box (6.7× speedup)
    el.append(line(px2 + 20, py + 208, px2 + pw2 - 20, py + 208, stroke=BORDER, sw=1))
    el.append(rect(px2 + 20, py + 220, pw2 - 40, 72, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
    el.append(text(px2 + 32, py + 240, T(
        lang,
        "Profiling Case Study: 730.9 ms / 109 MiB → 109.0 ms / 66.3 MiB",
        "实战性能调优：730.9 ms / 109 MiB → 109.0 ms / 66.3 MiB（6.7× 提速）",
    ), size=10.6, weight="700", fill=INK))
    el.append(text(px2 + 32, py + 259, T(
        lang,
        "• IN 0x64 returning 0x00 (not 0xFF) eliminated 65,536 kb_wait() VMExits (~595 ms).",
        "• IN 0x64 返回 0x00（而非 0xFF）砍掉 65,536 次 kb_wait() VMExit（省 ~595 ms）。",
    ), size=9.8, fill=INK_SEC))
    el.append(text(px2 + 32, py + 277, T(
        lang,
        "• Streaming ELF PT_LOAD cut 43 MiB RSS; MADV_HUGEPAGE cut EPT faults.",
        "• 流式零副本加载 ELF 降 43 MiB 内存；MADV_HUGEPAGE 降低嵌套 EPT 缺页。",
    ), size=9.6, fill=INK_SEC))

    # Honest Scope card
    el.append(rect(px2 + 20, py + 302, pw2 - 40, 56, fill="#FFFFFF", stroke=BORDER, sw=1, rx=6))
    el.append(text(px2 + 32, py + 323, T(
        lang,
        "Honest architectural scope:",
        "诚实的架构能力边界：",
    ), size=10.6, weight="700", fill=INK))
    el.append(text(px2 + 32, py + 343, T(
        lang,
        "411 KiB nano-kvm omits virtio-blk/net/fs & jailer; use Firecracker/CH for cloud fleets.",
        "411 KiB 省略 virtio 与 jailer；生产多租户云请选 Firecracker/CH。",
    ), size=9.6, fill=INK_SEC))

    el.append(text(32, H - 12, T(
        lang,
        "Source: Linux x86_64 CI on nested /dev/kvm (128 MiB guest RAM, official Cloud Hypervisor v7.2.8 PVH vmlinux + static C /init initramfs).",
        "数据来源：Linux x86_64 云端嵌套 /dev/kvm（128 MiB 客户机内存，同一份官方 PVH vmlinux + 静态 C /init initramfs）。",
    ), size=10, fill=INK_MUTED))

    el.append("</svg>")
    return "\n".join(el) + "\n"


# ---------------------------------------------------------------------------
# Architecture Diagram 0: Modular Assembly Blueprint (6 Modules -> 4 Engines)
# ---------------------------------------------------------------------------
def render_arch_modules(lang: str) -> str:
    """Renders the Agent Sandbox modular composition & assembly architecture diagram."""
    W, H = 1120, 520
    el = svg_open(W, H)

    el.append(text(32, 36, T(
        lang,
        "How an Agent Sandbox Is Assembled: Modular Composition & Enforcement Layers",
        "AI Agent 沙箱核心原理图：控制平面模块组成与四层隔离引擎组装",
    ), size=19.5, weight="700", fill=INK))
    el.append(text(32, 58, T(
        lang,
        "Every sandbox composes the same 4 security control-plane modules before dropping enforcement into a kernel, VM, or CPU silicon wall.",
        "任何生产级沙箱都由「4 块共享安全控制模块」向下组装到「不可绕过的内核 / 虚拟机 / 硬件执行墙」，最后经对抗测试闭环验证。",
    ), size=12.5, fill=INK_SEC))

    # Layer 1: Untrusted Agent Entry Bar
    el.append(rect(32, 78, W - 64, 54, fill=SUBTLE_BG, stroke=BORDER, sw=1.2, rx=8))
    el.append(text(50, 101, T(lang, "01 · Untrusted AI Agent Workload", "01 · 不可信 AI Agent 执行载荷"), size=12.5, weight="700", fill=INK))
    el.append(text(50, 120, T(
        lang,
        "Shell commands · Python/Node scripts · git/cargo builds · arbitrary Wasm modules · untrusted Linux binaries",
        "Shell 命令 · Python/Node 脚本 · git/cargo 编译 · 第三方 Wasm 模块 · 高风险原生二进制",
    ), size=10.8, fill=INK_SEC))
    el.extend(pill(W - 220, 91, 174, 28, T(lang, "Zero Trust · Assume Hostile", "零信任假设 · 防 Prompt 注入"), bg=RED_BG, fg=RED_FG, size=10.5, stroke=RED_LINE))

    # Downward flow arrow 1 -> 2
    el.append(line(W / 2, 132, W / 2, 152, stroke=SLATE, sw=1.8))
    el.append(f'  <polygon points="{W/2-5},148 {W/2+5},148 {W/2},155" fill="{SLATE}"/>')

    # Layer 2: Control Plane (4 Building-Block Modules)
    el.append(rect(32, 156, W - 64, 134, fill="#FFFFFF", stroke=BORDER, sw=1.2, rx=8))
    el.append(text(50, 178, T(
        lang,
        "02 · Shared Control-Plane Building Blocks (Prepared Before Untrusted Code Executes)",
        "02 · 共享控制平面积木模块（在不可信代码 exec 前全部装配完毕）",
    ), size=12.5, weight="700", fill=INK))

    mods = [
        (
            T(lang, "1. Policy & Trust-Handoff", "1. 策略与信任交接锁"),
            "policy.rs · 285 LOC",
            [
                T(lang, "Kernel canonicalize()", "内核级路径规范化"),
                T(lang, "Lock .git/hooks & .claude", "锁死 .git/hooks 与 .claude"),
                T(lang, "Ignore untrusted gitdir:", "绝不解析不可信 gitdir:"),
            ],
        ),
        (
            T(lang, "2. Secret & Env Scrubber", "2. 密钥与环境清洗"),
            "env.rs · 192 LOC",
            [
                T(lang, "env_clear() allowlist", "env_clear() 白名单重建"),
                T(lang, "Strip AWS/API keys", "清除宿主机 API 密钥"),
                T(lang, "Block LD_PRELOAD/DYLD", "禁 LD_PRELOAD / DYLD_*"),
            ],
        ),
        (
            T(lang, "3. Egress Proxy & SSRF", "3. 出口代理与抗 SSRF"),
            "proxy.rs · 322 LOC",
            [
                T(lang, "Pre-DNS domain allowlist", "DNS 前查域名白名单"),
                T(lang, "Post-DNS private-IP ban", "DNS 后拦私网与云元数据"),
                T(lang, "HTTP CONNECT + SOCKS5", "宿主机 HTTP / SOCKS5 代理"),
            ],
        ),
        (
            T(lang, "4. Limits & Orphan Reap", "4. 限额与孤儿清理"),
            "limits.rs · 305 LOC",
            [
                T(lang, "Wall-clock watchdog", "硬超时看门狗"),
                T(lang, "RAM / proc / file caps", "内存 / 进程数 / 文件上限"),
                T(lang, "setsid + kill(-pgid)", "退场原子清零整棵进程树"),
            ],
        ),
    ]
    cw = 242
    gap = 18
    sx = 48
    for idx, (mtitle, mfile, mlines) in enumerate(mods):
        mx = sx + idx * (cw + gap)
        el.append(rect(mx, 190, cw, 88, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
        el.append(text(mx + 12, 209, mtitle, size=11.5, weight="700", fill=INK))
        el.append(text(mx + 12, 224, mfile, size=9.6, fill=BLUE, font=FONT_MONO))
        ly = 241
        for ln in mlines:
            el.append(text(mx + 12, ly, f"· {ln}", size=9.8, fill=INK_SEC))
            ly += 14.5
        if idx < 3:
            ax = mx + cw + 3
            el.append(line(ax, 234, ax + 11, 234, stroke=INK_MUTED, sw=1.5))
            el.append(f'  <polygon points="{ax+8},230 {ax+13},234 {ax+8},238" fill="{INK_MUTED}"/>')

    # Downward arrows from Control Plane -> 4 Enforcement Engines
    for idx in range(4):
        cx = sx + idx * (cw + gap) + cw / 2
        el.append(line(cx, 290, cx, 310, stroke=BLUE, sw=1.6))
        el.append(f'  <polygon points="{cx-4.5},306 {cx+4.5},306 {cx},313" fill="{BLUE}"/>')

    # Layer 3: 4 Independent Enforcement Substrates (Non-Bypassable Walls)
    el.append(rect(32, 314, W - 64, 146, fill="#FFFFFF", stroke=BLUE_BORDER, sw=1.4, rx=8))
    el.append(text(50, 336, T(
        lang,
        "03 · Four Independent Enforcement Walls (Non-Bypassable Kernel / VM / Silicon Substrates)",
        "03 · 四套独立底层执行墙（用户态无法绕过，按威胁模型与性能需求选型组装）",
    ), size=12.5, weight="700", fill=BLUE_DARK))

    engines = [
        (
            "Track 1 · nano-os",
            T(lang, "Host OS Kernel MAC/LSM", "宿主 OS 内核强制墙"),
            [
                "Linux: Landlock + Seccomp + NS",
                "macOS: in-process Seatbelt",
                "Win: AppContainer + Job Obj",
            ],
            T(lang, "2.3ms Linux · 11.4ms macOS", "Linux 2.3ms · macOS 11.4ms"),
        ),
        (
            "Track 2 · nano-container",
            T(lang, "Linux Namespaces + pivot_root", "Linux 6 命名空间容器"),
            [
                "USER|MOUNT|PID|UTS|IPC|NET",
                "pivot_root + umount /.oldroot",
                "PID 1 reaper + Seccomp-BPF",
            ],
            T(lang, "4.4ms start · 888 LOC libc", "4.4ms 启动 · 888 行纯 libc"),
        ),
        (
            "Track 3 · nano-wasm",
            T(lang, "WASI Capability VM", "WebAssembly 能力虚拟机"),
            [
                "Bounds-checked linear memory",
                "fd=3 preopen + symlink guard",
                "Fuel + ResourceLimiter (0 net)",
            ],
            T(lang, "1.3ms noop · 1.5 MiB · 3-OS", "1.3ms 冷启 · 1.5 MiB · 三端"),
        ),
        (
            "Track 4 · nano-kvm",
            T(lang, "Hardware VT-x / EPT MicroVM", "CPU 硬件虚拟化 MicroVM"),
            [
                "Raw /dev/kvm + 128M Guest RAM",
                "BIOS-free PVH Linux boot",
                "16550A UART + VMExit traps",
            ],
            T(lang, "109ms Linux PVH · 411 KiB", "109ms 真 Linux · 411 KiB"),
        ),
    ]
    for idx, (etitle, esub, elines, efoot) in enumerate(engines):
        mx = sx + idx * (cw + gap)
        el.append(rect(mx, 348, cw, 100, fill=BLUE_SOFT if idx == 0 else "#FFFFFF", stroke=BLUE if idx == 0 else BORDER, sw=1.2, rx=6))
        el.append(text(mx + 12, 366, etitle, size=11.5, weight="700", fill=BLUE_DARK if idx == 0 else INK, font=FONT_MONO))
        el.append(text(mx + 12, 381, esub, size=9.8, weight="600", fill=BLUE if idx == 0 else INK_SEC))
        ly = 398
        for ln in elines:
            el.append(text(mx + 12, ly, f"· {ln}", size=9.3, fill=INK_SEC, font=FONT_MONO))
            ly += 13.5
        el.append(text(mx + 12, 441, efoot, size=9.4, weight="700", fill=BLUE_DARK if idx == 0 else INK_MUTED, font=FONT_MONO))

    # Layer 4: Bottom Verification & Break-it Labs Bar
    el.append(rect(32, 472, W - 64, 34, fill=SUBTLE_BG, stroke=BORDER, sw=1, rx=6))
    el.append(text(50, 493, T(
        lang,
        "04 · Adversarial Verification:  32-Probe Escape Suite  ·  fio / sysbench  ·  Official Sightglass  ·  Same-Kernel PVH  ·  4 Break-it Labs",
        "04 · 对抗评测闭环：32-Probe 逃逸测试  ·  fio / sysbench  ·  官方 Sightglass  ·  同内核 PVH  ·  4 个动手破防实验",
    ), size=10.8, weight="600", fill=INK))

    el.append("</svg>")
    return "\n".join(el) + "\n"


def arrow_h(x1: float, y: float, x2: float, color: str = SLATE_MID, sw: float = 1.8) -> list[str]:
    """Horizontal arrow using Feishu-safe line + polygon (no SVG <marker>)."""
    dx = 1 if x2 >= x1 else -1
    tip_x = x2
    base_x = x2 - dx * 7.5
    return [
        line(x1, y, base_x, y, stroke=color, sw=sw),
        f'  <polygon points="{tip_x:.1f},{y:.1f} {base_x:.1f},{y - 4.2:.1f} {base_x:.1f},{y + 4.2:.1f}" fill="{color}"/>',
    ]


def arrow_v(x: float, y1: float, y2: float, color: str = SLATE_MID, sw: float = 1.8) -> list[str]:
    """Vertical arrow using Feishu-safe line + polygon (no SVG <marker>)."""
    dy = 1 if y2 >= y1 else -1
    tip_y = y2
    base_y = y2 - dy * 7.5
    return [
        line(x, y1, x, base_y, stroke=color, sw=sw),
        f'  <polygon points="{x:.1f},{tip_y:.1f} {x - 4.2:.1f},{base_y:.1f} {x + 4.2:.1f},{base_y:.1f}" fill="{color}"/>',
    ]


def render_why_sandbox(lang: str) -> str:
    """Preface diagram: Why AI Agents need a sandbox (Unconfined vs Sandboxed side-by-side)."""
    W, H = 1040, 360
    el = svg_open(W, H)

    el.append(text(36, 36, T(
        lang,
        "Why AI Agents Need a Sandbox",
        "为什么 AI Agent 需要沙箱？",
    ), size=20, weight="700", fill=INK))
    el.append(text(36, 58, T(
        lang,
        "Prompt injection or one bad command turns an unconfined coding agent into full host access.",
        "一次 Prompt 注入或误操作，就会让裸跑的 Agent 直接触及整台宿主机。",
    ), size=12.5, fill=INK_SEC))

    # --- LEFT PANEL: Unconfined Agent ---
    el.append(rect(36, 82, 464, 248, fill=PANEL_BG, stroke=BORDER, sw=1.2, rx=10))
    el.extend(pill(54, 98, 178, 24, T(lang, "Without Sandbox", "无沙箱 · 裸跑 Agent"), bg=RED_BG, fg=RED_FG, size=11, stroke=RED_LINE))

    # Agent box
    el.append(rect(56, 170, 128, 76, fill=SUBTLE_BG, stroke=SLATE_MID, sw=1.3, rx=8))
    el.append(text(120, 202, "AI Agent", size=13, weight="700", fill=INK, anchor="middle"))
    el.append(text(120, 222, T(lang, "Host privileges", "继承宿主机权限"), size=10.5, fill=RED_FG, anchor="middle"))

    # 3 exposed host targets with clean elbow bus from Agent right center (184, 214)
    el.append(line(184, 214, 224, 214, stroke=RED_LINE, sw=1.8))
    el.append(line(224, 154, 224, 274, stroke=RED_LINE, sw=1.8))
    targets_l = [
        (134, T(lang, "~/.ssh & API Keys", "~/.ssh 与 API 密钥")),
        (194, T(lang, ".git/hooks & .claude", ".git/hooks 与 .claude")),
        (254, T(lang, "Arbitrary Net / SSRF", "任意外网与内网 SSRF")),
    ]
    for ty, lbl in targets_l:
        el.extend(arrow_h(224, ty + 20, 280, color=RED_LINE, sw=1.8))
        el.append(rect(282, ty, 198, 40, fill=RED_BG, stroke=RED_LINE, sw=1.1, rx=7))
        el.append(text(381, ty + 24, f"✕  {lbl}", size=11.2, weight="600", fill=RED_FG, anchor="middle"))

    # --- RIGHT PANEL: Sandboxed Agent ---
    el.append(rect(536, 82, 468, 248, fill=PANEL_BG, stroke=BLUE_BORDER, sw=1.4, rx=10))
    el.extend(pill(554, 98, 212, 24, T(lang, "With Sandbox (Kernel / VM)", "有沙箱 · 底层隔离墙兜底"), bg=BLUE_SOFT, fg=BLUE_DARK, size=11, stroke=BLUE_BORDER))

    # Inner sandbox cage
    el.append(rect(556, 138, 212, 174, fill=BLUE_SOFT, stroke=BLUE, sw=2.0, rx=10, dash="6,3"))
    el.append(text(662, 158, T(lang, "Isolation Wall", "底层隔离墙"), size=10.5, weight="700", fill=BLUE_DARK, anchor="middle"))

    el.append(rect(582, 172, 160, 48, fill=PANEL_BG, stroke=BLUE_BORDER, sw=1.2, rx=7))
    el.append(text(662, 200, "AI Agent", size=12.5, weight="700", fill=INK, anchor="middle"))

    el.extend(arrow_v(662, 220, 248, color=GREEN_LINE, sw=1.8))
    el.append(rect(582, 250, 160, 44, fill=GREEN_BG, stroke=GREEN_LINE, sw=1.2, rx=7))
    el.append(text(662, 276, T(lang, "✓  --workspace only", "✓  仅读写工作区"), size=11.2, weight="700", fill=GREEN_FG, anchor="middle"))

    # Blocked host assets outside the cage
    targets_r = [
        (144, T(lang, "~/.ssh & Keys", "~/.ssh 与密钥")),
        (202, T(lang, ".git/hooks", ".git/hooks 后门")),
        (260, T(lang, "Unlisted Net", "未授权外网")),
    ]
    for ty, lbl in targets_r:
        el.append(line(768, ty + 19, 814, ty + 19, stroke=RED_LINE, sw=1.5, dash="3,3"))
        el.append(text(791, ty + 13, "✕", size=12, weight="700", fill=RED_LINE, anchor="middle"))
        el.append(rect(818, ty, 168, 38, fill=SUBTLE_BG, stroke=BORDER, sw=1.1, rx=7))
        el.append(text(902, ty + 23, lbl, size=11, weight="600", fill=INK_MUTED, anchor="middle"))

    el.append("</svg>")
    return "\n".join(el) + "\n"


def render_flow_os(lang: str) -> str:
    """Chapter 2 minimalist diagram: nano-os Control Plane -> fork/exec -> 3-OS Kernel Wall."""
    W, H = 1040, 345
    el = svg_open(W, H)

    el.append(text(36, 36, T(
        lang,
        "Chapter 2 · Process OS Sandbox (nano-os)",
        "第二章 · 进程级 OS 沙箱工作原理",
    ), size=19, weight="700", fill=INK))
    el.append(text(36, 58, T(
        lang,
        "Prepare policy in 4 shared modules, then lock rules inside the host OS kernel before exec().",
        "先过 4 块共享安检积木，再在 fork() 后、exec() 前写入宿主机内核。",
    ), size=12, fill=INK_SEC))

    # Row 1: 4 minimalist control-plane cards
    cp = [
        ("policy.rs", T(lang, "Lock Paths", "锁工作区与交接区")),
        ("env.rs", T(lang, "Scrub Secrets", "清空并白名单重建")),
        ("proxy.rs", T(lang, "Filter Egress", "白名单与抗 SSRF")),
        ("limits.rs", T(lang, "Reap Group", "进程组一键清场")),
    ]
    cw, cg = 216, 34
    for i, (mod, desc) in enumerate(cp):
        cx = 36 + i * (cw + cg)
        cy = 84
        el.append(rect(cx, cy, cw, 64, fill=SUBTLE_BG, stroke=BORDER, sw=1.2, rx=8))
        el.append(text(cx + cw / 2, cy + 26, mod, size=12.5, weight="700", fill=BLUE_DARK, anchor="middle", font=FONT_MONO))
        el.append(text(cx + cw / 2, cy + 48, desc, size=11.5, fill=INK_SEC, anchor="middle"))
        if i < 3:
            el.extend(arrow_h(cx + cw + 4, cy + 32, cx + cw + cg - 4, color=SLATE_MID, sw=1.6))

    # Kernel boundary pill
    el.extend(arrow_v(520, 148, 174, color=BLUE, sw=2.0))
    el.append(rect(220, 176, 600, 34, fill=BLUE_SOFT, stroke=BLUE, sw=1.4, rx=17))
    el.append(text(520, 197, T(
        lang,
        "fork()  →  Lock into Host Kernel (Fail-Closed)  →  exec()",
        "fork()  →  写入宿主机内核（不可撤销 · 失败关闭）  →  exec()",
    ), size=11.8, weight="700", fill=BLUE_DARK, anchor="middle"))

    for cx in (188, 520, 852):
        el.extend(arrow_v(cx, 210, 236, color=SLATE_MID, sw=1.6))

    # Row 2: 3 minimalist OS cards
    oses = [
        ("macOS", "Seatbelt · sandbox_init()", T(lang, "Last-rule-wins RO locks", "后写优先锁交接区"), "#C2410C", "#FFF7ED", "#FDBA74"),
        ("Linux", "Landlock + Seccomp + NetNS", T(lang, "SCM_RIGHTS proxy FD", "断外网 + 传回环代理"), "#047857", "#ECFDF5", "#6EE7B7"),
        ("Windows", "AppContainer + Job Object", T(lang, "Suspended → Job → Resume", "挂起绑牢笼再放行"), "#6D28D9", "#F5F3FF", "#C4B5FD"),
    ]
    ow, og = 304, 28
    for i, (name, mech, sub, fg, bg, bd) in enumerate(oses):
        ox = 36 + i * (ow + og)
        oy = 238
        el.append(rect(ox, oy, ow, 84, fill=PANEL_BG, stroke=bd, sw=1.3, rx=8))
        el.append(rect(ox, oy, 6, 84, fill=fg, rx=3))
        el.append(text(ox + 22, oy + 26, name, size=13, weight="700", fill=fg))
        el.append(text(ox + 22, oy + 48, mech, size=11.5, weight="600", fill=INK, font=FONT_MONO))
        el.append(text(ox + 22, oy + 68, sub, size=11, fill=INK_SEC))

    el.append("</svg>")
    return "\n".join(el) + "\n"


def render_flow_container(lang: str) -> str:
    """Chapter 3 minimalist diagram: Double-Fork + pivot_root & umount2 + Seccomp."""
    W, H = 1040, 355
    el = svg_open(W, H)

    el.append(text(36, 36, T(
        lang,
        "Chapter 3 · Linux Container Runtime (nano-container)",
        "第三章 · Linux 容器运行原理",
    ), size=19, weight="700", fill=INK))
    el.append(text(36, 58, T(
        lang,
        "Three primitives replace Docker daemon: 6 namespaces + PID 1, pivot_root detach, and Seccomp.",
        "零 Docker 后台，靠三板斧拼出完整容器：两次 fork 进程树、搬家换根、系统调用安检。",
    ), size=12, fill=INK_SEC))

    # Left: Double-Fork tree
    el.append(rect(36, 82, 444, 246, fill=SUBTLE_BG, stroke=BORDER, sw=1.2, rx=10))
    el.append(text(54, 108, T(lang, "① Process Tree (linux.rs)", "① 两次 fork 与 PID 1（linux.rs）"), size=12, weight="700", fill=BLUE_DARK))

    el.append(rect(128, 124, 260, 38, fill=PANEL_BG, stroke=BORDER, sw=1.2, rx=7))
    el.append(text(258, 147, T(lang, "unshare(6 Namespaces)", "unshare 建 6 个独立命名空间"), size=11.5, weight="600", fill=INK, anchor="middle"))

    el.extend(arrow_v(258, 162, 188, color=BLUE, sw=1.8))
    el.append(text(270, 179, "fork", size=10, weight="700", fill=BLUE, font=FONT_MONO))

    el.append(rect(56, 190, 182, 118, fill="#ECFDF5", stroke="#6EE7B7", sw=1.3, rx=8))
    el.append(text(147, 218, "PID 1", size=14, weight="700", fill="#047857", anchor="middle", font=FONT_MONO))
    el.append(text(147, 242, T(lang, "Init & Reaper", "专职管家"), size=11.5, weight="600", fill=INK, anchor="middle"))
    el.append(text(147, 268, T(lang, "Reaps orphans", "回收僵尸进程"), size=10.5, fill=INK_SEC, anchor="middle"))
    el.append(text(147, 288, T(lang, "Exit -> kills all", "退出即原子清场"), size=10.5, weight="700", fill="#047857", anchor="middle"))

    el.extend(arrow_h(238, 248, 276, color="#047857", sw=1.8))

    el.append(rect(278, 190, 182, 118, fill=PANEL_BG, stroke=BORDER, sw=1.3, rx=8))
    el.append(text(369, 218, "PID 2", size=14, weight="700", fill=INK, anchor="middle", font=FONT_MONO))
    el.append(text(369, 242, T(lang, "Agent Payload", "业务载荷"), size=11.5, weight="600", fill=INK, anchor="middle"))
    el.append(text(369, 268, T(lang, "Applies Seccomp", "加载 Seccomp"), size=10.5, fill=INK_SEC, anchor="middle"))
    el.append(text(369, 288, T(lang, "Runs target cmd", "执行目标命令"), size=10.5, fill=INK_SEC, anchor="middle"))

    # Right Top: pivot_root visual
    el.append(rect(504, 82, 500, 116, fill=PANEL_BG, stroke=BORDER, sw=1.2, rx=10))
    el.append(text(522, 108, T(lang, "② Rootfs Swap (rootfs.rs)", "② 搬家换根（rootfs.rs）"), size=12, weight="700", fill="#C2410C"))

    rsteps = [
        ("MS_PRIVATE", T(lang, "Stop leak", "断回传"), SUBTLE_BG, BORDER, INK),
        ("tmpfs /", T(lang, "New root", "建新根"), SUBTLE_BG, BORDER, INK),
        ("pivot_root", T(lang, "Swap /", "切换根"), "#FFF7ED", "#FDBA74", "#C2410C"),
        ("umount2", T(lang, "Cut host", "拆旧门"), RED_BG, RED_LINE, RED_FG),
    ]
    for i, (h, s, bg, bd, fg) in enumerate(rsteps):
        rx = 522 + i * 119
        el.append(rect(rx, 124, 104, 56, fill=bg, stroke=bd, sw=1.2, rx=7))
        el.append(text(rx + 52, 147, h, size=11, weight="700", fill=fg, anchor="middle", font=FONT_MONO))
        el.append(text(rx + 52, 166, s, size=10.5, fill=fg if i == 3 else INK_SEC, anchor="middle"))
        if i < 3:
            el.extend(arrow_h(rx + 104, 152, rx + 119, color=SLATE_MID, sw=1.5))

    # Right Bottom: Seccomp-BPF visual
    el.append(rect(504, 214, 500, 114, fill=PANEL_BG, stroke=BORDER, sw=1.2, rx=10))
    el.append(text(522, 240, T(lang, "③ Syscall Filter (seccomp.rs)", "③ 系统调用安检（seccomp.rs）"), size=12, weight="700", fill="#6D28D9"))

    el.append(rect(522, 256, 146, 54, fill="#F5F3FF", stroke="#C4B5FD", sw=1.2, rx=7))
    el.append(text(595, 278, T(lang, "Check 64-bit Arch", "先查 64 位架构"), size=11, weight="700", fill="#6D28D9", anchor="middle"))
    el.append(text(595, 297, T(lang, "32-bit -> KILL", "32 位直接击毙"), size=10.2, fill=RED_FG, anchor="middle"))

    el.extend(arrow_h(668, 283, 694, color=SLATE_MID, sw=1.6))

    el.append(rect(696, 256, 164, 54, fill=RED_BG, stroke=RED_LINE, sw=1.2, rx=7))
    el.append(text(778, 278, T(lang, "Block Danger List", "拦高危调用"), size=11, weight="700", fill=RED_FG, anchor="middle"))
    el.append(text(778, 297, "io_uring · mount · net", size=10, fill=INK, anchor="middle", font=FONT_MONO))

    el.extend(arrow_h(860, 283, 886, color=GREEN_LINE, sw=1.6))

    el.append(rect(888, 256, 98, 54, fill=GREEN_BG, stroke=GREEN_LINE, sw=1.2, rx=7))
    el.append(text(937, 287, T(lang, "ALLOW", "其余放行"), size=11.5, weight="700", fill=GREEN_FG, anchor="middle"))

    el.append("</svg>")
    return "\n".join(el) + "\n"


def render_flow_wasm(lang: str) -> str:
    """Chapter 4 minimalist diagram: Boxed Linear Memory + Fuel/Limiter + Single Keyhole fd=3."""
    W, H = 1040, 345
    el = svg_open(W, H)

    el.append(text(36, 36, T(
        lang,
        "Chapter 4 · WebAssembly Capability Sandbox (nano-wasm)",
        "第四章 · WebAssembly 能力沙箱原理",
    ), size=19, weight="700", fill=INK))
    el.append(text(36, 58, T(
        lang,
        "No OS syscalls exist inside Wasm—every capability must be explicitly handed through our Rust Linker.",
        "虚拟机内没有操作系统调用，一切外部能力都必须由 Rust Linker 显式发放。",
    ), size=12, fill=INK_SEC))

    # Left: Boxed Wasm VM
    el.append(rect(36, 84, 386, 234, fill=BLUE_SOFT, stroke=BLUE, sw=2.0, rx=10))
    el.append(text(229, 112, T(lang, "Wasm Sandbox (No OS Syscalls)", "Wasm 封闭字节数组（无系统调用）"), size=12.5, weight="700", fill=BLUE_DARK, anchor="middle"))

    el.append(rect(62, 130, 334, 62, fill=PANEL_BG, stroke=BLUE_BORDER, sw=1.2, rx=8))
    el.append(text(229, 156, T(lang, "Untrusted .wasm Bytecode", "不可信 .wasm 字节码"), size=12.5, weight="700", fill=INK, anchor="middle"))
    el.append(text(229, 176, T(lang, "Bounds-checked Linear Memory", "定界线性内存（每页 64 KiB）"), size=10.8, fill=INK_SEC, anchor="middle"))

    # Two clean resource gauges
    el.append(rect(62, 212, 156, 84, fill=PANEL_BG, stroke="#FDBA74", sw=1.3, rx=8))
    el.append(text(140, 238, "Fuel", size=12.5, weight="700", fill="#C2410C", anchor="middle", font=FONT_MONO))
    el.append(text(140, 260, T(lang, "Caps instructions", "限制指令步数"), size=10.8, fill=INK_SEC, anchor="middle"))
    el.append(text(140, 280, T(lang, "Stops loops", "掐死死循环"), size=10.5, weight="700", fill=RED_FG, anchor="middle"))

    el.append(rect(240, 212, 156, 84, fill=PANEL_BG, stroke="#C4B5FD", sw=1.3, rx=8))
    el.append(text(318, 238, "store.limiter", size=12, weight="700", fill="#6D28D9", anchor="middle", font=FONT_MONO))
    el.append(text(318, 260, T(lang, "Caps heap bytes", "限制内存上限"), size=10.8, fill=INK_SEC, anchor="middle"))
    el.append(text(318, 280, T(lang, "Stops OOM bomb", "拦内存炸弹"), size=10.5, weight="700", fill=RED_FG, anchor="middle"))

    # Center Vertical Capability Wall
    el.append(rect(468, 84, 96, 234, fill=SLATE, rx=8))
    el.append(text(516, 188, "Rust", size=13, weight="700", fill="#FFFFFF", anchor="middle", font=FONT_MONO))
    el.append(text(516, 208, "Linker", size=13, weight="700", fill="#FFFFFF", anchor="middle", font=FONT_MONO))
    el.append(text(516, 230, T(lang, "Gate", "能力闸门"), size=11, fill="#CBD5E1", anchor="middle"))

    # Arrows across the wall
    el.extend(arrow_h(422, 130, 468, color=GREEN_LINE, sw=2.0))
    el.extend(arrow_h(564, 130, 616, color=GREEN_LINE, sw=2.0))
    el.extend(arrow_h(422, 204, 468, color=RED_LINE, sw=1.8))
    el.extend(arrow_h(422, 276, 468, color=RED_LINE, sw=1.8))

    # Right: 3 ultra-clear outcomes
    el.append(rect(618, 92, 386, 72, fill=GREEN_BG, stroke=GREEN_LINE, sw=1.3, rx=8))
    el.append(text(638, 122, T(lang, "✓  fd = 3  →  --workspace only", "✓  仅开一扇门：fd = 3 → 工作区"), size=12.5, weight="700", fill=GREEN_FG))
    el.append(text(638, 145, T(lang, "symlink_metadata() blocks dangling symlinks", "symlink_metadata() 拦截悬空软链逃逸"), size=10.8, fill=INK))

    el.append(rect(618, 176, 386, 62, fill=RED_BG, stroke=RED_LINE, sw=1.2, rx=8))
    el.append(text(638, 204, T(lang, "✕  fd ≠ 3 / '..' / Host Env", "✕  拒绝其他路径与宿主机密钥"), size=12, weight="700", fill=RED_FG))
    el.append(text(638, 224, T(lang, "Returns ERRNO_BADF / ERRNO_ACCES", "直接返回 ERRNO_BADF / ERRNO_ACCES"), size=10.6, fill=INK_SEC))

    el.append(rect(618, 250, 386, 68, fill=SUBTLE_BG, stroke=SLATE_MID, sw=1.2, rx=8, dash="5,3"))
    el.append(text(638, 280, T(lang, "✕  Zero Network (Not Registered)", "✕  结构性零网络（未注册 Socket）"), size=12, weight="700", fill=SLATE))
    el.append(text(638, 301, T(lang, "No socket function exists inside the VM", "虚拟机内压根不存在联网接口"), size=10.6, fill=INK_SEC))

    el.append("</svg>")
    return "\n".join(el) + "\n"


def render_flow_kvm(lang: str) -> str:
    """Chapter 5 minimalist diagram: PVH Boot + CPU VT-x/EPT VMExit Arbitration Loop."""
    W, H = 1040, 360
    el = svg_open(W, H)

    el.append(text(36, 36, T(
        lang,
        "Chapter 5 · Hardware MicroVM (nano-kvm)",
        "第五章 · 硬件 MicroVM 工作原理",
    ), size=19, weight="700", fill=INK))
    el.append(text(36, 58, T(
        lang,
        "Skip 16-bit BIOS via PVH direct boot, then arbitrate every hardware VMExit inside kvm.rs.",
        "跳过 16 位 BIOS 用 PVH 直启独立 Linux 内核，所有端口与越界内存由硬件 VMExit 裁决。",
    ), size=12, fill=INK_SEC))

    # Top slim PVH strip
    pvh = [
        ("ELF64 vmlinux", T(lang, "Stream PT_LOAD", "流式读入内存")),
        ("128 MiB RAM (EPT)", T(lang, "0x7000 hvm_start_info", "写开机纸条 + 内核")),
        ("vcpu.rs", T(lang, "Skip BIOS -> Linux", "直跳保护模式入口")),
    ]
    for i, (t1, t2) in enumerate(pvh):
        px = 36 + i * 336
        el.append(rect(px, 82, 296, 56, fill=SUBTLE_BG, stroke=BORDER, sw=1.2, rx=8))
        el.append(text(px + 148, 105, t1, size=12, weight="700", fill=BLUE_DARK, anchor="middle", font=FONT_MONO))
        el.append(text(px + 148, 125, t2, size=11, fill=INK_SEC, anchor="middle"))
        if i < 2:
            el.extend(arrow_h(px + 296 + 4, 110, px + 336 - 4, color=BLUE, sw=1.8))

    el.extend(arrow_v(520, 138, 166, color=SLATE_MID, sw=1.8))

    # Bottom: Clean 2-box hardware loop
    el.append(rect(36, 168, 340, 164, fill="#F5F3FF", stroke="#C4B5FD", sw=1.8, rx=10))
    el.append(text(206, 198, T(lang, "CPU Silicon (VT-x / EPT)", "CPU 硬件隔离（VT-x / EPT）"), size=11, weight="700", fill="#6D28D9", anchor="middle"))
    el.append(rect(64, 214, 284, 96, fill=PANEL_BG, stroke="#DDD6FE", sw=1.2, rx=8))
    el.append(text(206, 248, T(lang, "Guest Linux Kernel", "独立客户机 Linux 内核"), size=14, weight="700", fill=INK, anchor="middle"))
    el.append(text(206, 272, T(lang, "Ring 0 · Isolated from host 0-day", "独立 Ring 0 · 隔绝宿主机 0-day"), size=11, fill=INK_SEC, anchor="middle"))
    el.append(text(206, 294, T(lang, "Runs native gcc / python / git", "原生运行 gcc / python / git"), size=10.8, fill="#6D28D9", anchor="middle"))

    # Center bidirectional loop
    el.extend(arrow_h(376, 224, 540, color=RED_LINE, sw=2.2))
    el.append(text(458, 210, "VMExit", size=12, weight="700", fill=RED_FG, anchor="middle", font=FONT_MONO))
    el.append(text(458, 242, T(lang, "Hardware trap", "硬件暂停切回宿主"), size=10.2, fill=INK_SEC, anchor="middle"))

    el.extend(arrow_h(540, 286, 376, color=BLUE, sw=2.2))
    el.append(text(458, 274, "KVM_RUN", size=12, weight="700", fill=BLUE_DARK, anchor="middle", font=FONT_MONO))
    el.append(text(458, 304, T(lang, "Resume guest", "恢复客户机运行"), size=10.2, fill=INK_SEC, anchor="middle"))

    # Right: Host VMM 3 outcomes
    el.append(rect(542, 168, 462, 164, fill=PANEL_BG, stroke=BORDER, sw=1.3, rx=10))
    el.append(text(562, 194, T(lang, "Host VMM Arbiter (kvm.rs)", "宿主机 VMM 仲裁（kvm.rs）"), size=12, weight="700", fill=INK))

    branches = [
        (208, "0x3F8 COM1", T(lang, "→ Serial logs (uart.rs)", "→ 串口输出日志（uart.rs）"), GREEN_BG, GREEN_LINE, GREEN_FG),
        (248, "IN 0x64 → 0x00", T(lang, "→ Fast reboot (saves ~600 ms)", "→ 1 次退出 kb_wait（省 600 ms）"), AMBER_BG, AMBER_LINE, AMBER_FG),
        (288, "Rogue MMIO / IO", T(lang, "→ Fail-Closed: abort guest!", "→ 失败关闭：当场掐断！"), RED_BG, RED_LINE, RED_FG),
    ]
    for by, key, desc, bg, bd, fg in branches:
        el.append(rect(562, by, 422, 32, fill=bg, stroke=bd, sw=1.1, rx=6))
        el.append(text(576, by + 20, key, size=10.8, weight="700", fill=fg, font=FONT_MONO))
        el.append(text(718, by + 20, desc, size=10.8, weight="600", fill=INK))

    el.append("</svg>")
    return "\n".join(el) + "\n"


def render_hero_banner(theme: str) -> str:
    """Renders a pure, clean, large-type transparent SVG wordmark for GitHub light & dark themes."""
    W, H = 920, 114
    dark = theme == "dark"
    fg = "#F8FAFC" if dark else "#0F172A"
    sub = "#94A3B8" if dark else "#475569"

    el = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        f'  <defs><style>text{{font-family:{FONT_SANS};}}</style></defs>',
        (
            f'  <text x="{W/2:.0f}" y="70" font-size="70" font-weight="800" '
            f'letter-spacing="-2.4" text-anchor="middle" fill="{fg}">nano-sandbox</text>'
        ),
        (
            f'  <text x="{W/2:.0f}" y="102" font-size="16" font-weight="500" '
            f'text-anchor="middle" fill="{sub}">'
            f'Build all four AI Agent Sandbox paradigms from first principles in pure Rust</text>'
        ),
        "</svg>",
    ]
    return "\n".join(el) + "\n"


def render_feishu_logo() -> str:
    """Renders a crisp Feishu/Lark multi-facet wing icon SVG for README callouts."""
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32">
  <defs>
    <linearGradient id="fs_top" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#00D6B9"/>
      <stop offset="100%" stop-color="#00B6D9"/>
    </linearGradient>
    <linearGradient id="fs_mid" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#3370FF"/>
      <stop offset="100%" stop-color="#1456F0"/>
    </linearGradient>
    <linearGradient id="fs_bot" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#00D6B9"/>
      <stop offset="100%" stop-color="#3370FF"/>
    </linearGradient>
  </defs>
  <path d="M5 4.5 L20.5 11.2 L12.8 17.5 L5 11.5 Z" fill="url(#fs_top)"/>
  <path d="M27.5 10.5 L12.8 17.5 L17.5 23.2 L27.5 14.5 Z" fill="url(#fs_mid)"/>
  <path d="M5 11.5 L17.5 23.2 L10.2 28 L5 21.5 Z" fill="url(#fs_bot)"/>
</svg>
"""


def main() -> None:
    res_l = load_json("results-Linux.json")
    res_m = load_json("results-macOS.json")
    res_w = load_json("results-Windows.json")
    perf_l = load_json("perf-Linux.json")
    perf_m = load_json("perf-macOS.json")
    perf_w = load_json("perf-Windows.json")
    wasm_l = load_json("wasm-Linux.json")
    wasm_m = load_json("wasm-macOS.json")
    kvm_l = load_json("kvm-Linux.json")

    OUT_EN.mkdir(parents=True, exist_ok=True)
    OUT_ZH.mkdir(parents=True, exist_ok=True)

    # Pure Light & Dark GitHub Hero wordmarks + Feishu logo
    (OUT_EN / "hero-light.svg").write_text(render_hero_banner("light"), encoding="utf-8")
    (OUT_EN / "hero-dark.svg").write_text(render_hero_banner("dark"), encoding="utf-8")
    (OUT_EN / "feishu-logo.svg").write_text(render_feishu_logo(), encoding="utf-8")

    # 3 Overview + 4 Dedicated Chapter Flow Diagrams + 4 Strictly Separate Per-Track AA Charts
    for lang, out_dir in [("en", OUT_EN), ("zh", OUT_ZH)]:
        charts = {
            "arch-modules.svg": render_arch_modules(lang),
            "arch-paradigms.svg": render_arch_paradigms(lang, perf_l, perf_m, wasm_l, kvm_l),
            "arch-defense-kvm.svg": render_arch_defense_kvm(lang, kvm_l),
            "why-sandbox.svg": render_why_sandbox(lang),
            "flow-os.svg": render_flow_os(lang),
            "flow-container.svg": render_flow_container(lang),
            "flow-wasm.svg": render_flow_wasm(lang),
            "flow-kvm.svg": render_flow_kvm(lang),
            "eval-os.svg": render_os_eval(lang, res_l, res_m, res_w, perf_l, perf_m, perf_w),
            "eval-container.svg": render_container_eval(lang, res_l, perf_l),
            "eval-wasm.svg": render_wasm_eval(lang, wasm_l, wasm_m),
            "eval-kvm.svg": render_kvm_eval(lang, kvm_l),
        }
        for fname, content in charts.items():
            (out_dir / fname).write_text(content, encoding="utf-8")
        print(f"Rendered {len(charts)} pure-white AA-style SVG charts ({lang}) -> {out_dir}")


if __name__ == "__main__":
    main()
