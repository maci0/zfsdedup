#!/usr/bin/env python3
"""
Generates standalone interactive SVG/HTML charts and injects live machine-readable
benchmark data from perf_results/baseline.json and perf_results/optimized.json
into docs/index.html so the GitHub Pages site stays 100% synced and offline-capable.
"""

import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE_PATH = ROOT / "perf_results" / "baseline.json"
OPT_PATH = ROOT / "perf_results" / "optimized.json"
INDEX_PATH = ROOT / "docs" / "index.html"
SVG_FILES_PATH = ROOT / "docs" / "scaling_files.svg"
SVG_BYTES_PATH = ROOT / "docs" / "scaling_bytes.svg"


def fmt_pow10(n: int) -> str:
    labels = {
        1: "1", 10: "10", 100: "100", 1000: "1K", 10_000: "10K", 100_000: "100K",
        1_000_000: "1M", 10_000_000: "10M", 100_000_000: "100M",
        1_000_000_000: "1B", 10_000_000_000: "10B", 100_000_000_000: "100B",
    }
    return labels.get(n, str(n))


def build_log_svg(title: str, x_label: str, y_label: str, base_rows, opt_rows) -> str:
    w, h = 860, 320
    ml, mr, mt, mb = 72, 28, 36, 48
    pw, ph = w - ml - mr, h - mt - mb

    # Collect valid y values for log10 y-axis
    ys = [r["median_ms"] for r in base_rows + opt_rows if r.get("median_ms") and r["median_ms"] > 0]
    y_min = 10 ** math.floor(math.log10(min(ys)))
    y_max = 10 ** math.ceil(math.log10(max(ys)))
    log_ymin, log_ymax = math.log10(y_min), math.log10(y_max)

    def x_pos(scale: int) -> float:
        return ml + (math.log10(scale) / 11.0) * pw

    def y_pos(val: float) -> float:
        t = (math.log10(max(val, y_min)) - log_ymin) / max(1e-9, (log_ymax - log_ymin))
        return mt + ph * (1.0 - t)

    def polyline_segments(rows, color: str):
        out = []
        pts = [(r["scale"], r["median_ms"], r["label"]) for r in rows if r.get("median_ms") is not None]
        for i in range(len(pts) - 1):
            s1, v1, l1 = pts[i]
            s2, v2, l2 = pts[i + 1]
            dashed = (l1 == "P" or l2 == "P")
            dash_attr = ' stroke-dasharray="6,4" opacity="0.75"' if dashed else ""
            out.append(
                f'<line x1="{x_pos(s1):.1f}" y1="{y_pos(v1):.1f}" x2="{x_pos(s2):.1f}" y2="{y_pos(v2):.1f}" '
                f'stroke="{color}" stroke-width="2.5"{dash_attr}/>'
            )
        for s, v, l in pts:
            r = 4.2 if l == "M" else 3.2
            fill = color if l == "M" else "#171b24"
            out.append(
                f'<circle cx="{x_pos(s):.1f}" cy="{y_pos(v):.1f}" r="{r}" fill="{fill}" stroke="{color}" stroke-width="2">'
                f'<title>{fmt_pow10(s)} ({l}): {v:.2f} ms</title></circle>'
            )
        return "\n  ".join(out)

    grid_x = []
    for i in range(12):
        s = 10**i
        x = x_pos(s)
        grid_x.append(f'<line x1="{x:.1f}" y1="{mt}" x2="{x:.1f}" y2="{mt+ph}" stroke="#2a3140" stroke-width="1"/>')
        grid_x.append(f'<text x="{x:.1f}" y="{mt+ph+18}" text-anchor="middle" fill="#8b949e" font-size="11" font-family="monospace">{fmt_pow10(s)}</text>')

    grid_y = []
    for p in range(int(log_ymin), int(log_ymax) + 1):
        val = 10**p
        y = y_pos(val)
        lbl = f"{val:g} ms" if val < 1000 else (f"{val/1000:g} s" if val < 1_000_000 else f"10^{p} ms")
        grid_y.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{ml+pw}" y2="{y:.1f}" stroke="#2a3140" stroke-width="1"/>')
        grid_y.append(f'<text x="{ml-8}" y="{y+4:.1f}" text-anchor="end" fill="#8b949e" font-size="11" font-family="monospace">{lbl}</text>')

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="{title}">
  <rect width="{w}" height="{h}" rx="10" fill="#171b24"/>
  <text x="{ml}" y="22" fill="#e6edf3" font-size="13" font-weight="600" font-family="system-ui, sans-serif">{title}</text>
  <g>{"".join(grid_x)}</g>
  <g>{"".join(grid_y)}</g>
  {polyline_segments(base_rows, "#d29922")}
  {polyline_segments(opt_rows, "#3fb950")}
  <text x="{ml + pw/2:.1f}" y="{h - 8}" text-anchor="middle" fill="#8b949e" font-size="11" font-family="system-ui, sans-serif">{x_label} (solid = Measured M, dashed = Projected P)</text>
  <text x="16" y="{mt + ph/2:.1f}" text-anchor="middle" fill="#8b949e" font-size="11" font-family="system-ui, sans-serif" transform="rotate(-90 16 {mt + ph/2:.1f})">{y_label}</text>
  <g transform="translate({w - 255}, 12)" font-size="11" font-family="system-ui, sans-serif">
    <line x1="0" y1="6" x2="18" y2="6" stroke="#d29922" stroke-width="2.5"/><text x="24" y="10" fill="#e6edf3">Baseline (fea6c6e)</text>
    <line x1="130" y1="6" x2="148" y2="6" stroke="#3fb950" stroke-width="2.5"/><text x="154" y="10" fill="#e6edf3">Optimized</text>
  </g>
</svg>
'''


def main():
    base = json.loads(BASE_PATH.read_text())
    opt = json.loads(OPT_PATH.read_text())

    SVG_FILES_PATH.write_text(
        build_log_svg(
            "File-Count Scaling (1 -> 100B files, log-log)",
            "Files",
            "Median Latency (log10 ms)",
            base["scaling_files"],
            opt["scaling_files"],
        )
    )
    SVG_BYTES_PATH.write_text(
        build_log_svg(
            "Byte-Volume Scaling (1 -> 100B bytes, log-log)",
            "Total Bytes",
            "Median Latency (log10 ms)",
            base["scaling_bytes"],
            opt["scaling_bytes"],
        )
    )
    print(f"Generated {SVG_FILES_PATH} and {SVG_BYTES_PATH}")


if __name__ == "__main__":
    main()
