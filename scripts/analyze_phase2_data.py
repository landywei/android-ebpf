#!/usr/bin/env python3
"""
analyze_phase2_data.py

Parse the per-trial monitor outputs produced by collect_phase2_data.sh,
reconstruct true per-window counts from cumulative pinned-map readings,
apply an IQR-based outlier filter per metric, produce plots, and write
a final results report in Markdown.

Background: the Android bpfloader pins each BPF map at boot. The
monitor binaries in this project do not clear the maps at startup;
instead each run reads the accumulated counters and divides by the
sampling window. Therefore every saved <monitor>.txt reports a
cumulative total. To recover the true per-trial activity we order all
invocations of each monitor by (trial, monitor-order-within-trial) and
delta consecutive cumulative readings.

Collection order within each trial (mirrors collect_phase2_data.sh):
    W1_idle            : file_ops, page_order, page_latency
    W2_screen_off      : file_ops
    W3_cold_launch     : file_ops, page_order, page_latency
    W4_scroll          : file_ops
    W5_dd              : file_ops
    W8_memory_pressure : page_order, page_latency

Usage:
    python3 analyze_phase2_data.py <runs_dir>
        --iqr k          Tukey fence multiplier (default 1.5)
        --drop-warmup N  discard the first N trials before stats (default 0)
        --no-plots       skip figure generation
"""
from __future__ import annotations

import argparse
import math
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path


# ----------------- collection order (must match collector) -----------------

WORKLOAD_ORDER = [
    "W1_idle",
    "W2_screen_off",
    "W3_cold_launch",
    "W4_scroll",
    "W5_dd",
    "W6_camera",
    "W8_memory_pressure",
]

MONITORS_PER_WORKLOAD = {
    "W1_idle":            ["file_ops", "page_order", "page_latency"],
    "W2_screen_off":      ["file_ops"],
    "W3_cold_launch":     ["file_ops", "page_order", "page_latency"],
    "W4_scroll":          ["file_ops"],
    "W5_dd":              ["file_ops"],
    "W6_camera":          ["page_order"],
    "W8_memory_pressure": ["page_order", "page_latency"],
}

WINDOW_S = {
    "W1_idle": 30, "W2_screen_off": 60, "W3_cold_launch": 15,
    "W4_scroll": 30, "W5_dd": 20, "W6_camera": 15,
    "W8_memory_pressure": 30,
}

FILE_OP_NAMES = ["openat", "read", "write", "close",
                 "lseek", "fsync", "pread64", "pwrite64"]

ORDER_SLOTS = list(range(12))          # 0..10 plus ">=11" as slot 11
LAT_BUCKETS = list(range(32))          # log2(ns), slots 0..31


# --------------------------- parsers (cumulative) ---------------------------

_RE_FILE_ROW  = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*(\d+)\s*\|")
_RE_ORDER_ROW = re.compile(r"^\s*(\d+|>=11)\s*\|\s*\d+\s*\|\s*(\d+)\s*\|")
_RE_LAT_ROW   = re.compile(r"^\s*(\d+)\s*\|\s*\[[^\]]*\)\s*\|\s*(\d+)\s*\|")


def parse_file_ops(text: str) -> dict[str, int]:
    out = {n: 0 for n in FILE_OP_NAMES}
    for line in text.splitlines():
        m = _RE_FILE_ROW.match(line)
        if not m:
            continue
        name, count = m.group(1), int(m.group(2))
        if name in out:
            out[name] = count
    return out


def parse_page_order(text: str) -> dict[int, int]:
    out = {i: 0 for i in ORDER_SLOTS}
    for line in text.splitlines():
        m = _RE_ORDER_ROW.match(line)
        if not m:
            continue
        label, count = m.group(1), int(m.group(2))
        slot = 11 if label == ">=11" else int(label)
        if 0 <= slot <= 11:
            out[slot] = count
    return out


def parse_page_latency(text: str) -> dict[int, int]:
    out = {i: 0 for i in LAT_BUCKETS}
    for line in text.splitlines():
        m = _RE_LAT_ROW.match(line)
        if not m:
            continue
        b, count = int(m.group(1)), int(m.group(2))
        if 0 <= b <= 31:
            out[b] = count
    return out


PARSERS = {
    "file_ops":     parse_file_ops,
    "page_order":   parse_page_order,
    "page_latency": parse_page_latency,
}


# ----------------------- collection-order ingestion -----------------------

def build_sequence(runs_dir: Path):
    """
    Walk runs_dir and for each monitor_type produce the list of
    invocations ordered by collection time. Each element is a dict:
        {trial, workload, path, parsed (raw cumulative counts)}
    """
    per_monitor: dict[str, list[dict]] = defaultdict(list)

    # Discover how many trials exist (pick the max across workloads).
    trial_nums: set[int] = set()
    for w in WORKLOAD_ORDER:
        wdir = runs_dir / w
        if not wdir.is_dir():
            continue
        for p in wdir.iterdir():
            if p.is_dir() and p.name.startswith("trial_"):
                try:
                    trial_nums.add(int(p.name.removeprefix("trial_")))
                except ValueError:
                    pass
    if not trial_nums:
        return per_monitor
    trials = sorted(trial_nums)

    for t in trials:
        for w in WORKLOAD_ORDER:
            tdir = runs_dir / w / f"trial_{t:02d}"
            if not tdir.is_dir():
                continue
            for mon in MONITORS_PER_WORKLOAD[w]:
                fpath = tdir / f"{mon}.txt"
                if not fpath.is_file():
                    continue
                text = fpath.read_text(errors="replace")
                parsed = PARSERS[mon](text)
                per_monitor[mon].append(dict(
                    trial=t, workload=w, path=fpath, cum=parsed,
                ))
    return per_monitor


def delta_sequence(seq: list[dict]):
    """
    Subtract each invocation's cumulative counts from the preceding
    invocation's cumulative counts (zero for the first). Adds a "delta"
    key to each element in-place.
    """
    prev = None
    for inv in seq:
        cur = inv["cum"]
        if prev is None:
            prev = {k: 0 for k in cur}
        delta = {}
        for k, v in cur.items():
            dv = v - prev.get(k, 0)
            # Guard against device reboots or map resets mid-collection.
            if dv < 0:
                dv = v
            delta[k] = dv
        inv["delta"] = delta
        prev = cur


# ----------------------------- metrics ----------------------------

def metrics_file_ops(inv):
    dur = WINDOW_S[inv["workload"]]
    delta = inv["delta"]
    total = sum(delta.values())
    out = {f"rate_{n}": delta[n] / dur for n in FILE_OP_NAMES}
    out["rate_total"] = total / dur
    return out


def metrics_page_order(inv):
    dur = WINDOW_S[inv["workload"]]
    delta = inv["delta"]
    total = sum(delta.values())
    out = {"allocs_per_s": total / dur}
    for slot in ORDER_SLOTS:
        key = f"order_{slot}_pct" if slot < 11 else "order_ge11_pct"
        out[key] = (100.0 * delta[slot] / total) if total else 0.0
    return out


# Log-scale latency buckets: bucket b covers [2^b, 2^(b+1)) ns.
def bucket_midpoint_ns(b: int) -> float:
    return 1.5 * (2 ** b)


def percentile_bucket(delta: dict[int, int], pct: float) -> int:
    total = sum(delta.values())
    if total == 0:
        return -1
    target = pct * total
    cum = 0
    for b in LAT_BUCKETS:
        cum += delta[b]
        if cum >= target:
            return b
    return LAT_BUCKETS[-1]


def metrics_page_latency(inv):
    dur = WINDOW_S[inv["workload"]]
    delta = inv["delta"]
    total = sum(delta.values())
    out = {"samples_per_s": total / dur}
    out["p50_bucket"] = percentile_bucket(delta, 0.50)
    out["p99_bucket"] = percentile_bucket(delta, 0.99)
    out["ge_1ms_count"] = float(sum(delta[b] for b in LAT_BUCKETS if b >= 20))
    for b in LAT_BUCKETS:
        out[f"bucket_{b:02d}_pct"] = (100.0 * delta[b] / total) if total else 0.0
    return out


METRIC_FNS = {
    "file_ops":     metrics_file_ops,
    "page_order":   metrics_page_order,
    "page_latency": metrics_page_latency,
}


# ------------------------ stats & outlier filter ------------------------

def iqr_filter(values: list[float], k: float = 1.5):
    """Return (kept, dropped). Do nothing if fewer than 4 samples."""
    if len(values) < 4:
        return list(values), []
    vs = sorted(values)
    q1 = statistics.quantiles(vs, n=4, method="inclusive")[0]
    q3 = statistics.quantiles(vs, n=4, method="inclusive")[2]
    iqr = q3 - q1
    lo, hi = q1 - k * iqr, q3 + k * iqr
    kept, dropped = [], []
    for v in values:
        (kept if lo <= v <= hi else dropped).append(v)
    return kept, dropped


def summarize(values):
    n = len(values)
    if n == 0:
        return dict(n=0, mean=math.nan, stdev=math.nan,
                    min=math.nan, max=math.nan, median=math.nan)
    return dict(
        n=n,
        mean=statistics.fmean(values),
        stdev=statistics.stdev(values) if n > 1 else 0.0,
        min=min(values), max=max(values),
        median=statistics.median(values),
    )


# ------------------------------- plotting -------------------------------

def make_plots(per_wl_metrics, outdir: Path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    outdir.mkdir(parents=True, exist_ok=True)

    # Plot 1: file-op rates per syscall per workload (bar chart with error bars)
    file_workloads = [w for w in WORKLOAD_ORDER
                      if "file_ops" in MONITORS_PER_WORKLOAD[w] and w in per_wl_metrics]
    if file_workloads:
        syscalls = FILE_OP_NAMES[:-1]  # drop pwrite64 if zero everywhere
        # Keep pwrite64 if any workload has non-trivial mean
        keep_pwrite = any(
            per_wl_metrics[w]["file_ops"]["rate_pwrite64"]["mean"] > 0.5
            for w in file_workloads
        )
        if keep_pwrite:
            syscalls = FILE_OP_NAMES
        x = np.arange(len(syscalls))
        width = 0.8 / len(file_workloads)
        fig, ax = plt.subplots(figsize=(11, 5.5))
        for i, w in enumerate(file_workloads):
            means  = [per_wl_metrics[w]["file_ops"][f"rate_{s}"]["mean"]  for s in syscalls]
            errs   = [per_wl_metrics[w]["file_ops"][f"rate_{s}"]["stdev"] for s in syscalls]
            ax.bar(x + i*width - 0.4 + width/2, means, width, yerr=errs,
                   capsize=2, label=w)
        ax.set_xticks(x); ax.set_xticklabels(syscalls)
        ax.set_ylabel("ops / s (mean across trials, error bars = stdev)")
        ax.set_title("File-I/O syscall rates by workload (IQR-filtered)")
        ax.set_yscale("log")
        ax.legend(loc="upper right", fontsize=8, ncol=2)
        ax.grid(True, which="both", alpha=0.3)
        fig.tight_layout()
        fig.savefig(outdir / "fig_fileops_rates.png", dpi=150)
        plt.close(fig)

    # Plot 2: total file-op rate across workloads (bar chart)
    if file_workloads:
        means = [per_wl_metrics[w]["file_ops"]["rate_total"]["mean"]  for w in file_workloads]
        errs  = [per_wl_metrics[w]["file_ops"]["rate_total"]["stdev"] for w in file_workloads]
        fig, ax = plt.subplots(figsize=(8, 4.5))
        ax.bar(file_workloads, means, yerr=errs, capsize=4, color="tab:blue")
        ax.set_ylabel("total file-I/O rate (ops/s)")
        ax.set_title("Total file-I/O syscall rate by workload")
        ax.tick_params(axis="x", rotation=20)
        for lbl in ax.get_xticklabels():
            lbl.set_ha("right")
        ax.grid(True, axis="y", alpha=0.3)
        fig.tight_layout()
        fig.savefig(outdir / "fig_fileops_total.png", dpi=150)
        plt.close(fig)

    # Plot 3: page-allocation order distribution (stacked bar)
    po_workloads = [w for w in WORKLOAD_ORDER
                    if "page_order" in MONITORS_PER_WORKLOAD[w] and w in per_wl_metrics]
    if po_workloads:
        labels = [f"order {s}" if s < 11 else "order ≥11" for s in ORDER_SLOTS]
        fig, ax = plt.subplots(figsize=(9, 4.5))
        # compute stack
        bottom = np.zeros(len(po_workloads))
        cmap = plt.get_cmap("tab20", len(ORDER_SLOTS))
        for s in ORDER_SLOTS:
            key = f"order_{s}_pct" if s < 11 else "order_ge11_pct"
            vals = [per_wl_metrics[w]["page_order"][key]["mean"] for w in po_workloads]
            ax.bar(po_workloads, vals, bottom=bottom,
                   color=cmap(s), label=labels[s])
            bottom = bottom + np.array(vals)
        ax.set_ylabel("% of allocations (mean)")
        ax.set_title("Page-allocation order distribution by workload")
        ax.tick_params(axis="x", rotation=20)
        for lbl in ax.get_xticklabels():
            lbl.set_ha("right")
        ax.legend(loc="center left", bbox_to_anchor=(1.0, 0.5),
                  fontsize=7, ncol=1)
        fig.tight_layout()
        fig.savefig(outdir / "fig_page_order_stack.png", dpi=150)
        plt.close(fig)

    # Plot 4: allocations per second (bar chart with error bars)
    if po_workloads:
        means = [per_wl_metrics[w]["page_order"]["allocs_per_s"]["mean"]  for w in po_workloads]
        errs  = [per_wl_metrics[w]["page_order"]["allocs_per_s"]["stdev"] for w in po_workloads]
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.bar(po_workloads, means, yerr=errs, capsize=4, color="tab:orange")
        ax.set_ylabel("allocs / s")
        ax.set_title("Page allocation rate by workload")
        ax.tick_params(axis="x", rotation=20)
        for lbl in ax.get_xticklabels():
            lbl.set_ha("right")
        ax.grid(True, axis="y", alpha=0.3)
        fig.tight_layout()
        fig.savefig(outdir / "fig_alloc_rate.png", dpi=150)
        plt.close(fig)

    # Plot 5: page-latency histogram per workload (grouped bars on log x-axis)
    lat_workloads = [w for w in WORKLOAD_ORDER
                     if "page_latency" in MONITORS_PER_WORKLOAD[w] and w in per_wl_metrics]
    if lat_workloads:
        # Use buckets 8..22 (256 ns .. 8 ms) — covers everything meaningful.
        lo_b, hi_b = 8, 22
        buckets = list(range(lo_b, hi_b + 1))
        xlabels = [f"{(2**b)/1000:g}µs" if 2**b < 1_000_000
                   else f"{(2**b)/1_000_000:g}ms" for b in buckets]
        x = np.arange(len(buckets))
        width = 0.8 / len(lat_workloads)
        fig, ax = plt.subplots(figsize=(12, 5))
        for i, w in enumerate(lat_workloads):
            ys = [per_wl_metrics[w]["page_latency"][f"bucket_{b:02d}_pct"]["mean"]
                  for b in buckets]
            ax.bar(x + i*width - 0.4 + width/2, ys, width, label=w)
        ax.set_xticks(x); ax.set_xticklabels(xlabels, rotation=30, ha="right")
        ax.set_ylabel("% of __alloc_pages calls in bucket (mean)")
        ax.set_xlabel("latency bucket (lower bound)")
        ax.set_title("__alloc_pages latency distribution by workload")
        ax.legend(loc="upper right")
        ax.grid(True, axis="y", alpha=0.3)
        fig.tight_layout()
        fig.savefig(outdir / "fig_page_latency_hist.png", dpi=150)
        plt.close(fig)

    # Plot 6: median + p99 bucket as a line chart
    if lat_workloads:
        p50 = [per_wl_metrics[w]["page_latency"]["p50_bucket"]["mean"] for w in lat_workloads]
        p99 = [per_wl_metrics[w]["page_latency"]["p99_bucket"]["mean"] for w in lat_workloads]
        # Convert bucket -> µs (lower bound): 2^b ns
        p50us = [(2**b) / 1000.0 if b > 0 else 0 for b in p50]
        p99us = [(2**b) / 1000.0 if b > 0 else 0 for b in p99]
        fig, ax = plt.subplots(figsize=(7, 4.5))
        xs = np.arange(len(lat_workloads))
        ax.plot(xs, p50us, "-o", label="p50")
        ax.plot(xs, p99us, "-s", label="p99")
        ax.set_yscale("log")
        ax.set_xticks(xs); ax.set_xticklabels(lat_workloads, rotation=20, ha="right")
        ax.set_ylabel("latency (µs, log scale)")
        ax.set_title("__alloc_pages p50 vs p99 by workload")
        ax.grid(True, which="both", alpha=0.3)
        ax.legend()
        fig.tight_layout()
        fig.savefig(outdir / "fig_page_latency_p50p99.png", dpi=150)
        plt.close(fig)


# ------------------------------- driver -------------------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs_dir", type=Path)
    ap.add_argument("--iqr", type=float, default=1.5)
    ap.add_argument("--drop-warmup", type=int, default=0,
                    help="ignore the first N trials before stats")
    ap.add_argument("--no-plots", action="store_true")
    ap.add_argument("--out", type=Path, default=None,
                    help="Markdown summary (default: <runs_dir>/results.md)")
    args = ap.parse_args()

    if not args.runs_dir.is_dir():
        print(f"error: {args.runs_dir} is not a directory", file=sys.stderr)
        return 2

    per_monitor = build_sequence(args.runs_dir)
    if not per_monitor:
        print("error: no data found", file=sys.stderr)
        return 1

    # Delta each monitor's cumulative sequence.
    for mon, seq in per_monitor.items():
        delta_sequence(seq)

    # Bucket per-trial metrics by (workload, monitor).
    raw: dict = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    for mon, seq in per_monitor.items():
        metric_fn = METRIC_FNS[mon]
        for inv in seq:
            if inv["trial"] <= args.drop_warmup:
                continue
            m = metric_fn(inv)
            for key, value in m.items():
                raw[inv["workload"]][mon][key].append(value)

    # Apply IQR filter and summarize.
    per_wl_metrics: dict = defaultdict(lambda: defaultdict(dict))
    dropped_report: list[str] = []
    for w, by_mon in raw.items():
        for mon, metrics in by_mon.items():
            for key, values in metrics.items():
                kept, dropped = iqr_filter(values, args.iqr)
                per_wl_metrics[w][mon][key] = summarize(kept)
                per_wl_metrics[w][mon][key]["n_raw"] = len(values)
                per_wl_metrics[w][mon][key]["n_dropped"] = len(dropped)
                if dropped:
                    dropped_report.append(
                        f"{w}/{mon}/{key}: dropped {len(dropped)} outlier(s): "
                        + ", ".join(f"{v:.3f}" for v in dropped)
                    )

    # Plots.
    figdir = args.runs_dir / "figures"
    if not args.no_plots:
        try:
            make_plots(per_wl_metrics, figdir)
        except Exception as e:
            print(f"warn: plotting failed: {e}", file=sys.stderr)

    # Markdown report.
    out_path = args.out or (args.runs_dir / "results.md")
    lines: list[str] = []
    lines.append("# Phase 2 — Aggregated Results\n")
    lines.append(
        f"- Trials per workload: up to {max(len(s) for s in per_monitor.values())} "
        f"(skipping first {args.drop_warmup} as warmup)\n"
        f"- Outlier rule: Tukey fences at k={args.iqr}× IQR per metric\n"
        f"- Per-trial values reconstructed by differencing cumulative "
        f"BPF-map readings between consecutive monitor invocations "
        f"(collection order is preserved).\n"
    )

    def _fmt_row(name, s):
        return (f"| `{name}` | {s['n_raw']} | {s['n']} | {s['n_dropped']} |"
                f" {s['mean']:.3f} | {s['stdev']:.3f} |"
                f" {s['min']:.3f} | {s['median']:.3f} | {s['max']:.3f} |")

    for w in WORKLOAD_ORDER:
        if w not in per_wl_metrics:
            continue
        lines.append(f"\n## {w}\n")
        for mon in ("file_ops", "page_order", "page_latency"):
            if mon not in per_wl_metrics[w]:
                continue
            lines.append(f"\n### `monitor_{mon}`  (window = {WINDOW_S[w]} s)\n")
            lines.append("| metric | n_raw | n_kept | dropped | mean | stdev | min | median | max |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
            for key in sorted(per_wl_metrics[w][mon]):
                lines.append(_fmt_row(key, per_wl_metrics[w][mon][key]))

    if dropped_report:
        lines.append("\n## Outlier log\n")
        for d in dropped_report:
            lines.append(f"- {d}")

    if not args.no_plots:
        lines.append("\n## Figures\n")
        for fn in [
            "fig_fileops_total.png",
            "fig_fileops_rates.png",
            "fig_alloc_rate.png",
            "fig_page_order_stack.png",
            "fig_page_latency_hist.png",
            "fig_page_latency_p50p99.png",
        ]:
            p = figdir / fn
            if p.exists():
                lines.append(f"![{p.name}](figures/{p.name})")
                lines.append("")

    out_path.write_text("\n".join(lines) + "\n")
    print(f"[wrote {out_path}]", file=sys.stderr)
    if not args.no_plots:
        print(f"[wrote figures to {figdir}]", file=sys.stderr)
    # Also emit a short stdout summary.
    for w in WORKLOAD_ORDER:
        if w not in per_wl_metrics:
            continue
        if "file_ops" in per_wl_metrics[w]:
            t = per_wl_metrics[w]["file_ops"]["rate_total"]
            print(f"{w:20s}  file_ops total = {t['mean']:10.2f} ± {t['stdev']:8.2f} ops/s  (n={t['n']}/{t['n_raw']})")
        if "page_order" in per_wl_metrics[w]:
            t = per_wl_metrics[w]["page_order"]["allocs_per_s"]
            print(f"{w:20s}  page_order     = {t['mean']:10.2f} ± {t['stdev']:8.2f} allocs/s (n={t['n']}/{t['n_raw']})")
        if "page_latency" in per_wl_metrics[w]:
            t = per_wl_metrics[w]["page_latency"]["p50_bucket"]
            t99 = per_wl_metrics[w]["page_latency"]["p99_bucket"]
            print(f"{w:20s}  __alloc_pages p50 bucket = {t['mean']:.2f}, p99 bucket = {t99['mean']:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
