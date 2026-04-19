#!/usr/bin/env python3
"""
analyze_exploration_data.py

Task IV.A.2: turn the per-trial monitor_net_bg leaderboards collected by
collect_exploration_data.sh into per-condition, per-UID statistics with
IQR outlier removal and supporting plots.

The BPF HASH maps used by net_bg (map_net_bg_uid_syscalls and
map_net_bg_uid_bytes) are pinned at boot and accumulate totals across
every monitor invocation; each saved leaderboard is therefore a
*cumulative* snapshot. To recover per-window activity we order the
invocations chronologically (by trial, then by the fixed condition
order inside a trial) and delta consecutive cumulative readings on a
per-UID basis. A UID that has not appeared yet is treated as having a
zero baseline. Per-UID values are non-decreasing over time, so deltas
are always non-negative.

Usage:
    python3 analyze_exploration_data.py <runs_dir>
        --iqr k          Tukey fence multiplier (default 1.5)
        --drop-warmup N  discard the first N trials before stats (default 1)
        --top K          number of top UIDs to highlight (default 10)
        --no-plots       skip figure generation

Input directory layout (matches collect_exploration_data.sh):
    <runs_dir>/<condition>/trial_NN/net_bg.txt    (syscall-layer monitor)
    <runs_dir>/<condition>/trial_NN/net_ip.txt    (IP-layer monitor, optional)

If both files are present the analyzer additionally produces a
syscall-vs-IP comparison (per-condition totals, per-UID ratios) that
quantifies how much of the syscall-layer traffic is local IPC.

Output:
    <runs_dir>/figures/*.png
    <runs_dir>/exploration_results.md
"""
from __future__ import annotations

import argparse
import math
import re
import statistics
from collections import defaultdict
from pathlib import Path


# ------------------- collection order (must match collector) ------------------

CONDITIONS = ["C1_baseline", "C2_screen_off", "C3_airplane"]
CONDITION_LABEL = {
    "C1_baseline":   "Screen on (launcher idle)",
    "C2_screen_off": "Screen off (device locked)",
    "C3_airplane":   "Airplane mode (negative control)",
}

# Window duration is echoed in the monitor output but defaults to 120 s.
_RE_WINDOW = re.compile(r"window\s*=\s*(\d+)\s*s")
_RE_ROW    = re.compile(
    r"^\s*(\d+)\s*\|\s*([^|]+?)\s*\|\s*(\d+)\s*\|\s*[\d.]+\s*\|\s*(\d+)\s*$")
_RE_TOTAL  = re.compile(
    r"TOTALS\s*:\s*events=(\d+)\s+bytes=(\d+)\s+unique UIDs=(\d+)")


# ------------------------------ parsing -------------------------------------

def parse_net_bg(path: Path):
    """Return (window_s, uid_events, uid_bytes, total_events, total_bytes).

    uid_events/uid_bytes map uid -> cumulative count as reported by this
    monitor run. The monitor caps its visible leaderboard at 40 rows, so
    we also keep the reported totals which include everything.
    """
    text = path.read_text(errors="replace")
    window = 120
    m = _RE_WINDOW.search(text)
    if m:
        window = int(m.group(1))

    uid_events: dict[int, int] = {}
    uid_bytes:  dict[int, int] = {}
    uid_label:  dict[int, str] = {}
    for line in text.splitlines():
        m = _RE_ROW.match(line)
        if not m:
            continue
        uid    = int(m.group(1))
        label  = m.group(2).strip()
        events = int(m.group(3))
        byts   = int(m.group(4))
        uid_events[uid] = events
        uid_bytes[uid]  = byts
        if uid not in uid_label or uid_label[uid] in ("(app)", "(unknown)"):
            uid_label[uid] = label

    total_events = sum(uid_events.values())
    total_bytes  = sum(uid_bytes.values())
    mt = _RE_TOTAL.search(text)
    if mt:
        # Prefer the reported totals (includes UIDs beyond the top-40 cap).
        total_events = int(mt.group(1))
        total_bytes  = int(mt.group(2))
    return window, uid_events, uid_bytes, uid_label, total_events, total_bytes


# --------------------- cumulative -> per-window deltas ------------------------

def discover_trials(root: Path, basename: str = "net_bg.txt"):
    """Return [(condition, trial_num, file), ...] sorted chronologically."""
    out = []
    for cond in CONDITIONS:
        cdir = root / cond
        if not cdir.is_dir():
            continue
        for tdir in sorted(cdir.glob("trial_*")):
            try:
                n = int(tdir.name.split("_")[1])
            except ValueError:
                continue
            f = tdir / basename
            if f.is_file():
                out.append((cond, n, f))
    out.sort(key=lambda x: (x[1], CONDITIONS.index(x[0])))
    return out


def delta_trials(entries):
    """Convert cumulative readings into per-window per-UID deltas.

    Returns a list of dicts:
        {cond, trial, window_s, uid_events_delta, uid_bytes_delta,
         total_events_delta, total_bytes_delta, uid_label}
    The first trial is kept as-is (its cumulative counts up to the start
    of recording are not observable, so treat prior baseline = 0);
    the caller can still discard it with --drop-warmup.
    """
    parsed = []
    for cond, trial, f in entries:
        parsed.append((cond, trial, f, parse_net_bg(f)))

    # Running "previous cumulative" totals across the whole session.
    prev_events: dict[int, int] = defaultdict(int)
    prev_bytes:  dict[int, int] = defaultdict(int)
    results = []
    for cond, trial, f, (window, cum_e, cum_b, labels, tot_e, tot_b) in parsed:
        d_events = {}
        d_bytes  = {}
        for uid, v in cum_e.items():
            d = v - prev_events[uid]
            if d < 0:
                # Map was cleared or remapped (e.g. reboot). Treat as reset.
                d = v
            d_events[uid] = d
        for uid, v in cum_b.items():
            d = v - prev_bytes[uid]
            if d < 0:
                d = v
            d_bytes[uid] = d
        # Update previous with the latest cumulative values.
        for uid, v in cum_e.items():
            prev_events[uid] = max(prev_events[uid], v)
        for uid, v in cum_b.items():
            prev_bytes[uid]  = max(prev_bytes[uid],  v)
        total_e_d = sum(d_events.values())
        total_b_d = sum(d_bytes.values())
        results.append(dict(
            cond=cond, trial=trial, window_s=window,
            uid_events_delta=d_events, uid_bytes_delta=d_bytes,
            total_events_delta=total_e_d, total_bytes_delta=total_b_d,
            uid_label=labels, file=f,
        ))
    return results


# ---------------------------- IQR outlier filter ------------------------------

def iqr_filter(values: list[float], k: float) -> tuple[list[float], list[float]]:
    """Return (kept, dropped) using Tukey fences at ±k·IQR."""
    if len(values) < 4:
        return list(values), []
    s = sorted(values)
    q1 = s[len(s) // 4]
    q3 = s[(3 * len(s)) // 4]
    iqr = q3 - q1
    lo, hi = q1 - k * iqr, q3 + k * iqr
    kept, dropped = [], []
    for v in values:
        (kept if lo <= v <= hi else dropped).append(v)
    return kept, dropped


def summary(values):
    n = len(values)
    if n == 0:
        return dict(n=0, mean=float("nan"), stdev=float("nan"),
                    median=float("nan"), mn=float("nan"), mx=float("nan"))
    return dict(
        n=n,
        mean=statistics.fmean(values),
        stdev=statistics.stdev(values) if n >= 2 else 0.0,
        median=statistics.median(values),
        mn=min(values),
        mx=max(values),
    )


# ----------------------------- aggregation ------------------------------------

def aggregate(delta_results, drop_warmup: int, iqr_k: float):
    """
    For each condition, build:
        totals_ev_rate, totals_by_rate    : list of floats across kept trials
        per_uid[uid] = list of per-trial events/s
        labels[uid]  = best-seen human label
    with the first --drop-warmup trials per condition discarded before stats.
    """
    by_cond = defaultdict(list)
    for r in delta_results:
        by_cond[r["cond"]].append(r)
    # Trial order within each condition.
    for cond in by_cond:
        by_cond[cond].sort(key=lambda r: r["trial"])

    cond_stats = {}
    for cond in CONDITIONS:
        runs = by_cond.get(cond, [])
        runs = runs[drop_warmup:]
        ev_rates = []
        by_rates = []
        per_uid_ev = defaultdict(list)
        per_uid_by = defaultdict(list)
        labels = {}
        for r in runs:
            w = r["window_s"] or 1
            ev_rates.append(r["total_events_delta"] / w)
            by_rates.append(r["total_bytes_delta"]  / w)
            for uid, v in r["uid_events_delta"].items():
                per_uid_ev[uid].append(v / w)
            for uid, v in r["uid_bytes_delta"].items():
                per_uid_by[uid].append(v / w)
            for uid, lab in r["uid_label"].items():
                if uid not in labels or labels[uid] in ("(app)", "(unknown)"):
                    labels[uid] = lab

        # Pad per-UID lists with zeros for runs where the UID was absent,
        # so the sample count matches the number of kept trials.
        n_runs = len(runs)
        for uid in list(per_uid_ev.keys()):
            per_uid_ev[uid] += [0.0] * (n_runs - len(per_uid_ev[uid]))
        for uid in list(per_uid_by.keys()):
            per_uid_by[uid] += [0.0] * (n_runs - len(per_uid_by[uid]))

        ev_kept, ev_dropped = iqr_filter(ev_rates, iqr_k)
        by_kept, by_dropped = iqr_filter(by_rates, iqr_k)
        cond_stats[cond] = dict(
            n_runs=n_runs,
            ev_rate_all=ev_rates, ev_rate_kept=ev_kept, ev_rate_dropped=ev_dropped,
            by_rate_all=by_rates, by_rate_kept=by_kept, by_rate_dropped=by_dropped,
            ev_summary=summary(ev_kept),
            by_summary=summary(by_kept),
            per_uid_ev=per_uid_ev,
            per_uid_by=per_uid_by,
            labels=labels,
        )
    return cond_stats


# ---------------------------------- plots -------------------------------------

def make_plots(cond_stats, outdir: Path, top_k: int):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not available, skipping plots", flush=True)
        return []

    outdir.mkdir(parents=True, exist_ok=True)
    figs = []

    conds = [c for c in CONDITIONS if cond_stats.get(c, {}).get("n_runs", 0)]
    labels_disp = [CONDITION_LABEL[c] for c in conds]

    # (1) Total events/s per condition, bars with stdev error.
    means = [cond_stats[c]["ev_summary"]["mean"] for c in conds]
    stds  = [cond_stats[c]["ev_summary"]["stdev"] for c in conds]
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(range(len(conds)), means, yerr=stds, capsize=4,
           color=["#1f77b4", "#2ca02c", "#d62728"])
    ax.set_xticks(range(len(conds)))
    ax.set_xticklabels(labels_disp, rotation=15, ha="right")
    ax.set_ylabel("Network syscalls per second (mean)")
    ax.set_title("Total background network syscall rate by condition")
    fig.tight_layout()
    p = outdir / "fig_netbg_total_rate.png"
    fig.savefig(p, dpi=140); plt.close(fig); figs.append(p)

    # (2) Total bytes/s per condition (log scale).
    means_b = [cond_stats[c]["by_summary"]["mean"] for c in conds]
    stds_b  = [cond_stats[c]["by_summary"]["stdev"] for c in conds]
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(range(len(conds)), means_b, yerr=stds_b, capsize=4,
           color=["#1f77b4", "#2ca02c", "#d62728"])
    ax.set_xticks(range(len(conds)))
    ax.set_xticklabels(labels_disp, rotation=15, ha="right")
    ax.set_ylabel("Tracked bytes per second (mean)")
    ax.set_yscale("symlog", linthresh=1)
    ax.set_title("Network payload throughput by condition (symlog)")
    fig.tight_layout()
    p = outdir / "fig_netbg_bytes_rate.png"
    fig.savefig(p, dpi=140); plt.close(fig); figs.append(p)

    # (3) Top-K UIDs by mean events/s under screen-off condition.
    if "C2_screen_off" in cond_stats and cond_stats["C2_screen_off"]["n_runs"]:
        cs = cond_stats["C2_screen_off"]
        uid_means = []
        for uid, vals in cs["per_uid_ev"].items():
            kept, _ = iqr_filter(vals, 1.5)
            if not kept: continue
            uid_means.append((uid, statistics.fmean(kept),
                              statistics.stdev(kept) if len(kept) >= 2 else 0.0))
        uid_means.sort(key=lambda x: x[1], reverse=True)
        top = uid_means[:top_k]
        if top:
            names = [f"{cs['labels'].get(u, '?')}\n(uid {u})" for u, _, _ in top]
            means_u = [m for _, m, _ in top]
            stds_u  = [s for _, _, s in top]
            fig, ax = plt.subplots(figsize=(8, max(3, 0.45 * len(top) + 1.5)))
            y = range(len(top))
            ax.barh(list(y), means_u, xerr=stds_u, capsize=3, color="#2ca02c")
            ax.set_yticks(list(y))
            ax.set_yticklabels(names)
            ax.invert_yaxis()
            ax.set_xlabel("events/s (mean \u00b1 stdev, IQR-filtered)")
            ax.set_title("Top UIDs by screen-off network events/s")
            fig.tight_layout()
            p = outdir / "fig_netbg_top_uids_screen_off.png"
            fig.savefig(p, dpi=140); plt.close(fig); figs.append(p)

    # (4) Cross-condition comparison for the union of the top-K UIDs.
    union_top = set()
    for c in conds:
        cs = cond_stats[c]
        scored = []
        for uid, vals in cs["per_uid_ev"].items():
            kept, _ = iqr_filter(vals, 1.5)
            if kept:
                scored.append((uid, statistics.fmean(kept)))
        scored.sort(key=lambda x: x[1], reverse=True)
        for uid, _ in scored[:top_k]:
            union_top.add(uid)
    if union_top:
        sorted_uids = sorted(
            union_top,
            key=lambda u: -max(
                (statistics.fmean(cond_stats[c]["per_uid_ev"].get(u, [0.0]))
                 for c in conds),
                default=0.0),
        )[: 2 * top_k]
        fig, ax = plt.subplots(figsize=(9, max(3, 0.4 * len(sorted_uids) + 1.5)))
        import numpy as np
        y = np.arange(len(sorted_uids))
        width = 0.27
        colors = {"C1_baseline": "#1f77b4", "C2_screen_off": "#2ca02c",
                  "C3_airplane": "#d62728"}
        for i, c in enumerate(conds):
            cs = cond_stats[c]
            vals = [statistics.fmean(cs["per_uid_ev"].get(u, [0.0]) or [0.0])
                    for u in sorted_uids]
            ax.barh(y + (i - 1) * width, vals, width,
                    label=CONDITION_LABEL[c], color=colors.get(c, "#888"))
        any_label = next((cond_stats[c]["labels"] for c in conds), {})
        ax.set_yticks(y)
        ax.set_yticklabels([f"{any_label.get(u, '?')} ({u})" for u in sorted_uids])
        ax.invert_yaxis()
        ax.set_xlabel("events/s (mean, IQR-filtered)")
        ax.set_title(f"Top {len(sorted_uids)} UIDs \u2014 per-condition events/s")
        ax.legend(loc="lower right")
        fig.tight_layout()
        p = outdir / "fig_netbg_uid_comparison.png"
        fig.savefig(p, dpi=140); plt.close(fig); figs.append(p)
    return figs


# ------------------------------- markdown -------------------------------------

def fmt_num(v, digits=2):
    if isinstance(v, float) and math.isnan(v):
        return "n/a"
    if isinstance(v, int):
        return f"{v:,}"
    return f"{v:,.{digits}f}"


def write_report(cond_stats, root: Path, figs, drop_warmup: int, iqr_k: float,
                 top_k: int):
    lines = []
    P = lines.append
    P(f"# Exploration results \u2014 background network polling\n")
    P(f"Source: `{root}`  ")
    P(f"Outlier filter: Tukey fences at k = {iqr_k}. First {drop_warmup} "
      f"trial(s) per condition discarded as warm-up.\n")

    # Summary table.
    P("## Per-condition totals\n")
    P("| Condition | n (kept) | events/s mean \u00b1 stdev | median | min | max | bytes/s mean \u00b1 stdev |")
    P("|-----------|---------:|------------------------:|-------:|----:|----:|----------------------:|")
    for c in CONDITIONS:
        cs = cond_stats.get(c)
        if not cs or cs["n_runs"] == 0:
            P(f"| {CONDITION_LABEL[c]} | 0 | \u2013 | \u2013 | \u2013 | \u2013 | \u2013 |")
            continue
        s = cs["ev_summary"]; sb = cs["by_summary"]
        P(f"| {CONDITION_LABEL[c]} | {s['n']} | "
          f"{fmt_num(s['mean'])} \u00b1 {fmt_num(s['stdev'])} | "
          f"{fmt_num(s['median'])} | {fmt_num(s['mn'])} | {fmt_num(s['mx'])} | "
          f"{fmt_num(sb['mean'])} \u00b1 {fmt_num(sb['stdev'])} |")
    P("")

    # Per-UID leaderboard per condition.
    for c in CONDITIONS:
        cs = cond_stats.get(c)
        if not cs or cs["n_runs"] == 0:
            continue
        P(f"## {CONDITION_LABEL[c]} \u2014 top-{top_k} UIDs\n")
        rows = []
        for uid, vals in cs["per_uid_ev"].items():
            kept, _ = iqr_filter(vals, iqr_k)
            if not kept:
                continue
            mean_ev = statistics.fmean(kept)
            std_ev  = statistics.stdev(kept) if len(kept) >= 2 else 0.0
            bvals = cs["per_uid_by"].get(uid, [])
            bkept, _ = iqr_filter(bvals, iqr_k)
            mean_by = statistics.fmean(bkept) if bkept else 0.0
            rows.append((uid, cs["labels"].get(uid, "?"),
                         mean_ev, std_ev, mean_by, len(kept)))
        rows.sort(key=lambda r: r[2], reverse=True)
        rows = rows[:top_k]
        if not rows:
            P("_No UID activity observed._\n")
            continue
        P("| UID | package / label | n | events/s mean \u00b1 stdev | bytes/s mean |")
        P("|----:|-----------------|--:|------------------------:|--------------:|")
        for uid, lab, m, s, b, n in rows:
            P(f"| {uid} | {lab} | {n} | "
              f"{fmt_num(m)} \u00b1 {fmt_num(s)} | {fmt_num(b)} |")
        P("")

    if figs:
        P("## Figures\n")
        for p in figs:
            rel = p.relative_to(root) if p.is_relative_to(root) else p
            P(f"![{p.name}]({rel})\n")

    P("## Outlier report (per-condition totals)\n")
    for c in CONDITIONS:
        cs = cond_stats.get(c)
        if not cs or cs["n_runs"] == 0:
            continue
        if cs["ev_rate_dropped"] or cs["by_rate_dropped"]:
            P(f"- **{CONDITION_LABEL[c]}** events/s dropped: "
              f"{[round(x, 2) for x in cs['ev_rate_dropped']]}, "
              f"bytes/s dropped: "
              f"{[round(x, 2) for x in cs['by_rate_dropped']]}")
        else:
            P(f"- **{CONDITION_LABEL[c]}**: no outliers removed.")
    P("")

    (root / "exploration_results.md").write_text("\n".join(lines))


# ---------------------------------- main --------------------------------------

def make_comparison_plot(sc_stats, ip_stats, outdir: Path) -> Path | None:
    """Side-by-side syscall-vs-IP events/s per condition."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        return None
    outdir.mkdir(parents=True, exist_ok=True)
    conds = [c for c in CONDITIONS if sc_stats.get(c, {}).get("n_runs", 0)
             and ip_stats.get(c, {}).get("n_runs", 0)]
    if not conds:
        return None
    sc_m = [sc_stats[c]["ev_summary"]["mean"]  for c in conds]
    sc_s = [sc_stats[c]["ev_summary"]["stdev"] for c in conds]
    ip_m = [ip_stats[c]["ev_summary"]["mean"]  for c in conds]
    ip_s = [ip_stats[c]["ev_summary"]["stdev"] for c in conds]
    x = np.arange(len(conds))
    w = 0.35
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(x - w / 2, sc_m, w, yerr=sc_s, capsize=4,
           label="syscall layer (net_bg)", color="#1f77b4")
    ax.bar(x + w / 2, ip_m, w, yerr=ip_s, capsize=4,
           label="IP layer (net_ip)", color="#ff7f0e")
    ax.set_xticks(x)
    ax.set_xticklabels([CONDITION_LABEL[c] for c in conds],
                       rotation=15, ha="right")
    ax.set_ylabel("events/s (mean \u00b1 stdev, IQR-filtered)")
    ax.set_title("Syscall-layer vs IP-layer events/s by condition")
    ax.set_yscale("symlog", linthresh=1)
    ax.legend(loc="upper right")
    fig.tight_layout()
    p = outdir / "fig_netbg_vs_netip.png"
    fig.savefig(p, dpi=140); plt.close(fig)
    return p


def append_ip_section(lines, ip_stats, sc_stats, top_k, iqr_k):
    P = lines.append
    P("## IP-layer results (from `monitor_net_ip`)\n")
    P("These numbers are produced by kprobes on "
      "`inet_sendmsg` / `inet_recvmsg`, which fire only for "
      "`AF_INET` / `AF_INET6` sockets. A per-UID rate here is a "
      "direct measure of that UID's IP-stack activity, with "
      "local IPC (`AF_UNIX`, `AF_NETLINK`) excluded at "
      "instrumentation time.\n")

    P("### Per-condition totals \u2014 IP layer\n")
    P("| Condition | n (kept) | events/s mean \u00b1 stdev | bytes/s mean \u00b1 stdev |")
    P("|-----------|---------:|------------------------:|----------------------:|")
    for c in CONDITIONS:
        cs = ip_stats.get(c)
        if not cs or cs["n_runs"] == 0:
            P(f"| {CONDITION_LABEL[c]} | 0 | \u2013 | \u2013 |"); continue
        s = cs["ev_summary"]; sb = cs["by_summary"]
        P(f"| {CONDITION_LABEL[c]} | {s['n']} | "
          f"{fmt_num(s['mean'])} \u00b1 {fmt_num(s['stdev'])} | "
          f"{fmt_num(sb['mean'])} \u00b1 {fmt_num(sb['stdev'])} |")
    P("")

    for c in CONDITIONS:
        cs = ip_stats.get(c)
        if not cs or cs["n_runs"] == 0:
            continue
        P(f"### {CONDITION_LABEL[c]} \u2014 top-{top_k} UIDs (IP)\n")
        rows = []
        for uid, vals in cs["per_uid_ev"].items():
            kept, _ = iqr_filter(vals, iqr_k)
            if not kept: continue
            mean_ev = statistics.fmean(kept)
            std_ev  = statistics.stdev(kept) if len(kept) >= 2 else 0.0
            bvals = cs["per_uid_by"].get(uid, [])
            bkept, _ = iqr_filter(bvals, iqr_k)
            mean_by = statistics.fmean(bkept) if bkept else 0.0
            rows.append((uid, cs["labels"].get(uid, "?"),
                         mean_ev, std_ev, mean_by, len(kept)))
        rows.sort(key=lambda r: r[2], reverse=True)
        rows = rows[:top_k]
        if not rows:
            P("_No IP activity observed._\n"); continue
        P("| UID | package / label | n | events/s mean \u00b1 stdev | bytes/s mean |")
        P("|----:|-----------------|--:|------------------------:|--------------:|")
        for uid, lab, m, s, b, n in rows:
            P(f"| {uid} | {lab} | {n} | "
              f"{fmt_num(m)} \u00b1 {fmt_num(s)} | {fmt_num(b)} |")
        P("")

    P("### Syscall-layer vs IP-layer, totals\n")
    P("IP / syscall ratio near 1 means nearly all observed socket "
      "activity is IP traffic; ratio near 0 means syscall activity is "
      "dominated by local IPC (AF_UNIX, AF_NETLINK).\n")
    P("| Condition | syscall events/s | IP events/s | IP / syscall |")
    P("|-----------|-----------------:|------------:|-------------:|")
    for c in CONDITIONS:
        s = sc_stats.get(c); i = ip_stats.get(c)
        if not s or not i or s["n_runs"] == 0 or i["n_runs"] == 0:
            P(f"| {CONDITION_LABEL[c]} | \u2013 | \u2013 | \u2013 |"); continue
        sm = s["ev_summary"]["mean"]; im = i["ev_summary"]["mean"]
        ratio = (im / sm) if sm > 0 else float("nan")
        P(f"| {CONDITION_LABEL[c]} | {fmt_num(sm)} | {fmt_num(im)} | "
          f"{fmt_num(ratio, 3)} |")
    P("")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs_dir")
    ap.add_argument("--iqr", type=float, default=1.5)
    ap.add_argument("--drop-warmup", type=int, default=1)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--no-plots", action="store_true")
    args = ap.parse_args()

    root = Path(args.runs_dir).resolve()
    if not root.is_dir():
        raise SystemExit(f"not a directory: {root}")

    # Syscall-layer (always required).
    entries_sc = discover_trials(root, "net_bg.txt")
    if not entries_sc:
        raise SystemExit("no net_bg.txt trial outputs found under "
                         f"{root}/<cond>/trial_NN/")
    deltas_sc = delta_trials(entries_sc)
    stats_sc  = aggregate(deltas_sc, args.drop_warmup, args.iqr)

    # IP-layer (optional; present only if monitor_net_ip was run).
    entries_ip = discover_trials(root, "net_ip.txt")
    stats_ip = None
    if entries_ip:
        deltas_ip = delta_trials(entries_ip)
        stats_ip  = aggregate(deltas_ip, args.drop_warmup, args.iqr)

    figs = []
    if not args.no_plots:
        figs = make_plots(stats_sc, root / "figures", args.top)
        if stats_ip is not None:
            cmp_fig = make_comparison_plot(stats_sc, stats_ip,
                                           root / "figures")
            if cmp_fig is not None:
                figs.append(cmp_fig)

    # Emit the base report, then append the IP section if available.
    write_report(stats_sc, root, figs, args.drop_warmup, args.iqr, args.top)
    if stats_ip is not None:
        out = (root / "exploration_results.md").read_text().splitlines()
        append_ip_section(out, stats_ip, stats_sc, args.top, args.iqr)
        (root / "exploration_results.md").write_text("\n".join(out))

    print(f"wrote {root / 'exploration_results.md'}")
    for f in figs:
        print(f"  fig: {f}")


if __name__ == "__main__":
    main()
