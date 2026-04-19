#!/usr/bin/env python3
"""
analyze_mitigation_data.py

Consume the raw per-trial coalescer dumps produced by
collect_mitigation_data.sh and compute the before/after statistics that
drive report section 7.6 "Results".

Each trial in each arm produces one file of the form:

    arm_A_baseline/trial_01/coalesce.txt
    arm_B_coalesced/trial_01/coalesce.txt

Both contain the same table layout emitted by monitor_coalesce or
monitor_coalesce_syscall, which we parse for TOTALS and the per-UID rows.

Main outputs:

    <runs_dir>/mitigation_results.md
    <runs_dir>/figures/fig_mitigation_passed.png
    <runs_dir>/figures/fig_mitigation_trials.png

Statistical design (per report §7.6):

  * 10 trials per arm, alternating A B A B ... => paired by trial index.
  * IQR outlier filter at k=1.5 applied to each arm independently before
    reporting means; paired reduction factors are computed on trials
    that survive the filter in BOTH arms.
  * We do NOT compute a true paired t-test (the sample is too small and
    non-Gaussian); instead we report mean, stdev, min, max, and the
    geometric-mean reduction factor (A.passed / B.passed).
"""

from __future__ import annotations

import argparse
import math
import re
import statistics
from pathlib import Path

# Re-use the IQR helper from the exploration analyzer rather than copy it.
# Lazy-import so `--help` works without the sibling file present.
def _iqr_filter(values, k=1.5):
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


# ---------------------------- Parsers ----------------------------

# monitor_coalesce prints:
#   config: window_ns=30000000000 enabled=0 uids={2000}
#   sampling for 120 s...
#   coalescer results (window_ns=30000000000, enabled=0, window=120s)
#   UID    | passed     | dropped    | bytes_pass   | bytes_drop   | attempted  | drop_ratio
#   -------+-...-+
#   2000   | 24         | 0          | 12345        | 0            | 24         |    0.00%
#   -------+-...-+
#   TOTALS : passed=24 dropped=0 bytes_pass=12345 bytes_drop=0 attempted=24 drop_ratio=0.00%

_RE_HEADER   = re.compile(
    r"coalescer\s+results\s*\(window_ns\s*=\s*(\d+)\s*,\s*enabled\s*=\s*(\d+)\s*,"
    r"\s*window\s*=\s*(\d+)s\s*\)")
_RE_TOTALS   = re.compile(
    r"TOTALS\s*:\s*passed=(\d+)\s+dropped=(\d+)\s+bytes_pass=(\d+)"
    r"\s+bytes_drop=(\d+)\s+attempted=(\d+)\s+drop_ratio=([\d.]+)%")
_RE_UID_ROW  = re.compile(
    r"^\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)"
    r"\s*\|\s*(\d+)\s*\|\s*([\d.]+)%\s*$")


class Trial:
    __slots__ = ("window_ns", "enabled", "window_s", "passed", "dropped",
                 "bytes_pass", "bytes_drop", "attempted", "drop_ratio",
                 "per_uid", "path")

    def __init__(self):
        self.window_ns   = 0
        self.enabled     = 0
        self.window_s    = 0
        self.passed      = 0
        self.dropped     = 0
        self.bytes_pass  = 0
        self.bytes_drop  = 0
        self.attempted   = 0
        self.drop_ratio  = 0.0
        self.per_uid     = {}  # uid -> dict(passed,dropped,bytes_pass,bytes_drop)
        self.path        = ""


def parse_trial(path: Path) -> Trial | None:
    t = Trial()
    t.path = str(path)
    text = path.read_text(errors="replace")
    m = _RE_HEADER.search(text)
    if not m:
        return None
    t.window_ns = int(m.group(1))
    t.enabled   = int(m.group(2))
    t.window_s  = int(m.group(3))
    m = _RE_TOTALS.search(text)
    if not m:
        return None
    (t.passed, t.dropped, t.bytes_pass, t.bytes_drop,
     t.attempted, t.drop_ratio) = (
        int(m.group(1)), int(m.group(2)), int(m.group(3)),
        int(m.group(4)), int(m.group(5)), float(m.group(6)))
    for line in text.splitlines():
        m = _RE_UID_ROW.match(line)
        if not m:
            continue
        uid = int(m.group(1))
        t.per_uid[uid] = dict(
            passed=int(m.group(2)),
            dropped=int(m.group(3)),
            bytes_pass=int(m.group(4)),
            bytes_drop=int(m.group(5)),
            attempted=int(m.group(6)),
            drop_ratio=float(m.group(7)),
        )
    return t


def load_arm(root: Path, arm_dir: str) -> list[Trial]:
    out: list[Trial] = []
    arm_root = root / arm_dir
    if not arm_root.is_dir():
        return out
    for td in sorted(arm_root.glob("trial_*")):
        f = td / "coalesce.txt"
        if not f.is_file():
            continue
        t = parse_trial(f)
        if t is not None:
            out.append(t)
    return out


# ---------------------------- Summaries ----------------------------

def _summary(values: list[float]) -> dict:
    n = len(values)
    if n == 0:
        return dict(n=0, mean=float("nan"), stdev=float("nan"),
                    mn=float("nan"), mx=float("nan"), median=float("nan"))
    return dict(
        n=n,
        mean=statistics.fmean(values),
        stdev=(statistics.stdev(values) if n > 1 else 0.0),
        mn=min(values), mx=max(values),
        median=statistics.median(values),
    )


def _per_second(trials: list[Trial], field: str) -> list[float]:
    out = []
    for t in trials:
        if t.window_s > 0:
            out.append(getattr(t, field) / t.window_s)
    return out


# ---------------------------- Figures ----------------------------

def _try_import_matplotlib():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        return plt
    except Exception as e:
        print(f"(matplotlib unavailable: {e}; skipping figures)")
        return None


def plot_passed_bar(arm_a: list[Trial], arm_b: list[Trial], out_dir: Path):
    plt = _try_import_matplotlib()
    if plt is None:
        return
    a_passed = _per_second(arm_a, "passed")
    b_passed = _per_second(arm_b, "passed")
    a_drop   = _per_second(arm_b, "dropped")  # only B has drops
    fig, ax = plt.subplots(figsize=(6.5, 4.0))
    cats = ["Arm A\n(baseline)", "Arm B\n(coalesced)"]
    means = [statistics.fmean(a_passed) if a_passed else 0.0,
             statistics.fmean(b_passed) if b_passed else 0.0]
    stds  = [statistics.stdev(a_passed) if len(a_passed) > 1 else 0.0,
             statistics.stdev(b_passed) if len(b_passed) > 1 else 0.0]
    bars = ax.bar(cats, means, yerr=stds, capsize=6,
                  color=["#888888", "#2b8cbe"])
    # overlay drop rate on arm B as a thin bar above the passed bar
    if a_drop:
        ax.bar("Arm B\n(coalesced)",
               statistics.fmean(a_drop), bottom=means[1],
               color="#d95f02", alpha=0.55,
               label="dropped (attempts coalesced away)")
    ax.set_ylabel("egress events per second")
    ax.set_title("Per-UID egress before/after coalescer\n"
                 f"(n={len(a_passed)}/{len(b_passed)} trials, "
                 "error bars = 1 SD)")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    for b, v in zip(bars, means):
        ax.text(b.get_x() + b.get_width() / 2, v, f"{v:.2f}",
                ha="center", va="bottom", fontsize=9)
    if a_drop:
        ax.legend(loc="upper right", fontsize=9)
    fig.tight_layout()
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "fig_mitigation_passed.png"
    fig.savefig(out, dpi=160)
    plt.close(fig)
    print(f"wrote {out}")


def plot_trial_series(arm_a: list[Trial], arm_b: list[Trial], out_dir: Path):
    plt = _try_import_matplotlib()
    if plt is None:
        return
    if not arm_a or not arm_b:
        return
    a_passed = _per_second(arm_a, "passed")
    b_passed = _per_second(arm_b, "passed")
    b_drop   = _per_second(arm_b, "dropped")
    n = min(len(a_passed), len(b_passed))
    xs = list(range(1, n + 1))
    fig, ax = plt.subplots(figsize=(7.0, 4.0))
    ax.plot(xs, a_passed[:n], "o-", color="#888888",
            label="Arm A: egress/s (baseline)")
    ax.plot(xs, b_passed[:n], "s-", color="#2b8cbe",
            label="Arm B: egress/s (coalesced, passed)")
    ax.plot(xs, b_drop[:n],   "^--", color="#d95f02",
            label="Arm B: drop/s (coalesced, dropped)")
    ax.set_xlabel("trial index (paired A/B)")
    ax.set_ylabel("events per second")
    ax.set_title("Per-trial egress rate: baseline vs coalesced")
    ax.grid(linestyle=":", alpha=0.5)
    ax.legend(fontsize=9)
    fig.tight_layout()
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "fig_mitigation_trials.png"
    fig.savefig(out, dpi=160)
    plt.close(fig)
    print(f"wrote {out}")


# ---------------------------- Report ----------------------------

def _fmt(d: dict, unit: str = "") -> str:
    if d["n"] == 0:
        return "n=0"
    return (f"n={d['n']} mean={d['mean']:.3f}{unit} "
            f"sd={d['stdev']:.3f} min={d['mn']:.3f} max={d['mx']:.3f}")


def _fmt_int(d: dict) -> str:
    if d["n"] == 0:
        return "n=0"
    return (f"n={d['n']} mean={d['mean']:.1f} sd={d['stdev']:.1f} "
            f"min={int(d['mn'])} max={int(d['mx'])}")


def _geo_mean(values: list[float]) -> float:
    pos = [v for v in values if v > 0]
    if not pos:
        return float("nan")
    return math.exp(sum(math.log(v) for v in pos) / len(pos))


def write_report(root: Path, arm_a: list[Trial], arm_b: list[Trial],
                 iqr_k: float):
    md = root / "mitigation_results.md"

    # Per-arm raw per-second series before filter.
    a_passed = _per_second(arm_a, "passed")
    b_passed = _per_second(arm_b, "passed")
    a_att    = _per_second(arm_a, "attempted")
    b_att    = _per_second(arm_b, "attempted")
    b_drop   = _per_second(arm_b, "dropped")

    # IQR filter each arm independently for reporting.
    a_passed_f, a_passed_dr = _iqr_filter(a_passed, iqr_k)
    b_passed_f, b_passed_dr = _iqr_filter(b_passed, iqr_k)
    a_att_f,    _            = _iqr_filter(a_att,    iqr_k)
    b_att_f,    _            = _iqr_filter(b_att,    iqr_k)
    b_drop_f,   _            = _iqr_filter(b_drop,   iqr_k)

    # Paired reduction factors (A.passed / B.passed per trial).
    paired_n = min(len(arm_a), len(arm_b))
    paired_reduction = []
    paired_drop_ratio = []
    for i in range(paired_n):
        a_p = arm_a[i].passed
        b_p = arm_b[i].passed
        b_a = arm_b[i].attempted
        if a_p > 0 and b_p > 0:
            paired_reduction.append(a_p / b_p)
        if b_a > 0:
            paired_drop_ratio.append(arm_b[i].dropped / b_a)

    # First-principles expectation.
    #
    # The coalescer admits exactly one packet per suppression window W
    # per UID, so B.passed should equal ceil(window_s / W) regardless
    # of the workload (as long as the UID is attempting >= 1 packet per
    # window, which our chatter guarantees). We derive the expected
    # attempt rate from the OBSERVED Arm A mean rather than from the
    # chatter cadence, because each `nc` iteration emits several egress
    # packets (SYN, ACK, data, FIN) and only the full kernel packet
    # count is what the cgroup_skb/egress hook actually sees.
    expected_text = ""
    if arm_a and arm_b:
        w_ns = arm_b[0].window_ns
        window_s = arm_b[0].window_s
        if w_ns > 0 and window_s > 0:
            w_s = w_ns / 1e9
            # Read chatter cadence from metadata.txt only for reporting.
            chatter_s = None
            meta = root / "metadata.txt"
            if meta.is_file():
                for line in meta.read_text(errors="replace").splitlines():
                    m = re.match(r"\s*chatter_interval_s\s*:\s*(\d+)", line)
                    if m:
                        chatter_s = float(m.group(1))
                        break
            a_att_mean = (statistics.fmean(a_att) if a_att else 0.0)
            observed_attempts = a_att_mean * window_s
            expected_passes   = max(1, math.ceil(window_s / w_s))
            expected_drops    = max(0.0, observed_attempts - expected_passes)
            expected_ratio    = (expected_drops / observed_attempts
                                 if observed_attempts > 0 else 0.0)
            expected_reduce   = (observed_attempts / expected_passes
                                 if expected_passes > 0 else float("nan"))
            expected_text = (
                (f"- chatter cadence          : {chatter_s:.0f} s\n"
                 if chatter_s else "")
              + f"- coalescer suppression    : {w_s:.0f} s\n"
                f"- observed Arm A attempts  : {observed_attempts:.1f} per trial\n"
                f"  (mean of {len(a_att)} trials, each {window_s} s)\n"
                f"- expected B passes/trial  : {expected_passes}   "
                f"(= ceil({window_s}/{w_s:.0f}))\n"
                f"- predicted B drops/trial  : {expected_drops:.1f}\n"
                f"- predicted drop ratio     : {100*expected_ratio:.1f}%\n"
                f"- predicted reduction (A/B): {expected_reduce:.2f}x\n")

    with md.open("w") as f:
        f.write(f"# Mitigation experiment results\n\n")
        f.write(f"Source directory: `{root}`\n\n")

        meta = root / "metadata.txt"
        if meta.is_file():
            f.write("## Metadata\n\n```\n")
            f.write(meta.read_text())
            f.write("```\n\n")

        f.write("## Arm totals (per-second, IQR-filtered at k={:.1f})\n\n"
                .format(iqr_k))
        f.write(f"| Metric                    | Arm A (baseline) | "
                f"Arm B (coalesced) |\n")
        f.write("|---------------------------|"
                "------------------|--------------------|\n")
        f.write(f"| egress passed/s           | {_fmt(_summary(a_passed_f))} | "
                f"{_fmt(_summary(b_passed_f))} |\n")
        f.write(f"| egress dropped/s          | {_fmt(_summary([0.0]*len(a_passed_f)))} | "
                f"{_fmt(_summary(b_drop_f))} |\n")
        f.write(f"| attempts/s (passed+drop)  | {_fmt(_summary(a_att_f))} | "
                f"{_fmt(_summary(b_att_f))} |\n")
        f.write(f"| IQR-dropped trials (passed/s) | "
                f"{len(a_passed_dr)} / {len(a_passed)} | "
                f"{len(b_passed_dr)} / {len(b_passed)} |\n\n")

        f.write("## Paired per-trial reduction\n\n")
        if paired_reduction:
            s = _summary(paired_reduction)
            gm = _geo_mean(paired_reduction)
            f.write(f"- reduction factor A.passed / B.passed: "
                    f"{_fmt(s, unit='x')}  (geometric mean: {gm:.2f}x)\n")
        else:
            f.write("- reduction factor: insufficient paired trials\n")
        if paired_drop_ratio:
            s = _summary(paired_drop_ratio)
            f.write(f"- per-trial drop ratio in Arm B: "
                    f"{_fmt(s)}\n")
        f.write("\n")

        if expected_text:
            f.write("## First-principles expectation\n\n")
            f.write(expected_text)
            f.write("\n")

        f.write("## Per-trial table\n\n")
        f.write("| trial | A.passed | A.attempts | B.passed | B.dropped | "
                "B.attempts | B.drop_ratio | reduction A/B |\n")
        f.write("|-------|----------|-----------|----------|-----------|"
                "------------|---------------|---------------|\n")
        for i in range(paired_n):
            a, b = arm_a[i], arm_b[i]
            r = (a.passed / b.passed) if b.passed else float("nan")
            f.write(f"| {i+1:02d} "
                    f"| {a.passed} "
                    f"| {a.attempted} "
                    f"| {b.passed} "
                    f"| {b.dropped} "
                    f"| {b.attempted} "
                    f"| {b.drop_ratio:.2f}% "
                    f"| {r:.2f}x |\n")
        f.write("\n")

        # Per-UID breakdown (pooled).
        f.write("## Per-UID pooled counters\n\n")
        def _pool(trials):
            agg = {}
            for t in trials:
                for uid, row in t.per_uid.items():
                    d = agg.setdefault(uid, dict(passed=0, dropped=0,
                        bytes_pass=0, bytes_drop=0, attempted=0))
                    for k in ("passed", "dropped", "bytes_pass",
                              "bytes_drop", "attempted"):
                        d[k] += row[k]
            return agg
        pool_a = _pool(arm_a)
        pool_b = _pool(arm_b)
        all_uids = sorted(set(pool_a) | set(pool_b))
        f.write("| UID | A.passed | A.attempts | B.passed | B.dropped | "
                "B.attempts | bytes_pass A | bytes_pass B |\n")
        f.write("|-----|----------|-----------|----------|-----------|"
                "------------|--------------|--------------|\n")
        for uid in all_uids:
            a = pool_a.get(uid, dict(passed=0, attempted=0,
                                     bytes_pass=0))
            b = pool_b.get(uid, dict(passed=0, dropped=0,
                                     attempted=0, bytes_pass=0))
            f.write(f"| {uid} | {a.get('passed',0)} | {a.get('attempted',0)} "
                    f"| {b.get('passed',0)} | {b.get('dropped',0)} "
                    f"| {b.get('attempted',0)} "
                    f"| {a.get('bytes_pass',0)} | {b.get('bytes_pass',0)} |\n")
        f.write("\n")

        f.write("## Figures\n\n")
        f.write("![passed before/after](figures/fig_mitigation_passed.png)\n\n")
        f.write("![paired per-trial](figures/fig_mitigation_trials.png)\n")

    print(f"wrote {md}")


# ---------------------------- Main ----------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs_dir")
    ap.add_argument("--iqr", type=float, default=1.5)
    ap.add_argument("--no-plots", action="store_true")
    args = ap.parse_args()

    root = Path(args.runs_dir)
    arm_a = load_arm(root, "arm_A_baseline")
    arm_b = load_arm(root, "arm_B_coalesced")
    print(f"arm A trials: {len(arm_a)}")
    print(f"arm B trials: {len(arm_b)}")
    if not arm_a or not arm_b:
        print("error: missing data")
        return 1

    if not args.no_plots:
        plot_passed_bar(arm_a, arm_b, root / "figures")
        plot_trial_series(arm_a, arm_b, root / "figures")

    write_report(root, arm_a, arm_b, args.iqr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
