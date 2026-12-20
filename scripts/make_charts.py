"""Generate the five evidence charts (static PNG, matplotlib Agg, light mode).

Reads evidence/evaluation.json and the per-scenario reports under evidence/<scenario>/report/.
Run from the project root on the lab VM (needs matplotlib):
    python3 -m scripts.make_charts [--evidence evidence]
See evidence/charts/README.md for what each chart shows.

Horizontal charts use display-pixel x coordinates (xlim = axes width in pixels at the
figure DPI) so bar thickness, gaps and corner radii are exact pixel values in the PNG.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402
from matplotlib.patches import Patch, PathPatch  # noqa: E402
from matplotlib.path import Path as MPath  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.attck import ALL_RULES  # noqa: E402

DPI = 180

# --- validated light palette (dataviz reference instance) -------------------------------
SURFACE = "#ffffff"
INK = "#191919"
SECONDARY = "#666666"
GRID = "#e7e7e7"
BASELINE = "#c2c2c2"
# categorical slots, fixed order
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
# status palette (reserved for state: TP/miss/FP, severity bands)
GOOD = "#0aac23"
WARNING = "#fbb315"
SERIOUS = "#f18a59"
CRITICAL = "#dc3c3d"
# sequential blue ramp, light -> dark
SEQ_BLUE = ["#ffffff", "#cce3fd", "#84b9f3", "#338ced", "#1757ac", "#0e3d7e"]

BAR_PX = 24
GAP_PX = 2
RADIUS_PX = 4

plt.rcParams.update(
    {
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Segoe UI", "Arial"],
        "font.size": 9,
        "figure.dpi": DPI,
        "savefig.dpi": DPI,
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "text.color": INK,
        "axes.labelcolor": SECONDARY,
        "xtick.color": SECONDARY,
        "ytick.color": SECONDARY,
        "axes.edgecolor": BASELINE,
        "axes.linewidth": 0.8,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "legend.frameon": False,
    }
)


# --- helpers ----------------------------------------------------------------------------


def _load(p: Path, default=None):
    if not p.is_file():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def _px_canvas(ax, ylim: tuple[float, float]) -> tuple[float, float]:
    """Set y limits, then switch x to display pixels; returns (width_px, height_px)."""
    ax.set_ylim(*ylim)
    ax.figure.canvas.draw()
    bb = ax.get_window_extent()
    ax.set_xlim(0, bb.width)
    return bb.width, bb.height


def _bar(ax, x0, y0, w, h, color, px, horizontal=False, round_end=True, z=2):
    """Bar with a 4px rounded data-end and a square baseline end."""
    if w <= 0 or h <= 0:
        return
    px_x, px_y = px
    x1, y1 = x0 + w, y0 + h
    rx = min(RADIUS_PX / px_x, w / 2) if round_end else 0.0
    ry = min(RADIUS_PX / px_y, h / 2) if round_end else 0.0
    if rx > 0 and ry > 0:
        if horizontal:
            verts = [(x0, y0), (x1 - rx, y0), (x1, y0), (x1, y0 + ry), (x1, y1 - ry), (x1, y1), (x1 - rx, y1), (x0, y1), (x0, y0)]
        else:
            verts = [(x0, y0), (x0, y1 - ry), (x0, y1), (x0 + rx, y1), (x1 - rx, y1), (x1, y1), (x1, y1 - ry), (x1, y0), (x0, y0)]
        codes = [MPath.MOVETO, MPath.LINETO, MPath.CURVE3, MPath.CURVE3, MPath.LINETO, MPath.CURVE3, MPath.CURVE3, MPath.LINETO, MPath.CLOSEPOLY]
    else:
        verts = [(x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)]
        codes = [MPath.MOVETO, MPath.LINETO, MPath.LINETO, MPath.LINETO, MPath.CLOSEPOLY]
    ax.add_patch(PathPatch(MPath(verts, codes), facecolor=color, edgecolor="none", linewidth=0, zorder=z, clip_on=True))


def _titles(fig, title: str, subtitle: str) -> None:
    fig.text(0.012, 0.975, title, ha="left", va="top", fontsize=11.5, fontweight="bold", color=INK)
    fig.text(0.012, 0.915, subtitle, ha="left", va="top", fontsize=8.3, color=SECONDARY)


def _save(fig, path: Path) -> None:
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


# --- 1. ablation ------------------------------------------------------------------------


def chart_ablation(res: dict, path: Path) -> None:
    ab = res.get("ablation") or {}
    configs = [("signature_only", "Signature only"), ("behavioural_only", "Behavioural only"), ("combined", "Combined")]
    metrics = [("precision", "Precision", SERIES[0]), ("recall", "Recall", SERIES[1]), ("f1", "F1", SERIES[2])]

    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    fig.subplots_adjust(left=0.075, right=0.98, top=0.73, bottom=0.165)
    w_px, h_px = _px_canvas(ax, (0, 1.08))
    px = (1.0, h_px / 1.08)
    bar_w = BAR_PX
    gap = GAP_PX
    group_w = len(metrics) * bar_w + (len(metrics) - 1) * gap

    for i, (key, _label) in enumerate(configs):
        center = w_px * (i + 0.5) / len(configs)
        start = center - group_w / 2
        for j, (mkey, _mname, color) in enumerate(metrics):
            v = float(ab.get(key, {}).get(mkey, 0.0) or 0.0)
            x0 = start + j * (bar_w + gap)
            _bar(ax, x0, 0.0, bar_w, v, color, px, horizontal=True)
            if key == "combined" and v > 0:
                if v > 0.25:
                    # vertical label inside the bar: 24px is too narrow for horizontal text
                    ax.text(x0 + bar_w / 2, v / 2, f"{v:.2f}", ha="center", va="center", rotation=90, fontsize=7.8, color="#ffffff", fontweight="bold")
                else:
                    ax.text(x0 + bar_w / 2, v + 0.02, f"{v:.2f}", ha="center", va="bottom", fontsize=7.8, color=INK)

    ax.set_xticks([w_px * (i + 0.5) / len(configs) for i in range(len(configs))])
    ax.set_xticklabels(
        [f"{label}\n{ab.get(key, {}).get('tp_rules', 0)} TP rules" for key, label in configs],
        color=INK,
        fontsize=8.5,
        linespacing=1.5,
    )
    ax.set_yticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_yticklabels(["0", "0.2", "0.4", "0.6", "0.8", "1.0"])
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", length=0)
    ax.spines["left"].set_visible(False)
    ax.set_ylabel("Score")
    handles = [Patch(facecolor=color, edgecolor="none", label=name) for _, name, color in metrics]
    ax.legend(handles=handles, loc="lower left", bbox_to_anchor=(0.0, 1.015), ncol=3, fontsize=8.5, handlelength=1.0, columnspacing=1.6)

    _titles(
        fig,
        "Ablation: detection metrics by layer configuration",
        "Rule-level precision, recall and F1 vs. scenario ground truth (n = "
        f"{res.get('combined', {}).get('scenarios', 0)}); labels on combined only.",
    )
    _save(fig, path)


# --- 2. per-scenario detection ----------------------------------------------------------


def chart_per_scenario(res: dict, path: Path) -> None:
    rows = res.get("per_scenario") or []
    n = len(rows)
    fig_w, fig_h = 7.0, 0.38 * n + 1.5
    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    fig.subplots_adjust(left=0.185, right=0.975, top=1 - 1.2 / fig_h, bottom=0.52 / fig_h + 0.02)
    w_px, h_px = _px_canvas(ax, (n - 0.4, -0.6))  # inverted: first scenario on top
    px = (1.0, h_px / (n + 0.2))
    h = BAR_PX / px[1]
    max_total = max([len(r["tp_rules"]) + len(r["fn_rules"]) + len(r["fp_rules"]) for r in rows] + [1])
    unit = min(72.0, (w_px - 70) / max_total)

    seg = [
        ("tp_rules", GOOD, "True positive"),
        ("fn_rules", CRITICAL, "Miss"),
        ("fp_rules", SERIOUS, "False positive"),
    ]
    for i, r in enumerate(rows):
        parts = [(len(r[k]), color) for k, color, _ in seg if len(r[k]) > 0]
        if not parts:
            ax.text(6, i, "no findings", ha="left", va="center", fontsize=8.5, color=SECONDARY)
            continue
        x = 0.0
        for k, (count, color) in enumerate(parts):
            last = k == len(parts) - 1
            w = float(count) * unit
            vis = w - (0 if last else GAP_PX)
            _bar(ax, x, i - h / 2, vis, h, color, px, horizontal=True, round_end=last)
            if vis >= 24:
                ax.text(x + vis / 2, i, str(count), ha="center", va="center", fontsize=8.5, color="#ffffff", fontweight="bold")
            x += w

    ax.set_yticks(range(n))
    ax.set_yticklabels([r["scenario"] for r in rows], color=INK, fontsize=8.5)
    ticks = [k * unit for k in range(0, max_total + 1) if k * unit <= w_px]
    ax.set_xticks(ticks)
    ax.set_xticklabels([str(k) for k in range(len(ticks))])
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", length=0)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel("Rules (count)")
    handles = [Patch(facecolor=color, edgecolor="none", label=label) for _, color, label in seg]
    ax.legend(handles=handles, loc="lower left", bbox_to_anchor=(0.0, 1.01), ncol=3, fontsize=8.2, handlelength=1.0, columnspacing=1.4)

    _titles(
        fig,
        "Detection per scenario",
        "Expected rules detected, missed, and unexpected alerts per scenario.",
    )
    _save(fig, path)


# --- 3. lab time-to-detect --------------------------------------------------------------


def chart_time_to_detect(res: dict, path: Path) -> None:
    rows = res.get("per_scenario") or []
    panels = [r for r in rows if r.get("time_to_detect_s")]
    if not panels:
        raise SystemExit("evaluation.json has no time_to_detect_s values; run the scenarios first")
    rules_present = {rule for r in panels for rule in r["time_to_detect_s"]}
    rule_order = [r for r in ALL_RULES if r in rules_present] + sorted(rules_present - set(ALL_RULES))
    n_rules = len(rule_order)
    n_panels = len(panels)
    vmax = max(max(r["time_to_detect_s"].values()) for r in panels)
    xmax = max(vmax * 1.35, 0.5)

    fig_w = max(7.4, 2.35 * n_panels + 2.9)
    fig_h = 0.32 * n_rules + 1.9
    fig, axes = plt.subplots(1, n_panels, figsize=(fig_w, fig_h), sharey=True)
    if n_panels == 1:
        axes = [axes]
    fig.subplots_adjust(left=2.15 / fig_w, right=0.985, top=1 - 1.15 / fig_h, bottom=0.62 / fig_h + 0.04, wspace=0.22)

    for ax, r in zip(axes, panels):
        ax.set_xlim(0, xmax)
        ax.set_ylim(n_rules - 0.4, -0.6)
        fig.canvas.draw()
        bb = ax.get_window_extent()
        px_x = bb.width / xmax
        px_y = bb.height / (n_rules + 0.2)
        h = min(BAR_PX, 0.5 * px_y) / px_y
        ttd = r["time_to_detect_s"]
        for rule, v in ttd.items():
            yi = rule_order.index(rule)
            _bar(ax, 0.0, yi - h / 2, max(float(v), 1e-6), h, SERIES[0], (px_x, px_y), horizontal=True)
            ax.text(float(v) + 0.015 * xmax, yi, f"{v:.2f}s", ha="left", va="center", fontsize=7.8, color=INK)
        ax.set_title(r["scenario"], loc="left", fontsize=9, color=INK, fontweight="bold", pad=6)
        ax.xaxis.grid(True, color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.tick_params(axis="both", length=0, labelsize=7.8)
        ax.spines["left"].set_visible(False)
        ax.set_xlabel("seconds", fontsize=8)

    axes[0].set_yticks(range(n_rules))
    axes[0].set_yticklabels(rule_order, color=INK, fontsize=7.8)

    _titles(
        fig,
        "Lab time-to-detect by scenario",
        "Seconds from the scenario's first malicious event to the first alert per detected rule. Lab time-to-detect only, not live endpoint latency.",
    )
    _save(fig, path)


# --- 4. rule activity heatmap -----------------------------------------------------------


def chart_rule_activity(res: dict, evidence_dir: Path, path: Path) -> None:
    rows = res.get("per_scenario") or []
    scenarios = [r["scenario"] for r in rows]
    rules = list(ALL_RULES)
    counts = [[0] * len(scenarios) for _ in rules]
    for j, sc in enumerate(scenarios):
        alerts = _load(evidence_dir / sc / "report" / "alerts.json", []) or []
        for a in alerts:
            rule = a.get("rule")
            if rule in rules:
                counts[rules.index(rule)][j] += 1
    vmax = max([max(row) for row in counts] + [1])
    cmap = LinearSegmentedColormap.from_list("seq_blue", SEQ_BLUE)

    fig_w = max(7.4, 0.78 * len(scenarios) + 2.6)
    fig_h = 0.42 * len(rules) + 1.55
    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    fig.subplots_adjust(left=2.15 / fig_w, right=0.985, top=1 - 1.1 / fig_h, bottom=0.55 / fig_h + 0.03)
    ax.set_xlim(0, len(scenarios))
    ax.set_ylim(len(rules), 0)
    ax.set_xticks([j + 0.5 for j in range(len(scenarios))])
    ax.set_xticklabels(scenarios, rotation=28, ha="right", fontsize=7.8, color=INK)
    ax.set_yticks([i + 0.5 for i in range(len(rules))])
    ax.set_yticklabels(rules, fontsize=7.8, color=INK)
    ax.tick_params(axis="both", length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    gap_x = 0.04 / 0.78
    gap_y = 0.06 / 0.42
    for i in range(len(rules)):
        for j in range(len(scenarios)):
            v = counts[i][j]
            t = v / vmax
            color = SURFACE if v == 0 else cmap(0.15 + 0.85 * t)
            ax.add_patch(plt.Rectangle((j + gap_x / 2, i + gap_y / 2), 1 - gap_x, 1 - gap_y, facecolor=color, edgecolor="none"))
            txt_color = SECONDARY if v == 0 else ("#ffffff" if t > 0.5 else INK)
            ax.text(j + 0.5, i + 0.5, str(v), ha="center", va="center", fontsize=8, color=txt_color)

    _titles(
        fig,
        "Rule activity per scenario",
        "Number of findings per rule and scenario, from each scenario's report/alerts.json. 0 = rule did not fire; darker blue = more findings.",
    )
    _save(fig, path)


# --- 5. incident score and severity band ------------------------------------------------


def chart_score_and_severity(res: dict, evidence_dir: Path, path: Path) -> None:
    rows = res.get("per_scenario") or []
    bands = {"LOW": GOOD, "MEDIUM": WARNING, "HIGH": SERIOUS, "CRITICAL": CRITICAL}
    inside_text = {"LOW": "#ffffff", "MEDIUM": "#0b0b0b", "HIGH": "#ffffff", "CRITICAL": "#ffffff"}
    entries: list[tuple[str, int, str]] = []  # (label, score, band); score -1 = no incident
    for r in rows:
        incs = _load(evidence_dir / r["scenario"] / "report" / "incidents.json", []) or []
        incs = sorted(incs, key=lambda x: -x.get("score", 0))
        if not incs:
            entries.append((r["scenario"], -1, "NONE"))
        else:
            for k, inc in enumerate(incs):
                label = r["scenario"] if len(incs) == 1 else f"{r['scenario']} #{k + 1}"
                entries.append((label, int(inc.get("score", 0)), inc.get("severity", "LOW")))
    n = len(entries)
    fig_w, fig_h = 7.0, 0.42 * n + 1.65
    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    fig.subplots_adjust(left=0.185, right=0.975, top=1 - 1.35 / fig_h, bottom=0.72 / fig_h + 0.02)
    w_px, h_px = _px_canvas(ax, (n - 0.4, -0.6))
    px = (1.0, h_px / (n + 0.2))
    h = BAR_PX / px[1]

    for i, (label, score, band) in enumerate(entries):
        if score < 0:
            ax.text(6, i, "no incidents", ha="left", va="center", fontsize=8.5, color=SECONDARY)
            continue
        color = bands.get(band, SERIES[0])
        bw = w_px * score / 100.0
        _bar(ax, 0.0, i - h / 2, bw, h, color, px, horizontal=True)
        txt = f"{band}  {score}"
        if bw >= 150:
            ax.text(bw - 8, i, txt, ha="right", va="center", fontsize=8.2, color=inside_text.get(band, "#ffffff"), fontweight="bold")
        else:
            # surface backdrop so the outside label is not crossed by a threshold line
            ax.add_patch(plt.Rectangle((bw + 4, i - h / 2), 80, h, facecolor=SURFACE, edgecolor="none", zorder=1.5))
            ax.text(bw + 6, i, txt, ha="left", va="center", fontsize=8.2, color=INK)

    for thr, name in ((35, "MEDIUM 35"), (60, "HIGH 60"), (85, "CRITICAL 85")):
        x = w_px * thr / 100.0
        ax.plot([x, x], [-0.6, n - 0.4], color=SECONDARY, linewidth=1.1, linestyle=(0, (5, 3.5)), zorder=1, clip_on=False)
        ax.text(x + 4, -0.56, name, ha="left", va="bottom", fontsize=7.2, color=SECONDARY)

    ax.set_yticks(range(n))
    ax.set_yticklabels([e[0] for e in entries], color=INK, fontsize=8.5)
    ax.set_xticks([w_px * v / 100.0 for v in (0, 20, 40, 60, 80, 100)])
    ax.set_xticklabels(["0", "20", "40", "60", "80", "100"])
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", length=0)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel("Incident risk score (sum of distinct rule severities, capped at 100)")
    handles = [Patch(facecolor=bands[b], edgecolor="none", label=b) for b in ("LOW", "MEDIUM", "HIGH", "CRITICAL")]
    ax.legend(handles=handles, loc="lower left", bbox_to_anchor=(0.0, 1.01), ncol=4, fontsize=8.2, handlelength=1.0, columnspacing=1.4)

    _titles(
        fig,
        "Incident risk score and severity band",
        "Scoring incident per scenario; dashed lines mark the band thresholds.",
    )
    _save(fig, path)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", default=str(ROOT / "evidence"))
    a = ap.parse_args()
    ev_dir = Path(a.evidence)
    ev_file = ev_dir / "evaluation.json"
    if not ev_file.is_file():
        raise SystemExit(f"missing {ev_file}; run: python3 -m engine.evaluate --evidence {ev_dir} --out {ev_file}")
    res = json.loads(ev_file.read_text(encoding="utf-8"))
    out = ev_dir / "charts"
    out.mkdir(parents=True, exist_ok=True)
    chart_ablation(res, out / "ablation.png")
    chart_per_scenario(res, out / "per_scenario_detection.png")
    chart_time_to_detect(res, out / "time_to_detect.png")
    chart_rule_activity(res, ev_dir, out / "rule_activity.png")
    chart_score_and_severity(res, ev_dir, out / "score_and_severity.png")
    for name in ("ablation.png", "per_scenario_detection.png", "time_to_detect.png", "rule_activity.png", "score_and_severity.png"):
        p = out / name
        print(f"wrote {p} ({p.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
