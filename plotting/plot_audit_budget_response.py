"""Render Figure 3 using archived simulation summaries."""

import argparse
import json
import statistics
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
from matplotlib import font_manager, pyplot as plt
from matplotlib.legend_handler import HandlerTuple
from matplotlib.lines import Line2D
from matplotlib.patches import Patch


ROOT = Path(__file__).resolve().parents[1]
SUMMARY = Path(__file__).resolve().parent / "data/audit_budget_response_data.json"
CAPACITY_SUMMARY = ROOT / "simulations/audit_capacity_summary.json"
BUDGETS = {6: (0, 1, 2), 30: (0, 1, 2, 10), 100: (0, 1, 2, 33)}
POLICIES = ("Equal", "Hold", "Window", "History")
COLORS = {"Equal": "#B7BCC3", "Hold": "#E2C8A0", "Window": "#A9C9BC",
          "History": "#94B6D4", "RPTD": "#C1ACCA"}
HATCH = {"Equal": "-", "Hold": "///", "Window": "...", "History": r"\\", "RPTD": "xx"}
LINES = {"Equal": ("s", "--"), "Hold": ("v", ":"), "Window": ("D", "-."),
         "History": ("o", "-")}
def write_capacity_table(phases, destination):
    """Write both appendices' nine-column table from the eleven budget cases plotted in panel (b)."""
    expected_cases = [(n, k) for n, budgets in BUDGETS.items() for k in budgets]
    if [(row["n"], row["k"]) for row in phases] != expected_cases:
        raise ValueError("Incomplete or unordered population and capacity settings")
    rows = []
    for row in phases:
        cells = [str(row["n"]), str(row["k"])]
        for phase, methods in (("attack", POLICIES), ("recovery", POLICIES[1:])):
            cells.extend(f"{row[phase][method]:.3f}" for method in methods)
        rows.append(" & ".join(cells) + r"\\")
    (destination / "audit_capacity_table_rows.tex").write_text("\n".join(rows) + "\n", encoding="utf-8")


def plot_bar(ax, position, value, policy, width):
    """Draw a data bar with redundant color and hatch encoding."""
    ax.bar(position, value, width=width, align="center", color=COLORS[policy],
           hatch=HATCH[policy], edgecolor="#303337", linewidth=.50, zorder=3)


def panel_frame(ax, zh, title_en, title_zh, note_en, note_zh, y_label, title_y):
    """Apply four-sided framing, a quiet grid, and a note in reserved upper space."""
    ax.set_axisbelow(True)
    ax.grid(axis="y", color="#CBCDD0", linestyle=(0, (3, 3)), linewidth=.45)
    for spine in ax.spines.values():
        spine.set_color("#252729")
        spine.set_linewidth(.65)
    ax.tick_params(axis="both", width=.6, length=2.4, pad=2.5, labelsize=7.1)
    ax.set_ylabel(y_label, labelpad=3, fontsize=7.5)
    ax.text(.027, .955, note_zh if zh else note_en, transform=ax.transAxes,
            va="top", ha="left", fontsize=7.1, linespacing=1.05,
            bbox={"facecolor": "white", "edgecolor": "#202326", "linewidth": .6, "pad": 2})
    ax.text(.5, title_y, title_zh if zh else title_en, transform=ax.transAxes,
            va="top", ha="center", fontsize=8.3, fontweight="bold")


def attack_budget_lines(ax, data, zh):
    """Join only observed budgets within one population, using distinct line styles."""
    centers = []
    offset = 0.
    for n, budgets in BUDGETS.items():
        positions = [offset + j for j in range(len(budgets))]
        centers.extend(positions)
        rows = [row for row in data if row["n"] == n]
        for policy in POLICIES:
            marker, line = LINES[policy]
            values = [row["attack"][policy] for row in rows]
            ax.plot(positions, values, color="#4A5054", linestyle=line,
                    linewidth=.85, zorder=2)
            ax.scatter(positions, values, s=16, marker=marker, facecolor=COLORS[policy],
                       edgecolor="#303337", hatch=HATCH[policy], linewidth=.5, zorder=3)
        ax.text(statistics.mean(positions), -.19, f"N = {n}", ha="center", va="top",
                transform=ax.get_xaxis_transform(), fontsize=7.2)
        if positions[0] > 0:
            ax.axvline(positions[0] - .72, color="#9B9DA1", linewidth=.55, zorder=1)
        offset = positions[-1] + 1.44
    ax.set_xticks(centers, [str(row["k"]) for row in data])
    ax.set_xlim(-.60, centers[-1] + .60)
    ax.text(-.012, -.055, "K", transform=ax.transAxes, ha="right", va="top", fontsize=7.1)
    ax.set_ylim(0, 5.95)
    ax.set_yticks(range(0, 6))
    panel_frame(ax, zh, "(b) Attack-period MAE by audit budget",
                "(b) 各审计预算下的攻击期 MAE", "History improves on Equal for K > 0",
                "有审计时 History 误差低于 Equal", "MAE", -.34)


def draw_figure(data, zh, destination):
    """Render one language version as a vector PDF with embedded TrueType text."""
    lang = "zh" if zh else "en"
    installed = {font.name for font in font_manager.fontManager.ttflist}
    choices = (["Microsoft YaHei", "Noto Sans CJK SC", "Source Han Sans SC", "SimHei"] if zh
               else ["Arial", "Liberation Sans", "DejaVu Sans"])
    font = next((candidate for candidate in choices if candidate in installed), None)
    if not font:
        raise RuntimeError(f"Install a suitable {lang} font from {choices}")
    plt.rcParams.update({"font.family": font, "font.size": 7.5, "pdf.fonttype": 42,
                         "hatch.linewidth": .40, "axes.unicode_minus": False})
    fig, ((a, b), (c, d)) = plt.subplots(2, 2, figsize=(7.16, 4.75))
    fig.subplots_adjust(left=.072, right=.988, top=.886, bottom=.128, wspace=.20, hspace=.57)
    handles = []
    for policy in (*POLICIES, "RPTD"):
        patch = Patch(facecolor=COLORS[policy], hatch=HATCH[policy], edgecolor="#303337",
                      linewidth=.6)
        if policy in LINES:
            marker, line = LINES[policy]
            sample = Line2D([], [], color="#4A5054", linewidth=.8, linestyle=line, marker=marker,
                            markerfacecolor=COLORS[policy], markeredgewidth=.55, markersize=3.6)
            handles.append((patch, sample))
        else:
            handles.append(patch)
    legend = fig.legend(handles, (*POLICIES, "RPTD"), handler_map={tuple: HandlerTuple(ndivide=None, pad=.15)},
                        loc="upper center", bbox_to_anchor=(.5, .991),
                        ncol=5, frameon=True, framealpha=1, fancybox=False, fontsize=8,
                        borderpad=.36, columnspacing=1.5, handlelength=2.6, handletextpad=.55)
    legend.get_frame().set_edgecolor("#252729")
    legend.get_frame().set_linewidth(.65)

    fixed_group = ("Equal", "Hold", "History")
    tuned_group = ("Hold", "Window", "History")
    for center, design, policies in ((0, "fixed", fixed_group), (1, "tuned", tuned_group)):
        for j, policy in enumerate(policies):
            x = center + (j - 1) * .25
            value = data[design][policy]
            plot_bar(a, x, value, policy, .20)
            a.text(x, value + .065, f"{value:.2f}", va="bottom", ha="center", fontsize=6.9)
    a.axvline(.5, color="#9B9DA1", linewidth=.55, zorder=1)
    a.set_xlim(-.51, 1.51)
    a.set_ylim(0, 4.1)
    a.set_yticks([0, 1, 2, 3, 4])
    a.set_xticks([0, 1], ["固定参数\n256 次重复", "聚合目标选参\n128 次测试"] if zh else
                 ["Fixed settings\n256 repetitions", "Aggregate tuning\n128 test repetitions"])
    panel_frame(a, zh, "(a) Six-worker MAE in two designs", "(a) 两组六人试验的 MAE",
                "History has the lowest fixed-setting MAE", "固定参数下 History 的误差最低", "MAE", -.34)
    attack_budget_lines(b, data["phase"], zh)
    recovery = next(row["recovery"] for row in data["phase"] if row["n"] == 100 and row["k"] == 1)
    lineup = (*POLICIES, "RPTD")
    for i, policy in enumerate(lineup):
        value = data["matched_recovery_rptd_mae"] if policy == "RPTD" else recovery[policy]
        plot_bar(c, i, value, policy, .65)
        c.text(i, value + .004, f"{value:.6f}", ha="center", va="bottom", fontsize=6.3)
    c.set_ylim(0, .265)
    c.set_xlim(-.52, 4.52)
    c.set_yticks([0, .05, .10, .15, .20, .25])
    c.set_xticks(range(5), lineup)
    panel_frame(c, zh, "(c) Recovery MAE at N = 100 and K = 1",
                "(c) 百人每轮一审的恢复期 MAE", "Equal has the lowest mean error",
                "Equal 的平均误差最低", "MAE", -.34)

    for i, key in enumerate(("first", "period_mean", "last")):
        value = data["rptd_share_pct"][key]
        plot_bar(d, i, value, "RPTD", .51)
        d.text(i, value + 2.5, f"{value:.2f}%", ha="center", va="bottom", fontsize=7.5,
               bbox={"facecolor": "white", "edgecolor": "none", "pad": .5}, zorder=5)
    d.set_xlim(-.62, 2.57)
    d.set_ylim(0, 121)
    d.set_yticks([0, 25, 50, 75, 100])
    labels = (["首轮\n第 128 轮", "全期均值\n第 128–319 轮", "末轮\n第 319 轮"] if zh else
              ["First round\n128", "Period mean\n128–319", "Last round\n319"])
    d.set_xticks([0, 1, 2], labels)
    panel_frame(d, zh, "(d) RPTD weight share of 67 unshifted workers",
                "(d) 67 名未偏移者的 RPTD 权重份额", "Mean > 90%", "全期均值 > 90%",
                "权重份额（%）" if zh else "Weight share (%)", -.34)
    target = destination / ("audit_budget_response_zh.pdf" if zh else "audit_budget_response.pdf")
    fig.savefig(target, metadata={"Title": "Audit budget response", "CreationDate": None,
                                  "ModDate": None, "Creator": "VIRA numerical figure generation"})
    plt.close(fig)


def main():
    """Combine archived summaries and export Figure 3 and its capacity table rows."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=SUMMARY)
    parser.add_argument("--capacity-data", type=Path, default=CAPACITY_SUMMARY)
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/figures"))
    parser.add_argument("--language", choices=("en", "zh", "both"), default="en")
    args = parser.parse_args()
    data = json.loads(args.data.read_text(encoding="utf-8"))
    data["phase"] = json.loads(args.capacity_data.read_text(encoding="utf-8"))["phase"]
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_capacity_table(data["phase"], args.output_dir)
    for zh in {"en": (False,), "zh": (True,), "both": (False, True)}[args.language]:
        draw_figure(data, zh, args.output_dir)


if __name__ == "__main__":
    main()
