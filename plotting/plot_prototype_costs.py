"""Render Figure 5 from archived measurements of the protected prototype."""

import argparse
import json
import math
import statistics
from pathlib import Path

MEASUREMENTS = Path(__file__).resolve().parents[1] / "crypto/measurements"
MIB = 2 ** 20
WORKERS = (6, 30)
BLUE, OLIVE, SAGE, PURPLE = "#8da9ba", "#ba9c78", "#a4b4a0", "#b6a6bd"


def read_json(path):
    """Read one UTF-8 record without copying protocol payloads to the plot dataset."""
    return json.loads(path.read_text(encoding="utf-8-sig"))


def verify(condition, message):
    """Stop regeneration if a source count, unit or published-session cross-check fails."""
    if not condition:
        raise ValueError(message)


def plot_costs(zh, zh_font, measurements, destination):
    """Plot identical measurements in both languages: session ranges, per-report quartiles, memory and round prefixes."""
    import matplotlib as mpl
    mpl.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    from matplotlib import font_manager
    from matplotlib.legend_handler import HandlerTuple
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch

    def label(en, cn):
        """Select the panel label for the current language."""
        return cn if zh else en

    font = "DejaVu Sans"
    if zh:
        available = {f.name for f in font_manager.fontManager.ttflist}
        font = next((name for name in [zh_font, "Microsoft YaHei", "Noto Sans CJK SC", "Source Han Sans CN", "SimHei"] if name in available), None)
        verify(font is not None, "Select an installed Chinese font with --zh-font")
    mpl.rcParams.update({"font.family": font, "font.size": 7.4, "axes.linewidth": 0.8, "pdf.fonttype": 42,
                         "hatch.linewidth": .42, "axes.unicode_minus": False, "xtick.direction": "out", "ytick.direction": "out"})
    fig, grid = plt.subplots(2, 2, figsize=(7.16, 5.45))
    fig.subplots_adjust(left=.086, right=.925, top=.884, bottom=.135, hspace=.69, wspace=.40)
    time_ax, report_ax, mem_ax, prefix_ax = grid.ravel()
    size_style = [(BLUE, "///", "o"), (OLIVE, "\\\\", "s")]
    handles = [(Patch(facecolor=c, edgecolor="black", hatch=h),
                Line2D([], [], linestyle="none", marker=m, markersize=3.6,
                       markeredgewidth=.65, markeredgecolor="black", markerfacecolor="white")) for c, h, m in size_style]
    handles.extend([Patch(facecolor=SAGE, edgecolor="black", hatch="..", label="RFC 5114/FS"),
                    Patch(facecolor=PURPLE, edgecolor="black", hatch="xx", label="P-256/Fischlin"),
                    Line2D([], [], color="#333333", lw=1.3, label=label("Time", "时间")),
                    Line2D([], [], color="#333333", lw=1.3, ls="--", label=label("Traffic", "通信量"))])
    legend_labels = [label(f"{n} workers", f"{n} 人") for n in WORKERS] + [h.get_label() for h in handles[2:]]
    fig.legend(handles=handles, labels=legend_labels, handler_map={tuple: HandlerTuple(ndivide=1)},
               loc="upper center", ncol=6, bbox_to_anchor=(.505,.986), frameon=True,
               framealpha=1, fancybox=False, edgecolor="black", fontsize=7.2, columnspacing=1.1, handlelength=1.9)
    for ax in grid.ravel():
        ax.set_axisbelow(True)
        ax.grid(True, linestyle=(0,(2.6,2.4)), color="#c3c4c5", linewidth=.5, alpha=.85)
        ax.tick_params(width=.7, length=3, pad=2)
        for spine in ax.spines.values():
            spine.set_visible(True)
            spine.set_color("black")
    scale = read_json(measurements / "online_scale_costs.json")["scale_sessions"]
    groups = [[s for s in scale if s["n"] == n and s["method"] == "A-History"] for n in WORKERS]
    verify(all(len(group) == 3 for group in groups), "Expected three History replicates per scale")
    time_top = 10 * (1 + math.ceil(max(s["full_session_seconds"] for s in groups[1]) / 10))
    time_ticks = list(range(0, time_top, 10))
    for ax, fields, names, unit, top, ticks in [
        (time_ax, ["full_session_seconds", "online_wall_seconds"], [label("Complete session", "完整会话"), label("Online", "在线阶段")], 1, time_top, time_ticks),
        (mem_ax, ["sampled_tree_peak_bytes", "sampled_tree_private_peak_bytes"], [label("Working set", "工作集"), label("Private memory", "私有内存")], MIB, 1550, [0,300,600,900,1200,1500])]:
        for index, (population, style) in enumerate(zip(groups, size_style)):
            for j, field in enumerate(fields):
                samples = [s[field] / unit for s in population]
                median = statistics.median(samples)
                x = j + (index - .5) * .34
                err = [[median-min(samples)], [max(samples)-median]] if ax is time_ax else None
                ax.bar(x, median, .31, color=style[0], hatch=style[1], edgecolor="black", linewidth=.65, yerr=err,
                       capsize=2.4, error_kw={"elinewidth":.8, "capthick":.8, "zorder":4})
                ax.text(x, (max(samples) if err else median) + .016*top, f"{median:.1f}", ha="center", va="bottom", fontsize=6.4)
        ax.set(xticks=[0,1], xticklabels=names, xlim=(-.53,1.53), ylim=(0,top), yticks=ticks)
    time_ax.set_ylabel(label("Time (s)", "耗时（秒）"))
    mem_ax.set_ylabel(label("Peak memory (MiB)", "峰值内存（MiB）"))

    report_ax.clear()
    report_ax.set_axisbelow(True)
    report_ax.grid(True, linestyle=(0,(2.6,2.4)), color="#c3c4c5", linewidth=.5)
    for index, (filename, color, hatch) in enumerate((("legacy_report_comparison.json", SAGE, ".."),
                                                      ("online_report_timings.json", PURPLE, "xx"))):
        reports = [report for report in read_json(measurements / filename)["reports"] if not report["warmup"]]
        verify(len(reports) == 36 and all(report["accepted"] for report in reports), "Expected 36 complete admissions")
        for column, field in enumerate(("worker_ns", "platform_ns")):
            q1, median, q3 = np.percentile([report[field] / 1e9 for report in reports], [25, 50, 75])
            report_ax.bar(column + (index - .5) * .34, median, .31, color=color, hatch=hatch,
                          edgecolor="black", linewidth=.65, yerr=[[median - q1], [q3 - median]],
                          capsize=2.4, error_kw={"elinewidth": .8})
    report_ax.set(xticks=[0,1], xticklabels=[label("Worker", "工人"), label("Platform admission", "平台准入")],
                  xlim=(-.56,1.56), ylim=(0,.86), yticks=[0,.2,.4,.6,.8],
                  ylabel=label("Time per report (s)", "单份报告耗时（秒）"))

    byte_ax = prefix_ax.twinx()
    byte_ax.grid(False)
    byte_ax.tick_params(axis="y", width=.7, length=3, pad=2)
    for population, (color, _, marker) in zip(groups, size_style):
        for axis, field, factor, ls, fill in [(prefix_ax,"prefix_online_seconds",1,"-",color),
                                             (byte_ax,"prefix_socket_send_bytes",MIB,"--","white")]:
            medians = [statistics.median(s[field][k] / factor for s in population) for k in range(6)]
            axis.plot(range(1,7), medians, linestyle=ls, linewidth=1.5, color=color, marker=marker,
                      markersize=4.0, markeredgewidth=.7, markeredgecolor="#303030", markerfacecolor=fill, zorder=3)
    prefix_ax.set(xticks=range(1,7), xlim=(.65,6.35), ylim=(0,32), yticks=[0,5,10,15,20,25,30],
                  ylabel=label("Online time (s)", "在线时间（秒）"))
    byte_ax.set(ylim=(0,24), yticks=[0,6,12,18,24], ylabel=label("Framed sends (MiB)", "已发送帧（MiB）"))
    prefix_ax.set_xlabel(label("Completed rounds", "已完成轮数"), labelpad=1.5)
    panel_names = [label("Scale experiment: session time", "规模实验会话耗时"), label("Single-report work by proof suite", "两种证明方案的单报告耗时"),
                   label("Process-tree memory", "进程树内存"), label("Cumulative online cost", "逐轮累计在线成本")]
    total_30 = statistics.median(s["full_session_seconds"] for s in groups[1])
    memory_30 = statistics.median(s["sampled_tree_peak_bytes"] for s in groups[1]) / MIB
    takeaways = [label(f"30 workers: {total_30:.1f} s total", f"30 人完整会话 {total_30:.1f} 秒"),
                 label("36 fresh reports per suite", "每种方案测试 36 份新报告"),
                 label(f"30 workers: {memory_30:,.0f} MiB working set", f"30 人工作集 {memory_30:,.0f} MiB"),
                 label("Both costs grow each round", "时间与通信均逐轮增加")]
    for i, (ax, name, finding) in enumerate(zip(grid.ravel(),panel_names,takeaways)):
        ax.text(.035,.959,finding,transform=ax.transAxes,ha="left",va="top",fontsize=6.65,
                bbox=dict(boxstyle="square,pad=.23",facecolor="white",edgecolor="black",linewidth=.65),zorder=8)
        ax.text(.50,-(.355 if i >= 2 else .239),f"({chr(97+i)})  {name}",transform=ax.transAxes,
                ha="center",va="top",fontsize=8.0,fontweight="bold")
    out = destination / ("prototype_costs_zh.pdf" if zh else "prototype_costs.pdf")
    fig.savefig(out, metadata={"Title": "VIRA prototype costs", "CreationDate": None, "ModDate": None})
    plt.close(fig)


def main():
    """Draw Figure 5 from the archived, de-identified measurement files."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--measurements", type=Path, default=MEASUREMENTS)
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/figures"))
    parser.add_argument("--zh-font")
    parser.add_argument("--language", choices=("en", "zh", "both"), default="en")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for zh in {"en": (False,), "zh": (True,), "both": (False, True)}[args.language]:
        plot_costs(zh, args.zh_font, args.measurements, args.output_dir)


if __name__ == "__main__":
    main()
