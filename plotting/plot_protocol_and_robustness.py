"""Render Figures 1 and 2 and their table rows from archived aggregate values."""

import argparse
import json
from pathlib import Path
from statistics import mean

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Patch


SCRIPTS = Path(__file__).resolve().parent
DATA = SCRIPTS / "data/deployment_robustness_values.json"
FIELD_METHODS = ("Equal", "BinaryHold", "GradedHold", "RPTD1000")
PLANNED_HOURS = {"senseurcity": 672, "cairsense": 3024, "epa_nc": 2016}
SITES = ("senseurcity", "cairsense", "epa_nc")
BIAS = ("none", "persistent", "periodic", "delayed")
REFERENCES = ("normal", "gap_return", "wrong")
ARCHIVED_BACKENDS = ("rptd_plaintext", "vira_B_mean", "vira_B_robust", "equal_B_robust")
BACKENDS = (*ARCHIVED_BACKENDS, "median")
BLUE, OLIVE, SAGE, PURPLE, BRICK = "#8196ab", "#b7a47e", "#8fa58d", "#aaa0b4", "#bd8c81"
EDGE = "#171717"
STYLES = {
    "Equal": ("#ded8c8", "oo"), "median": ("#d6b8a4", "xx"),
    "BinaryHold": (OLIVE, ".."), "GradedHold": (SAGE, "--"),
    "RPTD1000": (BLUE, "//"), "direct": (BRICK, "xx"), "history": (SAGE, "/"),
    "rptd_plaintext": (BLUE, "//"), "vira_B_mean": (OLIVE, "\\\\"),
    "vira_B_robust": (SAGE, "++"), "equal_B_robust": (PURPLE, ".."),
}


def set_fonts(zh):
    """Set embeddable plot fonts and require Chinese coverage for the translated PDFs."""
    installed = {font.name for font in font_manager.fontManager.ttflist}
    latin = "Arial" if "Arial" in installed else "DejaVu Sans"
    families = [latin]
    if zh:
        candidates = ("Microsoft YaHei", "Noto Sans CJK SC", "Source Han Sans SC", "SimHei", "WenQuanYi Zen Hei")
        cjk = next((family for family in candidates if family in installed), None)
        if cjk is None:
            raise RuntimeError("Install a Chinese sans-serif font for the Chinese edition.")
        families.append(cjk)
    plt.rcParams.update({"font.family": families, "font.size": 7.6, "pdf.fonttype": 42,
                         "axes.unicode_minus": False, "hatch.linewidth": .44, "text.color": EDGE,
                         "axes.labelcolor": EDGE, "xtick.color": EDGE, "ytick.color": EDGE})


def save_pdf(figure, target):
    """Save a vector PDF of fixed physical size without volatile timestamps."""
    figure.savefig(target, metadata={"Creator": "Matplotlib", "CreationDate": None, "ModDate": None})
    plt.close(figure)


def protocol_flow(zh):
    """Draw Algorithm 1, with both post-release audit branches in the platform's column."""
    choose = lambda en, cn: cn if zh else en
    fig = plt.figure(figsize=(7.12, 3.64))
    ax = fig.add_axes((0, 0, 1, 1), xlim=(0, 7.12), ylim=(-.10, 3.64))
    ax.set_axis_off()
    dark, green = "#344750", "#3e6054"
    left, center, right = (.10, 1.76), (2.35, 4.61), (5.19, 6.88)

    def node(span, y, height, en, cn, fill):
        """Draw one protocol role's action with its own text-bearing area."""
        x0, x1 = span
        ax.add_patch(FancyBboxPatch((x0, y - height / 2), x1 - x0, height,
                     boxstyle="round,pad=0.012,rounding_size=0.045", lw=.8, ec=dark, fc=fill, zorder=3))
        ax.text((x0 + x1) / 2, y, choose(en, cn), ha="center", va="center", fontsize=7.9,
                linespacing=1.13, zorder=4)

    def link(points, color=dark):
        """Route an orthogonal message through the corridors and end it with one arrowhead."""
        xx, yy = zip(*points[:-1])
        if len(xx) > 1:
            ax.plot(xx, yy, color=color, lw=.85, zorder=1, solid_capstyle="butt")
        ax.add_patch(FancyArrowPatch(points[-2], points[-1], arrowstyle="-|>", mutation_scale=8.8,
                                     lw=.85, color=color, shrinkA=0, shrinkB=0, zorder=2))

    def label(x, y, en, cn, color=dark, ha="center"):
        """Place a message label in a reserved corridor, with an opaque white background."""
        ax.text(x, y, choose(en, cn), fontsize=7.4, ha=ha, va="center", color=color, linespacing=1.08,
                bbox={"fc": "white", "ec": "none", "pad": .8}, zorder=5)

    for x, en, cn in ((.925, "Inputs and recipient", "输入方与接收方"),
                      (3.48, "Platform P", "平台 P"), (6.035, "Audit server A", "审计服务器 A")):
        ax.text(x, 3.50, choose(en, cn), weight="bold", fontsize=9, ha="center", va="center")

    shade, stored, audit, neutral = "#edf1f4", "#dae4eb", "#e8efe9", "#f5f4f0"
    node(left, 3.15, .35, "Worker: encrypt, prove range\n(R5), and sign the report", "参与者加密、证明取值范围\n（R5）并签署报告", shade)
    node(center, 3.15, .35, "Freeze round t weights and\nissue signed credentials", "冻结第 t 轮权重\n签发凭证", shade)
    node(center, 2.68, .30, "Verify reports and lock\nthe admitted ciphertexts", "核验报告\n锁定接纳的密文", stored)
    node(left, 2.15, .36, "Reference record or absence\nand post-lock beacon", "参考记录或缺失状态\n及锁定后取得的信标", neutral)
    node(center, 2.15, .36, "Verify reference status, obtain beacon,\nand select the audit set from locked reports", "核验参考状态，取得信标\n从锁定报告中确定审计集合", stored)
    node(center, 1.65, .32, "Weight all locked ciphertexts\nand re-randomize the sum", "对全部锁定密文加权求和\n并重新随机化聚合密文", shade)
    node(right, 1.65, .40, "Decrypt the aggregate and return\na signed aggregate receipt", "解密聚合密文\n返回签名聚合回执", shade)
    node(center, 1.19, .30, "Publish the weighted mean\non a valid aggregate receipt", "核验聚合回执\n通过后发布加权均值", shade)
    node(left, 1.19, .30, "Receive the published mean", "接收已发布的均值", neutral)
    # The two branches belong to P. Align their outside edges with the platform's release node.
    node((center[0], 3.32), .65, .43, "End round.\nP retains its prior\naudit state.", "本轮结束，P 保留\n原审计状态", neutral)
    node((3.48, center[1]), .65, .43, "Re-randomize and\nshuffle selected\nlocked ciphertexts", "对选中的锁定密文\n重新随机化\n并打乱顺序", audit)
    node(right, .675, .39, "Decrypt selected reports and\ncheck against the reference", "解密选中的报告\n与参考值比对", audit)
    node(center, .185, .30, "On a valid receipt, map bits to identities\nand update later-round state", "回执有效时，将结果映射回身份\n更新后续轮信誉", audit)

    link([(2.333, 3.15), (1.777, 3.15)])
    label(2.06, 3.28, "Credential", "签名凭证")
    link([(.93, 2.958), (.93, 2.68), (2.333, 2.68)])
    label(1.67, 2.79, "Ciphertext + proof", "密文与证明")
    link([(3.48, 2.958), (3.48, 2.847)])
    link([(3.07, 2.513), (3.07, 2.347)])
    label(3.23, 2.433, "If quorum is met", "达到发布门槛时", ha="left")
    link([(1.777, 2.15), (2.333, 2.15)])
    label(.93, 1.85, "Unusable reference → K = 0", "参考不可用时 K = 0")
    link([(3.48, 1.953), (3.48, 1.827)])
    link([(4.627, 1.70), (5.173, 1.70)])
    label(4.90, 1.84, "Request", "聚合请求")
    link([(5.173, 1.60), (4.87, 1.60), (4.87, 1.19), (4.627, 1.19)])
    label(5.04, 1.31, "Signed receipt", "签名聚合回执", ha="left")
    link([(2.333, 1.19), (1.777, 1.19)])
    link([(2.54, 1.023), (2.54, .882)], green)
    label(2.65, .948, "K = 0", "K = 0", green, ha="left")
    link([(3.63, 1.023), (3.63, .882)], green)
    label(3.74, .948, "After publication, if K > 0", "发布后，若 K > 0", green, ha="left")
    link([(4.627, .70), (5.173, .70)], green)
    label(4.90, .84, "Batch", "审计批次", green)
    link([(6.035, .463), (6.035, .185), (4.627, .185)], green)
    label(5.32, .31, "Signed, ordered audit bits", "有序的签名审计结果", green)
    # Only verified audit feedback is carried from this round to future weights.
    link([(3.48, .018), (3.48, -.033), (7.015, -.033), (7.015, 3.15), (4.627, 3.15)], green)
    label(5.80, 3.28, "Feedback for round t + 1 weights", "反馈用于第 t + 1 轮权重", green)
    return fig


def robustness_figure(data, zh):
    """Draw site-reference errors and offline-estimator MAEs with the appendix averaging rules."""
    choose = lambda en, cn: cn if zh else en
    fig, axes = plt.subplots(2, 2, figsize=(7.12, 4.42))
    fig.subplots_adjust(left=.085, right=.985, bottom=.126, top=.835, hspace=.77, wspace=.275)
    a, b, c, d = axes.flat
    for ax in axes.flat:
        ax.spines[:].set(color=EDGE, linewidth=.75, visible=True)
        ax.set_axisbelow(True)
        ax.grid(axis="y", color="#c8c8c8", linestyle=(0, (3, 3)), lw=.55)
        ax.tick_params(axis="both", labelsize=7.25, length=2.15, width=.65, pad=2)
        ax.tick_params(axis="x", length=0, pad=3)

    labels = {
        "Equal": choose("Fixed equal", "固定等权"), "BinaryHold": choose("Binary Hold", "二值 Hold"), "GradedHold": choose("Graded Hold", "分级 Hold"),
        "direct": choose("Direct reference", "直接发布参考"), "history": choose("History aggregate", "History 聚合"),
        **dict(zip(BACKENDS, ("RPTD", "VIRA-Linear", "VIRA-Robust", "Equal-Robust", choose("Median", "普通中位数")))),
    }
    order = ("Equal", BACKENDS[0], "BinaryHold", BACKENDS[1], "GradedHold", BACKENDS[2], "direct", BACKENDS[3], "history", "median")
    handles = [Patch(fc=STYLES[key][0], hatch=STYLES[key][1], ec=EDGE, lw=.65, label=labels[key]) for key in order]
    legend = fig.legend(handles=handles, ncol=5, loc="upper center", bbox_to_anchor=(.5, .987), frameon=True,
                        fancybox=False, framealpha=1, fontsize=7.6, handlelength=1.55, labelspacing=.42,
                        handletextpad=.48, columnspacing=1.4, borderpad=.50)
    legend.get_frame().set(edgecolor=EDGE, linewidth=.8)

    def bars(ax, groups, keys, values, group_width=.78):
        """Render ordered zero-based groups and preserve each estimator's identity across panels."""
        width = group_width / len(keys)
        for j, key in enumerate(keys):
            color, hatch = STYLES[key]
            xpos = [i + (j - (len(keys) - 1) / 2) * width for i in range(len(groups))]
            ax.bar(xpos, [row[key] for row in values], width * .91, fc=color, ec=EDGE, hatch=hatch,
                   linewidth=.65, zorder=3)
        ax.set_xticks(range(len(groups)), groups)
        ax.set_xlim(-.52, len(groups) - .48)

    def finish(ax, ymax, ticks, ylabel, note, caption):
        """Reserve separate space above the data for the boxed finding and below for the panel title."""
        ax.set_ylim(0, ymax)
        ax.set_yticks(ticks)
        ax.set_ylabel(ylabel, fontsize=7.55, labelpad=2.8)
        ax.text(.034, .947, note, transform=ax.transAxes, ha="left", va="top", fontsize=7.0,
                bbox={"facecolor": "white", "edgecolor": EDGE, "linewidth": .65, "pad": 2.0}, zorder=5)
        ax.text(.5, -.303, caption, transform=ax.transAxes, ha="center", va="top", fontsize=8.15, weight="bold")

    fields = data["deployment_MAE_micrograms_per_cubic_metre"]
    bars(a, ("SensEURCity", "CAIRSENSE", "EPA NC"), FIELD_METHODS, [fields[site] for site in SITES])
    finish(a, 7.8, (0, 2, 4, 6), choose("MAE (µg/m³)", "MAE（µg/m³）"),
           choose("Binary Hold improves on equal at all sites", "三站均为二值 Hold 误差低于等权"),
           choose("(a) MAE against each site instrument", "(a) 各站发布值与本站参考仪器的误差"))

    ref = data["simulated_reference_MAE"]
    groups = (choose("Wrong ref. · 6 workers\nRounds 8–11", "错误参考 · 6 人\n第 8–11 轮"),
              choose("Noisy ref. · 100 workers\nRecovery, rounds 320–511", "含噪参考 · 100 人\n恢复期第 320–511 轮"))
    bars(b, groups, ("direct", "history"), [ref["wrong"], ref["noisy"]], .65)
    for bar in b.patches:
        b.text(bar.get_x() + bar.get_width()/2, bar.get_height() + .13, f"{bar.get_height():.3f}",
               ha="center", va="bottom", fontsize=7.05)
    synth = choose("MAE (report units)", "MAE（报告单位）")
    finish(b, 8.65, (0, 2, 4, 6, 8), synth, choose("History has lower MAE in both windows", "两组时段的 History 聚合误差均较低"),
           choose("(b) Direct reference versus aggregate", "(b) 直接发布参考与群体聚合"))

    cells = data["backend_cell_MAE"]
    by_bias = [{method: mean(cells[bias][r][method] for r in REFERENCES) for method in BACKENDS} for bias in BIAS]
    groups = choose(("None", "Persistent", "Periodic", "Delayed"), ("无偏差", "持续", "周期", "延迟"))
    bars(c, groups, BACKENDS, by_bias, .80)
    finish(c, 1.78, (0, .4, .8, 1.2, 1.6), synth,
           choose("Median has the lowest MAE in all four patterns", "四类偏差下中位数误差均最低"),
           choose("(c) Six-worker offline replay by bias pattern", "(c) 六人离线数值回放：按偏移类型"))

    overall = [mean(row[key] for row in by_bias) for key in BACKENDS]
    for i, (key, val) in enumerate(zip(BACKENDS, overall)):
        color, hatch = STYLES[key]
        d.bar(i, val, .60, fc=color, ec=EDGE, hatch=hatch, lw=.65, zorder=3)
        d.text(i, val + .026, f"{val:.3f}", fontsize=7.15, ha="center", va="bottom")
    d.set(xlim=(-.53, 4.53), xticks=range(5), xticklabels=("RPTD", "VIRA-\nLinear", "VIRA-\nRobust", "Equal-\nRobust", choose("Median","中位数")))
    finish(d, 1.32, (0, .3, .6, .9, 1.2), synth,
           choose("Clipping lowers MAE at fixed weights", "历史权重相同时，裁剪降低误差"),
           choose("(d) Offline replay across 12 conditions", "(d) 六人离线数值回放：12 个条件等权"))
    return fig


def write_table_rows(data, destination):
    """Write the shared deployment table and the two language variants of the six-worker table."""
    rows = []
    for site, label in zip(SITES, ("SensEURCity", "CAIRSENSE", "EPA NC")):
        mae = data["deployment_MAE_micrograms_per_cubic_metre"][site]
        planned = PLANNED_HOURS[site]
        common = data["common_evaluable_hours"][site]
        improvement = 100 * (1 - mae["BinaryHold"] / mae["Equal"])
        difference = 100 * (mae["BinaryHold"] / mae["RPTD1000"] - 1)
        fields = [label, f"{common} / {planned}", *(f"{mae[key]:.6f}" for key in FIELD_METHODS),
                  f"{improvement:.2f}", f"${difference:+.2f}$"]
        rows.append(" & ".join(fields) + r"\\")
    (destination / "deployment_table_rows.tex").write_text("\n".join(rows)+"\n", encoding="utf8")
    cells = data["backend_cell_MAE"]
    for zh, suffix in ((False,""),(True,"_zh")):
        rows = []
        biases = ("无","持续","周期","延迟") if zh else ("None","Persistent","Periodic","Delayed")
        refs = ("正常","中断","错误") if zh else ("Correct","Gap","Wrong")
        for bias, name in zip(BIAS, biases):
            for ref, tag in zip(REFERENCES, refs):
                fields = [name, tag, *(f"{cells[bias][ref][key]:.6f}" for key in BACKENDS)]
                rows.append(" & ".join(fields) + r"\\")
        means = [mean(cells[b][r][key] for b in BIAS for r in REFERENCES) for key in BACKENDS]
        rows.extend([r"\midrule", " & ".join(["总体" if zh else "Overall", "", *(f"{x:.6f}" for x in means)])+r"\\"])
        (destination / f"backend_table_rows{suffix}.tex").write_text("\n".join(rows)+"\n", encoding="utf8")


def main():
    """Read figure inputs and place English renderings and table rows in an output directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DATA)
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/figures"))
    parser.add_argument("--language", choices=("en", "zh", "both"), default="en")
    parser.add_argument("--robustness-only", action="store_true")
    args = parser.parse_args()
    data = json.loads(args.data.read_text(encoding="utf-8"))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if not args.robustness_only:
        write_table_rows(data, args.output_dir)
    for zh in {"en": (False,), "zh": (True,), "both": (False, True)}[args.language]:
        suffix = "_zh" if zh else ""
        set_fonts(zh)
        if not args.robustness_only:
            save_pdf(protocol_flow(zh), args.output_dir / f"protocol_flow{suffix}.pdf")
        save_pdf(robustness_figure(data, zh), args.output_dir / f"deployment_robustness{suffix}.pdf")


if __name__ == "__main__":
    main()
