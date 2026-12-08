"""Draw the two-language common-drift panels from the bundled world-paired summary (Matplotlib)."""
import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib import font_manager
from matplotlib.lines import Line2D

HERE = Path(__file__).resolve().parent
COLORS = ("#445f77","#80653e","#526a51","#795b70","#a25d54","#686e70")
SYMBOLS = ("o","s","^","D","v","P")
DASHES = ("-","--","-.",":",(0,(5,2,1,2)),(0,(3,1,1,1)))
METHODS = ("history","equal","median","rptd","hold","window")


def draw(summary, chinese, destination):
    """Plot History's cumulative group-member check failures and six estimators' drift-period MAEs."""
    text = lambda en,zh: zh if chinese else en
    language_font = "DejaVu Sans"
    if chinese:
        language_font = next((name for name in ("Microsoft YaHei","SimHei","Noto Sans CJK SC","SimSun")
                              if any(f.name == name for f in font_manager.fontManager.ttflist)),None)
        if language_font is None:
            raise RuntimeError("Chinese plot requires an installed CJK font")
    plt.rcParams.update({"font.family":language_font,"font.size":7.0,"axes.labelsize":7.1,
                         "xtick.labelsize":6.8,"ytick.labelsize":6.8,"pdf.fonttype":42,
                         "axes.unicode_minus":False,"axes.linewidth":.68})
    fig, axes = plt.subplots(2,2,figsize=(7.12,3.80))
    fig.subplots_adjust(left=.104,right=.986,top=.893,bottom=.154,hspace=1.02,wspace=.31)
    by_case={(r["profile"],r["shifted"]):r for r in summary["conditions"]}
    waits=[t for r in summary["conditions"] for t in r["waits_by_world"] if t is not None]
    xmax=max(5,5*math.ceil(max(waits)/5))
    limit=max(v for r in summary["conditions"] for v in r["phases"]["drift"]["mae"].values())
    upper=math.ceil(limit/2)*2
    groups=(33,50,67)
    delays_legend = [Line2D([],[],color=COLORS[j],ls=DASHES[j],marker=SYMBOLS[j],ms=3.0,lw=1.05,
                            label=text(f"{n} assigned workers",f"{n} 名指定工人")) for j,n in enumerate(groups)]
    names=text(("History","Equal","Median","RPTD","Hold","Window"),("History","等权","普通中位数","RPTD","Hold","Window"))
    mae_legend=[Line2D([],[],color=COLORS[j],ls=DASHES[j],marker=SYMBOLS[j],ms=3.6,lw=1.25,label=name)
                for j,name in enumerate(names)]
    for handles,y in ((delays_legend,.994),(mae_legend,.487)):
        legend=fig.legend(handles=handles,loc="upper center",bbox_to_anchor=(.539,y),ncol=len(handles),fontsize=6.8,
                          frameon=True,fancybox=False,columnspacing=1.7,handlelength=2.3,borderpad=.32)
        legend.get_frame().set(edgecolor="#282828",facecolor="white",linewidth=.6,alpha=1)
    for col,profile in enumerate(("step","ramp")):
        top,bottom=axes[0,col],axes[1,col]
        for ax in (top,bottom):
            ax.set_axisbelow(True)
            ax.grid(True,color="#c9c8c6",ls=(0,(3,3)),lw=.5)
            for border in ax.spines.values():
                border.set_visible(True)
                border.set_color("#222222")
            ax.tick_params(length=2.3,width=.6,pad=1.8)
        for j,n in enumerate(groups):
            first=by_case[profile,n]["waits_by_world"]
            times=list(range(xmax+1))
            amounts=[sum(t is not None and t<=elapsed for t in first)/len(first)*100 for elapsed in times]
            top.step(times,amounts,where="post",ls=DASHES[j],color=COLORS[j],lw=1.15,
                     marker=SYMBOLS[j],ms=2.8,markevery=(j,max(3,xmax//7)),mec="#222222",mew=.35,clip_on=True)
        top.set(xlim=(-.4,xmax+.6),ylim=(-3,105),yticks=[0,25,50,75,100],
                xlabel=text("Rounds since onset","自偏移开始的轮数"),
                ylabel=text("Repetitions with a\nfailed check in the\nassigned group (%)","指定组内已出现核验失败的\n重复占比（%）"))
        for j,m in enumerate(METHODS):
            maes=[by_case["control",0]["phases"]["drift"]["mae"][m]]+[by_case[profile,n]["phases"]["drift"]["mae"][m] for n in groups]
            bottom.plot([0,33,50,67],maes,color=COLORS[j],ls=DASHES[j],marker=SYMBOLS[j],ms=3.7,lw=1.2,
                        mec="#222222",mew=.45)
        bottom.set(xlim=(-2,69),ylim=(-.04*upper,upper*1.04),xticks=[0,33,50,67],xlabel=text("Workers assigned to drift","指定漂移的工人数"),
                   ylabel=text("Drift-period MAE","偏移期 MAE"))
        top_label = text(("(a) First failed check in group, sudden offset","(b) First failed check in group, gradual drift")[col],
                         ("(a) 突然偏移下指定组首次核验失败","(b) 逐渐漂移下指定组首次核验失败")[col])
        lower_label = text(("(c) Release error, sudden offset","(d) Release error, gradual drift")[col],
                           ("(c) 突然偏移下的发布误差","(d) 逐渐漂移下的发布误差")[col])
        for ax,label in ((top,top_label),(bottom,lower_label)):
            ax.text(.5,-.41,label,transform=ax.transAxes,ha="center",va="top",fontsize=7.2,fontweight="bold")
    fig.savefig(destination,metadata={"CreationDate":None,"ModDate":None})
    plt.close(fig)


def main():
    """Render both language editions from one summary into the requested figure directory."""
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data",type=Path,default=HERE.parent/"simulations/common_drift_summary.json")
    parser.add_argument("--output-dir",type=Path,default=Path("outputs/figures"))
    parser.add_argument("--language", choices=("en", "zh", "both"), default="en")
    args=parser.parse_args()
    args.output_dir.mkdir(parents=True,exist_ok=True)
    summary=json.loads(args.data.read_text(encoding="utf8"))
    for chinese in {"en": (False,), "zh": (True,), "both": (False, True)}[args.language]:
        name="common_drift_audits"+("_zh" if chinese else "")+".pdf"
        draw(summary,chinese,args.output_dir/name)


if __name__=="__main__":
    main()

