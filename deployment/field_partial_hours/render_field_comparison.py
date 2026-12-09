"""Generate the field tables and Figure 2(a) values from the audited site, seed and block records."""

import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd

SITES = {"senseurcity": "SensEURCity", "cairsense": "CAIRSENSE", "epa_nc": "EPA NC"}
METHODS = ("Equal", "BinaryHold", "GradedHold", "History", "Beta11", "BetaHalf", "RPTD")
CONTROL = ("Equal", "BinaryHold", "GradedHold", "RPTD")
HEAD = ("Equal", "Binary Hold", "Graded Hold", "History", r"$\mathrm{B}(1,1)$", r"$\mathrm{B}(\frac12,\frac12)$", "RPTD")
FOCAL = (("BinaryHold","Equal","Binary Hold $-$ Equal"),("History","Equal","History $-$ Equal"),
         ("History","BetaHalf",r"History $-$ $\mathrm{B}(\frac12,\frac12)$"),("BinaryHold","RPTD","Binary Hold $-$ RPTD"))


def read_csv(path):
    """Read round-trippable numeric values from one of the archived CSVs."""
    return pd.read_csv(path, float_precision="round_trip")


def row(*cells):
    """Typeset one TeX row from already escaped headings or numeric cells."""
    return " & ".join(map(str,cells))+r"\\"


def tabular(columns, headings, rows):
    """Assemble an editable booktabs panel and check the header column count."""
    if len(columns)!=len(headings):
        raise ValueError("Column count differs from table header")
    return "\n".join([r"\begin{tabular}{@{}"+columns+r"@{}}\toprule",row(*headings),r"\midrule",*rows,
                      r"\bottomrule\end{tabular}"])


def select_metrics(metrics,site,q,stage="B",slice_name="all",panel=None,config="uniform"):
    """Select one archived comparison, rejecting duplicate or missing method records."""
    panel=panel or ("publisher" if site=="epa_nc" else "independent")
    frame=metrics[(metrics.site==site)&(metrics.panel==panel)&(metrics.configuration==config)&
                  (metrics.quorum==q)&(metrics.stage==stage)&(metrics["slice"]==slice_name)].set_index("method")
    if not frame.index.is_unique or set(frame.index)!=set(CONTROL if panel=="control" else METHODS):
        raise ValueError(f"Incomplete method support for {site}/{panel}/{q}/{stage}/{slice_name}")
    return frame


def table_four(metrics):
    """Build the historical and primary rows from the same full-precision means used for the figure."""
    rows=[]
    for historical in (True,False):
        rows.append(r"\multicolumn{11}{l}{\textit{"+("Original field replay" if historical else
                    "Device-wise development hours and publisher-hourly EPA NC")+r"}}\\")
        for site in SITES:
            if historical and site=="epa_nc":
                continue  # Its publisher-hourly quorum-two row serves both comparisons.
            for q in ([2] if historical or site=="senseurcity" else [2,3]):
                f=select_metrics(metrics,site,q,panel="control" if historical else None,
                                 config="table4" if historical else "uniform")
                equal,hold,graded,rptd=(f.loc[m,"common_mae"] for m in CONTROL)
                h=f.loc["Equal"]
                gate=r"$2/3^\ast$" if historical else ("2/3" if site=="senseurcity" else q)
                rows.append(row(SITES[site],gate,f"{h.published}/{h.planned_hours}",f"{100*h.publication_rate:.2f}",h.common_hours,
                                *(f"{v:.3f}" for v in (equal,hold,graded,rptd)),f"{100*(1-hold/equal):.2f}",
                                "$"+f"{100*(hold/rptd-1):+.2f}"+"$"))
        if historical:
            rows.append(r"\midrule")
    return tabular("lrrrrrrrrrr",("Site",r"$n_{\min}$","Publ./planned",r"\%","Scored",*HEAD[:3],"RPTD",
                   r"\shortstack{Gain vs.\\Equal (\%)}",r"\shortstack{Diff. vs.\\RPTD (\%)}"),rows)


def coverage_panels(metrics,availability,historical_rows):
    """Combine device counts, historical controls, recovered slices and the two archived drift panels."""
    availability_rows=[]
    for site in SITES:
        for panel,label in ([("publisher","Publisher")] if site=="epa_nc" else
                            [("control","Original"),("independent","Independent"),("paired","Paired")]):
            cells=availability[(availability.site==site)&(availability.panel==panel)].set_index("qualified_devices")
            availability_rows.append(row(SITES[site],label,*[f"{cells.loc[i,'hours']}/{cells.loc[i,'valid_reference_hours']}"
                                             if i in cells.index else "--" for i in range(7)]))
    first=tabular("llrrrrrrr",("Site","Hour rule",*[f"{i} devices" if i!=1 else "1 device" for i in range(7)]),availability_rows)
    rows=[]
    for site in ("senseurcity","cairsense"):
        for panel,sl,label in (("control","all","Control"),("independent","recovered_partial","Recovered 2--5"),
                               ("independent","original_sync","Original six")):
            combined=site=="senseurcity" or panel=="control"
            for q in ([2] if combined else [2,3]):
                f=select_metrics(metrics,site,q,slice_name=sl,panel=panel)
                if combined:
                    other=select_metrics(metrics,site,3,slice_name=sl,panel=panel)
                    cols=["published","slice_hours","common_hours","common_mae"]
                    if not f[cols].sort_index().equals(other[cols].sort_index()):
                        raise ValueError(f"Unsafe quorum merge at {site}/{panel}/{sl}")
                h=f.loc["Equal"]
                rows.append(row(SITES[site],label,"2/3" if combined else q,f"{h.published}/{h.slice_hours}",h.common_hours,
                                *[f"{f.loc[m,'common_mae']:.3f}" if m in f.index else "--" for m in METHODS]))
    second=tabular("llrrrrrrrrrr",("Site","Slice",r"$n_{\min}$","Publ./slice","Scored",*HEAD),rows)
    old=historical_rows.read_text(encoding="utf-8")
    drift=old[old.index(r"\multicolumn{7}{l}{\textit{Four-device drift"):].rstrip()
    return "\n\\par\\smallskip\n".join([first,second,r"\begin{tabular}{@{}lrrrrrr@{}}\toprule"+"\n"+drift+
                                           "\n"+r"\bottomrule\end{tabular}"])


def interval(record,prefix):
    """Format signed Student or percentile endpoints with four decimals and explicit math minus signs."""
    return "$["+f"{record[prefix+'_lower']:.4f},{record[prefix+'_upper']:.4f}".replace("-0.0000","0.0000")+"]$"


def attribution_panels(metrics,seeds,blocks):
    """Show native and shared-stream means and pair the seed, daily and weekly intervals at quorum two."""
    means,uncertainty=[],[]
    for site,label in SITES.items():
        panel="publisher" if site=="epa_nc" else "independent"
        for stage in ("A","B"):
            f=select_metrics(metrics,site,2,stage)
            means.append(row(label if stage=="A" else "",stage,*[f"{f.loc[m,'common_mae']:.4f}" for m in METHODS]))
            filters=dict(site=site,panel=panel,configuration="uniform",quorum=2,stage=stage,slice="all")
            s=seeds.loc[(seeds[list(filters)]==pd.Series(filters)).all(axis=1)].set_index(["left","right"])
            b=blocks.loc[(blocks[list(filters)]==pd.Series(filters)).all(axis=1)].set_index(["left","right","grain"])
            for a,c,name in FOCAL:
                if stage=="A" and (a,c)!=("History","BetaHalf"):
                    continue
                x=s.loc[(a,c)]
                day,week=(b.loc[(a,c,g)] for g in ("day","week"))
                uncertainty.append(row(label if stage=="A" else "",stage if stage=="A" or a=="BinaryHold" and c=="Equal" else "",
                        name,interval(x,"t"),interval(day,"t"),interval(week,"t"),interval(week,"bootstrap")))
        if site!="epa_nc":
            means.append(r"\midrule")
            uncertainty.append(r"\midrule")
    upper=tabular("llrrrrrrr",("Site","Stage",*HEAD),means)
    lower=tabular("lllrrrr",("Site","Stage","MAE difference","Seed $t$","Day $t$","Week $t$","Week bootstrap"),uncertainty)
    return upper+"\n\\par\\smallskip\n"+lower


def render_tables(field_dir,output_dir,historical_rows):
    """Write three tabular inputs and full-precision Stage B figure values to the selected directory."""
    results=field_dir/"results"
    source=results/"method_metrics.csv"
    metrics=read_csv(source)
    tables={"field_table4.tex":table_four(metrics),
            "field_coverage.tex":coverage_panels(metrics,read_csv(field_dir/"data/availability.csv"),historical_rows),
            "field_attribution.tex":attribution_panels(metrics,read_csv(results/"seed_contrasts.csv"),
                                                      read_csv(results/"block_contrasts.csv"))}
    figure={}
    for site in SITES:
        selected=select_metrics(metrics,site,2)
        figure[site]={("RPTD1000" if m=="RPTD" else m):float(selected.loc[m,"common_mae"]) for m in CONTROL}
    values={"stage":"B","quorum":2,"slice":"all","metric":"common_mae","unit":"micrograms per cubic metre",
            "method_metrics_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"by_site":figure}
    tables["field_figure_values.json"]=json.dumps(values,indent=2)
    output_dir.mkdir(parents=True,exist_ok=True)
    for name,content in tables.items():
        (output_dir/name).write_text(content+"\n",encoding="utf-8",newline="\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--field-dir",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path,required=True)
    parser.add_argument("--historical-rows",type=Path,required=True)
    args=parser.parse_args()
    render_tables(args.field_dir,args.output_dir,args.historical_rows)
