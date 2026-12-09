"""Render the manuscript's field tables from the verified seed, support and calendar-block records."""

import pandas as pd

from field_protocol import (CONTROL_METHODS, DATA, HERE, METHODS, PAPER, RESULTS, SITES,
                            archive_text, require)
from native.data import MANIFEST

PRIMARY = {"senseurcity":"independent", "cairsense":"independent", "epa_nc":"publisher"}
LABEL = {"Equal":"Equal", "BinaryHold":r"\shortstack{Binary\\Hold}",
         "GradedHold":r"\shortstack{Graded\\Hold}", "History":"History",
         "Beta11":r"$\mathrm{B}(1,1)$", "BetaHalf":r"$\mathrm{B}(\frac12,\frac12)$", "RPTD":"RPTD"}
MAIN_CONTRASTS = [("BinaryHold","Equal","Binary Hold $-$ Equal"),("History","Equal","History $-$ Equal"),
                  ("History","BetaHalf",r"History $-$ $\mathrm{B}(\frac12,\frac12)$"),
                  ("BinaryHold","RPTD","Binary Hold $-$ RPTD")]


def tex_row(cells):
    """Return a literal tabular row from already TeX-safe labels or numeric cells."""
    return " & ".join(map(str,cells)) + r"\\"


def tabular(cols, header, rows):
    """Render one native booktabs panel with matching header and data columns."""
    return "\n".join([r"\begin{tabular}{@{}"+cols+r"@{}}\toprule",tex_row(header),r"\midrule",
                      *rows,r"\bottomrule\end{tabular}"])


def panel_title(text, n):
    """Format a panel heading across all columns within an existing tabular."""
    return r"\multicolumn{"+str(n)+r"}{l}{\textit{"+text+r"}}\\"


def paper_table(caption, label, panels, note, *, small=False):
    """Build an editable IEEE double-column float with a self-contained note and no private macros."""
    return "\n".join([r"\begin{table*}[!htbp]\centering",r"\caption{"+caption+r"}\label{tab:"+label+"}",
                      r"\scriptsize" if small else r"\footnotesize",r"\setlength{\tabcolsep}{3pt}",
                      "\n\\par\\smallskip\n".join(panels),r"\par\smallskip\begin{minipage}{.97\textwidth}\footnotesize",
                      note,r"\end{minipage}\end{table*}",""])


def fmt(value, digits=3):
    """Format numbers at the displayed precision, suppressing negative zero."""
    return f"{0. if abs(value)<.5*10**(-digits) else value:.{digits}f}"


def ci(row, lower, upper, digits=4):
    """Format an interval without treating a missing endpoint as a measured zero."""
    return (r"$["+fmt(row[lower],digits)+","+fmt(row[upper],digits)+"]$" if pd.notna(row[lower]) else "--")


def select_metrics(metrics, site, panel, q, stage="B", slice_name="all", config="uniform"):
    """Select the one row per method for the given matched comparison."""
    subset=metrics[(metrics.site==site)&(metrics.panel==panel)&(metrics.quorum==q)&(metrics.stage==stage)&
                   (metrics["slice"]==slice_name)&(metrics.configuration==config)].set_index("method")
    require(not subset.empty and subset.index.is_unique, "Missing or duplicate table rows")
    return subset


def metric_cells(group, methods, digits):
    """Read the equally weighted mean of seed-specific common-hour MAEs in manuscript order."""
    return [fmt(group.loc[m,"common_mae"],digits) for m in methods]


def main_table(metrics):
    """Display historical controls and uniform-threshold releases with their complete denominators."""
    rows=[]
    for control in (True,False):
        if rows:
            rows.append(r"\midrule")
        rows.append(panel_title("Original field replay" if control else "Device-wise development hours and publisher-hourly EPA NC",11))
        for site in SITES:
            dev=site!="epa_nc"
            for q in ([2] if control else [2,3]):
                panel="control" if control and dev else PRIMARY[site]
                g=select_metrics(metrics,site,panel,q,config="table4" if control and dev else "uniform")
                r=g.loc["Equal"]
                hold=g.loc["BinaryHold","common_mae"]
                gain=100*(r.common_mae-hold)/r.common_mae
                vs_rptd=100*(hold-g.loc["RPTD","common_mae"])/g.loc["RPTD","common_mae"]
                gate=r"$2/3^\ast$" if control and dev else q
                rows.append(tex_row([SITES[site][0],gate,f"{r.published}/{r.planned_hours}",fmt(100*r.publication_rate,2),
                                     r.common_hours,*metric_cells(g,CONTROL_METHODS,6),fmt(gain,2),f"${vs_rptd:+.2f}$"]))
    cols=["Deployment",r"$n_{\min}$","Publ./planned",r"\%","Scored",*[LABEL[m] for m in CONTROL_METHODS],
          r"\shortstack{Gain vs.\\Equal (\%)}",r"\shortstack{Diff. vs.\\RPTD (\%)}"]
    note=(r"Stage B uses each method's native selector. Errors are mean absolute errors (MAEs) in $\mu$g/m$^3$ on common referenced releases, averaged over 32 matched audit seeds. "
          r"Publication counts and scoring support coincide across methods within each row. Own-publication MAE therefore equals the displayed MAE. "
          r"$^\ast$The historical development replay required two reports for Equal and Hold and three for RPTD. "
          r"All methods use the indicated single quorum in the lower panel. The last two columns give Binary Hold's MAE reduction from Equal "
          r"and its signed percentage difference from RPTD. R5 admits encoded values in $[0,10000]$.")
    return paper_table(r"Field publication and reference agreement under the original and device-wise hour rules.",
                       "deployment_comparison",[tabular("lrrrrrrrrrr",cols,rows)],note,small=True)


def epa_table(metrics):
    """Reproduce the two EPA quorum comparisons including unscored releases."""
    rows=[]
    for q in (2,3):
        g=select_metrics(metrics,"epa_nc","publisher",q)
        r=g.loc["Equal"]
        rows.append(tex_row([q,f"{r.published}/{r.planned_hours}",r.common_hours,*metric_cells(g,CONTROL_METHODS,6)]))
    return paper_table(r"EPA NC publication and hourly MAE by uniform release quorum.","epa_quorum_comparison",
        [tabular("rrrrrrr",[r"$n_{\min}$","Publ./planned","Scored",*[LABEL[m] for m in CONTROL_METHODS]],rows)],
        r"The three Aeroqual devices and the reference use the publisher's UTC hourly rows. Stage B uses native post-release audits. MAE is in $\mu$g/m$^3$.")


def development_appendix(metrics):
    """Combine availability, the two development-site slices and the frozen historical drift panels."""
    availability=pd.read_csv(DATA/"availability.csv")
    rows=[]
    names={"control":"Original","independent":"Independent","paired":"Paired","publisher":"Publisher"}
    for site in SITES:
        for panel in (["publisher"] if site=="epa_nc" else ["control","independent","paired"]):
            cells=availability[(availability.site==site)&(availability.panel==panel)].set_index("qualified_devices")
            counts=[f"{cells.loc[i,'hours']}/{cells.loc[i,'valid_reference_hours']}" if i in cells.index else "--" for i in range(7)]
            rows.append(tex_row([SITES[site][0],names[panel],*counts]))
    availability_tex=tabular("llrrrrrrr",["Deployment","Hour rule",*[str(i)+" dev." for i in range(7)]],rows)
    rows=[]
    for site in ("senseurcity","cairsense"):
        for panel, slice_name, label in [("control","all","Control"),("independent","recovered_partial","Partial"),
                                         ("independent","original_sync","Original six")]:
            for q in (2,3):
                g=select_metrics(metrics,site,panel,q,slice_name=slice_name)
                r=g.loc["Equal"]
                errors=[fmt(g.loc[m,"common_mae"],3) if m in g.index else "--" for m in METHODS]
                rows.append(tex_row([SITES[site][0],label,q,f"{r.published}/{r.slice_hours}",fmt(100*r.publication_rate,2),
                                     r.common_hours,*errors]))
    sliced=tabular("llrrrrrrrrrrr",["Deployment","Slice",r"$n_{\min}$","Publ./slice",r"\%","Scored",*[LABEL[m] for m in METHODS]],rows)
    # Keep the published, separately designed drift experiment and its evidence intact in the replacement table.
    old=(HERE/"control/deployment_m3_rows.tex").read_text(encoding="utf-8")
    start=old.index(r"\multicolumn{7}{l}{\textit{Four-device drift")
    drift=r"\begin{tabular}{@{}lrrrrrr@{}}\toprule"+"\n"+old[start:].rstrip()+"\n"+r"\bottomrule\end{tabular}"
    note=(r"Top panel entries give clock hours / hours with a valid reference, before R5. EPA has three device slots. "
          r"The middle panel uses Stage B. Control repeats the original four-method replay over all scheduled hours. "
          r"Partial denotes previously excluded hours with two through five qualified devices before R5. "
          r"Original six uses the original synchronous timestamps within the new trajectory. Each percentage uses its row denominator. "
          r"The $\mathrm{B}$ columns use Beta posterior means. The two drift panels retain the original synchronous inputs and 32-seed design. "
          r"All observed and drift errors are in $\mu$g/m$^3$.")
    return paper_table("Device availability, recovered hours, and the original four-device drift experiment.",
                       "deployment_m3",[availability_tex,sliced,drift],note,small=True)


def attribution_table(metrics):
    """Report all seven methods at both audit streams and both quorums on the primary panels."""
    rows=[]
    for site in SITES:
        if rows:
            rows.append(r"\midrule")
        for q in (2,3):
            for stage in ("A","B"):
                g=select_metrics(metrics,site,PRIMARY[site],q,stage)
                r=g.loc["Equal"]
                rows.append(tex_row([SITES[site][0],q,stage,r.common_hours,r.completed_audits,*metric_cells(g,METHODS,5)]))
    table=tabular("lrlrrrrrrrrr",["Deployment",r"$n_{\min}$","Stage","Scored","Audits",*[LABEL[m] for m in METHODS]],rows)
    return paper_table("Reference-feedback attribution on common scored hours.","field_attribution",[table],
        r"MAE is in $\mu$g/m$^3$. Each audited method completes the stated number of audits per evaluation seed. "
        r"Stage A reuses Equal's audited identities and outcomes. Graded Hold also receives the residual bin. "
        r"In Stage B each policy samples from its own lock. RPTD consumes reports only. History uses $\eta=0.5$. "
        r"$\mathrm B(1,1)$ is Beta-Rate and $\mathrm B(\frac12,\frac12)$ uses the Jeffreys prior.")


def seed_interval_table():
    """Display four paired seed contrasts of the mean on one fixed station record."""
    data=pd.read_csv(RESULTS/"seed_contrasts.csv",float_precision="round_trip")
    rows=[]
    for site in SITES:
        if rows:
            rows.append(r"\midrule")
        for q in (2,3):
            for stage in ("A","B"):
                g=data[(data.site==site)&(data.panel==PRIMARY[site])&(data["slice"]=="all")&(data.quorum==q)&(data.stage==stage)].set_index(["left","right"])
                cells=[]
                for a,b,_ in MAIN_CONTRASTS:
                    r=g.loc[(a,b)]
                    cells.append(fmt(r.difference,4)+" "+ci(r,"t_lower","t_upper",4))
                rows.append(tex_row([SITES[site][0],q,stage,*cells]))
    table=tabular("lrlrrrr",["Deployment",r"$n_{\min}$","Stage",*[label for _,_,label in MAIN_CONTRASTS]],rows)
    return paper_table("Paired MAE differences across audit seeds on fixed sensor records.","field_seed_ci",[table],
        r"Each entry is the left-minus-right mean MAE difference and its marginal 95\% paired Student interval over 32 seeds "
        r"(31 degrees of freedom), in $\mu$g/m$^3$. A negative difference favors the first method.",small=True)


def sensitivity_table():
    """Report genuine per-device paired-reference errors and network sensitivity at a fixed single reference."""
    raw=pd.read_csv(DATA/"device_minute_sensitivity.csv")
    devices={"senseurcity":[r["device"] for r in MANIFEST["sources"]["senseurcity"]["members"]],
             "cairsense":["AirAssure1","AirAssure2","AirAssure3","OPC1","OPC2","OPC3"]}
    rows=[]
    for r in raw.itertuples():
        rows.append(tex_row([SITES[r.site][0],devices[r.site][r.device_index],r.independent_report_hours,r.paired_report_hours,
                             r.common_hours,fmt(r.independent_common_mae,5),fmt(r.paired_common_mae,5),
                             fmt(r.paired_minus_independent_common_mae,5)]))
    sensor=tabular("llrrrrrr",["Deployment","Device","Independent $N$","Paired $N$","Scored in both","Independent MAE","Paired MAE",r"$\Delta$"],rows)
    source=pd.read_csv(RESULTS/"minute_sensitivity.csv",float_precision="round_trip")
    rows=[]
    for site in ("senseurcity","cairsense"):
        for q in (2,3):
            for stage in ("A","B"):
                g=source[(source.site==site)&(source.quorum==q)&(source.stage==stage)].set_index("method")
                r=g.loc["Equal"]
                rows.append(tex_row([SITES[site][0],q,stage,f"{int(r.independent_published)}/{int(r.paired_published)}",int(r.matched_scored_hours),
                                     *[fmt(g.loc[m,"paired_minus_independent"],5) for m in METHODS]]))
    network=tabular("lrlrrrrrrrrr",["Deployment",r"$n_{\min}$","Stage","Publ. I/P","Scored",*[LABEL[m] for m in METHODS]],rows)
    return paper_table("Sensitivity to the minutes entering device and reference means.","field_minute_sensitivity",[sensor,network],
        r"Top panel counts qualified device-hours before R5. The two device-level MAEs use the same hours. Independent uses the full valid reference mean. "
        r"Paired uses the device and reference means on their own intersection. The lower panel gives paired minus independent release MAE in $\mu$g/m$^3$ "
        r"on hours scored under both rules, with the full station reference fixed for audit and scoring. Publ.\ I/P counts published hours under each rule.",small=True)


def period_table(site, source):
    """Print all four focal temporal contrasts for one station, keeping t and bootstrap endpoints separate."""
    data=source[(source.site==site)&(source.panel==PRIMARY[site])&(source["slice"]=="all")]
    rows=[]
    for q in (2,3):
        for stage in ("A","B"):
            if rows:
                rows.append(r"\midrule")
            records=data[(data.quorum==q)&(data.stage==stage)].set_index(["left","right","grain"])
            first=True
            for a,b,label in MAIN_CONTRASTS:
                for grain in ("day","week"):
                    r=records.loc[(a,b,grain)]
                    rows.append(tex_row([q if first else "",stage if first else "",label if grain=="day" else "",
                        grain,int(r.units),fmt(r.difference,4),ci(r,"t_lower","t_upper"),ci(r,"bootstrap_lower","bootstrap_upper"),
                        f"{int(r.wins)}/{int(r.ties)}/{int(r.losses)}"]))
                    first=False
    table=tabular("rlllrrrrr",[r"$n_{\min}$","Stage","Left $-$ right","Block",r"$B$",r"$\Delta$",
                                r"Paired $t$ 95\% CI",r"Bootstrap 95\% CI","W/T/L"],rows)
    return paper_table(SITES[site][0]+r" paired MAE differences across natural days and weeks.","field_period_"+site,[table],
        r"Hourly absolute errors are averaged over all 32 seeds. The point estimate weights each nonempty calendar block equally. "
        r"Bootstrap intervals use 10,000 paired whole-block draws. W/T/L counts blocks with lower, tied or higher MAE for the first method. "
        r"Units are $\mu$g/m$^3$ and intervals are marginal.")


def table_sources():
    """Compute the exact source text of the manuscript tables from archived machine-readable results."""
    metrics=pd.read_csv(RESULTS/"method_metrics.csv",float_precision="round_trip")
    periods=pd.read_csv(RESULTS/"block_contrasts.csv",float_precision="round_trip")
    tables={"table_4.tex":main_table(metrics),"appendix_table_10.tex":epa_table(metrics),
            "appendix_table_11.tex":development_appendix(metrics),"attribution.tex":attribution_table(metrics),
            "seed_intervals.tex":seed_interval_table(),"minute_sensitivity.tex":sensitivity_table()}
    tables.update({f"period_{site}.tex":period_table(site,periods) for site in SITES})
    return tables


if __name__ == "__main__":
    import argparse
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir",type=Path,required=True)
    out=parser.parse_args().output_dir
    out.mkdir(parents=True,exist_ok=True)
    for filename,source in table_sources().items():
        with (out/filename).open("w",encoding="utf-8",newline="\n") as stream:
            stream.write(source)
