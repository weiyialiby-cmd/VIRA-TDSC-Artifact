"""Verify the field controls, raw traces, recovery, time-block estimands and experiment SHA-256 manifest."""

import argparse
from fractions import Fraction
import json
from statistics import fmean
import subprocess
import sys

import numpy as np
import pandas as pd

from field_archive import verify_field_archive
from field_protocol import (CONTROL_METHODS, DATA, HERE, CONTROL_RESULTS, METHODS, RESULTS, SITES,
                            archived_seeds, digest_file, load_hours, require, write_json)
from native.rptd import QuorumRptd
from prepare_field_hours import check_source_seal
from summarize_replay_metrics import GROUP, SCENARIO, audit_counts
from time_block_statistics import paired_summary


def check_archived_controls(seeds, summary):
    """Require bit-identical 32-seed Table 4 MAEs, original display digits, and both appendix controls."""
    published = CONTROL_RESULTS
    expected = json.loads((published/"deployment_range_seed_metrics.json").read_bytes())["sites"]
    table4 = (published/"deployment_table_rows.tex").read_text(encoding="utf-8")
    table10 = (published/"epa_quorum_table_rows.tex").read_text(encoding="utf-8")
    table11 = (HERE/"control/deployment_m3_rows.tex").read_text(encoding="utf-8")
    primary = seeds[(seeds["stage"] == "B") & (seeds["slice"] == "all") &
                    ((seeds["configuration"] == "table4") | ((seeds["panel"] == "publisher") & (seeds["quorum"] == 2)))]
    checked = 0
    for site, (label, _, planned, _, _) in SITES.items():
        control = primary[primary["site"] == site]
        values = []
        means = {}
        for m in CONTROL_METHODS:
            group = control[control["method"] == m].sort_values("seed_index")
            require(group.seed.tolist() == archived_seeds(site), f"Original seed mismatch: {site}/{m}")
            for r in group.itertuples():
                old = expected[site]["seeds"][r.seed_index]["prototype"]
                code = "RPTD1000" if m == "RPTD" else m
                require(r.common_mae == old["mae"][code] and r.published == old["published"][code]
                        and r.common_hours == old["common_hours"], f"Table 4 binary64 mismatch: {site}/{m}/{r.seed_index}")
                require(m == "RPTD" or r.completed_audits == old["evaluation_audits"][m], "Historical audits changed")
                checked += 1
            means[m] = fmean(group.common_mae)
            values.append(f"{means[m]:.6f}")
        support = int(group.common_hours.iloc[0])
        gain = 100*(means["Equal"]-means["BinaryHold"])/means["Equal"]
        vs_rptd = 100*(means["BinaryHold"]-means["RPTD"])/means["RPTD"]
        values.extend([f"{gain:.2f}", f"${vs_rptd:+.2f}$"])
        expected_row = f"{label} & {support} / {planned} & "+" & ".join(values)+r"\\"
        require(expected_row in table4.splitlines(), "Displayed Table 4 row differs")
    old_epa = pd.read_csv(published/"epa_audit_seed_mae.csv",float_precision="round_trip")
    now = seeds[(seeds["panel"]=="publisher") & (seeds["stage"]=="B")]
    for r in old_epa.itertuples():
        g = now[(now["seed"]==r.seed) & (now["quorum"]==r.quorum)]
        h = g[g["method"]==r.method].iloc[0]
        require(h.common_hours == r.common and h.published == r.published and h.completed_audits == r.evaluation_audits
                and abs(h.common_mae-r.mae) < 1e-12 and abs(g[g["method"]=="RPTD"].iloc[0].common_mae-r.rptd_mae)<1e-12,
                f"EPA appendix mismatch {r.seed}/{r.quorum}/{r.method}")
    controls = summary[(summary.stage=="B") & (summary.configuration=="uniform") &
                       summary.panel.isin(["publisher","control"]) & (summary["slice"]=="all")]
    for (site,q), g in controls.groupby(["site","quorum"]):
        v = g.set_index("method")
        n = int(v.iloc[0].common_hours)
        if site == "epa_nc":
            require(f"{q} & {n} & "+" & ".join(f"{v.loc[m,'common_mae']:.6f}" for m in CONTROL_METHODS[1:]) in table10,
                    "Displayed Appendix Table 10 differs")
        else:
            require(f"{SITES[site][0]} & {q} & {n}/{SITES[site][2]} & "+
                    " & ".join(f"{v.loc[m,'common_mae']:.3f}" for m in CONTROL_METHODS) in table11,
                    "Displayed observed Appendix Table 11 differs")
    return dict(exact_table4_seed_method_maes=checked, exact_table4_displayed_maes=12, exact_table4_displayed_percent_changes=6,
                appendix10_seed_feedback_rows=len(old_epa), appendix11_observed_rows=4)


def expected_admission_and_rptd(site, panel, raw, quorum):
    """Independently encode the hour archive, apply R5, then replay the specified RPTD gate."""
    adapter = QuorumRptd(quorum)
    admitted, rejected, released, reasons = [], [], [], []
    for row in raw:
        reports = [None if s is None else round(100*float(Fraction(s))) for s in row[panel]]
        accepted = [None if s is None or not 0 <= s <= 10000 else s/100 for s in reports]
        n = sum(s is not None for s in accepted)
        admitted.append(n)
        rejected.append(sum(s is not None for s in reports)-n)
        step = adapter.finish(accepted + [None]*(6-SITES[site][4]))
        released.append(np.nan if step["aggregate"] is None else step["aggregate"])
        reasons.append(step["reason"])
    return np.array(admitted), np.array(rejected), np.array(released), reasons


def check_raw_archives(seeds):
    """Independently verify hourly RPTD, admission, receipts, seed MAE and seed-averaged hourly absolute error."""
    audit_groups = trace_rows = seed_errors = 0
    expected_hours=pd.read_csv(RESULTS/"hourly_seed_expectations.csv.gz",float_precision="round_trip")
    for site, (_, warm, planned, _, _) in SITES.items():
        raw = load_hours(site)
        cached = {}
        summed_errors={}
        baseline = seeds[(seeds.site==site) & (seeds["slice"]=="all")].set_index(["seed_index"]+GROUP+["method"])
        for i in range(32):
            df = pd.read_csv(DATA/"traces"/site/f"seed_{i:02}.csv.gz",float_precision="round_trip")
            require(len(df) == len(raw)*(4 if site=="epa_nc" else 11), f"Incomplete trace at {site}/{i}")
            trace_rows += len(df)
            for key, g in df.groupby(GROUP, sort=False):
                panel, config, q, rq, stage = key
                require(rq == q or (panel,config,q,rq)==("control","table4",2,3), "Unmatched RPTD threshold")
                if (panel,rq) not in cached:
                    cached[panel,rq] = expected_admission_and_rptd(site,panel,raw,rq)
                admitted, rejected, rptd, reasons = cached[panel,rq]
                require(np.array_equal(g.admitted,admitted) and np.array_equal(g.r5_rejected,rejected)
                        and np.array_equal(g.release_RPTD,rptd,equal_nan=True) and g.rptd_reason.tolist()==reasons,
                        f"RPTD/admission differs on raw inputs: {site}/{i}/{key}")
                methods = CONTROL_METHODS if panel == "control" else METHODS
                counts = audit_counts(g,methods,stage,warm)
                audit_groups += 1
                evaluated = g.iloc[warm:]
                target = evaluated.reference.to_numpy(float)
                estimates = evaluated[["release_"+m for m in methods]].to_numpy(float)
                common = np.isfinite(target) & np.isfinite(estimates).all(axis=1)
                err=np.abs(estimates-target[:,None])
                err[~common]=np.nan
                if key not in summed_errors:
                    summed_errors[key]=np.zeros_like(err)
                summed_errors[key]+=err
                for j,m in enumerate(methods):
                    saved = baseline.loc[(i,*key,m)]
                    observed = fmean(np.abs(estimates[common,j]-target[common]))
                    require(observed == saved.common_mae and np.isfinite(estimates[:,j]).sum()==saved.published
                            and common.sum()==saved.common_hours and planned==saved.planned_hours
                            and counts[m][warm:].sum()==saved.completed_audits, "Trace/seed metrics differ")
                    seed_errors += 1
        for key,g in expected_hours[expected_hours.site==site].groupby(GROUP):
            methods=CONTROL_METHODS if key[0]=="control" else METHODS
            observed=summed_errors.pop(key)/32
            require(np.allclose(observed,g[["ae_"+m for m in methods]],rtol=0,atol=1e-14,equal_nan=True)
                    and np.array_equal(np.where(np.isfinite(observed).all(axis=1),32,0),g.seeds_scored),
                    f"Hourly expectations do not match 32 raw errors: {site}/{key}")
        require(not summed_errors, "Expected-hour archive lacks a scenario")
    return dict(raw_seed_files=96, raw_trace_rows=trace_rows, checked_audit_calendars=audit_groups,
                verified_all_hour_seed_maes=seed_errors)


def check_recovery(summary):
    """Check the original hour identities and explain every primary quorum difference after admission."""
    rec = pd.read_csv(DATA/"cairsense_recovery.csv.gz")
    for reason, totals in {"three_to_five":(1182,1182,1182), "exactly_two":(2,2,0),
                           "six_without_overlap":(1,1,1)}.items():
        g = rec[rec.old_reason==reason]
        require((len(g),g.quorum2.sum(),g.quorum3.sum()) == totals and (g.valid_reference==1).all(), reason)
    no_ref = rec[(rec.quorum2==1)&(rec.valid_reference==0)]
    require(len(no_ref)==24, "CAIRSENSE reference-free release count changed")
    expected = {"senseurcity":((672,671),(672,671),3), "cairsense":((2740,2716),(2738,2714),4),
                "epa_nc":((2016,1996),(1990,1970),0)}
    for site,(q2,q3,r5) in expected.items():
        g=summary[(summary.site==site)&(summary["slice"]=="all")&summary.panel.isin(["publisher","independent"])]
        for q,(pub,scored) in enumerate((q2,q3),start=2):
            sub=g[g.quorum==q]
            require(len(sub)==14 and (sub.published==pub).all() and (sub.common_hours==scored).all()
                    and (sub.r5_rejected==r5).all() and (sub.own_scored_hours==scored).all(), f"Quorum outcomes: {site}/{q}")
        raw = load_hours(site)[SITES[site][1]:]
        panel = "publisher" if site=="epa_nc" else "independent"
        count,_,_,_=expected_admission_and_rptd(site,panel,raw,2)
        require(sum(count==2)==q2[0]-q3[0], f"Unexplained difference in published hours: {site}")
    require((summary.rptd_undefined==0).all() and np.allclose(summary.common_mae,summary.own_mae,rtol=0,atol=0,equal_nan=True),
            "Need separate own/common MAE reporting")
    return dict(cairsense_old_three_to_five_recovered=1182, cairsense_old_exactly_two_recovered_q2=2,
                cairsense_new_publishable_without_reference=24, primary_quorums=expected)


def check_seed_evidence(seeds):
    """Re-pair every archived method contrast on the original seed index and check its Student endpoints."""
    stats = pd.read_csv(RESULTS/"seed_contrasts.csv", float_precision="round_trip")
    keys = SCENARIO+["slice"]
    pairs = {key: group.pivot(index="seed_index", columns="method", values="common_mae")
             for key, group in seeds.groupby(keys)}
    for row in stats.to_dict("records"):
        series = pairs[tuple(row[k] for k in keys)]
        require(series.index.tolist()==list(range(32)), "Incomplete seed evidence")
        deltas = (series[row["left"]]-series[row["right"]]).dropna()
        for field, value in paired_summary(deltas, bootstrap=False).items():
            actual = row[field]
            require(pd.isna(actual) if value is None else abs(actual-value)<2e-12, f"Seed interval differs: {field}")
    return dict(checked_seed_contrasts=len(stats))


def check_period_evidence(summary):
    """Rebuild calendar means from hourly errors, then verify block statistics, wins and both interval types."""
    blocks = pd.read_csv(RESULTS/"block_metrics.csv.gz",float_precision="round_trip")
    stats = pd.read_csv(RESULTS/"block_contrasts.csv",float_precision="round_trip")
    hourly = pd.read_csv(RESULTS/"hourly_seed_expectations.csv.gz",float_precision="round_trip")
    scored_by_scenario = {key:group for key,group in hourly[hourly.seeds_scored==32].groupby(SCENARIO)}
    keys = SCENARIO+["slice","grain"]
    groups = {k:v for k,v in blocks.groupby(keys)}
    score_counts = summary[summary.method=="Equal"].set_index(SCENARIO+["slice"])["common_hours"]
    for key, frame in groups.items():
        scored = scored_by_scenario[key[:-2]]
        scored = scored[scored["in_"+key[-2]]==1]
        dates = pd.to_datetime(scored.timestamp.str[:10], format="%Y-%m-%d")
        if key[-1]=="week":
            dates = dates - pd.to_timedelta(dates.dt.dayofweek, unit="D")
        by_date = scored.groupby(dates.dt.strftime("%Y-%m-%d"))
        observed = frame.set_index("block_start").sort_index()
        require(observed.index.tolist()==by_date.size().index.tolist() and
                np.array_equal(observed.scored_hours, by_date.size()), "Wrong calendar boundary or block support")
        methods = CONTROL_METHODS if key[1]=="control" else METHODS
        columns = ["ae_"+method for method in methods]
        expected = by_date[columns].agg(fmean)
        require(np.allclose(observed[columns],expected,rtol=0,atol=3e-14), f"Block MAE differs from hours: {key}")
    for row in stats.to_dict("records"):
        key=tuple(row[k] for k in keys)
        frame=groups.get(key)
        delta=[] if frame is None else frame["ae_"+row["left"]] - frame["ae_"+row["right"]]
        if frame is not None:
            archived = frame["diff_"+row["left"]+"_minus_"+row["right"]]
            require(np.allclose(archived, delta, rtol=0, atol=1e-14), "Block paired differences changed")
        n=0 if frame is None else int(frame.scored_hours.sum())
        require(n==row["scored_hours"]==score_counts.loc[key[:-1]], "Hours lost in natural blocks")
        for field,value in paired_summary(delta,bootstrap=True).items():
            actual=row[field]
            require(pd.isna(actual) if value is None else abs(actual-value)<2e-12, f"Block statistic differs: {key}/{field}")
    return dict(period_rows=len(blocks), checked_block_contrasts=len(stats), bootstrap_resamples=10000)


def check_repeated_execution():
    """Compare current numerical archives to the retained SHA-256 values of the first complete execution."""
    evidence = json.loads((RESULTS/"reproduction.json").read_bytes())
    files = [p for folder in (DATA,RESULTS) for p in folder.rglob("*") if p.is_file()
             and p.name not in ("reproduction.json","verification.json")]
    hashes = {p.relative_to(HERE).as_posix():digest_file(p) for p in files}
    require(evidence["first_run_sha256"]==hashes and len(files)==evidence["byte_identical_files"]
            ==evidence["files_compared"] and len(files)-1==evidence["files_regenerated"]
            and evidence["retained_source_manifest"] in hashes, "Repeated run differs from the first execution")
    return dict(identical_files_across_two_executions=len(files), regenerated_files=evidence["files_regenerated"])


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--science-only",action="store_true",help="verify numerical records without requiring the manuscript package")
    args=parser.parse_args()
    check_source_seal()
    subprocess.run([sys.executable,"-B",str(HERE/"test_field_hours.py")],check=True)
    seed_metrics=pd.read_csv(RESULTS/"seed_metrics.csv.gz",float_precision="round_trip")
    method_metrics=pd.read_csv(RESULTS/"method_metrics.csv",float_precision="round_trip")
    verification={**check_archived_controls(seed_metrics,method_metrics), **check_recovery(method_metrics),
                  **check_raw_archives(seed_metrics), **check_seed_evidence(seed_metrics),
                  **check_period_evidence(method_metrics), **check_repeated_execution()}
    require(json.loads(json.dumps(verification))==json.loads((RESULTS/"verification.json").read_bytes()),
            "Archived verification totals differ")
    from reference_threshold_days import summarize_crossing_days
    days=summarize_crossing_days()
    require((days["scored_days"],days["history_wins"],days["days_with_crossing"],days["other_days"])==(116,47,36,80)
            and round(days["mean_on_crossing_days"],3)==-.339 and round(days["mean_on_other_days"],3)==.023,
            "CAIRSENSE observed threshold-crossing contrast differs from the paper")
    if not args.science_only:
        from render_field_comparison import render_tables
        from tempfile import TemporaryDirectory
        from pathlib import Path
        with TemporaryDirectory() as generated:
            render_tables(HERE, Path(generated), HERE/"control/deployment_m3_rows.tex")
            for table in Path(generated).iterdir():
                require(table.read_bytes()==(HERE/"paper"/table.name).read_bytes(),f"Published table or plot values differ: {table.name}")
        verification["verified_package_files"]=verify_field_archive()
    print(json.dumps(verification,ensure_ascii=True),flush=True)
