"""Reproduce Appendix Table 11 at the prototype report range on the two development sites.

With --prepared-dir, run the native policies on hash-verified publisher-derived inputs.
Without it, regenerate the same aggregates from the bundled per-seed evidence.
Run from the artifact root with Python 3.12. An optional --output-dir must be new.
"""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import gzip
import json
import math
from pathlib import Path
import statistics
import sys
from tempfile import TemporaryDirectory

import run_deployment_m3_supplement as m3
from check_deployment_range_alignment import BASELINE_MAX, PROTOTYPE_MAX, READING_SCALE, SEED_COUNT
from native.data import read_json, verify_prepared_directory
from run_deployment_m3_supplement import offset_for

RESULTS = Path(__file__).resolve().parent / "results"
BASENAME = "deployment_m3_prototype_range"
FACTORS = ("1.5", "1.1")
METHODS = m3.INJECTED
AUDITED = tuple(m for m in METHODS if m != "RPTD")
GROUPS = ("drifting", "unshifted")
PHYSICAL_UNIT = "µg/m³"



def release_hour(t, episode, lock, states, rptd, config):
    """Run all five methods on the admitted set, then deliver each policy's own selected binary receipts."""
    accepted = [None] * 6
    for i, value in zip(lock["order"], lock["values"], strict=True):
        accepted[i] = value / config["q_y"]
    rptd_round = rptd.finish(accepted)
    releases = {"RPTD": rptd_round["aggregate"]}
    receipts = {}
    for policy, bank in states.items():
        releases[policy], events = m3.locked_release(policy, bank, t, lock, episode, config, synthetic=True)
        receipts[policy] = [[int(field) for field in event.split(":")] for event in events]
    return releases, receipts, rptd_round["reason"]


def paired_interval(history, comparator):
    """Check the marginal paired Student interval against its direct 32-seed sample-SD formula."""
    m3.check(len(history) == len(comparator) == 32, "Incomplete paired seed set")
    critical = m3.student_critical(.975, 31)
    result = m3.paired(history, comparator, critical)
    differences = [h - c for h, c in zip(history, comparator, strict=True)]
    center = statistics.mean(differences)
    half = critical * statistics.stdev(differences) / math.sqrt(len(differences))
    for key, value in zip(("difference", "lower", "upper"), (center, center - half, center + half)):
        m3.check(math.isclose(value, result[key], abs_tol=1e-12), f"CI mismatch in {key}")
    return {key: result[key] for key in ("difference", "lower", "upper")}


def replay_site_seed(task):
    """Replay both shifts from registration and return two aggregate, per-seed evidence records."""
    prepared_dir, site, index, seed = task
    source = m3.transfer.load_source(site, "evaluation", 2, seed, prepared_dir)
    warmup, planned, start, stop, tau = m3.SCHEDULES[site]
    config = dict(source["config"], interval=[0, PROTOTYPE_MAX])
    m3.check((source["evaluation_start"], len(source["episodes"]), config["q_y"], config["n_min"],
              config["b_cap"], config["workers"], config["q_audit"], config["n_cap"], config["tolerance"]) ==
             (warmup, warmup + planned, READING_SCALE, 2, 2, 6, .67, 6, tau), "Changed M3 protocol")
    records = []
    for factor in FACTORS:
        injected, roster, draws = m3.inject_drift(site, seed, source, factor=factor, historical_clip=False)
        episodes = injected["episodes"]
        locks = m3.transfer.prepared_hours(episodes, config, source["task"])
        states = m3.policy_banks(METHODS)
        rptd = m3.QuorumRptd(config["n_min"])
        rows, wide_support = [], set()
        for t, (observed, episode, lock) in enumerate(zip(source["episodes"], episodes, locks, strict=True)):
            h = t - warmup
            offered = [None if v is None else m3.wire.encode(v, READING_SCALE) for v in episode["reports"]]
            accepted = {i: v for i, v in enumerate(offered) if v is not None and 0 <= v <= PROTOTYPE_MAX}
            m3.check(accepted == dict(zip(lock["order"], lock["values"], strict=True)), "Admission/lock mismatch")
            m3.check(episode["capacity"] == (2 if t % 4 == 0 else 0), "Audit clock changed")
            target = observed["anchor"]
            if start <= h < stop and target is not None:
                if sum(v is not None and 0 <= v <= BASELINE_MAX for v in offered) >= config["n_min"]:
                    wide_support.add(h)
            releases, receipts, reason = release_hour(t, episode, lock, states, rptd, config)
            rows.append(dict(evaluation_hour=h, site_reference=target, audit_reference=episode["anchor"],
                             noise_draw=draws[t], audit_capacity=episode["capacity"], submitted_centigrid=offered,
                             locked_workers=lock["order"], release=releases, receipts=receipts, rptd_reason=reason))
        records.append(metrics_from_hours(site, index, factor, rows, seed, roster, wide_support))
    return records


def reference_stats(rows):
    """Count and bound the unrounded scoring reference and recorded audit reference across these hours."""
    valid = [r for r in rows if r["site_reference"] is not None]
    m3.check(all((r["site_reference"] is None) == (r["audit_reference"] is None) for r in rows),
             "Reference availability changed")
    raw = [r["site_reference"] for r in valid]
    noisy = [r["audit_reference"] for r in valid]
    rounded = [round(r["site_reference"] + r["noise_draw"], 2) for r in valid]
    m3.check(noisy == [min(1000., max(0., x)) for x in rounded], "Audit reference transformation changed")
    return dict(available=len(valid), raw_min=min(raw), raw_max=max(raw), raw_above_100=sum(x > 100 for x in raw),
                audit_min=min(noisy), audit_max=max(noisy), audit_above_100=sum(x > 100 for x in noisy),
                preclip_negative=sum(x < 0 for x in rounded), preclip_above_100=sum(x > 100 for x in rounded))


def metrics_from_hours(site, index, factor, rows, seed, roster, wide_support):
    """Count pre-lock losses and receipts, then score all methods on the same published drift hours."""
    warmup, planned, start, stop, tau = m3.SCHEDULES[site]
    m3.check([r["evaluation_hour"] for r in rows] == list(range(-warmup, planned)), "Missing natural hours")
    window = [r for r in rows if start <= r["evaluation_hour"] < stop]
    submitted, rejected, published = Counter(), Counter(), Counter()
    audited = {m: {g: dict(selected=0, failed=0) for g in GROUPS} for m in METHODS}
    lost, common = [], []
    gaps = undefined = 0
    for row in window:
        codes = row["submitted_centigrid"]
        offers = {i for i, v in enumerate(codes) if v is not None}
        lock = set(row["locked_workers"])
        m3.check(lock == {i for i in offers if 0 <= codes[i] <= 10000}, "Unexpected locked identities")
        for i in offers:
            group = "drifting" if i in roster else "unshifted"
            submitted[group] += 1
            rejected[group] += int(i not in lock)
        if len(offers) < 2:
            gaps += 1
        elif len(lock) < 2:
            lost.append(row["evaluation_hour"])
        for m, value in row["release"].items():
            published[m] += int(value is not None)
        equal = statistics.mean(codes[i] for i in lock) / 100 if len(lock) >= 2 else None
        actual_equal = row["release"]["Equal"]
        m3.check((equal == actual_equal) or (None not in (equal, actual_equal) and abs(equal - actual_equal) < 1e-11),
                 "Equal differs from the direct admitted mean")
        eligible = len(lock) >= 2 and row["audit_reference"] is not None
        count = min(len(lock), row["audit_capacity"], math.ceil(.67 * len(lock))) if eligible else 0
        for m in AUDITED:
            events = row["receipts"][m]
            m3.check(len(events) == len({i for i, bit in events}) == count, "Receipt budget mismatch")
            for i, bit in events:
                m3.check(i in lock and bit == int(abs(codes[i] - round(100 * row["audit_reference"])) <= round(100 * tau)),
                         "Receipt disagrees with the locked report or closed centigrid tolerance")
                bucket = audited[m]["drifting" if i in roster else "unshifted"]
                bucket["selected"] += 1
                bucket["failed"] += 1 - bit
        undefined += row["rptd_reason"].startswith("UNDEFINED")
        if row["site_reference"] is not None and all(row["release"][m] is not None for m in METHODS):
            common.append(row)
    support = {r["evaluation_hour"] for r in common}
    m3.check(set(lost).issubset(wide_support) and support.issubset(wide_support), "Inconsistent wide support")
    m3.check(bool(common), "No common drift hours to score")
    mae = {m: statistics.fmean(abs(r["release"][m] - r["site_reference"]) for r in common) for m in METHODS}
    return dict(site=site, seed_index=index, seed=seed, factor=factor, drifting_workers=sorted(roster),
                submitted={g: submitted[g] for g in GROUPS}, rejected={g: rejected[g] for g in GROUPS},
                existing_quorum_gaps=gaps, admission_quorum_loss_hours=lost,
                common_hours_lost_from_wide=sorted(wide_support - support), common_hours=len(common),
                published=dict(published), rptd_undefined_hours=undefined, audited=audited, mae=mae,
                paired_differences={m: mae["History"] - mae[m] for m in m3.COMPARATORS},
                references=dict(drift=reference_stats(window), full=reference_stats(rows)))


def summarize_site(site, factor, records, baseline):
    """Aggregate real admission counts once per seed and keep each audited policy's receipts separate."""
    m3.check([r["seed_index"] for r in records] == list(range(32)), "Incomplete or unordered site comparison")
    _, _, start, stop, tau = m3.SCHEDULES[site]
    total = len(records) * (stop - start)
    references = {}
    for period in ("drift", "full"):
        refs = [r["references"][period] for r in records]
        raw_keys = ("available", "raw_min", "raw_max", "raw_above_100")
        m3.check(all(tuple(r[k] for k in raw_keys) == tuple(refs[0][k] for k in raw_keys) for r in refs),
                 "Scoring reference series differs across seeds")
        references[period] = dict(original_distinct_hours=refs[0]["available"],
                                  original_above_100=refs[0]["raw_above_100"],
                                  original_range=[refs[0]["raw_min"], refs[0]["raw_max"]],
                                  noisy_seed_hours=sum(r["available"] for r in refs),
                                  noisy_above_100=sum(r["audit_above_100"] for r in refs),
                                  noisy_range=[min(r["audit_min"] for r in refs), max(r["audit_max"] for r in refs)],
                                  before_lower_clip_negative=sum(r["preclip_negative"] for r in refs),
                                  before_upper_clip_above_100=sum(r["preclip_above_100"] for r in refs))
    loss_hours = Counter(h for r in records for h in r["admission_quorum_loss_hours"])
    audited = {m: {g: {k: sum(r["audited"][m][g][k] for r in records) for k in ("selected", "failed")}
                   for g in GROUPS} for m in METHODS}
    return dict(site=site, factor=factor, offset=offset_for(tau, factor), total_drift_seed_hours=total,
                original_common_hours=baseline["common_hours"], window_hours=stop-start,
                submitted={g: sum(r["submitted"][g] for r in records) for g in GROUPS},
                rejected={g: sum(r["rejected"][g] for r in records) for g in GROUPS},
                common_seed_hours=sum(r["common_hours"] for r in records),
                common_hours_per_seed_histogram={str(h): n for h, n in sorted(Counter(r["common_hours"] for r in records).items())},
                published_seed_hours={m: sum(r["published"][m] for r in records) for m in METHODS},
                preexisting_quorum_gap_seed_hours=sum(r["existing_quorum_gaps"] for r in records),
                admission_quorum_loss_seed_hours=sum(loss_hours.values()),
                affected_seed_count=sum(bool(r["admission_quorum_loss_hours"]) for r in records),
                quorum_loss_evaluation_hour_to_seed_count={str(h): n for h, n in sorted(loss_hours.items())},
                rptd_undefined_seed_hours=sum(r["rptd_undefined_hours"] for r in records), references=references,
                audited=audited, mae={m: statistics.fmean(r["mae"][m] for r in records) for m in METHODS},
                paired={m: paired_interval([r["mae"]["History"] for r in records], [r["mae"][m] for r in records])
                        for m in m3.COMPARATORS})


def load_seed_archive():
    """Read the released per-seed aggregates, which contain no hourly sensor or audit records."""
    with gzip.open(RESULTS / (BASENAME + "_seeds.json.gz"), "rt", encoding="utf-8") as stream:
        return json.load(stream)


def replay_from_prepared(prepared_dir, jobs, table4):
    """Check the two station digests and replay every original seed from its first natural hour."""
    verify_prepared_directory(prepared_dir, m3.SITES)
    tasks = [(prepared_dir, site, s["index"], s["seed"]) for site in m3.SITES for s in table4["sites"][site]["seeds"]]
    if jobs == 1:
        paths = list(map(replay_site_seed, tasks))
    else:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            paths = list(pool.map(replay_site_seed, tasks))
    return [row for path in paths for row in path]


def observed_metrics(table4):
    """Recover the prototype-range observed quorum rows from the verified Table 4 evidence."""
    observed = []
    for site in m3.SITES:
        site_record = table4["sites"][site]["prototype"]
        values = dict(site_record["mae"], RPTD=site_record["mae"]["RPTD1000"])
        for quorum in (2, 3):
            observed.append(dict(site=site, regime="observed", quorum=quorum, window_hours=m3.SCHEDULES[site][1],
                                 common_hours=site_record["common_hours"], mae={m: values[m] for m in m3.OBSERVED}))
    return observed


def summarize(records, table4, historical):
    """Aggregate the four scenarios after checking roster, support, budget and pairing against the release."""
    groups = []
    parameters = {}
    wide = {r["site"]: r for r in historical["metrics"] if r["regime"] == "drift"}
    m3.check(len(records) == len(m3.SITES) * len(FACTORS) * SEED_COUNT, "Incomplete M3 seed archive")
    for site, (warmup, planned, start, stop, tau) in m3.SCHEDULES.items():
        parameters[site] = dict(warmup_hours=warmup, evaluation_hours=planned, drift_window=[start, stop],
                                tolerance=tau, noise_sd=round(.15*tau, 6),
                                offset_by_factor={f: offset_for(tau, f) for f in FACTORS})
    for factor in FACTORS:
        for site in m3.SITES:
            rows = sorted((r for r in records if r["factor"] == factor and r["site"] == site),
                          key=lambda r: r["seed_index"])
            expected = table4["sites"][site]["seeds"]
            m3.check(len(expected) == len({s["seed"] for s in expected}) == len(rows) == SEED_COUNT,
                     f"Missing or duplicated seeds for {site}, {factor}")
            start, stop = parameters[site]["drift_window"]
            for row, reference_seed in zip(rows, expected, strict=True):
                seed = reference_seed["seed"]
                m3.check((row["seed_index"], row["seed"]) == (reference_seed["index"], seed),
                         f"Seed mismatch for {site}, {factor}")
                roster = sorted(m3.domain_rng(site, seed, "roster").sample(range(6), 4))
                m3.check(row["drifting_workers"] == roster, "Unexpected drifting workers")
                losses = row["admission_quorum_loss_hours"]
                m3.check(len(set(losses)) == len(losses) and all(start <= h < stop for h in losses) and
                         row["common_hours_lost_from_wide"] == losses and
                         row["common_hours"] + len(losses) == wide[site]["common_hours"] and
                         row["common_hours"] + len(losses) + row["existing_quorum_gaps"] == stop - start and
                         all(row["published"][m] == row["common_hours"] for m in METHODS) and
                         row["rptd_undefined_hours"] == 0, "Inconsistent drift scoring support")
                for group in GROUPS:
                    admitted = row["submitted"][group] - row["rejected"][group]
                    m3.check(0 <= admitted <= row["submitted"][group], "Inconsistent submission count")
                    for method in METHODS:
                        audit = row["audited"][method][group]
                        m3.check(0 <= audit["failed"] <= audit["selected"] <= admitted and
                                 (method != "RPTD" or audit["selected"] == 0), "Inconsistent audit count")
                for method in m3.COMPARATORS:
                    m3.check(abs(row["paired_differences"][method] - (row["mae"]["History"] - row["mae"][method])) < 1e-11,
                             "Inconsistent paired MAE difference")
            groups.append(summarize_site(site, factor, rows, wide[site]))
    return dict(design=dict(physical_unit=PHYSICAL_UNIT, encoded_interval=[0, PROTOTYPE_MAX], q_y=READING_SCALE,
                            quorum=2, workers=6, shifted_workers=4, factors=list(FACTORS), sites=parameters,
                            audit_period_hours=4, audit_capacity=2, noise_sd_in_tau=.15, seeds_per_site=SEED_COUNT,
                            historical_encoded_interval=[0, BASELINE_MAX], drift_window_stop_exclusive=True,
                            confidence_level=.95, degrees_of_freedom=31, t_critical=m3.student_critical(.975, 31),
                            contrast="History MAE minus comparator MAE, paired by seed on common drift hours"),
                observed_metrics=observed_metrics(table4), cairsense_losses=historical["cairsense_losses"],
                site_results=groups)


def latex_rows(summary):
    """Render complete seven-column Table 11 rows with separate drift panels and paired intervals."""
    lines = m3.observed_coverage_rows(dict(metrics=summary["observed_metrics"], cairsense_losses=summary["cairsense_losses"]))
    for factor in FACTORS:
        lines.extend([r"\midrule", rf"\multicolumn{{7}}{{l}}{{\textit{{Four-device drift, \({factor}\tau\), quorum 2}}}}\\",
                      r"Site & Common/planned seed-hours & Equal & RPTD & Beta-Rate & Binary Hold & History\\"])
        for row in (r for r in summary["site_results"] if r["factor"] == factor):
            cells = [m3.SITES[row["site"]], f"{row['common_seed_hours']}/{row['total_drift_seed_hours']}"]
            lines.append(" & ".join(cells + [f"{row['mae'][m]:.3f}" for m in METHODS]) + r"\\")
    lines.extend([r"\midrule", r"\multicolumn{7}{l}{\textit{History minus comparator, paired mean and 95\% Student interval}}\\",
                  r"Site & Shift & Comparator & Difference & \multicolumn{3}{l}{95\% CI}\\"])
    for row in summary["site_results"]:
        for method, ci in row["paired"].items():
            display = "Beta-Rate" if method == "BetaRate" else method
            lines.append(rf"{m3.SITES[row['site']]} & \({row['factor']}\tau\) & {display} & {ci['difference']:+.3f} & "
                         rf"\multicolumn{{3}}{{l}}{{[{ci['lower']:+.3f}, {ci['upper']:+.3f}]}}\\")
    return "\n".join(lines) + "\n"


def write_outputs(destination, records, summary):
    """Publish three UTF-8 outputs in a new directory after all bytes have been serialized successfully."""
    if destination.exists():
        raise FileExistsError(f"Output directory already exists: {destination.name}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as temporary:
        bundle = Path(temporary) / "results"
        bundle.mkdir()
        (bundle / (BASENAME + "_summary.json")).write_text(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                                                          encoding="utf-8", newline="\n")
        (bundle / (BASENAME + "_rows.tex")).write_text(latex_rows(summary), encoding="utf-8", newline="\n")
        with (bundle / (BASENAME + "_seeds.json.gz")).open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
                compressed.write((json.dumps(records, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8"))
        bundle.rename(destination)


def main():
    """Regenerate the table from bundled seeds, or recompute the seeds from checked prepared inputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared-dir", type=Path, help="run both sites from verified hourly inputs")
    parser.add_argument("--jobs", type=int, choices=range(1, 9), default=1, help="processes for full replay")
    parser.add_argument("--output-dir", type=Path, help="new directory for all three outputs (default: summary JSON to stdout)")
    args = parser.parse_args()
    if args.output_dir is not None and args.output_dir.exists():
        parser.error("--output-dir must designate a new directory")
    table4 = read_json(RESULTS / "deployment_range_seed_metrics.json")
    historical = read_json(RESULTS / "m3_archived_summary.json")
    if args.prepared_dir is None:
        records = load_seed_archive()
    else:
        records = replay_from_prepared(args.prepared_dir, args.jobs, table4)
    summary = summarize(records, table4, historical)
    if args.output_dir is not None:
        write_outputs(args.output_dir, records, summary)
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False))


if __name__ == "__main__":
    main()
