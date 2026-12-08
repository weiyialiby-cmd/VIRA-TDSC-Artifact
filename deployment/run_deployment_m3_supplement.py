"""Replay Appendix Table 11 from prepared station inputs using the original CLI.

The default is the two prototype-range panels. Use --historical-wide for the original comparator.
"""

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import json
import math
from pathlib import Path
import random
import statistics

from check_deployment_range_alignment import write_result
from native import graded as feedback, transfer
from native.data import read_json, verify_prepared_directory
from native.graded import BetaRate
from native.rptd import QuorumRptd
from native.vira_cloud import wire
from native.vira_cloud.statistics import independent_interval, paired, student_critical

HERE = Path(__file__).resolve().parent
SITES = {"senseurcity": "SensEURCity", "cairsense": "CAIRSENSE"}
SCHEDULES = {"senseurcity": (336, 672, 224, 448, 36.75), "cairsense": (0, 3024, 1008, 2016, 17.10)}
OBSERVED = ("Equal", "BinaryHold", "GradedHold", "RPTD")
INJECTED = ("Equal", "RPTD", "BetaRate", "BinaryHold", "History")
COMPARATORS = ("Equal", "RPTD", "BetaRate")
CAUSES = {
    "no_reference_minutes": "No valid reference minute",
    "reference_1_44": "Only 1--44 valid reference minutes",
    "fewer_than_two": "Fewer than two eligible device series",
    "exactly_two": "Exactly two eligible device series",
    "three_to_five": "Three to five eligible device series",
    "six_without_overlap": "Six individually eligible, fewer than 45 joint minutes",
}


def check(condition, message):
    """Reject a changed source or an inconsistent scientific result, even under python -O."""
    if not condition:
        raise ValueError(message)


def domain_rng(site, seed, purpose):
    """Derive independent roster and noise streams without consuming native audit randomness."""
    key = f"VIRA/M3/v1/{site}/{seed}/{purpose}".encode("ascii")
    return random.Random(int.from_bytes(hashlib.sha256(key).digest(), "big"))


def offset_for(tolerance, factor):
    """Return the physical drift offset rounded half up to the nearest hundredth."""
    return float((Decimal(str(tolerance)) * Decimal(factor)).quantize(Decimal(".01"), rounding=ROUND_HALF_UP))


def inject_drift(site, seed, source, *, factor="1.5", historical_clip=True):
    """Shift present roster members in the middle third, sharing roster and noise streams across factors.

    Historical runs retain their original physical cap. Prototype runs pass unbounded offers to admission.
    The returned episodes leave the input untouched and include the noisy audit reference at every available hour.
    """
    warmup, planned, start, stop, tau = SCHEDULES[site]
    roster = sorted(domain_rng(site, seed, "roster").sample(range(6), 4))
    noise = domain_rng(site, seed, "noise")
    offset = offset_for(tau, factor)
    episodes, draws = [], []
    for t, ep in enumerate(source["episodes"]):
        draw = noise.gauss(0, .15 * tau)
        reports = list(ep["reports"])
        if start <= t - warmup < stop:
            for i in roster:
                if reports[i] is not None:
                    shifted = reports[i] + offset
                    reports[i] = min(1000., max(0., shifted)) if historical_clip else shifted
        anchor = ep["anchor"]
        if anchor is not None:
            anchor = min(1000., max(0., round(anchor + draw, 2)))
        episodes.append(dict(ep, reports=reports, anchor=anchor))
        draws.append(draw)
    check(len(episodes) == warmup + planned, "Drift schedule mismatch")
    return dict(source, episodes=episodes), roster, draws


def locked_release(name, states, t, prepared, episode, config, synthetic):
    """Aggregate pre-receipt weights, select from this method's lock, then apply delivered receipts."""
    if name == "Equal":
        weights = [round(config["q_omega"] * (config["omega_min"] +
                   (1 - config["omega_min"]) * config["initial_reputation"] ** config["gamma"]))] * 6
    elif name == "BetaRate":
        weights = [round(config["q_omega"] * (config["omega_min"] +
                   (1 - config["omega_min"]) * s.predict() ** config["gamma"])) for s in states]
    else:
        weights = [s.authorize(t)[1] for s in states]
    _, selected = wire.execute_lock(prepared, weights)
    order, values = prepared["order"], prepared["values"]
    output = None
    if prepared["released"]:
        output = sum(weights[i]*v for i, v in zip(order, values)) / (config["q_y"] * sum(weights[i] for i in order))
    receipts = []
    for j in selected:
        i = order[j]
        if synthetic:
            # Both quantities are on the centigrid, including equality at the closed tolerance endpoint.
            reference_grid = round(episode["anchor"] * config["q_y"])
            score = int(abs(values[j] - reference_grid) <= round(config["tolerance"] * config["q_y"]))
        else:
            audit = feedback.audit_result(episode["reports"][i], episode["anchor"], config["tolerance"])
            score = audit["grade"] if name == "GradedHold" else audit["bit"]
        if name == "BetaRate":
            states[i].observe(score)
        elif name != "Equal":
            states[i].observe(score, t)
        receipts.append(f"{i}:{score:g}")
    return output, receipts


def policy_banks(methods):
    """Create independent six-device state banks for the indicated audit policies."""
    banks = {"Equal": []}
    for name in methods:
        if name == "BetaRate":
            banks[name] = [BetaRate() for _ in range(6)]
        elif name not in ("Equal", "RPTD"):
            policy = "BinaryHistory" if name == "History" else name
            banks[name] = [feedback.FeedbackState(feedback.METHODS[policy]) for _ in range(6)]
    return banks


def run_regime(site, index, seed, source, truth, roster, draws, quorum):
    """Run all methods in natural time; use withheld site truth only for the common-support score."""
    synthetic = draws is not None
    regime = "drift" if synthetic else "observed"
    methods = INJECTED if synthetic else OBSERVED
    warmup, planned, start, stop, tau = SCHEDULES[site]
    if not synthetic:
        start, stop = 0, planned
    config = dict(source["config"], n_min=quorum)
    config["interval"] = [0, 100000 if synthetic else 10000]
    check((source["evaluation_start"], len(truth), config["tolerance"], config["q_y"], config["interval"],
           config["b_cap"], config["workers"]) == (warmup, warmup + planned, tau, 100, [0, 100000 if synthetic else 10000], 2, 6),
          "Native configuration changed")
    prepared = transfer.prepared_hours(source["episodes"], config, source["task"])
    adapter = QuorumRptd(quorum)
    banks = policy_banks(methods)
    errors = {name: [] for name in methods}
    audit_counts, publication_counts = Counter(), Counter()
    undefined_hours = 0
    path_hash = hashlib.sha256()
    for t, (row, ep, target) in enumerate(zip(prepared, source["episodes"], truth)):
        h = t - warmup
        in_window = start <= h < stop
        coded = [None] * 6
        for i, v in zip(row["order"], row["values"]):
            coded[i] = v
        rptd = adapter.finish([None if v is None else v / config["q_y"] for v in coded])
        undefined_hours += int(rptd["reason"].startswith("UNDEFINED"))
        outputs = {"RPTD": rptd["aggregate"]}
        receipts = {}
        for name, states in banks.items():
            outputs[name], events = locked_release(name, states, t, row, ep, config, synthetic)
            if in_window:
                audit_counts[name] += len(events)
            check(len(events) <= ep["capacity"] and (not events or ep["anchor"] is not None),
                  "Audit issued without capacity or reference")
            receipts[name] = "|".join(events)
        common = target is not None and all(outputs[name] is not None for name in methods)
        if in_window:
            publication_counts.update(name for name in methods if outputs[name] is not None)
            if common:
                for name in methods:
                    errors[name].append(abs(outputs[name] - target))
        if not synthetic:
            path_hash.update(json.dumps([coded, outputs, receipts], separators=(",", ":")).encode())
    return dict(site=site, seed_index=index, seed=seed, regime=regime, quorum=quorum, warmup=warmup,
                planned=planned, first_scoring_hour=start, stop_exclusive=stop,
                common_hours=len(errors["Equal"]), drift_workers="|".join(map(str, roster)),
                rptd_undefined_hours=undefined_hours, observed_path_sha256=path_hash.hexdigest() if not synthetic else "",
                **{f"mae_{m}": statistics.fmean(errors[m]) for m in methods},
                **{f"audits_{m}": audit_counts[m] for m in methods},
                **{f"published_{m}": publication_counts[m] for m in methods})


def observed_coverage_rows(summary):
    """Render the observed quorum scores and CAIRSENSE exclusions shared by both table versions."""
    lines = [r"% Use inside a seven-column tabular; requires booktabs.",
             r"\multicolumn{7}{l}{\textit{Observed deployment hours, common support}}\\",
             r"Site & Quorum & Common/planned & Equal & Binary Hold & Graded Hold & RPTD\\", r"\midrule"]
    for row in summary["metrics"]:
        if row["regime"] == "observed":
            vals = [SITES[row["site"]], str(row["quorum"]), f"{row['common_hours']}/{row['window_hours']}"]
            lines.append(" & ".join(vals + [f"{row['mae'][m]:.3f}" for m in OBSERVED]) + r"\\")
    lines.extend([r"\midrule", r"\multicolumn{7}{l}{\textit{CAIRSENSE: 1,493 unscored of 3,024 planned hours}}\\",
                  r"\multicolumn{4}{l}{First applicable raw-data reason} & Hours & \% unscored & \% planned\\"])
    for row in summary["cairsense_losses"]["categories"]:
        label = CAUSES[row["reason"]]
        lines.append(r"\multicolumn{4}{l}{" + label + "} & " +
                     f"{row['hours']} & {row['pct_excluded']:.2f} & {row['pct_planned']:.2f}" + r"\\")
    return lines


def latex_rows(summary):
    """Render the observed and coverage sections followed by the original wide-range drift results."""
    lines = observed_coverage_rows(summary)
    lines.extend([r"\midrule", r"\multicolumn{7}{l}{\textit{Injected four-device drift on real noise and missingness, quorum 2}}\\",
                  r"Site & Common/window & Equal & RPTD & Beta-Rate & Binary Hold & History\\"])
    for row in summary["metrics"]:
        if row["regime"] == "drift":
            vals = [SITES[row["site"]], f"{row['common_hours']}/{row['window_hours']}"]
            lines.append(" & ".join(vals + [f"{row['mae'][m]:.3f}" for m in INJECTED]) + r"\\")
    lines.extend([r"\midrule", r"\multicolumn{7}{l}{\textit{History minus comparator, paired MAE difference and 95\% Student interval}}\\",
                  r"Site & \multicolumn{2}{l}{Comparator} & Difference & \multicolumn{3}{l}{95\% CI}\\"])
    for row in summary["paired"]:
        comparator = row["comparison"].split(" - ")[1].replace("BetaRate", "Beta-Rate")
        lines.append(SITES[row["site"]] + r" & \multicolumn{2}{l}{" + comparator + "} & " +
                     f"{row['difference']:+.3f}" + r" & \multicolumn{3}{l}{" +
                     f"[{row['lower']:+.3f}, {row['upper']:+.3f}]" + r"}\\")
    return "\n".join(lines) + "\n"


def run_site_seed(arguments):
    """Replay both observed release thresholds and one matched injected-drift case."""
    prepared_dir, site, index, seed = arguments
    source = transfer.load_source(site, 'evaluation', 2, seed, prepared_dir)
    truth = [episode['anchor'] for episode in source['episodes']]
    observed = [run_regime(site, index, seed, source, truth, (), None, quorum) for quorum in (2, 3)]
    check(observed[0]['observed_path_sha256'] == observed[1]['observed_path_sha256'],
          f'Observed trajectories differ by quorum: {site}/{index}')
    injected, roster, draws = inject_drift(site, seed, source)
    return [*observed, run_regime(site, index, seed, injected, truth, roster, draws, 2)]


def summarize(seed_rows, causes, originals, m3_archive):
    """Match observed seeds to Table 4 and check aggregate drift results and intervals."""
    results, comparisons = [], []
    critical = student_critical(.975, 31)
    for site in SITES:
        for regime, quorum in (('observed', 2), ('observed', 3), ('drift', 2)):
            method_names = OBSERVED if regime == 'observed' else INJECTED
            group = [row for row in seed_rows
                     if (row['site'], row['regime'], row['quorum']) == (site, regime, quorum)]
            expected_seed_rows = originals[site]['seeds']
            check([row['seed'] for row in group] == [row['seed'] for row in expected_seed_rows],
                  f'Incomplete pairing for {site}, {regime}, quorum {quorum}')
            check(len({row['common_hours'] for row in group}) == 1, 'Common support changed across seeds')
            for row, expected in zip(group, expected_seed_rows, strict=True):
                check(not row['rptd_undefined_hours'] and
                      all(row[f'published_{m}'] == row['common_hours'] for m in method_names),
                      'Publication/scoring support changed')
                if regime == 'observed':
                    baseline = expected['prototype']
                    check(row['common_hours'] == baseline['common_hours'], 'Table 4 common support changed')
                    for name in method_names:
                        key = 'RPTD1000' if name == 'RPTD' else name
                        check(math.isclose(row[f'mae_{name}'], baseline['mae'][key], rel_tol=0, abs_tol=1e-11),
                              f'Table 4 seed replay changed for {site}/{expected["index"]}/{name}')
            first, stop = group[0]['first_scoring_hour'], group[0]['stop_exclusive']
            means = {m: statistics.fmean(row[f'mae_{m}'] for row in group) for m in method_names}
            results.append(dict(site=site, regime=regime, quorum=quorum, seeds=len(group), window_start=first,
                                window_stop_exclusive=stop, window_hours=stop-first,
                                common_hours=group[0]['common_hours'], mae=means,
                                audits_per_seed={m: sorted({r[f'audits_{m}'] for r in group}) for m in method_names}))
            if regime == 'drift':
                expected = next(row for row in m3_archive['metrics']
                                if row['site'] == site and row['regime'] == 'drift')
                check(group[0]['common_hours'] == expected['common_hours'] and
                      all(math.isclose(means[m], expected['mae'][m], rel_tol=0, abs_tol=1e-10) for m in method_names),
                      f'Archived injected-drift results changed for {site}')
                for name in COMPARATORS:
                    left = [row['mae_History'] for row in group]
                    right = [row[f'mae_{name}'] for row in group]
                    interval = paired(left, right, critical)
                    crosscheck = independent_interval(left, right, critical)
                    expected = next(row for row in m3_archive['paired']
                                    if row['site'] == site and row['comparison'] == f'History - {name}')
                    check(all(abs(interval[k] - v) < 1e-11 for k, v in crosscheck.items()), 'Paired CI mismatch')
                    check(all(abs(interval[k] - expected[k]) < 1e-10 for k in ('difference', 'lower', 'upper')),
                          f'Archived paired interval changed: {site}/{name}')
                    comparisons.append(dict(site=site, comparison=f'History - {name}', n=32, df=31,
                                            **{k: interval[k] for k in ('difference', 'lower', 'upper')}))
    counts = Counter(row['reason'] for row in causes)
    excluded = len(causes) - counts['scored']
    reason_table = [dict(reason=code, hours=counts[code], pct_excluded=100*counts[code]/excluded,
                         pct_planned=100*counts[code]/len(causes)) for code in CAUSES]
    check(sum(r['hours'] for r in reason_table) == excluded, 'Missingness categories do not partition excluded hours')
    rptd_only = sum(r['table3_reference_available'] and r['table3_report_count'] == 2 for r in causes)
    losses = dict(planned=len(causes), scored=counts['scored'], excluded=excluded,
                  rptd_only_at_table3_input=rptd_only, categories=reason_table)
    check(losses == m3_archive['cairsense_losses'], 'Archived CAIRSENSE exclusion counts changed')
    return {'observed_encoded_interval': [0, 10000], 'drift_encoded_interval': [0, 100000],
            'metrics': results, 'paired': comparisons, 'cairsense_losses': losses}


def main():
    """Preserve the existing output arguments and select the current table or the historical comparator."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepared-dir', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=1, choices=range(1, 9))
    parser.add_argument('--output', type=Path, help='new JSON file; omit for stdout')
    parser.add_argument('--tex-output', type=Path, help='new LaTeX table rows')
    parser.add_argument('--historical-wide', action='store_true', help='reproduce the original wide-range 1.5-tolerance comparator')
    args = parser.parse_args()
    outputs = [p.resolve() for p in (args.output, args.tex_output) if p is not None]
    if len(set(outputs)) != len(outputs) or any(p.exists() for p in outputs):
        parser.error('--output and --tex-output must be distinct new files')
    if not args.historical_wide:
        # Import only for this CLI branch: both runners share the native M3 protocol functions above.
        import run_deployment_m3_prototype_range as prototype
        table4 = read_json(HERE / 'results/deployment_range_seed_metrics.json')
        seeds = prototype.replay_from_prepared(args.prepared_dir, args.jobs, table4)
        summary = prototype.summarize(seeds, table4, read_json(HERE / 'results/m3_archived_summary.json'))
        write_result(summary, args.output)
        if args.tex_output is not None:
            with args.tex_output.open('x', encoding='utf-8', newline='\n') as stream:
                stream.write(prototype.latex_rows(summary))
        return
    verify_prepared_directory(args.prepared_dir, SITES, quality=True)
    originals = read_json(HERE / 'results/deployment_range_seed_metrics.json')['sites']
    m3_archive = read_json(HERE / 'results/m3_archived_summary.json')
    tasks = [(args.prepared_dir, site, entry['index'], entry['seed'])
             for site in SITES for entry in originals[site]['seeds']]
    if args.jobs == 1:
        groups = list(map(run_site_seed, tasks))
    else:
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            groups = list(pool.map(run_site_seed, tasks))
    causes = read_json(args.prepared_dir / 'cairsense/hour_quality.json')
    summary = summarize([row for group in groups for row in group], causes, originals, m3_archive)
    write_result(summary, args.output)
    if args.tex_output is not None:
        with args.tex_output.open('x', encoding='utf-8') as stream:
            stream.write(latex_rows(summary))


if __name__ == '__main__':
    main()
