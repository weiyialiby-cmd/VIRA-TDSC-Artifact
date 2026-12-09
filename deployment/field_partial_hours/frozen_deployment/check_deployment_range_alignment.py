"""Replay Table 4 at the compared admission bounds using verified local hourly inputs."""
import argparse
from fractions import Fraction
import json
import math
from pathlib import Path
import statistics

from native import epa, graded as feedback, transfer
from native.data import read_json, verify_prepared_directory
from native.rptd import QuorumRptd
from native.vira_cloud.wire import encode
from native.vira_cloud.statistics import paired, student_critical

HERE = Path(__file__).resolve().parent
SITES = {"senseurcity": (336, 672, 3), "cairsense": (0, 3024, 3), "epa_nc": (336, 2016, 2)}
METHODS = ("Equal", "BinaryHold", "GradedHold", "RPTD1000")
BASELINE_MAX = 100000
PROTOTYPE_MAX = 10000
READING_SCALE = 100
SEED_COUNT = 32


def load_hourly_inputs(prepared_dir, site):
    """Read the exact pre-encoding device means and scoring references for Table 4."""
    if site == "epa_nc":
        publisher = read_json(prepared_dir / "epa_nc/publisher_hours.json")
        rows = [{"timestamp": row["timestamp"], "reports": row["reports"],
                 "reference": row["reference_text"] if row["reference_available"]["main"] else None}
                for row in publisher["rows"][672:]]
        return rows, publisher
    directory = prepared_dir / site
    if site == "senseurcity":
        original = read_json(directory / "offline_hourly_inputs.json")[672:]
    else:
        original = read_json(directory / "hourly_inputs.json")
    return [{"timestamp": row["timestamp"], "reports": row["raw_means"] or [None] * 6,
             "reference": row["reference"]} for row in original], None


def extrema(readings):
    """Return observed extrema or nulls when a phase has no readings."""
    return {"min": float(min(readings)) if readings else None,
            "max": float(max(readings)) if readings else None}


def summarize_inputs(rows, encode, rptd_quorum):
    """Count physical outliers and encoded rejections separately on the same hourly panel."""
    devices, references = [], []
    rejected_count = rejected_hours = 0
    outside_count = negative_count = above_count = outside_hours = 0
    quorum_losses = {str(quorum): 0 for quorum in sorted({2, rptd_quorum})}
    for row in rows:
        if row["reference"] is not None:
            references.append(Fraction(row["reference"]))
        physical_outliers, rejected, baseline_count = [], [], 0
        for slot, reading in enumerate(row["reports"]):
            if reading is None:
                continue
            physical = Fraction(reading)
            encoded = encode(float(physical), READING_SCALE)
            devices.append(physical)
            baseline_count += 0 <= encoded <= BASELINE_MAX
            if physical < 0 or physical > 100:
                physical_outliers.append(slot)
                negative_count += physical < 0
                above_count += physical > 100
            if encoded < 0 or encoded > PROTOTYPE_MAX:
                rejected.append({"slot": slot, "ug_m3": float(physical), "encoded": encoded})
        outside_count += len(physical_outliers)
        outside_hours += bool(physical_outliers)
        admitted_count = baseline_count - sum(0 <= report["encoded"] <= BASELINE_MAX for report in rejected)
        for quorum in quorum_losses:
            quorum_losses[quorum] += admitted_count < int(quorum) <= baseline_count
        if physical_outliers or rejected:
            rejected_count += len(rejected)
            rejected_hours += bool(rejected)
    return {"calendar_hours": len(rows), "reports": len(devices), "outside_physical_count": outside_count,
            "below_zero_count": negative_count, "above_100_count": above_count,
            "outside_physical_share": outside_count / len(devices) if devices else None,
            "outside_physical_hours": outside_hours, "device_extrema_ug_m3": extrema(devices),
            "reference_hours": len(references), "reference_extrema_ug_m3": extrema(references),
            "encoded_rejected_count": rejected_count,
            "encoded_rejected_share": rejected_count / len(devices) if devices else None,
            "encoded_rejected_hours": rejected_hours,
            "hours_lost_to_quorum": quorum_losses}


def replay_profile(site, source, upper_bound, rptd_quorum):
    """Rebuild admission and locks, then run the original feedback and RPTD algorithms."""
    config = dict(source["config"], interval=[0, upper_bound])
    source = dict(source, config=config)
    episodes = source["episodes"]
    prepared = transfer.prepared_hours(episodes, config, source["task"])
    if site == "epa_nc":
        equal = epa.replay_method(source, None, 0., "B", prepared=prepared)
    else:
        equal = transfer.replay(episodes, config, source["task"], transfer.DIRECT["Equal"], prepared=prepared)
    traces = {"Equal": equal}
    for method in ("BinaryHold", "GradedHold"):
        executor = epa.replay_method if site == "epa_nc" else feedback.replay_feedback
        traces[method] = executor(source, feedback.METHODS[method], 0., "B", prepared=prepared)
    rptd = QuorumRptd(rptd_quorum)
    rptd_outputs = []
    for hour in prepared:
        reports = [None] * 6
        for slot, encoded in zip(hour["order"], hour["values"], strict=True):
            reports[slot] = encoded / config["q_y"]
        rptd_outputs.append(rptd.finish(reports)["aggregate"])
    return {**{method: trace["outputs"] for method, trace in traces.items()}, "RPTD1000": rptd_outputs}, traces


def score_profile(outputs, references, start, fixed_hours=None):
    """Count publication over planned hours and score all methods on common supported hours."""
    if any(len(outputs[method]) != len(references) for method in METHODS):
        raise ValueError("Original clock and replay output lengths disagree")
    evaluation = range(start, len(references))
    common = {hour for hour in evaluation if references[hour] is not None
              and all(outputs[method][hour] is not None for method in METHODS)}
    scored = sorted(common if fixed_hours is None else common & fixed_hours)
    published = {method: sum(outputs[method][hour] is not None for hour in evaluation) for method in METHODS}
    mae = {method: statistics.fmean(abs(outputs[method][hour] - references[hour]) for hour in scored)
           if scored else None for method in METHODS}
    return dict(published=published, common_hours=len(scored), mae=mae), common


def summarize_seed_scores(scores, planned):
    """Average seed MAEs after scoring each seed and retain per-method publication counts."""
    first = scores[0]
    if any((row["published"], row["common_hours"]) != (first["published"], first["common_hours"]) for row in scores):
        raise ValueError("Publication or common support varies with seed")
    return {**first, "publication_rate": {method: n / planned for method, n in first["published"].items()},
            "mae": {method: statistics.fmean(row["mae"][method] for row in scores) if first["common_hours"] else None
                    for method in METHODS}}


def difference(new, old):
    """Subtract matching metric trees, preserving undefined MAE on empty support."""
    return {key: difference(value, old[key]) if isinstance(value, dict) else
            None if value is None or old[key] is None else value - old[key] for key, value in new.items()}


def verify_seed(site, seed_index, profile, expected, scored, traces, start):
    """Compare replay support, MAE and completed audits with the saved seed record."""
    if (scored['common_hours'] != expected['common_hours']
            or scored['published'] != expected['published']
            or expected['evaluation_audits'] != {
                method: sum(event[0] >= start for event in trace['events'])
                for method, trace in traces.items()}
            or any(scored['mae'][method] is None or not math.isclose(scored['mae'][method], expected['mae'][method],
                   rel_tol=0, abs_tol=1e-11) for method in METHODS)):
        raise ValueError(f'Seed replay mismatch: {site}, seed index {seed_index}, {profile}')


def compare_site(prepared_dir, site, seed_rows):
    """Replay both ranges for every seed and compare on individual and common supports."""
    warmup, planned, rptd_quorum = SITES[site]
    rows, publisher = load_hourly_inputs(prepared_dir, site)
    if (len(rows) != warmup + planned or
            [row['index'] for row in seed_rows] != list(range(SEED_COUNT))):
        raise ValueError(f'Unexpected hour count or seed sequence for {site}')
    references = [None if row['reference'] is None else float(Fraction(row['reference'])) for row in rows]
    scores = {'original': [], 'prototype': []}
    matched_scores = {'original': [], 'prototype': []}
    for seed_row in seed_rows:
        seed = seed_row['seed']
        source = (epa.load_source('main', 2, seed, publisher) if site == 'epa_nc'
                  else transfer.load_source(site, 'evaluation', 2, seed, prepared_dir))
        config = source['config']
        if ((source['evaluation_start'], config['q_y'], config['interval'], config['n_min'], config['n_cap'])
                != (warmup, READING_SCALE, [0, BASELINE_MAX], 2, config['workers'])
                or source['timestamps'] != [row['timestamp'] for row in rows]
                or [episode['anchor'] for episode in source['episodes']] != references):
            raise ValueError(f'Unexpected replay range, clock, quorum, or reference for {site}')
        estimates, support = {}, {}
        for profile, bound in [('original', BASELINE_MAX), ('prototype', PROTOTYPE_MAX)]:
            outputs, traces = replay_profile(site, source, bound, rptd_quorum)
            scored, common_hours = score_profile(outputs, references, warmup)
            verify_seed(site, seed_row['index'], profile, seed_row[profile], scored, traces, warmup)
            scores[profile].append(scored)
            estimates[profile], support[profile] = outputs, common_hours
        matched = support['original'] & support['prototype']
        for profile, outputs in estimates.items():
            matched_scores[profile].append(score_profile(outputs, references, warmup, matched)[0])
    original, bounded = (summarize_seed_scores(scores[profile], planned)
                         for profile in ('original', 'prototype'))
    matched_before, matched_after = (summarize_seed_scores(matched_scores[profile], planned)
                                     for profile in ('original', 'prototype'))
    critical = student_critical(.975, SEED_COUNT - 1)
    differences = paired([row['mae']['BinaryHold'] for row in scores['prototype']],
                         [row['mae']['Equal'] for row in scores['prototype']], critical)
    return {
        'warmup': summarize_inputs(rows[:warmup], encode, rptd_quorum),
        'evaluation': summarize_inputs(rows[warmup:], encode, rptd_quorum),
        'replay': {'seeds': len(seed_rows), 'planned_hours': planned, 'rptd_quorum': rptd_quorum,
                   'original': original, 'prototype': bounded, 'delta': difference(bounded, original),
                   'binary_hold_minus_equal': differences,
                   'matched_support': {'hours': matched_after['common_hours'],
                                       'original_mae': matched_before['mae'],
                                       'prototype_mae': matched_after['mae'],
                                       'mae_delta': difference(matched_after['mae'], matched_before['mae'])}},
    }


def write_result(payload, output):
    """Emit finite summary JSON, refusing an existing output file."""
    serialized = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + '\n'
    if output is None:
        print(serialized, end='')
    else:
        with output.open('x', encoding='utf-8') as stream:
            stream.write(serialized)


def main():
    """Validate local inputs, replay requested sites, and emit aggregate evidence only."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepared-dir', type=Path, required=True)
    parser.add_argument('--site', choices=('all', *SITES), default='all')
    parser.add_argument('--output', type=Path, help='new JSON file; omit for stdout')
    args = parser.parse_args()
    sites = SITES if args.site == 'all' else (args.site,)
    verify_prepared_directory(args.prepared_dir, sites)
    stored = read_json(HERE / 'results/deployment_range_seed_metrics.json')['sites']
    write_result({'qy': READING_SCALE, 'original_encoded_interval': [0, BASELINE_MAX],
                  'prototype_encoded_interval': [0, PROTOTYPE_MAX],
                  'sites': {site: compare_site(args.prepared_dir, site, stored[site]['seeds'])
                            for site in sites}}, args.output)


if __name__ == '__main__':
    main()
