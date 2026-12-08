"""Verify the published deployment tables from aggregate results, without sensor inputs."""

import argparse
import csv
import math
from pathlib import Path
import statistics

from check_deployment_range_alignment import HERE, METHODS, SITES
from native.data import read_json
from native.vira_cloud.statistics import independent_interval, paired, student_critical
from run_deployment_m3_supplement import COMPARATORS, latex_rows
import run_deployment_m3_prototype_range as prototype_m3

RESULTS = HERE / 'results'
SITE_LABELS = dict(senseurcity='SensEURCity', cairsense='CAIRSENSE', epa_nc='EPA NC')


def check(condition, message):
    """Reject an inconsistent published result independently of optimization flags."""
    if not condition:
        raise ValueError(message)


def same_number(left, right):
    """Allow only insignificant rounding from independent aggregate recomputation."""
    return math.isclose(left, right, rel_tol=0, abs_tol=1e-11)


def checked_table4(archive):
    """Regenerate Table 4 from the 96 released per-seed method summaries."""
    rows = []
    check(archive['prototype_encoded_interval'] == [0, 10000] and archive['qy'] == 100,
          'Table 4 admission profile mismatch')
    for site, label in SITE_LABELS.items():
        record = archive['sites'][site]
        planned = SITES[site][1]
        seeds = record['seeds']
        check([seed['index'] for seed in seeds] == list(range(32)) and
              len({seed['seed'] for seed in seeds}) == 32, f'{site}: expected 32 paired seed summaries')
        for profile in ('original', 'prototype'):
            samples = [seed[profile] for seed in seeds]
            expected = record[profile]
            means = {method: statistics.fmean(sample['mae'][method] for sample in samples)
                     for method in METHODS}
            check(all(same_number(means[method], expected['mae'][method]) for method in METHODS) and
                  all(sample['common_hours'] == expected['common_hours'] and
                      sample['published'] == expected['published'] for sample in samples),
                  f'{site}: aggregate mismatch at {profile}')
            critical = student_critical(.975, 31)
            interval = paired([sample['mae']['BinaryHold'] for sample in samples],
                              [sample['mae']['Equal'] for sample in samples], critical)
            check(all(same_number(interval[k], expected['paired'][k]) for k in ('difference', 'lower', 'upper')),
                  f'{site}: paired contrast mismatch at {profile}')
        equal, binary, graded, rptd = (record['prototype']['mae'][method] for method in METHODS)
        gain = 100*(equal - binary)/equal
        gap = 100*(binary - rptd)/rptd
        rows.append(' & '.join((label, f"{record['prototype']['common_hours']} / {planned}",
                               f'{equal:.6f}', f'{binary:.6f}', f'{graded:.6f}', f'{rptd:.6f}',
                               f'{gain:.2f}', '$' + f'{gap:+.2f}' + '$')) + r'\\')
    return '\n'.join(rows)+'\n'


def checked_epa():
    """Regenerate the two EPA rows from the corrected public quorums and seed scores."""
    with (RESULTS / 'epa_audit_seed_mae.csv').open(newline='', encoding='utf-8') as stream:
        all_rows = list(csv.DictReader(stream))
    rows = []
    for quorum in (2, 3):
        group = [row for row in all_rows if int(row['quorum']) == quorum]
        ordered = {}
        for method in ('BinaryHold', 'GradedHold'):
            values = sorted((row for row in group if row['method'] == method), key=lambda row: int(row['index']))
            check([int(row['index']) for row in values] == list(range(32)), 'EPA seed set mismatch')
            ordered[method] = values
        check([row['seed'] for row in ordered['BinaryHold']] == [row['seed'] for row in ordered['GradedHold']],
              'EPA hold variants must use matched seeds')
        common = {int(row['common']) for row in group}
        rptd = {float(row['rptd_mae']) for row in group}
        check(len(common) == len(rptd) == 1, 'EPA support or RPTD changed across seeds')
        binary, graded = [statistics.fmean(float(row['mae']) for row in ordered[m])
                           for m in ('BinaryHold', 'GradedHold')]
        rows.append(rf'{quorum} & {common.pop()} & {binary:.6f} & {graded:.6f} & {rptd.pop():.6f}\\')
    return '\n'.join(rows)+'\n'


def checked_m3(archive):
    """Verify the historical wide-range comparator and its original six paired intervals."""
    historical = read_json(RESULTS / 'm3_archived_summary.json')
    with (RESULTS / 'deployment_m3_pairs.csv').open(newline='', encoding='utf-8') as stream:
        pair_rows = list(csv.DictReader(stream))
    merged = prototype_m3.observed_metrics(archive)
    for site in ('senseurcity', 'cairsense'):
        record = archive['sites'][site]
        separate = next(row for row in historical['metrics'] if row['site'] == site and row['regime'] == 'drift')
        merged.append(separate)
        for comparator in COMPARATORS:
            rows = sorted((row for row in pair_rows if row['site'] == site and row['comparator'] == comparator),
                          key=lambda row: int(row['seed_index']))
            check([row['seed'] for row in rows] == [row['seed'] for row in record['seeds']],
                  f'M3 seed pairing changed: {site}/{comparator}')
            history = [float(row['history_mae']) for row in rows]
            baseline = [float(row['comparator_mae']) for row in rows]
            check(all(same_number(a - b, float(row['difference']))
                      for a, b, row in zip(history, baseline, rows, strict=True)), 'M3 per-seed delta mismatch')
            check(same_number(statistics.fmean(history), separate['mae']['History']) and
                  same_number(statistics.fmean(baseline), separate['mae'][comparator]),
                  'M3 archived drift mean mismatch')
            interval = independent_interval(history, baseline, student_critical(.975, 31))
            expected = next(row for row in historical['paired']
                            if row['site'] == site and row['comparison'] == f'History - {comparator}')
            check(all(same_number(interval[k], expected[k]) for k in ('difference', 'lower', 'upper')),
                  f'M3 paired interval changed: {site}/{comparator}')
    return latex_rows({**historical, 'metrics': merged})


def check_summary_values(expected, actual, field='M3 summary'):
    """Require the same field types, keys, sequence order and values, allowing roundoff in floats."""
    check(type(actual) is type(expected), f'{field}: type differs')
    if isinstance(expected, dict):
        check(actual.keys() == expected.keys(), f'{field}: fields differ')
        for key in expected:
            check_summary_values(expected[key], actual[key], f'{field}/{key}')
    elif isinstance(expected, list):
        check(len(actual) == len(expected), f'{field}: length differs')
        for index, (left, right) in enumerate(zip(expected, actual, strict=True)):
            check_summary_values(left, right, f'{field}/{index}')
    else:
        check(same_number(actual, expected) if isinstance(expected, float) else actual == expected,
              f'{field}: value differs')


def checked_prototype_m3(table4):
    """Rebuild the two prototype drift panels from all 128 seed records and verify the public summary."""
    expected = read_json(RESULTS / (prototype_m3.BASENAME + '_summary.json'))
    seed_rows = prototype_m3.load_seed_archive()
    summary = prototype_m3.summarize(seed_rows, table4, read_json(RESULTS / 'm3_archived_summary.json'))
    check_summary_values(expected, summary)
    return prototype_m3.latex_rows(summary)


def main():
    """Verify all released field tables, including both prototype drift panels and the historical comparator."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, help='new directory for verified LaTeX rows')
    args = parser.parse_args()
    archive = read_json(RESULTS / 'deployment_range_seed_metrics.json')
    rows = {'deployment_table_rows.tex': checked_table4(archive),
            'epa_quorum_table_rows.tex': checked_epa(),
            'deployment_m3_rows.tex': checked_m3(archive),
            prototype_m3.BASENAME + '_rows.tex': checked_prototype_m3(archive)}
    for name, regenerated in rows.items():
        check(regenerated.splitlines() == (RESULTS / name).read_text(encoding='utf-8').splitlines(),
              f'Published rows differ from the verified values: {name}')
    if args.output_dir is not None:
        args.output_dir.mkdir(parents=True, exist_ok=False)
        for name, regenerated in rows.items():
            with (args.output_dir / name).open('x', encoding='utf-8', newline='\n') as stream:
                stream.write(regenerated)
    print('Table 4 and Appendix Tables 10 and 11 passed, including both prototype M3 drift panels, '
          '12 paired intervals and the historical comparator.')


if __name__ == '__main__':
    main()
