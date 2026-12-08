"""Reproduce Appendix Table 10 from verified EPA NC publisher-hourly inputs."""

import argparse
import csv
from fractions import Fraction
import math
from pathlib import Path
import statistics

from check_deployment_range_alignment import (
    HERE, PROTOTYPE_MAX, load_hourly_inputs, replay_profile, score_profile, write_result,
)
from native import epa
from native.data import verify_prepared_directory


def compare_quorum(quorum, publisher, references, archive):
    """Run both EPA Hold methods and RPTD from warm-up and verify each corrected seed."""
    seed_values = []
    for index in range(32):
        binary = archive[quorum, index, 'BinaryHold']
        source = epa.load_source('main', 2, binary['seed'], publisher)
        source['config']['n_min'] = quorum
        outputs, traces = replay_profile('epa_nc', source, PROTOTYPE_MAX, quorum)
        scored, _ = score_profile(outputs, references, source['evaluation_start'])
        for method in ('BinaryHold', 'GradedHold'):
            expected = archive[quorum, index, method]
            if (expected['seed'] != binary['seed'] or
                    any(value != int(expected['published']) for value in scored['published'].values()) or
                    scored['common_hours'] != int(expected['common']) or
                    sum(event[0] >= source['evaluation_start'] for event in traces[method]['events'])
                    != int(expected['evaluation_audits']) or
                    not math.isclose(scored['mae'][method], float(expected['mae']), rel_tol=0, abs_tol=1e-11) or
                    not math.isclose(scored['mae']['RPTD1000'], float(expected['rptd_mae']),
                                     rel_tol=0, abs_tol=1e-11)):
                raise ValueError(f'Appendix Table 10 seed mismatch at quorum {quorum}, seed {index}, {method}')
        seed_values.append(scored)
    return {'quorum': quorum, 'planned_hours': len(references) - source['evaluation_start'],
            'published': seed_values[0]['published']['Equal'], 'common_hours': seed_values[0]['common_hours'],
            'mae': {method: statistics.fmean(row['mae'][method] for row in seed_values)
                    for method in ('BinaryHold', 'GradedHold', 'RPTD1000')}}


def main():
    """Load local EPA inputs and emit both publication-threshold rows as aggregate JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepared-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, help='new JSON file; omit for stdout')
    args = parser.parse_args()
    verify_prepared_directory(args.prepared_dir, {'epa_nc'})
    rows, publisher = load_hourly_inputs(args.prepared_dir, 'epa_nc')
    references = [None if row['reference'] is None else float(Fraction(row['reference'])) for row in rows]
    with (HERE / 'results/epa_audit_seed_mae.csv').open(encoding='utf-8', newline='') as stream:
        archive = {(int(row['quorum']), int(row['index']), row['method']): row for row in csv.DictReader(stream)}
    results = [compare_quorum(quorum, publisher, references, archive) for quorum in (2, 3)]
    write_result({'encoded_interval': [0, PROTOTYPE_MAX], 'quorums': results}, args.output)


if __name__ == '__main__':
    main()
