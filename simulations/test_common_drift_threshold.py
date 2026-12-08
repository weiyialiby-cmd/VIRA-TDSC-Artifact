"""Boundary regressions for the actual report preprocessor and saved-round verifier."""
import csv
import gzip
import hashlib
import io
import json
import sys
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_common_drift as replay


class AuditThresholdTests(unittest.TestCase):
    """Use both observed boundary pairs and their one-cent neighbours in either direction."""

    @classmethod
    def setUpClass(cls):
        """Prefer the project adapter, or extract the distributed adapter for a standalone run."""
        project = replay.HERE.parents[1]
        if not (project / replay.STUDY).is_dir():
            directory = TemporaryDirectory()
            cls.addClassCleanup(directory.cleanup)
            project = Path(directory.name).resolve()
            replay.unpack_sources(replay.HERE / "common_drift_inputs.zip", project)
        _, cls.adapter, cls.protocol, _ = replay.load_study(project)

    def test_executor_accepts_exactly_two_and_rejects_one_cent_more(self):
        """Read the native executor's prepared audit bit, aligned by its randomized PID order."""
        config = self.protocol.config_for(2, 1)
        for low, high in ((62.15, 64.15), (63.51, 65.51)):
            for reference, reports in ((low, [high, round(high + .01, 2)]),
                                       (high, [low, round(low - .01, 2)])):
                episode = dict(anchor=reference, reports=reports, selection_nonce="threshold-regression")
                prepared, = self.adapter.prepare_rounds([episode], config, "centigrid-boundary")
                with self.subTest(reference=reference, reports=reports):
                    self.assertEqual(dict(zip(prepared['order'], prepared['bits'])), {0: 1, 1: 0})

    def test_round_checker_enforces_both_sides_of_inclusive_threshold(self):
        """The saved-round checker must reject either type of wrongly recorded receipt."""
        for low, high in ((62.15, 64.15), (63.51, 65.51)):
            for reference, sign, boundary in ((low, 1, high), (high, -1, low)):
                for report, expected in ((boundary, 1), (round(boundary + sign * .01, 2), 0)):
                    with self.subTest(reference=reference, report=report):
                        replay.verify_round_receipt(report, reference, expected)
                        with self.assertRaises(ValueError):
                            replay.verify_round_receipt(report, reference, 1 - expected)

    def test_executor_keeps_finer_reference_precision_and_missing_reference(self):
        """Other adapter callers may supply a finer reference or run without a reference."""
        config = self.protocol.config_for(3, 1)
        episodes = [dict(anchor=anchor, reports=[60.15, 64.15, 64.16], selection_nonce='reference-grid')
                    for anchor in (62.154, None)]
        with_reference, without_reference = self.adapter.prepare_rounds(episodes, config, 'reference-grid')
        self.assertEqual(dict(zip(with_reference['order'], with_reference['bits'])), {0: 0, 1: 1, 2: 0})
        self.assertEqual(without_reference['bits'], [None, None, None])
        self.assertEqual(without_reference['count'], 0)

    def test_rescoring_rejects_tampered_receipt_before_aggregation(self):
        """Read a real gzip/CSV row through the standalone rescoring entry point."""
        with TemporaryDirectory() as folder:
            trajectory = Path(folder) / replay.TRACE
            with gzip.open(trajectory, 'wt', encoding='utf8', newline='') as stream:
                writer = csv.DictWriter(stream, fieldnames=replay.FIELDS)
                writer.writeheader()
                row = dict.fromkeys(replay.FIELDS, '0')
                row.update(world='w000', profile='control', audited_report='64.15', reference='62.15', audit_pass='0')
                writer.writerow(row)
            with self.assertRaisesRegex(ValueError, 'Incorrect audit receipt'):
                replay.load_trajectory(trajectory)

    def test_rescoring_checks_each_new_policy_receipt_against_its_own_report(self):
        """Hold and Window have individual selections; their saved verdicts must also match the reference."""
        with TemporaryDirectory() as directory:
            trajectory = Path(directory) / replay.TRACE
            for policy in ("hold", "window"):
                row = dict.fromkeys(replay.FIELDS, '0')
                row.update(world='w000', profile='control', reference='62.15', audited_report='64.15', audit_pass='1')
                for method in ("hold", "window"):
                    row[f'{method}_audited_report'] = '64.16'
                    row[f'{method}_audit_pass'] = '0'
                row[f'{policy}_audit_pass'] = '1'
                with self.subTest(policy=policy):
                    with gzip.open(trajectory, 'wt', encoding='utf8', newline='') as stream:
                        writer = csv.DictWriter(stream, fieldnames=row)
                        writer.writeheader()
                        writer.writerow(row)
                    with self.assertRaisesRegex(ValueError, 'Incorrect audit receipt'):
                        replay.load_trajectory(trajectory)


class HistoricalReplayComparisonTests(unittest.TestCase):
    """Exercise both comparisons with the same reports and the observed w004 round-25 discrepancy."""

    def test_roundoff_does_not_create_an_invariant_error_or_a_spurious_trajectory(self):
        """A one-ULP RPTD change in a real row leaves all published decisions identical."""
        current = replay.HERE / replay.TRACE
        rounds = gzip.decompress(current.read_bytes())
        observed_row = next(line for line in rounds.splitlines() if line.startswith(b'w004,control,0,25,'))
        columns = observed_row.split(b',')
        rptd_column = rounds.partition(b'\n')[0].split(b',').index(b'rptd')
        archived = b'48.95983370101802'
        local = b'48.95983370101803'
        # Start with both reported representations regardless of which Python produced the local fixture.
        columns[rptd_column] = archived
        historical_rounds = rounds.replace(observed_row, b','.join(columns), 1)
        columns[rptd_column] = local
        local_rounds = rounds.replace(observed_row, b','.join(columns), 1)
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            baseline = folder / 'historical.zip'
            with zipfile.ZipFile(baseline, 'w') as archive:
                archive.writestr(replay.TRACE, gzip.compress(historical_rounds, compresslevel=1, mtime=0))
            rerun = folder / replay.TRACE
            rerun.write_bytes(gzip.compress(local_rounds, compresslevel=1, mtime=0))
            report = folder / 'common_drift_threshold_history.json'
            with self.subTest(entry='comparison'):
                replay.compare_edition7(baseline, rerun, report)
                self.assertEqual(json.loads(report.read_text())['affected_trajectories'], [])
            with self.subTest(entry='same output directory'), patch.object(
                sys, 'argv', ['run_common_drift.py', '--compare-edition7', str(baseline), '--output-dir', str(folder)]
            ):
                replay.main()
                history = json.loads(report.read_text())
                self.assertEqual(history['corrected_rounds_sha256'], hashlib.sha256(rerun.read_bytes()).hexdigest())
                self.assertEqual(history['affected_trajectories'], [])

    def test_historical_comparison_rejects_material_or_discrete_changes(self):
        """Only RPTD gets rounding tolerance; the audit identity, bit and exact threshold remain bound."""
        previous = dict.fromkeys(replay.FIELDS, '0')
        previous.update(world='w004', profile='control', round='25', audited_id='9',
                        reference='62.15', audited_report='64.16', rptd='48.95983370101802')
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            baseline = folder / 'historical.zip'
            with zipfile.ZipFile(baseline, 'w') as archive:
                archive.writestr(replay.TRACE, self.compressed_row(previous))
            for field, replacement, error in (
                ('rptd', '48.95983370111802', 'audit-independent estimate changed'),
                ('equal', '0.00000000000001', 'audit-independent estimate changed'),
                ('audited_id', '8', 'exact boundary'),
                ('audit_pass', '1', 'exact boundary'),
            ):
                with self.subTest(field=field):
                    rerun = folder / replay.TRACE
                    rerun.write_bytes(self.compressed_row(dict(previous, **{field: replacement})))
                    with self.assertRaisesRegex(ValueError, error):
                        replay.compare_edition7(baseline, rerun, folder / 'history.json')

    @staticmethod
    def compressed_row(row):
        """Encode a one-round counterexample in the same CSV/gzip format as the replay."""
        stream = io.StringIO(newline='')
        writer = csv.DictWriter(stream, fieldnames=replay.FIELDS)
        writer.writeheader()
        writer.writerow(row)
        return gzip.compress(stream.getvalue().encode('utf8'))


if __name__ == "__main__":
    unittest.main()
