"""Regression checks for paired audit streams, timing of weights, and native selection."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import equal_budget_replay as replay
import run_common_drift as common


class EqualBudgetReplayTests(unittest.TestCase):
    """Check the cumulative rule separately from both audit sampling modes."""

    @classmethod
    def setUpClass(cls):
        """Use the current study adapter, extracting the paper bundle if necessary."""
        project = common.HERE.parents[1]
        if not (project / common.STUDY).is_dir():
            temporary = TemporaryDirectory()
            cls.addClassCleanup(temporary.cleanup)
            project = Path(temporary.name).resolve()
            common.unpack_sources(common.HERE / "common_drift_inputs.zip", project)
        _, cls.adapter, cls.protocol, _ = common.load_study(project)
        cls.config = cls.protocol.config_for(3, 1)
        episodes = [dict(reports=[48.0, 50.0, 54.0], anchor=50.0, selection_nonce=str(t))
                    for t in range(320)]
        cls.prepared = cls.adapter.prepare_rounds(episodes, cls.config, "receipt-regression")

    def test_cumulative_rate_updates_only_on_completed_binary_receipts(self):
        """The first pass and two failures yield exact posterior means without a clock."""
        rate = replay.BetaRate()
        self.assertEqual(rate.predict(), .5)
        for bit, expected in [(1, 2/3), (None, 2/3), (0, .5), (0, 2/5)]:
            rate.observe(bit)
            self.assertEqual(rate.predict(), expected)
        with self.assertRaises(ValueError):
            rate.observe(3)
        self.assertEqual(rate.predict(), 2/5)

    def test_fixed_stream_locks_match_equal_and_aggregates_use_prior_receipts(self):
        """All four policies consume the native Equal events and use only earlier receipts."""
        equal_events = self.adapter.simulate(self.prepared, self.config, 'Equal', None)['events']
        expected = [(e['i'], e['bit']) for e in equal_events]
        shared = replay.equal_audit_stream(self.prepared, self.config, self.adapter)
        self.assertEqual(shared, expected)
        for method in replay.POLICIES:
            with self.subTest(method=method):
                outputs, receipts, weights = replay.simulate_policy(
                    self.prepared, self.config, self.adapter, self.protocol, method, shared)
                self.assertEqual(receipts, expected)
                self.assertEqual(outputs[0], (48 + 50 + 54) / 3)
                self.assertEqual(len(weights), 3)
        # One selected fail in round 318 changes round 319; its receipt cannot affect
        # the weight already committed for the release of that same round.
        scripted = [(1, 1)] * 318 + [(2, 0), (0, 1)]
        outputs, _, weights = replay.simulate_policy(
            self.prepared, self.config, self.adapter, self.protocol, 'beta_rate', scripted)
        integer_weight = self.adapter.original_runner.integer_weight
        expected_weights = [integer_weight(r, 1000, .05, 2) for r in (.5, 319/320, 1/3)]
        self.assertEqual(weights, expected_weights)
        self.assertEqual(outputs[319], sum(w*v for w,v in zip(weights, [48,50,54]))/sum(weights))

    def test_native_policies_reproduce_original_round_outputs_and_receipts(self):
        """Match the original simulator on all worker IDs, bits and releases of a short trace."""
        for method in ('hold', 'history', 'window'):
            with self.subTest(method=method):
                original = self.adapter.simulate(self.prepared, self.config, method.title(),
                                                 self.protocol.PLAN['methods'][method.title()])
                outputs, receipts, _ = replay.simulate_policy(
                    self.prepared, self.config, self.adapter, self.protocol, method)
                self.assertEqual(outputs, original['outputs'])
                self.assertEqual(receipts, [(e['i'], e['bit']) for e in original['events']])

    def test_beta_native_matches_original_lock_and_worker_posterior(self):
        """Rebuild full lock bytes and the Beta posterior independently on 32 native rounds."""
        prepared = self.prepared[:32]
        outputs, receipts, _ = replay.simulate_policy(
            prepared, self.config, self.adapter, self.protocol, 'beta_rate')
        task = 'receipt-regression'
        reports = [48, 50, 54]
        observations = [[] for _ in reports]
        for t, r in enumerate(prepared):
            weights = [self.adapter.original_runner.integer_weight((1 + sum(bits))/(2 + len(bits)),
                                                                   1000, .05, 2) for bits in observations]
            entries = [(r['pids'][i], self.adapter.digest(['numerical-logical-report', task, t, i, v]), weights[i])
                       for i, v in zip(r['order'], r['values'], strict=True)]
            root = self.adapter.lock_root(task, t, entries)
            result = self.adapter.original_runner.select_native(task, t, [e[0] for e in entries], root,
                                                                50.0, str(t), self.config)
            selected_pid, = result.selected_pids
            worker, = (i for i in r['order'] if r['pids'][i] == selected_pid)
            bit = int(abs(reports[worker] - 50) <= 2)
            self.assertEqual(receipts[t], (worker, bit))
            self.assertEqual(outputs[t], sum(w*x for w,x in zip(weights, reports))/sum(weights))
            observations[worker].append(bit)
        self.assertEqual({b for bits in observations for b in bits}, {0, 1})


if __name__ == '__main__':
    unittest.main()
