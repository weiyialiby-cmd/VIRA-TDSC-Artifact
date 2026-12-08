"""Regression tests for the M3 prototype range, fixed drift schedule and seed pairing."""

import math
import unittest

import run_deployment_m3_prototype_range as replay
import run_deployment_m3_supplement as m3
from native.data import read_json


class PrototypeRangeTests(unittest.TestCase):
    def test_shift_before_admission_and_paired_noise(self):
        """The same M3 streams shift present roster members before the native closed-interval gate."""
        seed = 'paired-boundaries'
        site = 'senseurcity'
        warmup, planned, start, _, _ = m3.SCHEDULES[site]
        source = {'episodes': [dict(reports=[90., 90., 90., 90., 90., None], anchor=10.)
                               for _ in range(warmup + planned)]}
        first, roster, noise = m3.inject_drift(site, seed, source, factor='1.5', historical_clip=False)
        second, same_roster, same_noise = m3.inject_drift(site, seed, source, factor='1.1', historical_clip=False)
        self.assertEqual((roster, noise), (same_roster, same_noise))
        for scenario, shift in ((first, 55.13), (second, 40.43)):
            self.assertEqual(scenario['episodes'][warmup + start - 1]['reports'], source['episodes'][0]['reports'])
            offered = scenario['episodes'][warmup + start]['reports']
            self.assertEqual(offered, [90. + shift if i in roster else 90. for i in range(5)] + [None])
        self.assertEqual(replay.offset_for(17.10, '1.1'), 18.81)

    def test_native_lock_and_receipts_at_encoded_endpoints(self):
        """Accept 0 and 10000, reject out-of-range offers, and suppress releases below quorum."""
        config = dict(workers=6, q_y=100, interval=[0, 10000], n_min=2, n_cap=6,
                      q_audit=.67, b_cap=2, tolerance=100., initial_reputation=.5,
                      q_omega=1000, omega_min=.05, gamma=2)
        offers = [[0., 100.004, 100.011, -.011, None, None], [None, 42., 100.011, None, None, None]]
        episodes = [dict(reports=row, anchor=0., selection_nonce='0'*32, capacity=2) for row in offers]
        locks = m3.transfer.prepared_hours(episodes, config, 'm3-boundary-test')
        banks, adapter = m3.policy_banks(m3.INJECTED), m3.QuorumRptd(2)
        self.assertEqual(set(locks[0]['order']), {0, 1})
        first, receipts, _ = replay.release_hour(0, episodes[0], locks[0], banks, adapter, config)
        self.assertTrue(all(value == 50. for value in first.values()))
        self.assertTrue(all(dict(events) == {0: 1, 1: 1} for events in receipts.values()))
        second, receipts, reason = replay.release_hour(1, episodes[1], locks[1], banks, adapter, config)
        self.assertEqual(reason, 'QUORUM_REJECTION')
        self.assertTrue(all(value is None for value in second.values()))
        self.assertTrue(all(not events for events in receipts.values()))

    def test_student_interval_uses_seed_pairs(self):
        """Compute a 31-df interval from within-seed differences with canceling large seed effects."""
        base = [100. * i for i in range(32)]
        ci = replay.paired_interval([b + (-1.)**i for i, b in enumerate(base)], base)
        self.assertEqual(ci['difference'], 0.)
        self.assertAlmostEqual(ci['upper'], 2.039513446396408 / math.sqrt(31))
        self.assertAlmostEqual(ci['lower'], -ci['upper'])

    def test_summary_rejects_mismatched_seed_identity(self):
        """A substituted seed cannot produce a paired interval even when the group still has 32 records."""
        rows = replay.load_seed_archive()
        rows[0]['seed'] = rows[2]['seed']
        with self.assertRaisesRegex(ValueError, 'Seed mismatch'):
            replay.summarize(rows, read_json(replay.RESULTS / 'deployment_range_seed_metrics.json'),
                             read_json(replay.RESULTS / 'm3_archived_summary.json'))


if __name__ == '__main__':
    unittest.main()
