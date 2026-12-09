"""Regression tests for minute coverage, independent references, audit updates and block pairing."""

import unittest
from fractions import Fraction


class MinuteMatchingTests(unittest.TestCase):
    def test_partial_hour_with_staggered_minutes_keeps_distinct_reference_means(self):
        """Two qualifying devices need not overlap for 45 minutes with each other."""
        from prepare_field_hours import summarize_minutes
        minutes = [([Fraction(t) if t < 45 else None, Fraction(2*t) if t >= 15 else None],
                    Fraction(t)) for t in range(60)]
        hour = summarize_minutes(minutes, 2)
        self.assertEqual(hour["device_minutes"], [45, 45])
        self.assertEqual(hour["joint_minutes"], 30)
        self.assertEqual(hour["reference"], "59/2")
        self.assertEqual(hour["paired_references"], ["22", "37"])
        self.assertEqual(hour["independent"], ["22", "74"])
        self.assertEqual(hour["control"], [None, None])

    def test_under_45_reference_minutes_preserves_device_reports(self):
        """A 44-minute reference suppresses scoring but cannot remove a 45-minute device report."""
        from prepare_field_hours import summarize_minutes
        hour = summarize_minutes([([Fraction(7), None], Fraction(3) if t < 44 else None)
                                  for t in range(45)], 2)
        self.assertEqual(hour["independent"], ["7", None])
        self.assertIsNone(hour["reference"])
        self.assertEqual(hour["paired"], [None, None])
        self.assertEqual(hour["reference_minutes"], 44)

    def test_independent_mean_includes_device_minutes_without_reference(self):
        """A report valid for 60 minutes uses all 60 in the primary analysis and 45 in the sensitivity."""
        from prepare_field_hours import summarize_minutes
        hour = summarize_minutes([([Fraction(t)], Fraction(11) if t < 45 else None)
                                  for t in range(60)], 1)
        self.assertEqual((hour["independent"], hour["paired"]), (["59/2"], ["22"]))
        empty = summarize_minutes([], 3)
        self.assertEqual(empty["device_minutes"], [0, 0, 0])
        self.assertIsNone(empty["reference"])


class AuditRuleTests(unittest.TestCase):
    def test_extracted_package_preserves_the_frozen_seed_order(self):
        """A bundle without the manuscript tree can replay the same ordered site seeds as the original evidence."""
        import csv
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from field_protocol import DATA, SITES, archived_seeds
        with (DATA/"seeds.csv").open(encoding="utf-8",newline="") as source:
            rows=list(csv.DictReader(source))
        with TemporaryDirectory() as empty, patch("field_protocol.CONTROL_RESULTS",Path(empty)):
            for site in SITES:
                expected=[r["seed"] for r in rows if r["site"]==site]
                self.assertEqual(len(expected),32)
                self.assertEqual(archived_seeds(site),expected)

    def test_binary_updates_and_neutral_initial_state(self):
        """An exact first update and the second opposite bit distinguish the three histories."""
        from replay_field_hours import WeightPolicy
        def after(method, bits):
            """Read the reliability through the same receipt API used in the field replay."""
            policy = WeightPolicy(method, 1)
            for t, bit in enumerate(bits):
                policy.observe(0, bit, float(bit), t)
            return policy.reputation(0, len(bits))
        for method, first, second in [("History", (.25, .75), .375),
                                      ("Beta11", (1/3, 2/3), .5),
                                      ("BetaHalf", (.25, .75), .5)]:
            self.assertEqual(after(method, []), .5)
            self.assertEqual(tuple(after(method, [bit]) for bit in (0, 1)), first)
            self.assertEqual(after(method, [1, 0]), second)

    def test_quorum_and_r5_precede_auditing(self):
        """Two legal reports publish only at quorum two, and a missing reference yields zero receipts."""
        from replay_field_hours import prepare_panel
        rows = [dict(independent=["1", "100", "100.01", None, None, None], reference=None)]
        _, locks = prepare_panel("cairsense", "regression", rows, "independent")
        self.assertEqual(sorted(locks[0]["values"]), [100, 10000])
        self.assertTrue(locks[0]["released"])
        self.assertEqual(locks[0]["count"], 0)
        self.assertLess(len(locks[0]["order"]), 3)


class SensitivityExportTests(unittest.TestCase):
    def test_unrelated_controls_cannot_turn_sensitivity_counts_into_series(self):
        """Duplicate control keys must leave one scalar per new-panel count."""
        from numbers import Integral
        import pandas as pd
        from field_protocol import METHODS
        from summarize_replay_metrics import minute_sensitivity
        base = dict(site="example", quorum=2, stage="B")
        hours = pd.DataFrame([dict(**base, panel=p, timestamp="2019-01-01", seeds_scored=32,
                                   **{"ae_"+m: 1. for m in METHODS}) for p in ("independent","paired")])
        metrics = pd.DataFrame([dict(**base, panel=p, method=m, slice="all", published=8, common_hours=7, common_mae=1.)
                                for p in ("control","control","independent","paired") for m in METHODS])
        row = minute_sensitivity(hours, metrics)[0]
        self.assertIsInstance(row["independent_published"], Integral)
        self.assertEqual(row["paired_scored"], 7)


class BlockPairingTests(unittest.TestCase):
    def test_natural_week_boundary_and_empty_day_are_preserved(self):
        """Sunday and Tuesday belong to distinct Monday-based weeks even with Monday missing."""
        import pandas as pd
        from time_block_statistics import calendar_block_maes
        frame = pd.DataFrame(dict(timestamp=["2020-05-17T23:00:00","2020-05-18T00:00:00",
                                             "2020-05-19T00:00:00","2020-05-19T01:00:00"],
                                  seeds_scored=[32,0,32,32], ae_Equal=[1,None,3,7], ae_History=[2,None,2,4]))
        weekly = calendar_block_maes(frame, ["Equal","History"], "week")
        self.assertEqual(weekly["block_start"].tolist(), ["2020-05-11","2020-05-18"])
        self.assertEqual(weekly["scored_hours"].tolist(), [1,2])
        self.assertEqual(weekly["ae_Equal"].tolist(), [1,5])
        self.assertEqual(weekly["ae_History"].tolist(), [2,3])

    def test_single_block_retains_difference_without_manufacturing_an_interval(self):
        """A single block supports a point estimate and sign count only."""
        from time_block_statistics import paired_summary
        result = paired_summary([-2.], bootstrap=True)
        self.assertEqual((result["units"], result["difference"], result["wins"]), (1,-2.,1))
        self.assertIsNone(result["t_lower"])
        self.assertIsNone(result["bootstrap_lower"])


if __name__ == "__main__":
    unittest.main()
