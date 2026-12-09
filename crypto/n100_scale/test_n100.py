"""Exercise the public metadata checks in memory without running a protected session."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import verify_n100 as check
from n100_evidence import cost_statistics


class CompactEvidenceTests(unittest.TestCase):
    """Use shipped measurements as fixtures and corrupt one field per rejection test."""

    def test_three_repetitions_match_the_published_history_median(self):
        """Use all three measured History sessions to check the six-round clock."""
        rows = check.read_json(check.EVIDENCE / "n100_costs.json")["scale_sessions"]
        medians = cost_statistics(rows, 100, "A-History")
        self.assertEqual(round(medians["online_s"]["median"], 3), 61.495)
        self.assertEqual(round(medians["avg_round_s"]["median"], 3), 10.249)

    def test_wrong_per_round_audit_budget_is_rejected_even_with_correct_total(self):
        """Moving one audit between rounds must violate the per-round budget."""
        original = check.read_json

        def changed_budget(path):
            """Shift one recorded audit without changing any on-disk file."""
            obj = original(path)
            if path.name == "cost.json":
                obj["rounds"][0]["audits"] = 1
                obj["rounds"][1]["audits"] = 3
            return obj

        with patch.object(check, "read_json", changed_budget), self.assertRaisesRegex(ValueError, "budget"):
            check.verify_series()

    def test_shifting_one_send_between_rounds_is_rejected(self):
        """A valid final total must not hide an incorrect intermediate traffic point."""
        traces = check.read_json(check.EVIDENCE / "round_prefixes.json")["scale_sessions"]
        series = check.read_json(check.EVIDENCE / "n100_costs.json")["scale_sessions"]
        sends = traces[0]["round_send_bytes"]["P"]
        sends[0] += 1
        sends[1] -= 1
        with self.assertRaisesRegex(ValueError, "prefixes"):
            check.verify_prefixes(series[0], traces[0], {}, {})

    def test_duplicate_session_is_rejected(self):
        """Repeated evidence must not count as a third independent repetition."""
        rows = check.read_json(check.EVIDENCE / "n100_costs.json")["scale_sessions"]
        rows[1] = rows[0]
        with self.assertRaises(ValueError):
            cost_statistics(rows, 100, "A-History")

    def test_release_checks_start_no_protocol_roles(self):
        """Reconstruct the compact series without a process launch or any archive writes."""
        with patch("multiprocessing.process.BaseProcess.start", side_effect=AssertionError), redirect_stdout(io.StringIO()):
            hashes, traces = check.verify_series()
        self.assertEqual(len(hashes), 1298)
        self.assertEqual(len(traces["scale_sessions"]), 6)


if __name__ == "__main__":
    unittest.main()
