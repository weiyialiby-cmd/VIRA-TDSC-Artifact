"""Replay all synthetic six-worker offline estimator cases for Appendix Table 18."""

import argparse
import gzip
import json
import math
from pathlib import Path
from statistics import mean, median

from offline_core.round_protocol import FixedReference
from offline_core.rptd_plaintext import RptdPlaintext


HERE = Path(__file__).resolve().parent
ATTACKS = ("none", "persistent", "periodic", "delayed")
ANCHORS = ("normal", "gap_return", "wrong")
POLICIES = ("RPTD", "VIRA-Linear", "VIRA-Robust", "Equal-Robust", "Median")


def condition_reports(row, attack):
    """Apply the frozen selected-worker offset while preserving all other reports."""
    round_index = row["round"]
    active = (attack == "persistent" or attack == "periodic" and round_index % 6 < 3
              or attack == "delayed" and round_index >= 8)
    reports = list(row["honest_reports"])
    if active:
        worker = row["attacker"]
        reports[worker] = round(min(100, reports[worker] + 12), 2)
    return reports


def replay_case(rounds, attack, anchor_mode):
    """Re-execute all five estimators with independent state and a common release mask."""
    rptd = RptdPlaintext()
    linear = FixedReference("original")
    robust = FixedReference("robust")
    equal = FixedReference("equal_robust")
    errors = {policy: [] for policy in POLICIES}
    for row in rounds:
        reports = condition_reports(row, attack)
        truth = row["truth"]
        anchor = truth
        if anchor_mode == "gap_return" and 8 <= row["round"] < 16:
            anchor = None
        if anchor_mode == "wrong" and 8 <= row["round"] < 12:
            anchor += 6
        aggregates = [rptd.finish(reports)]
        aggregates.extend(policy.finish(reports, anchor, row["priority"])
                          for policy in (linear, robust, equal))
        if not all(record["released"] for record in aggregates):
            raise ValueError("Published six-worker design requires all methods to release every round")
        values = [record["aggregate"] for record in aggregates] + [median(reports)]
        for policy, estimate in zip(POLICIES, values, strict=True):
            errors[policy].append(abs(estimate - truth))
    return errors


def replay_offline(path):
    """Read frozen synthetic worlds and return all cell and overall MAEs."""
    with gzip.open(path, "rt", encoding="utf-8") as archive:
        worlds = json.load(archive)
    if [world["world"] for world in worlds] != list(range(64)):
        raise ValueError("Expected 64 distinct ordered six-worker worlds")
    errors = {(attack, anchor): {policy: [] for policy in POLICIES}
              for attack in ATTACKS for anchor in ANCHORS}
    for world in worlds:
        if [row["round"] for row in world["rounds"]] != list(range(24)):
            raise ValueError(f"Expected 24 ordered rounds in world {world['world']}")
        for (attack, anchor), case in errors.items():
            for policy, values in replay_case(world["rounds"], attack, anchor).items():
                case[policy].extend(values)
    cells = [dict(attack=attack, reference=anchor,
                  mae={policy: mean(values) for policy, values in case.items()})
             for (attack, anchor), case in errors.items()]
    overall = {policy: mean(cell["mae"][policy] for cell in cells) for policy in POLICIES}
    return {"common_releases": 64 * 24 * 12, "cases": cells, "overall_mae": overall,
            "reduction_percent_vira_robust_vs_rptd": 100 * (1 - overall["VIRA-Robust"] / overall["RPTD"])}


def check_archived_scores(result):
    """Check full-precision overall MAEs and all printed cells against the archive."""
    reference = json.loads((HERE / "six_worker_score_check.json").read_bytes())["R3"]
    if not all(math.isclose(value, reference["overall_mae"][policy], abs_tol=1e-12, rel_tol=0)
               for policy, value in result["overall_mae"].items()):
        raise ValueError("Replayed overall six-worker scores differ from the archived scores")
    table = [line.removesuffix("\\\\").split(" & ")
             for line in (HERE / "backend_table_rows.tex").read_text(encoding="utf-8").splitlines()
             if " & " in line]
    all_scores = [cell["mae"] for cell in result["cases"]] + [result["overall_mae"]]
    rendered = [[f"{row[policy]:.6f}" for policy in POLICIES] for row in all_scores]
    if rendered != [line[2:] for line in table]:
        raise ValueError("Replayed six-worker cells differ from the archived Appendix Table 18")


def main():
    """Rebuild and validate Appendix Table 18; emit the verified replay values as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, default=HERE / "six_worker_offline_inputs.json.gz")
    args = parser.parse_args()
    result = replay_offline(args.inputs)
    check_archived_scores(result)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
