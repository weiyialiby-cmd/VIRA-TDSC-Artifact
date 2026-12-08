"""Score the two six-worker experiments from the CARAT-MCS per-round archives.

Run with Python 3.10+ and --project-root pointing to the checkout that contains
submission/vira_submission_working/development. The default output is JSON on stdout.
"""
import argparse
import csv
import gzip
import hashlib
import json
import math
from pathlib import Path
from statistics import mean, median


def test_cell_scores(trace_path, targets, legacy_hold=False):
    """Yield the policy, condition and test MAE for each selected 24-round aggregate trace."""
    with gzip.open(trace_path, "rt", encoding="utf8") as stream:
        for line in stream:
            entry = json.loads(line)
            if legacy_hold:
                if entry["method"] != "Hold_tuned":
                    continue
                policy = "Hold"
            else:
                policy = entry["family"]
            rounds = entry["rounds"]
            if len(targets) != 24 or len(rounds) != 24 or any(
                not row["released"] or row["round"] != t for t, row in enumerate(rounds)
            ):
                raise ValueError(f"Incomplete releases in {trace_path}, condition {entry['cell']}")
            yield policy, entry["cell"], mean(abs(row["aggregate"] - target)
                                             for row, target in zip(rounds, targets, strict=True))


def tuned_policy_maes(study):
    """Score 128 held-out worlds and compare every policy/world MAE with the archived test score."""
    selected = study / "aggregate_objective"
    with (selected / "world_results.csv").open(encoding="utf8", newline="") as stream:
        summary = list(csv.DictReader(stream))
    archived = {(row["world"], row["family"]): float(row["MAE"]) for row in summary}
    policies = ("Window", "History", "Hold")
    scores = {policy: [] for policy in policies}
    if len(summary) != len(archived) or len(archived) != 128 * len(policies):
        raise ValueError("The tuned-control archive must contain three scores per test world")
    for index in range(128):
        world = f"test{index:03d}"
        targets = json.loads((study / "test" / f"{world}_inputs.json").read_bytes())["evaluation"]["reference"]
        errors = {policy: {} for policy in policies}
        for path, legacy_hold in ((selected / "test" / f"{world}.jsonl.gz", False),
                                  (study / "test" / f"{world}_traces.jsonl.gz", True)):
            for policy, cell, error in test_cell_scores(path, targets, legacy_hold):
                if cell in errors[policy]:
                    raise ValueError(f"Duplicate condition in {world}/{policy}: {cell}")
                errors[policy][cell] = error
        conditions = errors["Hold"].keys()
        for policy in policies:
            if len(conditions) != 104 or errors[policy].keys() != conditions:
                raise ValueError(f"Expected 104 common conditions in {world}/{policy}")
            world_mae = mean(errors[policy].values())
            if not math.isclose(world_mae, archived[world, policy], rel_tol=0, abs_tol=1e-12):
                raise ValueError(f"Recomputed MAE differs from the archive for {world}/{policy}")
            scores[policy].append(world_mae)
    return {policy: mean(values) for policy, values in scores.items()}


def offline_replay_maes(outputs):
    """Score the five estimators on identical reports and targets, checking the weights and lower-median clip."""
    original = outputs / "comparison_author_quality_correction"
    repair = outputs / "targeted_numerical_repair"
    methods = ("VIRA-Linear", "VIRA-Robust", "RPTD", "Median", "Equal-Robust")
    errors = {method: [] for method in methods}
    for index in range(64):
        name = f"w{index:03d}.json"
        corrected = json.loads((repair / "worlds" / name).read_bytes())
        source = (original / "worlds" / name).read_bytes()
        input_bytes = (original / "inputs" / name).read_bytes()
        if hashlib.sha256(input_bytes).hexdigest() != corrected["input_source"]["sha256"]:
            raise ValueError(f"Offline input checksum mismatch in {name}")
        targets = json.loads(input_bytes)["rounds"]
        historical = json.loads(source)["cells"]
        source_digest = hashlib.sha256(source).hexdigest()
        if len(historical) != 12 or len(targets) != 24:
            raise ValueError(f"Unexpected replay dimensions in {name}")
        for fixed, past in zip(corrected["cells"], historical, strict=True):
            if (fixed["attack"], fixed["anchor"]) != (past["attack"], past["anchor"]) or (
                fixed["unchanged_vira_source"]["sha256"] != source_digest
            ):
                raise ValueError(f"RPTD and VIRA archives refer to different inputs or conditions in {name}")
            for t, (rptd, target_row) in enumerate(zip(fixed["rptd_plaintext"], targets, strict=True)):
                linear, robust, equal = (past["methods"][key][t]
                                         for key in ("vira_B_mean", "vira_B_robust", "equal_B_robust"))
                target, reports = target_row["truth"], linear["reports"]
                if (len(reports) != 6 or linear["normalized_weights"] != robust["normalized_weights"]
                        or any(row["reports"] != reports or row["truth"] != target for row in (linear, robust, equal))
                        or any(not row["released"] or row["round"] != t for row in (rptd, linear, robust, equal))):
                    raise ValueError(f"Unmatched six-worker replay at {name}, round {t}")
                lower_median = sorted(reports)[2]
                lo, hi = max(0, lower_median - 8), min(100, lower_median + 8)
                clipped = [min(hi, max(lo, value)) for value in reports]
                if any(not math.isclose(a, b, abs_tol=1e-8, rel_tol=0)
                       for a, b in zip(clipped, robust["transformed"], strict=True)):
                    raise ValueError(f"Unexpected robust transformation at {name}, round {t}")
                estimates = (linear["aggregate"], robust["aggregate"], rptd["aggregate"], median(reports),
                             equal["aggregate"])
                for method, estimate in zip(methods, estimates, strict=True):
                    errors[method].append(abs(estimate - target))
    # The design is balanced, with 24 common releases per condition in every repetition.
    return {method: mean(values) for method, values in errors.items()}


def main():
    """Print the two verified score summaries and optionally save an identical UTF-8 JSON file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True, help="root of the full CARAT-MCS checkout")
    parser.add_argument("--output", type=Path, help="also write the verified JSON to this file")
    args = parser.parse_args()
    study = args.project_root.resolve() / "submission/vira_submission_working/development"
    tuned = tuned_policy_maes(study / "pa_reference_policy_evaluation/tuned_state_controls")
    replay = offline_replay_maes(study / "closest_baseline/outputs")
    result = {
        "R5": {"test_repetitions": 128, "conditions": 104, "rounds": 24, "test_mae": tuned},
        "R3": {"repetitions": 64, "conditions": 12, "rounds": 24, "common_releases": 64 * 12 * 24,
               "overall_mae": replay,
               "reduction_percent_vira_robust_vs_rptd": 100 * (1 - replay["VIRA-Robust"] / replay["RPTD"])}
    }
    text = json.dumps(result, indent=2, allow_nan=False)
    if args.output:
        args.output.write_bytes((text + "\n").encode("utf8"))
    print(text)


if __name__ == "__main__":
    main()
