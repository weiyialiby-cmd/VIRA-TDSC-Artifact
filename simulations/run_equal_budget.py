"""Replay and score the 100-worker equal-reference-budget experiment.

For both selection designs, run this script with
--from-inputs common_drift_inputs.zip --jobs 8 (Python 3.10+, cryptography).
With no input option, rescore equal_budget_worlds.csv beside this script.
Both modes check the native policies and Direct-Ref against common_drift_rounds.csv.gz.
"""

import argparse
import csv
import gzip
import hashlib
import itertools
import json
import math
import os
import statistics
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from run_common_drift import CASES, HERE, TRACE, T975_31, WORLDS, unpack_sources


POLICIES = ("beta_rate", "hold", "history", "window")
STAGE_METHODS = {"A": POLICIES, "B": (*POLICIES, "direct_ref")}
PHASES = {"drift": (128, 320), "recovery": (320, 512),
          "early_drift": (128, 160), "late_drift": (288, 320)}
MAE_FIELDS = tuple(f"{phase}_mae" for phase in PHASES)
WEIGHT_SHARE = "unshifted_weight_share_319"
DIGEST = "audit_stream_sha256"
WORLD_FIELDS = ("world", "profile", "shifted", "stage", "method", *MAE_FIELDS, WEIGHT_SHARE, DIGEST)
# Two-sided 95% simultaneous coverage over six shifted conditions, t.ppf(1-.05/(2*6),31).
T_BONFERRONI_SIX_31 = 2.818308157362026


def write_rows(path, rows, fields=None):
    """Write a UTF-8 CSV in a fixed order, keeping the native precision of numeric results."""
    with path.open("w", encoding="utf8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields or tuple(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def index_repetitions(rows):
    """Reject incomplete or duplicated scenarios, failed publications and unequal stage-A feedback."""
    index = {}
    for row in rows:
        key = (row["world"], row["profile"], int(row["shifted"]), row["stage"], row["method"])
        if key in index:
            raise ValueError(f"Duplicate repetition record {key}")
        row = dict(row, shifted=key[2])
        for field in MAE_FIELDS:
            row[field] = float(row[field])
            if not math.isfinite(row[field]) or row[field] < 0:
                raise ValueError(f"Invalid {field} at {key}")
        if key[-1] == "direct_ref":
            if row[WEIGHT_SHARE] not in (None, "") or row[DIGEST] not in (None, ""):
                raise ValueError(f"Direct-Ref cannot have worker weights or an audit stream at {key}")
        else:
            share = float(row[WEIGHT_SHARE])
            if not 0 < share <= 1 or (not key[2] and share != 1):
                raise ValueError(f"Invalid publication weight share at {key}")
            if len(bytes.fromhex(row[DIGEST])) != 32:
                raise ValueError(f"Invalid stream digest at {key}")
            row[WEIGHT_SHARE] = share
        index[key] = row
    expected = {(world, profile, n, stage, method) for world in WORLDS for profile, n in CASES
                for stage, methods in STAGE_METHODS.items() for method in methods}
    if set(index) != expected:
        raise ValueError(f"Unexpected repetition keys: {(expected ^ set(index)).pop()}")
    for world in WORLDS:
        for profile, n in CASES:
            if len({index[world, profile, n, "A", method][DIGEST] for method in POLICIES}) != 1:
                raise ValueError(f"Shared sequence of worker IDs and receipts changed at {world}/{profile}/{n}")
    return index


def verify_published_trace(index, trace_path):
    """Check 512 published IDs/bits per native stream and all four MAEs against the six-method trace."""
    seen = set()
    max_gap = 0.
    audited_methods = POLICIES[1:]
    with gzip.open(trace_path, "rt", encoding="utf8", newline="") as stream:
        reader = csv.DictReader(stream)
        def scenario(row):
            """Identify one consecutive 512-round trajectory for the trace comparison."""
            return row["world"], row["profile"], int(row["shifted"])
        for key, records in itertools.groupby(reader, key=scenario):
            rounds = list(records)
            if key in seen or [int(r["round"]) for r in rounds] != list(range(512)):
                raise ValueError(f"Missing, duplicated or reordered published rounds at {key}")
            seen.add(key)
            for method in (*audited_methods, "direct_ref"):
                row = index[key + ("B", method)]
                field = "reference" if method == "direct_ref" else method
                errors = [abs(float(r[field]) - float(r["truth"])) for r in rounds]
                for phase, (start, stop) in PHASES.items():
                    gap = abs(row[phase + "_mae"] - statistics.mean(errors[start:stop]))
                    if not gap <= 1e-12:
                        raise ValueError(f"MAE changed at {key}/{method}/{phase}: {gap}")
                    max_gap = max(gap, max_gap)
                if method != "direct_ref":
                    prefix = "" if method == "history" else method + "_"
                    events = bytes(int(r[prefix + field]) for r in rounds for field in ("audited_id", "audit_pass"))
                    if hashlib.sha256(events).hexdigest() != row[DIGEST]:
                        raise ValueError(f"Native audit trajectory changed at {key}/{method}")
    if seen != {(world, profile, n) for world in WORLDS for profile, n in CASES}:
        raise ValueError("Published trace is missing a world or condition")
    return {"native_streams": len(seen) * len(audited_methods), "rounds_per_stream": 512,
            "native_and_direct_ref_maes": len(seen) * (len(audited_methods) + 1) * len(PHASES),
            "max_absolute_mae_difference": max_gap, "absolute_tolerance": 1e-12}


def paired_interval(differences, critical):
    """Compute a two-sided paired t interval using one difference per independent world."""
    if len(differences) != len(WORLDS):
        raise ValueError("A paired interval requires all 32 independent worlds")
    mean = statistics.mean(differences)
    half_width = critical * statistics.stdev(differences) / math.sqrt(len(differences))
    return mean, mean - half_width, mean + half_width


def summarize(index, checks):
    """Compute signed contrasts, strict wins, endpoint diagnostics and realized reference MAEs."""
    contrasts = []
    diagnostics = []
    conditions = []
    for profile, n in CASES:
        condition = {"profile": profile, "shifted": n, "stages": {}}
        for stage, methods in STAGE_METHODS.items():
            scores = {method: [index[w, profile, n, stage, method] for w in WORLDS] for method in methods}
            maes = {phase: {method: statistics.mean(r[f"{phase}_mae"] for r in records)
                            for method, records in scores.items()} for phase in PHASES}
            condition["stages"][stage] = {"mae": maes, "n": len(WORLDS)}
            for method in POLICIES:
                records = scores[method]
                improvement = [r["early_drift_mae"] - r["late_drift_mae"] for r in records]
                mean, low, high = paired_interval(improvement, T975_31)
                diagnostics.append(dict(stage=stage, profile=profile, shifted=n, method=method,
                    early_drift_mae=maes["early_drift"][method], late_drift_mae=maes["late_drift"][method],
                    early_minus_late=mean, marginal_lower=low, marginal_upper=high,
                    unshifted_weight_share_319=statistics.mean(r[WEIGHT_SHARE] for r in records)))
            for phase in ("drift", "recovery"):
                field = f"{phase}_mae"
                for method in POLICIES[1:]:
                    differences = [b[field] - m[field] for b, m in zip(scores["beta_rate"], scores[method], strict=True)]
                    mean, low, high = paired_interval(differences, T975_31)
                    # The no-drift control is descriptive and does not enter the six-condition family.
                    adjusted = paired_interval(differences, T_BONFERRONI_SIX_31)[1:] if n else (None, None)
                    contrasts.append(dict(stage=stage, profile=profile, shifted=n, phase=phase, method=method,
                        beta_minus_method=mean, marginal_lower=low, marginal_upper=high,
                        bonferroni_lower=adjusted[0], bonferroni_upper=adjusted[1],
                        wins=sum(d > 0 for d in differences), ties=differences.count(0.),
                        losses=sum(d < 0 for d in differences), n=len(differences)))
            if stage == "B":
                differences = [d["recovery_mae"] - h["recovery_mae"] for d, h in
                               zip(scores["direct_ref"], scores["history"], strict=True)]
                mean, lo, hi = paired_interval(differences, T975_31)
                condition["direct_ref_minus_history_recovery"] = {"mean": mean, "marginal_lower": lo, "marginal_upper": hi}
        conditions.append(condition)
    summary = {"worlds": len(WORLDS), "rounds": 512, "phase_bounds_exclusive": PHASES,
        "stages": {"A": "Same Equal-lock sequence of worker IDs and feedback bits for all four methods",
                   "B": "Independent policy-specific native locks and selectors"},
        "intervals": {"df":31, "marginal_critical": T975_31, "bonferroni_critical": T_BONFERRONI_SIX_31,
            "family": "Six shifted conditions per fixed stage, phase and policy contrast; control is descriptive",
            "direction": "Beta-Rate MAE minus comparison policy MAE; policy wins iff the difference is positive"},
        "direct_ref_ideal_gaussian_expected_mae": .35 * math.sqrt(2 / math.pi),
        "weight_share": "Share of round-319 publication weight held by workers outside the assigned drift cohort",
        "trace_verification": checks, "conditions": conditions}
    return summary, contrasts, diagnostics


def main():
    """Run the two-stage replay or rescore its per-world CSV, verifying results before replacing outputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--from-inputs", type=Path, help="Portable frozen input archive for a fresh two-stage replay")
    sources.add_argument("--project-root", type=Path, help="Use the original study under this project root")
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 33), metavar="1..32")
    parser.add_argument("--output-dir", type=Path, default=HERE)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as temporary:
        staging = Path(temporary)
        world_filename = "equal_budget_worlds.csv"
        if args.from_inputs or args.project_root:
            from equal_budget_replay import replay_world
            if args.from_inputs:
                project = staging / "inputs"
                unpack_sources(args.from_inputs, project)
            else:
                project = args.project_root.resolve()
            rows = []
            with ProcessPoolExecutor(max_workers=args.jobs) as workers:
                for i, records in enumerate(workers.map(replay_world, ((project, w) for w in WORLDS)), 1):
                    rows.extend(records)
                    print(f"{i}/{len(WORLDS)} paired worlds", flush=True)
            write_rows(staging / world_filename, rows, WORLD_FIELDS)
        else:
            with (output / world_filename).open(encoding="utf8", newline="") as stream:
                rows = list(csv.DictReader(stream))
        index = index_repetitions(rows)
        checks = verify_published_trace(index, HERE / TRACE)
        summary, contrasts, diagnostics = summarize(index, checks)
        write_rows(staging / "equal_budget_contrasts.csv", contrasts)
        write_rows(staging / "equal_budget_diagnostics.csv", diagnostics)
        (staging / "equal_budget_summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n", encoding="utf8")
        for path in staging.glob("equal_budget_*"):
            os.replace(path, output / path.name)
    print(f"{len(index)} repetition rows, {len(contrasts)} contrasts, {len(diagnostics)} diagnostic rows; {checks}", flush=True)


if __name__ == "__main__":
    main()
