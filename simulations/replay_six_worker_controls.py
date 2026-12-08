"""Rebuild the fixed and tuned six-worker control summaries with frozen tuning choices.

By default, score the per-world archives. With --replay, regenerate the held-out
tuned experiments using the same synthetic generator, study configuration and
numerical protocol adapters. The fixed-control table uses its archived ledger.
"""

import argparse
import csv
import importlib.util
import json
import math
import shutil
from collections import defaultdict
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory

from run_common_drift import STUDY, unpack_sources


HERE = Path(__file__).resolve().parent
FIXED = ("A-Equal", "A-Hold", "A-History")
METHODS = ("Equal", "Hold_fixed", "History_fixed", "Hold_tuned", "Window_tuned", "History_tuned")
POLICIES = ("Hold", "Window", "History")


def load_csv(name, fields):
    """Index a complete per-world ledger, rejecting duplicate identities."""
    indexed = {}
    with (HERE / name).open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            key = tuple(row[field] for field in fields)
            if key in indexed:
                raise ValueError(f"Duplicate record in {name}: {key}")
            indexed[key] = row
    return indexed


def summarize_controls(tuning, fixed, primary, supplementary):
    """Compute §6.2 and Appendix Table 12 means from their archived repetitions."""
    fixed_worlds = sorted({key[0] for key in fixed})
    held_out = sorted({key[0] for key in primary})
    if len(fixed_worlds) != 256 or held_out != [f"test{n:03d}" for n in range(128)]:
        raise ValueError("Unexpected six-worker evaluation splits")
    fixed_mae = {name: mean(float(fixed[world, name, "all"]["MAE"]) for world in fixed_worlds)
                 for name in FIXED}
    primary_means = {
        method: {
            "reference_first_j1": mean(float(primary[w, method, "reference_first", "all"]["J1"])
                                       for w in held_out),
            "gap_mae": mean(float(primary[w, method, "reference_first", "gap_during"]["MAE"])
                            for w in held_out),
            "aggregate_j1": mean(float(primary[w, method, "aggregate", "all"]["J1"]) for w in held_out),
        } for method in METHODS
    }
    aggregate_means = {
        family: {
            "tune_j1": tuning["aggregate"]["selected"][family]["J1"],
            "test_j1": mean(float(supplementary[w, family]["J1"]) for w in held_out),
            "test_mae": mean(float(supplementary[w, family]["MAE"]) for w in held_out),
        } for family in POLICIES
    }
    return {"fixed_worlds": len(fixed_worlds), "fixed_mae": fixed_mae,
            "held_out_worlds": len(held_out), "reference_first_objective": primary_means,
            "aggregate_objective": aggregate_means}


def load_native_adapter(project):
    """Load the retained six-worker source into the verified bundle's original import structure."""
    source = (project / STUDY / "tuned_state_controls" / "portable_six_worker_adapter.py")
    shutil.copyfile(HERE / "six_worker_native_adapter.py", source)
    specification = importlib.util.spec_from_file_location("portable_six_worker_adapter", source)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def check_trace_means(native, inputs, world, family, parameter, expected_aggregate, expected_reference):
    """Regenerate a world-policy trajectory and verify the selected published projections."""
    runner = native.make_runner(family, parameter)
    truth = inputs["evaluation"]["reference"]
    aggregate_scores, reference_scores, gap_scores = [], [], []
    gap_rounds = native.event_periods(inputs)["gap_during"]
    for cell in native.PLAN["cells"]:
        episodes = native.original_runner.cell_episodes(inputs, cell)
        task = native.PLAN["study"] + "/test/" + world + "/" + cell["cell"]
        rounds = runner(episodes, native.PLAN["config"], task)
        if len(rounds) != len(truth) or not all(row["released"] for row in rounds):
            raise ValueError(f"Unexpected release mask in {world}/{cell['cell']}")
        aggregates = [row["aggregate"] for row in rounds]
        aggregate_scores.append(mean(abs(est - target) for est, target in zip(aggregates, truth, strict=True)))
        if expected_reference:
            reference_first = [ep["anchor"] if ep["anchor"] is not None else est
                               for ep, est in zip(episodes, aggregates, strict=True)]
            errors = [abs(est-target) for est, target in zip(reference_first, truth, strict=True)]
            reference_scores.append(mean(errors))
            if cell["anchor"] == "gap_restore":
                gap_scores.append(mean(errors[t] for t in gap_rounds))
    if not math.isclose(mean(aggregate_scores), float(expected_aggregate["MAE"]), abs_tol=1e-12, rel_tol=0):
        raise ValueError(f"Replay MAE mismatch: {world}, {family} {parameter}")
    if expected_reference:
        for values, label in ((reference_scores, "all"), (gap_scores, "gap_during")):
            if not math.isclose(mean(values), float(expected_reference[label]["MAE"]), abs_tol=1e-12, rel_tol=0):
                raise ValueError(f"Reference-first replay mismatch: {world}, {family} {parameter}, {label}")


def verify_held_out_replay(tuning, primary, supplementary, limit):
    """Regenerate every selected policy from frozen synthetic inputs in a temporary checkout."""
    with TemporaryDirectory(prefix="vira_six_worker_") as scratch:
        project = Path(scratch)
        unpack_sources(HERE / "common_drift_inputs.zip", project)
        native = load_native_adapter(project)
        world_names = native.PLAN["splits"]["test"]["worlds"][:limit]
        standard = [("Equal", "Equal", None), ("Hold_fixed", "Hold", 0.1),
                    ("History_fixed", "History", 0.1)]
        standard.extend((family + "_tuned", family, tuning["reference_first"]["parameters"][family])
                        for family in POLICIES)
        for world in world_names:
            inputs = native.generate_input("test", world)
            for label, family, parameter in standard:
                expected_reference = {window: primary[world, label, "reference_first", window]
                                      for window in ("all", "gap_during")}
                check_trace_means(native, inputs, world, family, parameter,
                                  primary[world, label, "aggregate", "all"], expected_reference)
            for family in POLICIES:
                parameter = tuning["aggregate"]["selected"][family]["parameter"]
                if family == "Window":
                    parameter = int(parameter)
                if parameter == tuning["reference_first"]["parameters"][family]:
                    first = float(primary[world, family + "_tuned", "aggregate", "all"]["MAE"])
                    if first != float(supplementary[world, family]["MAE"]):
                        raise ValueError(f"Equal configuration differs across objectives: {world}/{family}")
                else:
                    check_trace_means(native, inputs, world, family, parameter,
                                      supplementary[world, family], None)
            print(f"Verified {world}", flush=True)
        return len(world_names)


def main():
    """Recompute the controls and optionally rerun the original selected trajectories."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", action="store_true", help="regenerate held-out tuned trajectories")
    parser.add_argument("--world-limit", type=int, choices=range(1, 129), default=128, metavar="1..128")
    args = parser.parse_args()
    if not args.replay and args.world_limit != 128:
        parser.error("--world-limit requires --replay")
    tuning = json.loads((HERE / "six_worker_tuning.json").read_bytes())
    fixed = load_csv("six_worker_fixed_world_scores.csv", ("world", "method", "stratum"))
    primary = load_csv("six_worker_reference_first_world_scores.csv", ("world", "method", "output", "stratum"))
    supplemental = load_csv("six_worker_aggregate_world_scores.csv", ("world", "family"))
    result = summarize_controls(tuning, fixed, primary, supplemental)
    if args.replay:
        result["natively_replayed_held_out_worlds"] = verify_held_out_replay(tuning, primary, supplemental,
                                                                           args.world_limit)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
