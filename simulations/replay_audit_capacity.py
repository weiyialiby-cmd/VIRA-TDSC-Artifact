"""Recompute the 512-round audit-capacity comparisons and their 60 prespecified paired intervals.

Use --project-root to read the original three-population inputs, or --from-inputs
to regenerate the same seeded worlds with the packaged generator. With neither
option, rescore the included repetition-level CSV with the standard library.
"""
import argparse
import csv
import gzip
import json
import math
import statistics
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from run_common_drift import load_study, unpack_sources, WORLDS

HERE = Path(__file__).resolve().parent
BUDGETS = {6: (0, 1, 2), 30: (0, 1, 2, 10), 100: (0, 1, 2, 33)}
METHODS = {"Equal": None, "Hold": 1, "Window": 8, "History": .5}
PHASES = {"attack": (128, 320), "recovery": (320, 512)}
FIELDS = ("world", "n", "budget", "method", "phase", "mae", "j1", "direct_mae", "planned")
# Original t(31) quantiles for marginal 95% and simultaneous 95% over 60 comparisons.
MARGINAL, FAMILY = 2.039513446396313, 3.700526853610654


def verify_selected_audits(events, episodes, capacity, task):
    """Check each selected identity at its exact round against inclusive integer-hundredth tolerance."""
    if len(events) != capacity*len(episodes):
        raise ValueError(f"Unexpected audit count in {task}")
    for t, episode in enumerate(episodes):
        group = events[t*capacity:(t+1)*capacity]
        if len({e["i"] for e in group}) != capacity:
            raise ValueError(f"Repeated audited identity in {task}, round {t}")
        reference_units = round(100*episode["anchor"])
        for event in group:
            identity = event["i"]
            report_units = round(100*episode["reports"][identity])
            if event["t"] != t or event["bit"] != int(abs(report_units-reference_units) <= 200):
                raise ValueError(f"Incorrect audit round or verdict in {task}, round {t}, worker {identity}")


def evaluate_world(arguments):
    """Replay native selection, future weights and releases from round zero for one independent repetition."""
    project, regenerate, world = arguments
    low, adapter, protocol, comparator = load_study(project)
    if regenerate:
        inputs = {str(n): protocol.generate_input("test", world, n, 512) for n in BUDGETS}
    else:
        manifest = json.loads((low/"test/manifest.json").read_bytes())
        original = comparator.verified_file(low/"test", world+"_inputs.json.gz", manifest)
        with gzip.open(original, "rt", encoding="utf-8") as stream:
            inputs = json.load(stream)
        for n in BUDGETS:
            regenerated = protocol.generate_input("test", world, n, 512)
            saved = inputs[str(n)]
            if (saved["episodes"][:512] != regenerated["episodes"] or
                    saved["evaluation"]["truth"][:512] != regenerated["evaluation"]["truth"] or
                    saved["evaluation"]["attackers"] != regenerated["evaluation"]["attackers"]):
                raise ValueError(f"Packaged generator disagrees with frozen inputs for {world}, N={n}")
    phase_rows = []
    for n, budgets in BUDGETS.items():
        data = inputs[str(n)]
        episodes = data["episodes"][:512]
        truths = data["evaluation"]["truth"][:512]
        direct = [abs(e["anchor"]-truth) for e, truth in zip(episodes, truths, strict=True)]
        equal = [sum(round(x*100) for x in e["reports"])/(100*n) for e in episodes]
        for budget in budgets:
            task = f"{protocol.PLAN['namespaces']['test']}/{world}/n{n}_b{budget}_continuous"
            config = protocol.config_for(n, budget)
            prepared = adapter.prepare_rounds(episodes, config, task) if budget else None
            for method, parameter in METHODS.items():
                if budget == 0:
                    outputs = equal
                else:
                    record = adapter.simulate(prepared, config, method, parameter)
                    outputs = record["outputs"]
                    verify_selected_audits(record["events"], episodes, budget, task+"/"+method)
                    if method == "Equal" and outputs != equal:
                        raise ValueError(f"Fixed-weight releases disagree with the arithmetic mean in {task}")
                for phase, (start, stop) in PHASES.items():
                    errors = [abs(outputs[t]-truths[t]) for t in range(start, stop)]
                    phase_rows.append((world, n, budget, method, phase, statistics.mean(errors),
                                       statistics.mean(min(x/100, 1) for x in errors),
                                       statistics.mean(direct[start:stop]), stop-start))
            del prepared
    return phase_rows


def summarize_capacity(world_csv):
    """Aggregate MAEs across the original 32 paired repetitions and return all family intervals for J1."""
    with world_csv.open(encoding="utf-8", newline="") as stream:
        observations = list(csv.DictReader(stream))
    by_cell = {(int(r["n"]), int(r["budget"]), r["method"], r["phase"], r["world"]): r for r in observations}
    expected = {(n,k,m,p,w) for n,ks in BUDGETS.items() for k in ks for m in METHODS for p in PHASES for w in WORLDS}
    if len(observations) != len(expected) or set(by_cell) != expected or any(r["planned"] != "192" for r in observations):
        raise ValueError("Incomplete or duplicate repetition/phase rows")
    phase = []
    for n, budgets in BUDGETS.items():
        for k in budgets:
            phase.append(dict(n=n, k=k, **{p: {m: statistics.mean(float(by_cell[n,k,m,p,w]["mae"]) for w in WORLDS)
                                                 for m in METHODS} for p in PHASES}))
    contrasts = []
    for n, budgets in BUDGETS.items():
        for k in budgets[1:]:
            for p in PHASES:
                contrasts += [(n,k,"History",k,m,p) for m in ("Equal","Hold","Window")]
        for m in ("History","Window"):
            contrasts += [(n,budgets[-1],m,1,m,p) for p in PHASES]
    family = []
    for n, left_k, left, right_k, right, p in contrasts:
        delta = [float(by_cell[n,left_k,left,p,w]["j1"])-float(by_cell[n,right_k,right,p,w]["j1"]) for w in WORLDS]
        average, se = statistics.mean(delta), statistics.stdev(delta)/math.sqrt(len(delta))
        family.append(dict(n=n, left_budget=left_k, left=left, right_budget=right_k, right=right, phase=p,
                           difference=average, ci95=[average-MARGINAL*se, average+MARGINAL*se],
                           family95=[average-FAMILY*se, average+FAMILY*se]))
    return dict(phase=phase, family=family, direct_noisy_reference_recovery=statistics.mean(
        float(by_cell[100,1,"History","recovery",w]["direct_mae"]) for w in WORLDS))


def main():
    """Rebuild the world CSV from verified inputs on request, then refresh the paper's capacity metrics."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--project-root", type=Path)
    source.add_argument("--from-inputs", type=Path)
    parser.add_argument("--jobs", type=int, default=1, choices=range(1,33), metavar="1..32")
    parser.add_argument("--output-dir", type=Path, default=HERE)
    args = parser.parse_args()
    target = args.output_dir.resolve()
    target.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=target) as scratch:
        stage = Path(scratch)
        world_csv = target/"audit_capacity_worlds.csv"
        if args.project_root or args.from_inputs:
            project = args.project_root.resolve() if args.project_root else stage
            if args.from_inputs:
                unpack_sources(args.from_inputs,stage)
            jobs = [(project, bool(args.from_inputs), w) for w in WORLDS]
            with ProcessPoolExecutor(max_workers=args.jobs) as executor, (stage/world_csv.name).open("w",encoding="utf-8",newline="") as stream:
                writer = csv.writer(stream, lineterminator="\n")
                writer.writerow(FIELDS)
                for i, rows in enumerate(executor.map(evaluate_world, jobs), 1):
                    writer.writerows(rows)
                    if i%4 == 0:
                        print(f"Verified {i}/32 audit-capacity repetitions",flush=True)
            (stage/world_csv.name).replace(world_csv)
        metrics = summarize_capacity(world_csv)
        summary = stage/"audit_capacity_summary.json"
        summary.write_text(json.dumps(metrics,indent=2,allow_nan=False)+"\n",encoding="utf-8")
        summary.replace(target/summary.name)


if __name__ == "__main__":
    main()
