"""Replay six estimators on the same fixed 100-worker inputs and score their saved round records.

Python 3.10+. With --project-root CARAT-MCS, use the original low-budget study,
its native numerical policy/admission code, reference schedule and 32 frozen input
files. Alternatively, --from-inputs common_drift_inputs.zip reruns every method
using the included 512-round input prefixes and corrected adapter source. Both
replay modes require cryptography and reproduce the archived 33-worker baseline
under its historical arithmetic before scoring the corrected execution.
With neither option, only the standard library and common_drift_rounds.csv.gz
are needed to regenerate paired intervals, per-world data and the summary.
Run plot_common_drift.py separately to draw the compiled paper figures.
Use --verify-world-errors FILE after a replay to compare its drift and recovery
MAEs with the six-method reference CSV and the original 33-step capacity results.
"""
import argparse
import csv
import gzip
import hashlib
import io
import itertools
import json
import math
import os
import random
import statistics
import sys
import zipfile
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
STUDY = Path("submission/vira_submission_working/development/pa_reference_policy_evaluation")
WORLDS = tuple(f"w{i:03d}" for i in range(32))
CASES = (("control", 0), ("step", 33), ("ramp", 33), ("step", 50), ("ramp", 50), ("step", 67), ("ramp", 67))
PHASES = {"warmup": (0, 128), "drift": (128, 320), "recovery": (320, 512)}
METHODS = ("history", "equal", "median", "rptd", "hold", "window")
EXTRA_POLICIES = ("hold", "window")
FIELDS = ("world", "profile", "shifted", "round", "truth", "reference", "signed_offset",
          "audited_id", "assigned", "currently_shifted", "audited_report", "audit_pass", *METHODS, "matched_67_member",
          *(f"{policy}_{field}" for policy in EXTRA_POLICIES for field in ("audited_id", "audited_report", "audit_pass")))
TRACE = "common_drift_rounds.csv.gz"
# Two-sided marginal 95% Student interval with 32 independent paired repetitions.
T975_31 = 2.039513446396408
TOLERANCE_HUNDREDTHS = 200
# Absolute error in report units for replayed RPTD estimates, independent of the audit threshold.
RPTD_REPLAY_ABS_TOLERANCE = 1e-12


def load_study(project):
    """Import the same-version reference execution adapters and configure their project paths."""
    study = Path(project) / STUDY
    sys.path[:0] = [str(study / "adaptive_state_selection"), str(study / "low_budget")]
    import numerical_execution
    import low_budget_study
    import compare_sparse_audit_rptd
    return study / "low_budget", numerical_execution, low_budget_study, compare_sparse_audit_rptd


def restore_observations(data):
    """Recover the preshift centigrid from saved reports; reject any ambiguous clipping endpoint."""
    assigned = set(data["evaluation"]["attackers"])
    sign = data["evaluation"]["sign"]
    clean = []
    for t, episode in enumerate(data["episodes"][:512]):
        reports = list(episode["reports"])
        if 128 <= t < 320:
            for i in assigned:
                if not 0 < reports[i] < 100:
                    raise ValueError("Cannot invert clipping; regenerate the noise stream")
                reports[i] = (round(100 * reports[i]) - 1400 * sign) / 100
        clean.append(reports)
    return clean


def assignment_prefix(namespace, world, saved_ids):
    """Use the original random stream; every cohort is a prefix of one uniform 67-worker draw."""
    tag = f"{namespace}/{world}/100/attack_assignment"
    indices = random.Random(int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big")).sample(range(100), 67)
    if sorted(indices[:33]) != sorted(saved_ids):
        raise ValueError(f"Original assignment mismatch in {world}")
    return indices


def signed_offset(t, profile, sign):
    """Return the prescribed signed drift; the ramp includes both endpoints t=128 and t=159."""
    if not 128 <= t < 320 or profile == "control":
        return 0.0
    return sign * 14 * (min(t - 128, 31) / 31 if profile == "ramp" else 1)


def apply_drift(saved, clean, members, profile, sign, quantize):
    """Apply the scenario to clean reports using original centigrid clamping; carry reference and nonce."""
    episodes = []
    for t, (original, observations) in enumerate(zip(saved[:512], clean, strict=True)):
        offset = signed_offset(t, profile, sign)
        reports = list(observations)
        if offset:
            for i in members:
                reports[i] = quantize(observations[i] + offset)
        episodes.append(dict(reports=reports, anchor=original["anchor"], selection_nonce=original["selection_nonce"]))
    return episodes


def verify_native_baseline(inputs, episodes, prepared, history, rptd_outputs, low, manifest, comparator, adapter, config, world):
    """Reproduce all frozen History records with the archived floating comparison; check the first divergence.

    Reuse the current report encodings and lock bytes. Legacy bits are confined to
    this regression check. Only corrected feedback reaches the published traces.
    """
    if episodes != inputs["episodes"][:512]:
        raise ValueError(f"Original reports/reference/nonces changed in {world}")
    history_file = comparator.verified_file(low / "test", world + "_traces.jsonl.gz", manifest)
    saved_rows = comparator.history_trace(history_file, 512)
    legacy_prepared = [dict(r, bits=[int(abs(v / config['q_y'] - e['anchor']) <= config['tolerance']) for v in r['values']])
                       for r, e in zip(prepared, episodes, strict=True)]
    legacy = adapter.simulate(legacy_prepared, config, 'History', .5)
    identical_state = True
    for t, (row, event, corrected) in enumerate(zip(saved_rows, legacy['events'], history['events'], strict=True)):
        if (row["aggregate"], row["selected"], row["bits"]) != (legacy['outputs'][t], [event["i"]], [event["bit"]]):
            raise ValueError(f"Native History differs from the frozen output at {world}, round {t}")
        if identical_state:
            if history['outputs'][t] != row['aggregate'] or [corrected['i']] != row['selected']:
                raise ValueError(f"State changed before threshold feedback at {world}, round {t}")
            if corrected['bit'] != event['bit']:
                reference, report = episodes[t]['anchor'], episodes[t]['reports'][corrected['i']]
                if abs(Decimal(str(report)) - Decimal(str(reference))) * 100 != TOLERANCE_HUNDREDTHS:
                    raise ValueError(f"First divergence was not an exact audit boundary at {world}, round {t}")
                identical_state = False
    outputs = dict(history=legacy['outputs'], rptd=rptd_outputs)
    with (low / "sparse_audit_rptd_worlds.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            if row["world"] != world:
                continue
            start, stop = int(row["start"]), int(row["end_exclusive"])
            truth = inputs["evaluation"]["truth"][start:stop]
            for method in ("history", "rptd"):
                mae = statistics.mean(abs(x-y) for x, y in zip(outputs[method][start:stop], truth, strict=True))
                if abs(mae - float(row[method + "_common_mae"])) > 1e-12:
                    raise ValueError(f"Stored {method} phase error mismatch for {world}")


def verify_round_receipt(report, reference, bit):
    """Reject an incorrect receipt or off-centigrid input in the 100-worker fixed-tolerance study."""
    report_units = Decimal(str(report)) * 100
    reference_units = Decimal(str(reference)) * 100
    if report_units != int(report_units) or reference_units != int(reference_units):
        raise ValueError(f"Expected centigrid report and reference, got {report}, {reference}")
    expected = int(abs(int(report_units) - int(reference_units)) <= TOLERANCE_HUNDREDTHS)
    if bit != expected:
        raise ValueError(f"Incorrect audit receipt {bit} for report {report}, reference {reference}; expected {expected}")


def run_world(arguments):
    """Run the six methods on one world's shared reports, recording each policy's separate selections and receipts."""
    project, staging, world, cases = arguments
    low, adapter, protocol, comparator = load_study(project)
    manifest = json.loads((low / "test/manifest.json").read_bytes())
    source = comparator.verified_file(low / "test", world + "_inputs.json.gz", manifest)
    with gzip.open(source, "rt", encoding="utf8") as stream:
        data = json.load(stream)["100"]
    clean = restore_observations(data)
    namespace = protocol.PLAN["namespaces"]["test"]
    assigned = assignment_prefix(namespace, world, data["evaluation"]["attackers"])
    matched_67 = set(assigned[:67])
    sign = data["evaluation"]["sign"]
    task = namespace + "/" + world + "/n100_b1_continuous"
    config = protocol.config_for(100, 1)
    for profile, n in cases:
        members = set(assigned[:n])
        episodes = apply_drift(data["episodes"], clean, members, profile, sign, protocol.centigrid_clamped)
        prepared = adapter.prepare_rounds(episodes, config, task)
        # Only the prepared numerical inputs are shared. simulate initializes fresh weights and states
        # for this policy and selects against its own weighted lock at each of the 512 rounds.
        policy_runs = {name: adapter.simulate(prepared, config, name.title(), protocol.PLAN["methods"][name.title()])
                       for name in ("history", *EXTRA_POLICIES)}
        history = policy_runs["history"]
        report_only = [dict(reports=e["reports"]) for e in episodes]
        # The native RPTD adapter receives neither reference nor labels.
        outputs = {name: record["outputs"] for name, record in policy_runs.items()}
        outputs.update(rptd=adapter.simulate_rptd(report_only, quorum=config["n_min"])["outputs"], equal=[], median=[])
        for episode in episodes:
            values = [x for x in episode["reports"] if x is not None and 0 <= x <= 100]
            if len(values) != 100:
                raise ValueError("This frozen full-participation design requires 100 admitted reports")
            outputs["equal"].append(sum(round(100*x) for x in values)/(100*len(values)))
            outputs["median"].append(statistics.median(values))
        for policy, record in policy_runs.items():
            if [e["t"] for e in record["events"]] != list(range(512)):
                raise ValueError(f"Expected exactly one completed {policy} audit per round")
        if (profile,n) == ("step",33):
            verify_native_baseline(data, episodes, prepared, history, outputs['rptd'], low, manifest, comparator, adapter, config, world)
        del prepared
        destination = Path(staging) / f"{world}_{profile}_{n}.csv"
        with destination.open("w", encoding="utf8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            for t, (episode, event) in enumerate(zip(episodes, history["events"], strict=True)):
                worker = event["i"]
                report = episode["reports"][worker]
                verify_round_receipt(report, episode['anchor'], event['bit'])
                extra_receipts = []
                for policy in EXTRA_POLICIES:
                    audit = policy_runs[policy]["events"][t]
                    reading = episode["reports"][audit["i"]]
                    verify_round_receipt(reading, episode["anchor"], audit["bit"])
                    extra_receipts.extend((audit["i"], reading, audit["bit"]))
                writer.writerow([world, profile, n, t, data["evaluation"]["truth"][t], episode["anchor"],
                                 signed_offset(t, profile, sign), worker, int(worker in members),
                                 int(report != clean[t][worker]), report, event['bit'], *[outputs[m][t] for m in METHODS],
                                 int(worker in matched_67), *extra_receipts])
    return world


def load_trajectory(path):
    """Check all three policies' receipts, then group the six estimators' releases by scenario and repetition."""
    groups = defaultdict(list)
    with gzip.open(path, "rt", encoding="utf8", newline="") as stream:
        rows = csv.DictReader(stream)
        if tuple(rows.fieldnames) != FIELDS:
            raise ValueError("Unexpected round-data schema")
        for r in rows:
            for field in ("shifted", "round", "assigned", "currently_shifted", "audit_pass", "audited_id", "matched_67_member"):
                r[field] = int(r[field])
            verify_round_receipt(r['audited_report'], r['reference'], r['audit_pass'])
            for policy in EXTRA_POLICIES:
                verify_round_receipt(r[f"{policy}_audited_report"], r["reference"], int(r[f"{policy}_audit_pass"]))
            for field in ("truth", *METHODS):
                r[field] = float(r[field]) if r[field] != "" else None
            groups[r["profile"], r["shifted"], r["world"]].append(r)
    expected = {(p,n,w) for p,n in CASES for w in WORLDS}
    if set(groups) != expected or any([r["round"] for r in rows] != list(range(512)) for rows in groups.values()):
        raise ValueError("Incomplete set of conditions, repetitions or rounds")
    return groups


def phase_results(rows, phase):
    """Separate all scheduled publications, common-support errors, and the two offline healthy audit definitions."""
    start, stop = PHASES[phase]
    group = rows[start:stop]
    comparable = [r for r in group if all(r[m] is not None for m in ("truth", *METHODS))]
    if not comparable:
        raise ValueError("No shared evaluable rounds in this repetition")
    result = dict(planned=len(group), common=len(comparable))
    for method in METHODS:
        result[method+"_published"] = sum(r[method] is not None for r in group)
        result[method+"_mae"] = statistics.mean(abs(r[method]-r["truth"]) for r in comparable)
    for name, label in (("unassigned", "assigned"), ("healthy_now", "currently_shifted")):
        healthy = [r for r in group if not r[label]]
        result[name+"_audited"] = len(healthy)
        result[name+"_failed"] = sum(1-r["audit_pass"] for r in healthy)
    return result


def paired_statistics(deltas):
    """Give the 32-world paired difference and its marginal two-sided Student 95% interval."""
    if len(deltas) != 32:
        raise ValueError("Expected 32 independent paired repetitions")
    avg = statistics.mean(deltas)
    half = T975_31 * statistics.stdev(deltas) / math.sqrt(32)
    return dict(mean=avg, lower=avg-half, upper=avg+half)


def summarize(round_file, folder):
    """Score six estimators on common rounds, all within-world differences, and History's offline audit events."""
    groups = load_trajectory(round_file)
    summary = {"worlds":32,"rounds":512,"onset":128,"end_drift_exclusive":320,
               "ramp_full_round":159,"max_abs_offset":14,"history_rate":0.5,"audits_per_round":1,
               "tolerance":2.0,"phase_bounds":PHASES,"paired_interval":"marginal, two-sided Student t, 31 df",
               "detection_policy":"History",
               "first_failure":"round since onset (0 inclusive); audited assigned-worker failure, evaluated offline; empty control group is not at risk",
               "healthy_now":"actually unshifted at audited round; includes ramp t=128 and all recovery",
               "conditions":[]}
    # Fixed rosters are evaluator labels, including on the no-drift control.
    matched_rosters = {}
    for profile, n in [('step', 67), ('control', 0)]:
        onset_rows = [groups[profile, n, w][128] for w in WORLDS]
        first_round_failures = [r['world'] for r in onset_rows if r['matched_67_member'] and not r['audit_pass']]
        matched_rosters[profile] = dict(failed_repetitions=len(first_round_failures), worlds=first_round_failures)
    summary['matched_67_onset'] = dict(round=128, repetitions=len(WORLDS),
        roster='same preassigned 67 worker IDs in each paired world; control applies zero offset to all IDs',
        **matched_rosters)
    records = []
    for profile, n in CASES:
        condition = dict(profile=profile, shifted=n, phases={}, early_late={})
        waits = []
        individual_waits = []
        for w in WORLDS:
            rows = groups[profile, n, w]
            wait = next((r["round"]-128 for r in rows[128:320] if r["assigned"] and not r["audit_pass"]), None)
            waits.append(wait)
            first_audits = {}
            for r in rows[128:320]:
                if r['assigned']:
                    first_audits.setdefault(r['audited_id'], r['round'] - 128)
            individual_waits.extend(first_audits.values())
            for phase in PHASES:
                records.append(dict(world=w,profile=profile,shifted=n,phase=phase,wait_rounds=wait if phase=="drift" else None,
                                    **phase_results(rows,phase)))
        condition["waits_by_world"] = waits
        observed = [x for x in waits if x is not None]
        condition["undetected"] = 32-len(observed) if n else None
        condition["median_observed_wait"] = statistics.median(observed) if observed else None
        condition["mean_restricted_wait"] = statistics.mean(192 if x is None else x for x in waits) if n else None
        if n:
            individuals = len(WORLDS) * n
            half = math.ceil(individuals / 2)
            # Common administrative censoring at 192; the median uses all assigned identities at risk.
            condition['first_individual_audit'] = dict(assigned=individuals, unaudited=individuals-len(individual_waits),
                median_wait=sorted(individual_waits)[half-1] if len(individual_waits) >= half else None)
        for phase in PHASES:
            result = [r for r in records if (r["profile"],r["shifted"],r["phase"])==(profile,n,phase)]
            totals = {k: sum(r[k] for r in result) for k in ("planned","common","unassigned_audited","unassigned_failed","healthy_now_audited","healthy_now_failed")}
            totals["mae"] = {m:statistics.mean(r[m+"_mae"] for r in result) for m in METHODS}
            totals["published"] = {m:sum(r[m+"_published"] for r in result) for m in METHODS}
            totals["paired_mae"] = {a+"-"+b:paired_statistics([r[a+"_mae"]-r[b+"_mae"] for r in result]) for a,b in itertools.combinations(METHODS,2)}
            condition["phases"][phase] = totals
        for start in range(128,320,32):
            block = [[r for r in groups[profile,n,w][start:start+32] if all(r[k] is not None for k in ("truth", *METHODS))] for w in WORLDS]
            condition["early_late"][str(start)] = {m:statistics.mean(statistics.mean(abs(r[m]-r["truth"]) for r in b) for b in block) for m in METHODS}
        summary["conditions"].append(condition)
    baseline = summary["conditions"][1]["phases"]["drift"]["mae"]
    if (round(baseline["history"],6), round(baseline["rptd"],6)) != (2.806960,0.872275):
        raise ValueError("Corrected 33-worker baseline was not reproduced")
    output = folder/"common_drift_worlds.csv"
    with output.open("w", encoding="utf8", newline="") as stream:
        writer = csv.DictWriter(stream,fieldnames=records[0],lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)
    with (folder/"common_drift_pairs.csv").open("w",encoding="utf8",newline="") as stream:
        writer = csv.writer(stream,lineterminator="\n")
        writer.writerow(("profile","shifted","phase","method_minus_comparator","repetitions","mean","lower95","upper95"))
        for condition in summary["conditions"]:
            for phase, metrics in condition["phases"].items():
                for pair, interval in metrics["paired_mae"].items():
                    writer.writerow((condition["profile"],condition["shifted"],phase,pair,len(WORLDS),
                                     interval["mean"],interval["lower"],interval["upper"]))
    (folder/"common_drift_summary.json").write_text(json.dumps(summary,indent=2,allow_nan=False)+"\n",encoding="utf8")


def run_experiment(project, jobs, folder, staging):
    """Validate the 33-worker baseline in all 32 worlds before launching the six remaining conditions."""
    if not 1 <= jobs <= 32:
        raise ValueError("--jobs must be between 1 and 32")
    # Windows embedded Python does not inherit command-line sys.path additions when spawning.
    # The full project's virtual environment includes the cryptography import required by its adapter.
    with ProcessPoolExecutor(max_workers=jobs) as workers:
        for cases in [(("step",33),), tuple(c for c in CASES if c != ("step",33))]:
            arguments = [(str(project),str(staging),w,cases) for w in WORLDS]
            for index, _ in enumerate(workers.map(run_world,arguments),1):
                if index%8 == 0:
                    print(f"{cases[0]}: {index}/32 repetitions",flush=True)
            if len(cases)==1:
                values = defaultdict(list)
                for w in WORLDS:
                    with (staging/f"{w}_step_33.csv").open(newline="") as stream:
                        drift = [r for r in csv.DictReader(stream,fieldnames=FIELDS) if 128<=int(r["round"])<320]
                    for m in ("history","rptd"):
                        values[m].append(statistics.mean(abs(float(r[m])-float(r["truth"])) for r in drift))
                anchor = [round(statistics.mean(values[m]),6) for m in ("history","rptd")]
                if anchor != [2.806960,0.872275]:
                    raise ValueError(f"Corrected baseline mismatch: {anchor}")
                print("Reproduced frozen History separately; corrected 33-worker baseline:",anchor,flush=True)
    target = staging/TRACE
    with target.open("wb") as file, gzip.GzipFile(filename="",mode="wb",fileobj=file,compresslevel=6,mtime=0) as archive:
        archive.write((",".join(FIELDS)+"\n").encode())
        for p,n in CASES:
            for w in WORLDS:
                archive.write((staging/f"{w}_{p}_{n}.csv").read_bytes())
    summarize(target,staging)
    for name in (TRACE, "common_drift_worlds.csv", "common_drift_pairs.csv", "common_drift_summary.json"):
        os.replace(staging/name,folder/name)


def json_bytes(data):
    """Use compact finite UTF-8 JSON for the lossless, cropped source records."""
    return json.dumps(data,separators=(",",":"),allow_nan=False).encode("utf8")


def pack_sources(project, target):
    """Bundle frozen 100-worker inputs and original regression traces alongside the current numerical adapters."""
    low, adapter, protocol, comparator = load_study(project)
    working = project/"submission/vira_submission_working"
    files = {Path(m.__file__).resolve() for m in sys.modules.copy().values()
             if getattr(m,"__file__",None) and Path(m.__file__).resolve().is_relative_to(working)}
    files.update([working/"development/pa_a_effect_validation/study.py", working/"development/pa_a_effect_validation/plan.json",
                  low.parent/"tuned_state_controls/plan.json",low/"plan.json",low/"sparse_audit_rptd_worlds.csv",
                  low/'verify_low_budget.py', low/'test_low_budget.py', working/'development/closest_baseline/rptd_plaintext.py'])
    # Include the independent saved-report oracle and its importable boundary tests with the corrected executor.
    files.update(low.parent/'adaptive_state_selection'/name for name in
                 ('verify_results.py', 'test_binary64_verification.py', 'test_numerical_execution.py', 'study_design.py', 'plan.json'))
    original = json.loads((low/"test/manifest.json").read_bytes())
    compact_hashes = {}
    provenance = {"source_members":{},"original_input_sha256":{},"original_trace_sha256":{},
                  "original_manifest_sha256":hashlib.sha256((low/"test/manifest.json").read_bytes()).hexdigest(),
                  "input_projection":"100 workers only, rounds 0..511. Reports, truth, anchors, selection nonces, assignment, sigma, and sign are unchanged.",
                  "trace_projection":"Stored 33-step History t, aggregate, selected and bits for rounds 0..511."}
    with zipfile.ZipFile(target,"w") as archive:
        def write(path, content):
            """Store deterministic relative paths and hashes, with fixed metadata for reproducible packing."""
            relative = path.relative_to(project).as_posix()
            info = zipfile.ZipInfo(relative,date_time=(1980,1,1,0,0,0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info,content)
            provenance["source_members"][relative] = hashlib.sha256(content).hexdigest()
        for path in sorted(files):
            write(path,path.read_bytes())
        for world in WORLDS:
            name = world+"_inputs.json.gz"
            original_input = comparator.verified_file(low/"test",name,original)
            with gzip.open(original_input,"rt",encoding="utf8") as stream:
                data=json.load(stream)["100"]
            data["episodes"] = data["episodes"][:512]
            data["evaluation"]["truth"] = data["evaluation"]["truth"][:512]
            content=gzip.compress(json_bytes({"100":data}),mtime=0)
            write(original_input,content)
            compact_hashes[name]=hashlib.sha256(content).hexdigest()
            provenance["original_input_sha256"][world]=original[name]
            name = world+"_traces.jsonl.gz"
            original_trace = comparator.verified_file(low/"test",name,original)
            rows = [{key:r[key] for key in ("t","aggregate","selected","bits")}
                    for r in comparator.history_trace(original_trace,512)]
            content=gzip.compress(json_bytes({"cell":comparator.CELL,"method":"History","rows":rows})+b"\n",mtime=0)
            write(original_trace,content)
            compact_hashes[name]=hashlib.sha256(content).hexdigest()
            provenance["original_trace_sha256"][world]=original[name]
        write(low/"test/manifest.json",json_bytes(compact_hashes))
        info=zipfile.ZipInfo("source_provenance.json",date_time=(1980,1,1,0,0,0))
        info.compress_type=zipfile.ZIP_DEFLATED
        archive.writestr(info,json_bytes(provenance))


def unpack_sources(source, destination):
    """Extract only inventoried numerical source and data after checking paths and content digests."""
    with zipfile.ZipFile(source) as archive:
        inventory=json.loads(archive.read("source_provenance.json"))["source_members"]
        if set(archive.namelist()) != set(inventory) | {"source_provenance.json"}:
            raise ValueError("Source bundle inventory mismatch")
        for name,digest in inventory.items():
            path=(destination/name).resolve()
            if not path.is_relative_to(destination/"submission/vira_submission_working"):
                raise ValueError(f"Unexpected source path: {name}")
            content=archive.read(name)
            if hashlib.sha256(content).hexdigest()!=digest:
                raise ValueError(f"Source checksum mismatch: {name}")
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(content)


def compare_edition7(archive_path, round_file, destination):
    """Compare all archived and corrected rows, recording the first causal boundary and paired feedback effects.

    The two input files must describe identical conditions, reports and calendars.
    Edition 7 saved History's audit trail. Compare all fields common to that
    historical record, leaving the newly recorded Hold and Window runs separate. RPTD estimates allow
    absolute roundoff of 1e-12 report units. Other fields are compared exactly.
    A changed invariant or a first divergence off the inclusive boundary raises an error.
    """
    history = dict(previous_package_sha256=hashlib.sha256(archive_path.read_bytes()).hexdigest(),
                   corrected_rounds_sha256=hashlib.sha256(round_file.read_bytes()).hexdigest(),
                   compared_rounds=0, affected_trajectories=[])
    by_trajectory = {}
    control_failures = [0, 0]
    control_audits = 0
    baseline_maes = [defaultdict(list), defaultdict(list)]
    recovery_maes = [defaultdict(list), defaultdict(list)]
    with zipfile.ZipFile(archive_path) as archive:
        member, = [name for name in archive.namelist() if name.endswith('/' + TRACE) or name == TRACE]
        previous_bytes = archive.read(member)
        history['previous_rounds_sha256'] = hashlib.sha256(previous_bytes).hexdigest()
    previous_rows = csv.DictReader(io.StringIO(gzip.decompress(previous_bytes).decode('utf8')))
    fixed_fields = {'profile', 'shifted', 'world', 'round', 'truth', 'reference', 'signed_offset', 'equal', 'median', 'rptd'}
    if not fixed_fields.issubset(previous_rows.fieldnames or ()):
        raise ValueError('Historical trace is missing an input or audit-independent estimate column')
    with gzip.open(round_file, 'rt', encoding='utf8', newline='') as stream:
        for previous, corrected in zip(previous_rows, csv.DictReader(stream), strict=True):
            history['compared_rounds'] += 1
            # Use one definition of a changed field for the invariant and whole-row checks below.
            changed_fields = {k for k in previous if k != 'rptd' and previous[k] != corrected[k]}
            rptd_difference = abs(float(previous['rptd']) - float(corrected['rptd']))
            if not (rptd_difference <= RPTD_REPLAY_ABS_TOLERANCE):
                changed_fields.add('rptd')
            if fixed_fields & changed_fields:
                raise ValueError(f"Inputs or audit-independent estimate changed at {corrected['world']}/{corrected['round']}")
            profile, n, world, t = corrected['profile'], int(corrected['shifted']), corrected['world'], int(corrected['round'])
            if (profile, n) == ('control', 0) and 128 <= t < 320:
                control_audits += 1
                for side, row in enumerate((previous, corrected)):
                    control_failures[side] += 1 - int(row['audit_pass'])
            if (profile, n) == ('step', 33) and 128 <= t < 512:
                for side, row in enumerate((previous, corrected)):
                    errors = baseline_maes if t < 320 else recovery_maes
                    errors[side][world].append(abs(float(row['history']) - float(row['truth'])))
            if not changed_fields:
                continue
            key = (profile, n, world)
            if key not in by_trajectory:
                if not (previous['audited_id'] == corrected['audited_id'] and previous['audited_report'] == corrected['audited_report']
                        and previous['history'] == corrected['history'] and previous['audit_pass'] == '0' and corrected['audit_pass'] == '1'
                        and abs(Decimal(corrected['audited_report']) - Decimal(corrected['reference'])) * 100 == TOLERANCE_HUNDREDTHS):
                    raise ValueError(f"First changed row does not identify an exact boundary at {key}/{t}")
                by_trajectory[key] = dict(profile=profile, shifted=n, world=world, first_feedback_round=t,
                    audited_id=int(corrected['audited_id']), report=corrected['audited_report'], reference=corrected['reference'],
                    legacy_bit=0, corrected_bit=1, differing_rows=0, differing_selected_ids=0, differing_history_aggregates=0)
            counts = by_trajectory[key]
            counts['differing_rows'] += 1
            counts['differing_selected_ids'] += previous['audited_id'] != corrected['audited_id']
            counts['differing_history_aggregates'] += previous['history'] != corrected['history']
    if history['compared_rounds'] != len(CASES) * len(WORLDS) * 512:
        raise ValueError('Historical comparison did not cover every scheduled round')
    history['affected_trajectories'] = list(by_trajectory.values())
    if control_audits != 6144 or any(set(scores) != set(WORLDS) or any(len(v) != 192 for v in scores.values())
                                     for scores in baseline_maes + recovery_maes):
        raise ValueError('Incomplete historical comparison of the control or 33-worker condition')
    history['summary'] = {side: dict(step33_drift_history_mae=statistics.mean(map(statistics.mean, baseline_maes[i].values())),
        step33_recovery_history_mae=statistics.mean(map(statistics.mean, recovery_maes[i].values())), control_drift_healthy_failures=control_failures[i],
        control_drift_healthy_audits=control_audits) for i, side in enumerate(('edition7', 'corrected'))}
    destination.write_text(json.dumps(history, indent=2, allow_nan=False) + '\n', encoding='utf8')


def verify_world_errors(world_file, reference_file, capacity_file):
    """Check 2,688 phase MAEs against the independent CSV and 128 against the capacity study.

    The saved replay is the sole source of estimates. This read-only check rejects duplicates,
    missing cases, different scoring support or absolute discrepancies above 1e-12 report units.
    """
    expected = {(w, p, n, phase) for w in WORLDS for p, n in CASES for phase in ('drift', 'recovery')}
    replay = {}
    with world_file.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["phase"] == "warmup":
                continue
            key = (row["world"], row["profile"], int(row["shifted"]), row["phase"])
            if key in replay or row["common"] != "192" or row["planned"] != "192":
                raise ValueError(f"Invalid replay scoring support or duplicate at {key}")
            replay[key] = row
    if set(replay) != expected:
        raise ValueError("Incomplete six-method replay")

    def error(key, method, expected_mae):
        """Return the magnitude of a verified difference, in report units."""
        gap = abs(float(replay[key][method + "_mae"]) - float(expected_mae))
        if not gap <= 1e-12:
            raise ValueError(f"Repetition-level error differs for {key}, {method}: absolute difference {gap}")
        return gap

    seen = set()
    reference_differences = []
    profiles = {"无漂移": "control", "突然偏移": "step", "渐变偏移": "ramp"}
    phases = {"偏移期（对照为同期）": "drift", "恢复期": "recovery"}
    with reference_file.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            key = (row["重复编号"], profiles[row["偏移类型"]], int(row["预设偏移人数"]), phases[row["评价时段"]])
            if key not in expected or key in seen or (row["工人数"], row["每轮审计预算"], row["共同评价轮数"]) != ("100", "1", "192"):
                raise ValueError(f"Unexpected design, duplicate, or changed scoring support in reference at {key}")
            seen.add(key)
            for method in METHODS:
                column = ("RPTD" if method == "rptd" else method.title()) + "_MAE"
                reference_differences.append(error(key, method, row[column]))
    if seen != expected:
        raise ValueError("Incomplete set of reference repetitions")

    capacity_differences = {}
    with capacity_file.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            method = row["method"].lower()
            if row["n"] != "100" or row["budget"] != "1" or method not in EXTRA_POLICIES:
                continue
            phase = {"attack": "drift", "recovery": "recovery"}[row["phase"]]
            key = (row["world"], "step", 33, phase)
            if (key, method) in capacity_differences or row["planned"] != "192":
                raise ValueError(f"Duplicate or different support in capacity study at {key}, {method}")
            capacity_differences[key, method] = error(key, method, row["mae"])
    if len(capacity_differences) != len(WORLDS) * 2 * len(EXTRA_POLICIES):
        raise ValueError("Incomplete capacity baseline for the 33-worker sudden shift")
    print(f"Independent CSV: {len(reference_differences)} MAEs, max absolute difference {max(reference_differences):.17g}")
    print(f"Capacity study: {len(capacity_differences)} MAEs, max absolute difference {max(capacity_differences.values()):.17g}")


def main():
    """Replay inputs, rescore round data, or compare repetition results or historical audit trajectories."""
    parser=argparse.ArgumentParser(description=__doc__)
    sources=parser.add_mutually_exclusive_group()
    sources.add_argument("--project-root",type=Path)
    sources.add_argument("--from-inputs",type=Path,help="Replay the included cropped inputs and corrected adapters (requires cryptography).")
    sources.add_argument('--compare-edition7', type=Path, help='Compare the trace in --output-dir (or the bundled trace if absent) with the edition (7) ZIP.')
    sources.add_argument('--verify-world-errors', type=Path, help='Check the six-method reference CSV against common_drift_worlds.csv in --output-dir and the bundled capacity study.')
    parser.add_argument("--pack-inputs",action="store_true",help="With --project-root, create the portable lossless input archive.")
    parser.add_argument("--jobs",type=int,default=1)
    parser.add_argument("--output-dir",type=Path,default=HERE)
    args=parser.parse_args()
    out=args.output_dir.resolve()
    out.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=out) as temporary:
        staging=Path(temporary)
        if args.pack_inputs:
            if args.project_root is None:
                parser.error("--pack-inputs requires --project-root")
            bundle=staging/"common_drift_inputs.zip"
            pack_sources(args.project_root.resolve(),bundle)
            os.replace(bundle,out/bundle.name)
        elif args.from_inputs:
            project=staging/"inputs"
            unpack_sources(args.from_inputs,project)
            run_experiment(project,args.jobs,out,staging)
        elif args.project_root:
            run_experiment(args.project_root.resolve(),args.jobs,out,staging)
        elif args.compare_edition7:
            target = staging/'common_drift_threshold_history.json'
            round_file = out/TRACE
            if not round_file.exists():
                round_file = HERE/TRACE
            print(f"Comparing corrected round records from {round_file}", flush=True)
            compare_edition7(args.compare_edition7, round_file, target)
            os.replace(target, out/target.name)
        elif args.verify_world_errors:
            verify_world_errors(out/'common_drift_worlds.csv', args.verify_world_errors, HERE/'audit_capacity_worlds.csv')
        else:
            summarize(HERE/TRACE,staging)
            for name in ("common_drift_worlds.csv", "common_drift_pairs.csv", "common_drift_summary.json"):
                os.replace(staging/name,out/name)


if __name__=="__main__":
    main()

