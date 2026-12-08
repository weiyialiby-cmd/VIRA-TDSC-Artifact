"""Replay Table 5 under four reference/drift schedules and matched zero-drift controls.

From the manuscript directory run:
    python scripts/run_100w_ref_regime_replay.py --jobs 4
Python 3.10+ and cryptography are required by the original numerical adapter.
Only scoring consumes latent truth, worker noise levels, and cohort membership.
No cryptographic sessions are run. Round indices start at zero.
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
import shutil
import statistics
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_common_drift as common
from equal_budget_replay import BetaRate

ROUNDS = 512
ONSET = 128
METHODS = ("equal", "rptd", "beta_rate", "hold", "history", "direct_ref", "ref_first")
AUDITED = ("beta_rate", "hold", "history")
LABELS = dict(equal="Equal", rptd="RPTD", beta_rate="Beta-Rate", hold="Hold",
              history="History", direct_ref="Direct-Ref", ref_first="Ref-First (History)")
ARMS = ("shifted_67", "zero_drift")
AUDIT_FIELDS = ("worker", "bit", "report", "weight_before", "weight_after", "prior_checks")
ROUND_FIELDS = ("world", "regime", "arm", "round", "truth", "reference", "worker_offset",
                *METHODS, *(f"{m}_{f}" for m in AUDITED for f in AUDIT_FIELDS))


@dataclass(frozen=True)
class Regime:
    """Specify the intervention on clean reports and the observation calendar."""

    name: str
    label: str
    offset: int
    drift_stop: int

    def reference_available(self, t):
        """Return reference eligibility, including during warmup and recovery."""
        if self.name == "intermittent":
            return t % 5 == 0
        return self.name != "gapped" or not 224 <= t < 320

    def reference_offset(self, t):
        """Apply the temporary instrument error to the reference used by every policy."""
        return 6 if self.name == "biased" and 192 <= t < 256 else 0

    def windows(self):
        """List scheduled indices; short drift recovery starts as soon as its offset ends."""
        drift = tuple(range(ONSET, self.drift_stop))
        if self.name in ("intermittent", "gapped"):
            key = tuple(t for t in drift if not self.reference_available(t))
        elif self.name == "biased":
            key = tuple(range(192, 256))
        else:
            key = drift
        windows = dict(all=range(ROUNDS), drift=drift, key=key,
                       recovery=range(self.drift_stop, ROUNDS))
        if self.name == "short":
            windows.update(first_48_recovery=range(176, 224), table5_recovery=range(320, 512))
        return windows


REGIMES = (Regime("intermittent", "Intermittent", 14, 320), Regime("gapped", "Gapped", 14, 320),
           Regime("biased", "Biased", 14, 320), Regime("short", "Short", 4, 176))


def file_digest(path):
    """Hash a local input or output without loading the full trace into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@contextmanager
def compressed_text_writer(path):
    """Stream reproducible UTF-8 gzip files without an output path or timestamp in the header."""
    with path.open("wb") as dest, gzip.GzipFile(filename="", mode="wb", compresslevel=6,
                                                fileobj=dest, mtime=0) as compressed:
        with io.TextIOWrapper(compressed, encoding="utf8", newline="") as stream:
            yield stream


def write_csv(path, rows, fields=None):
    """Write plain or compressed UTF-8 CSV, preserving blank values for undefined estimates."""
    handle = compressed_text_writer(path) if path.suffix == ".gz" else path.open("w", encoding="utf8", newline="")
    with handle as stream:
        writer = csv.DictWriter(stream, fieldnames=fields or tuple(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def check_design(config, protocol):
    """Fail before scoring if the source no longer implements the Table 5 design."""
    expected = dict(workers=100, n_cap=100, q_y=100, interval=[0, 10000], n_min=2, tolerance=2.,
                    b_cap=1, initial_reputation=.5, omega_min=.05, gamma=2, q_omega=1000)
    if any(config[key] != value for key, value in expected.items()):
        raise ValueError("Incompatible Table 5 population, quorum, tolerance, or weight mapping")
    if (protocol.PLAN["methods"]["Hold"], protocol.PLAN["methods"]["History"]) != (1, .5):
        raise ValueError("Incompatible Hold or History update rate")
    expected_counts = ((103, 38, 154), (416, 96, 96), (512, 192, 64), (512, 48, 48))
    for regime, counts in zip(REGIMES, expected_counts, strict=True):
        windows = regime.windows()
        actual = tuple(sum(regime.reference_available(t) for t in windows[k]) for k in ("all", "drift"))
        if (*actual, len(windows["key"])) != counts:
            raise ValueError(f"Unexpected reference calendar for {regime.name}")


def make_episodes(saved, clean, assigned, regime, quantize):
    """Transform only the specified reports and eligible reference; preserve all original nonces."""
    episodes = []
    for t, (episode, observations) in enumerate(zip(saved, clean, strict=True)):
        reports = list(observations)
        if ONSET <= t < regime.drift_stop:
            for i in assigned:
                reports[i] = quantize(reports[i] + regime.offset)
        anchor = episode["anchor"]
        if not regime.reference_available(t):
            anchor = None
        elif regime.reference_offset(t):
            anchor = quantize(anchor + regime.reference_offset(t))
        episodes.append(dict(reports=reports, anchor=anchor, selection_nonce=episode["selection_nonce"]))
    return episodes


def run_audited_policy(prepared, config, adapter, protocol, method):
    """Publish with pre-receipt weights and record the one native lock selection when eligible."""
    population = config["workers"]
    family = method.title()
    states = ([BetaRate() for _ in range(population)] if method == "beta_rate" else
              [adapter.make_state(family, protocol.PLAN["methods"][family]) for _ in range(population)])
    mapping = config["q_omega"], config["omega_min"], config["gamma"]
    integer_weight = adapter.original_runner.integer_weight
    weights = [integer_weight(s.predict(), *mapping) for s in states]
    counts = [0] * population
    releases, events = [], []
    for row in prepared:
        order = row["order"]
        if not row["released"] or len(order) != population or row["count"] not in (0, 1):
            raise ValueError("Unexpected admission or audit budget")
        numerator = sum(weights[i] * v for i, v in zip(order, row["values"], strict=True))
        releases.append(numerator / (config["q_y"] * sum(weights)))
        _, selected = adapter.execute_lock(row, weights)
        if len(selected) != row["count"]:
            raise ValueError("Native selector did not realize its scheduled budget")
        if not selected:
            events.append(None)
            continue
        j, = selected
        i, bit = order[j], row["bits"][j]
        previous_weight = weights[i]
        states[i].observe(bit)
        weights[i] = integer_weight(states[i].predict(), *mapping)
        events.append((i, bit, row["values"][j] / config["q_y"], previous_weight, weights[i], counts[i]))
        counts[i] += 1
    return releases, events


def replay_arm(episodes, config, task, adapter, protocol):
    """Run seven numerical publication strategies on identical reports, eligible references and nonces."""
    prepared = adapter.prepare_rounds(episodes, config, task)
    reports_only = [dict(reports=e["reports"]) for e in episodes]
    outputs = dict(equal=[sum(r["values"]) / (config["q_y"] * len(r["order"])) for r in prepared],
                   rptd=adapter.simulate_rptd(reports_only, quorum=config["n_min"])["outputs"])
    events = {}
    for method in AUDITED:
        outputs[method], events[method] = run_audited_policy(prepared, config, adapter, protocol, method)
    references = [e["anchor"] for e in episodes]
    outputs.update(direct_ref=references,
                   ref_first=[h if a is None else a for a, h in zip(references, outputs["history"], strict=True)])
    for t, (reference, r) in enumerate(zip(references, prepared, strict=True)):
        if r["count"] != int(reference is not None):
            raise ValueError(f"Incorrect realized audit count at round {t}")
        if any(outputs[m][t] is None or not math.isfinite(outputs[m][t]) for m in METHODS if m != "direct_ref"):
            raise ValueError(f"Continuous estimator failed to publish a finite number at round {t}")
        if reference is not None:
            for method in AUDITED:
                i, bit, report, *_ = events[method][t]
                if report != episodes[t]["reports"][i]:
                    raise ValueError("Selected receipt does not identify the submitted reading")
                common.verify_round_receipt(report, reference, bit)
    return outputs, events


def replay_world(arguments):
    """Replay all paired regimes and controls for one of the 32 independently generated worlds."""
    project, scratch, world = arguments
    low, adapter, protocol, comparator = common.load_study(project)
    config = protocol.config_for(100, 1)
    check_design(config, protocol)
    manifest = json.loads((low / "test/manifest.json").read_bytes())
    source = comparator.verified_file(low / "test", world + "_inputs.json.gz", manifest)
    with gzip.open(source, "rt", encoding="utf8") as stream:
        data = json.load(stream)["100"]
    saved, evaluation = data["episodes"][:ROUNDS], data["evaluation"]
    truth, sigma = evaluation["truth"][:ROUNDS], evaluation["sigma"]
    clean = common.restore_observations(data)
    namespace = protocol.PLAN["namespaces"]["test"]
    assigned = common.assignment_prefix(namespace, world, evaluation["attackers"])
    if len(clean) != ROUNDS or len(set(assigned)) != 67 or len(set(sigma)) != 100:
        raise ValueError(f"Invalid inputs or roster for {world}")
    task = f"{namespace}/{world}/n100_b1_continuous"
    raw = dict(world=world, task=task, archived_input_sha256=file_digest(source),
               original_sign=evaluation["sign"], assigned_67=assigned, sigma=sigma, truth=truth,
               observed_clean_reference=[e["anchor"] for e in saved],
               selection_nonces=[e["selection_nonce"] for e in saved],
               clean_reports_hundredths=[[round(100 * v) for v in reports] for reports in clean])
    (scratch / f"{world}.json").write_text(json.dumps(raw, allow_nan=False, separators=(",", ":")), encoding="utf8")
    with (scratch / f"{world}.csv").open("w", encoding="utf8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        for regime in REGIMES:
            for arm in ARMS:
                members = assigned if arm == "shifted_67" else ()
                episodes = make_episodes(saved, clean, members, regime, protocol.centigrid_clamped)
                outputs, events = replay_arm(episodes, config, task, adapter, protocol)
                for t, e in enumerate(episodes):
                    offset = regime.offset if members and ONSET <= t < regime.drift_stop else 0
                    writer.writerow([world, regime.name, arm, t, truth[t], e["anchor"], offset,
                                     *(outputs[m][t] for m in METHODS),
                                     *(value for m in AUDITED for value in (events[m][t] or (None,) * len(AUDIT_FIELDS)))])
    return world


def read_world_rows(path):
    """Parse full-precision numeric records, preserving absent references and receipts as None."""
    with path.open(encoding="utf8", newline="") as stream:
        for row in csv.DictReader(stream, fieldnames=ROUND_FIELDS):
            for key in ("round", "worker_offset"):
                row[key] = int(row[key])
            for key in ("truth", "reference", *METHODS):
                row[key] = float(row[key]) if row[key] else None
            for method in AUDITED:
                for field in AUDIT_FIELDS:
                    key = f"{method}_{field}"
                    row[key] = (float(row[key]) if field == "report" else int(row[key])) if row[key] else None
            yield row


def verify_releases(raw, rows, regime, arm):
    """Independently reconstruct releases and weight changes in worker order from centigrid inputs."""
    roster = set(raw["assigned_67"]) if arm == "shifted_67" else set()
    weights = {m: [288] * 100 for m in AUDITED}
    states = {m: [.5] * 100 for m in AUDITED}
    checks = {m: [0] * 100 for m in AUDITED}
    passes = {m: [0] * 100 for m in AUDITED}
    gap_shares = []
    if [r["round"] for r in rows] != list(range(ROUNDS)):
        raise ValueError("Trajectory is incomplete or out of order")
    for t, row in enumerate(rows):
        offset = regime.offset if roster and ONSET <= t < regime.drift_stop else 0
        values = raw["clean_reports_hundredths"][t].copy()
        for i in roster:
            values[i] = min(10000, values[i] + 100 * offset)
        observed = raw["observed_clean_reference"][t]
        reference_units = min(10000, round(100 * observed) + 100 * regime.reference_offset(t))
        eligible = regime.reference_available(t)
        reference = reference_units / 100 if eligible else None
        if (row["world"], row["regime"], row["arm"], row["truth"], row["worker_offset"]) != (
                raw["world"], regime.name, arm, raw["truth"][t], offset):
            raise ValueError("Wrong world, intervention, or scoring truth")
        if row["reference"] != reference or row["direct_ref"] != reference:
            raise ValueError(f"Wrong Direct-Ref availability or value at {raw['world']}/{regime.name}/{t}")
        if row["ref_first"] != (reference if eligible else row["history"]) or row["equal"] != sum(values)/10000:
            raise ValueError("Ref-First branch or centigrid equal-weight aggregate mismatch")
        if regime.name == "gapped" and 224 <= t < 320 and roster:
            weights_now = weights["history"]
            gap_shares.append(sum(w for i, w in enumerate(weights_now) if i not in roster) / sum(weights_now))
        for m in AUDITED:
            w = weights[m]
            if row[m] != sum(x * y for x, y in zip(w, values, strict=True)) / (100 * sum(w)):
                raise ValueError(f"{m} did not publish with the independently reconstructed pre-audit weights")
            recorded = tuple(row[f"{m}_{f}"] for f in AUDIT_FIELDS)
            if not eligible:
                if any(v is not None for v in recorded):
                    raise ValueError("A missing reference produced a receipt")
                continue
            i = recorded[0]
            bit = int(abs(values[i] - reference_units) <= 200)
            before, prior = w[i], checks[m][i]
            checks[m][i] += 1
            passes[m][i] += bit
            if m == "beta_rate":
                states[m][i] = (1 + passes[m][i]) / (2 + checks[m][i])
            elif m == "hold":
                states[m][i] = bit
            else:
                states[m][i] = .5 * states[m][i] + .5 * bit
            w[i] = round(1000 * (.05 + .95 * states[m][i] ** 2))
            if recorded != (i, bit, values[i]/100, before, w[i], prior):
                raise ValueError(f"Wrong receipt or post-audit state for {m} at {raw['world']}/{regime.name}/{t}")
    if gap_shares and len(set(gap_shares)) != 1:
        raise ValueError("History's learned weights changed inside the 96-round outage")
    drift = rows[ONSET:regime.drift_stop]
    selected = [r for r in drift if r["history_worker"] in roster]
    return dict(world=raw["world"], regime=regime.name, arm=arm,
                drift_available=sum(r["reference"] is not None for r in drift),
                distinct_shifted_checked=len({r["history_worker"] for r in selected}),
                distinct_shifted_failed=len({r["history_worker"] for r in selected if r["history_bit"] == 0}),
                gapped_unshifted_weight_share=gap_shares[0] if gap_shares else None)


def mean_or_missing(values):
    """Leave a metric undefined when its publication or comparison set is empty."""
    return statistics.fmean(values) if values else None


def score_windows(rows, regime, arm, world):
    """Score each method's releases, all-method common rounds and each matched History contrast."""
    result = []
    for window, indices in regime.windows().items():
        scheduled = [rows[t] for t in indices]
        common_rows = [r for r in scheduled if all(r[m] is not None for m in METHODS)]
        for method in METHODS:
            released = [r for r in scheduled if r[method] is not None]
            support = [r for r in released if r["history"] is not None]
            deltas = [abs(r["history"] - r["truth"]) - abs(r[method] - r["truth"]) for r in support]
            result.append(dict(world=world, regime=regime.name, arm=arm, window=window, method=method,
                scheduled=len(scheduled), published=len(released), all_methods_common=len(common_rows),
                paired_rounds=len(support), publication_pct=100 * len(released) / len(scheduled),
                published_mae=mean_or_missing([abs(r[method]-r["truth"]) for r in released]),
                all_methods_common_mae=mean_or_missing([abs(r[method]-r["truth"]) for r in common_rows]),
                history_minus_method=mean_or_missing(deltas)))
    return result


def load_published_control():
    """Read the original Table 5 no-shift trajectories and Stage B Beta-Rate audit digests."""
    traces = defaultdict(list)
    with gzip.open(HERE / common.TRACE, "rt", encoding="utf8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["profile"] == "control" and row["shifted"] == "0":
                traces[row["world"]].append(row)
    with (HERE / "equal_budget_worlds.csv").open(encoding="utf8", newline="") as stream:
        beta = {r["world"]: r for r in csv.DictReader(stream) if
                (r["profile"], r["shifted"], r["stage"], r["method"]) == ("control", "0", "B", "beta_rate")}
    if set(traces) != set(common.WORLDS) or set(beta) != set(common.WORLDS):
        raise ValueError("Published no-shift comparison is incomplete")
    return traces, beta


def verify_published_control(rows, original, beta):
    """Reproduce archived no-shift outputs and native streams on the continuously observed control."""
    for t, (row, old) in enumerate(zip(rows, original, strict=True)):
        if int(old["round"]) != t or any(row[m] != float(old[m]) for m in
                                      ("truth", "reference", "hold", "history", "equal", "rptd")):
            raise ValueError(f"Archived zero-drift trajectory differs at round {t}")
        for method, prefix in (("hold", "hold_"), ("history", "")):
            if (row[method+"_worker"], row[method+"_bit"]) != (int(old[prefix+"audited_id"]),
                                                                 int(old[prefix+"audit_pass"])):
                raise ValueError("Archived native selection or receipt mismatch")
    audit_bytes = bytes(r["beta_rate_"+f] for r in rows for f in ("worker", "bit"))
    if hashlib.sha256(audit_bytes).hexdigest() != beta["audit_stream_sha256"]:
        raise ValueError("Archived Stage B Beta-Rate audit stream mismatch")
    for phase in ("drift", "recovery"):
        start, stop = common.PHASES[phase]
        mae = statistics.mean(abs(r["beta_rate"] - r["truth"]) for r in rows[start:stop])
        if abs(mae - float(beta[phase+"_mae"])) > 1e-12:
            raise ValueError("Archived Stage B Beta-Rate MAE mismatch")


def prior_check_group(count):
    """Group a worker by the number of completed receipts before the scored check."""
    return str(count) if count < 2 else "2+"


def honest_strata(noise_band, prior_count):
    """Yield marginal and joint strata for honest checks and first penalty episodes."""
    return itertools.product(("all", noise_band), ("all", prior_check_group(prior_count)))


def honest_penalties(rows, raw, regime, arm, counts, penalties):
    """Count failed checks and downward changes on never-shifted workers and follow each first loss.

    Every audit in a window enters its audit denominators. For time-to-restoration
    a worker enters only once per window and rule, at its first strict weight drop.
    Follow-up ends at a return to its former integer weight or at round 511.
    """
    high = set(sorted(range(100), key=raw["sigma"].__getitem__)[-25:])
    honest = set(range(100)) - (set(raw["assigned_67"]) if arm == "shifted_67" else set())
    for method in AUDITED:
        by_worker = defaultdict(list)
        for row in rows:
            i = row[method+"_worker"]
            if i in honest:
                by_worker[i].append(row)
        for window, indices in regime.windows().items():
            if window not in ("drift", "key", "recovery"):
                continue
            indices = set(indices)
            for i, audits in by_worker.items():
                band = "highest_25" if i in high else "other_75"
                first_loss = None
                for j, r in enumerate(audits):
                    if r["round"] not in indices:
                        continue
                    prior, bit = r[method+"_prior_checks"], r[method+"_bit"]
                    before, after = r[method+"_weight_before"], r[method+"_weight_after"]
                    drop = bit == 0 and after < before
                    for noise, checks in honest_strata(band, prior):
                        total = counts[regime.name, arm, window, method, noise, checks]
                        total["audits"] += 1
                        total["failed"] += bit == 0
                        total["lowered"] += drop
                    if drop and first_loss is None:
                        first_loss = j
                if first_loss is None:
                    continue
                first = audits[first_loss]
                before = first[method+"_weight_before"]
                later = audits[first_loss+1:]
                restored = next((e for e in later if e[method+"_weight_after"] >= before), None)
                last_t = restored["round"] if restored else ROUNDS-1
                penalties.append(dict(world=raw["world"], regime=regime.name, arm=arm, window=window,
                    method=method, worker=i, sigma=raw["sigma"][i], noise=band, prior_checks=first[method+"_prior_checks"],
                    penalty_round=first["round"], pre_penalty_weight=before, post_penalty_weight=first[method+"_weight_after"],
                    restored_round=restored["round"] if restored else None, restored=int(restored is not None),
                    followup_rounds=last_t-first["round"], followup_worker_audits=sum(e["round"] <= last_t for e in later)))


def survival_median(durations):
    """Return Kaplan–Meier median with events before censorings at a tie; None means unreached."""
    by_time = defaultdict(Counter)
    for time, event in durations:
        by_time[time][event] += 1
    risk, survival = len(durations), 1.
    for t, count in sorted(by_time.items()):
        survival *= (risk - count[1]) / risk
        if survival <= .5 + 1e-14:
            return t
        risk -= count[0] + count[1]
    return None


def summarize_honest(counts, penalties):
    """Report audit rates and right-censored time back to the pre-penalty weight for each stratum."""
    losses = defaultdict(list)
    for p in penalties:
        for noise, checks in honest_strata(p["noise"], p["prior_checks"]):
            losses[p["regime"], p["arm"], p["window"], p["method"], noise, checks].append(p)
    rows = []
    for regime, arm, window, method, noise, checks in itertools.product(
            REGIMES, ARMS, ("drift", "key", "recovery"), AUDITED,
            ("all", "highest_25", "other_75"), ("all", "0", "1", "2+")):
        key = regime.name, arm, window, method, noise, checks
        total, events = counts[key], losses[key]
        n, failed, lowered = (total[f] for f in ("audits", "failed", "lowered"))
        restored = sum(e["restored"] for e in events)
        rows.append(dict(regime=regime.name, arm=arm, window=window, method=method, noise=noise, prior_checks=checks,
            honest_audits=n, failed_audits=failed, false_fail_pct=100*failed/n if n else None,
            lowered_audits=lowered, false_lower_pct=100*lowered/n if n else None, first_penalties=len(events),
            restored=restored, censored=len(events)-restored,
            km_median_rounds=survival_median([(e["followup_rounds"], e["restored"]) for e in events]),
            km_median_worker_audits=survival_median([(e["followup_worker_audits"], e["restored"]) for e in events])))
    return rows


def summarize_scores(world_scores):
    """Average over worlds and estimate Student intervals from 32 within-world differences."""
    grouped = defaultdict(list)
    for row in world_scores:
        grouped[row["regime"], row["arm"], row["window"], row["method"]].append(row)
    summary, pairs = [], []
    for key, records in grouped.items():
        regime, arm, window, method = key
        if [r["world"] for r in records] != list(common.WORLDS):
            raise ValueError(f"Missing or duplicated world for {key}")
        label = dict(regime=regime, arm=arm, window=window, method=method)
        row = dict(**label, n_worlds=len(records))
        for field in ("scheduled", "published", "all_methods_common", "paired_rounds"):
            row[field] = sum(r[field] for r in records)
        for field in ("publication_pct", "published_mae", "all_methods_common_mae"):
            observed = [r[field] for r in records if r[field] is not None]
            if len(observed) not in (0, len(records)):
                raise ValueError(f"World-specific missingness for {key}/{field}")
            row[field] = mean_or_missing(observed)
        summary.append(row)
        if method == "history":
            continue
        diffs = [r["history_minus_method"] for r in records if r["history_minus_method"] is not None]
        interval = common.paired_statistics(diffs) if diffs else dict(mean=None, lower=None, upper=None)
        # Four shifted regimes per fixed drift-period comparator, t_{31,1-.05/(2*4)}.
        half = (2.6519126890307296 * statistics.stdev(diffs) / math.sqrt(32)
                if arm == "shifted_67" and window == "drift" and diffs else None)
        pairs.append(dict(**label, paired_worlds=len(diffs), paired_rounds=row["paired_rounds"],
            history_minus_method=interval["mean"], lower95=interval["lower"], upper95=interval["upper"],
            history_wins=sum(d < 0 for d in diffs), ties=diffs.count(0.), history_losses=sum(d > 0 for d in diffs),
            four_regime_lower95=interval["mean"]-half if half is not None else None,
            four_regime_upper95=interval["mean"]+half if half is not None else None))
    return summary, pairs


def format_number(value):
    """Format an estimate in report units and use an em dash for an empty support."""
    return "—" if value is None else f"{value:.3f}"


def format_interval(row):
    """Format one signed marginal Student interval with its paired estimate."""
    if not row["paired_worlds"]:
        return "—"
    return f'{row["history_minus_method"]:+.3f} [{row["lower95"]:+.3f}, {row["upper95"]:+.3f}]'


def render_tables(folder, summary, pairs, honest, diagnostics):
    """Generate the manuscript table body and a standalone Chinese report from unrounded scores."""
    focused = {(r["regime"], r["window"], r["method"]): r for r in summary if r["arm"] == "shifted_67"}
    contrasts = {(r["regime"], r["window"], r["method"]): r for r in pairs if r["arm"] == "shifted_67"}
    zh = dict(intermittent="每五轮一次", gapped="成段缺测", biased="参考偏置", short="短期小幅")
    md = ["# 100 工人参考可用性与短期漂移配对实验", "",
          "每个场景沿用表 5 的 32 份独立输入和原生 Stage B 锁定抽样。每轮 100 份报告，网格 0.01，发布门槛 2。"
          "参考可用时每个受审计方法各查 1 人，缺失时查 0 人。容差 2.00 含端点，本轮回执从下一轮发布起生效。"
          "所有 MAE 均对原有独立真值计算，单位和报告读数相同。", "",
          "在原来各世界指定的 67 人名单上统一加正偏移。各方法和场景复用同一世界的背景噪声、潜在真值、原始参考和逐轮随机数。"
          "每个场景另有同参考时序的零漂移对照。同一个世界的条件与方法均配对，统计样本数是 32。", "",
          "| 场景 | 67 人漂移轮次（含首尾） | 参考时序 | 关键窗口 | 恢复期 |",
          "|---|---|---|---|---|",
          "| 每五轮一次 | 128–319，+14 | 0、5、…、510 可用 | 漂移期内 154 个缺参考轮次 | 320–511 |",
          "| 成段缺测 | 128–319，+14 | 224–319 缺失，其余可用 | 224–319 | 320–511 |",
          "| 参考偏置 | 128–319，+14 | 连续，192–255 在原参考上加 6 | 192–255 | 320–511 |",
          "| 短期小幅 | 128–175，+4 | 连续，无附加偏置 | 128–175 | 176–511 |", "",
          "## 发布和误差", "",
          "总体发布率以每次 512 轮为分母。各窗口 MAE 以该方法有输出的轮次为分母；共同轮次 MAE 要求七种方法均有输出。"
          "Direct-Ref 缺测时留空。Ref-First 在参考可用时直接发布同一读数，缺失时取该轮同一条 History 轨迹的发布值。", "",
          "| 场景 | 方法 | 总发布率 % | 全期发布轮 MAE | 漂移 MAE | 漂移共同轮 MAE | 关键窗口 MAE | 恢复 MAE |",
          "|---|---|---:|---:|---:|---:|---:|---:|"]
    tex = ["% Stage B, shifted arm; columns: regime, method, total publication percentage,",
           "% drift MAE, drift MAE on all-method common rounds, key MAE, recovery MAE.",
           "% Units are report units. Missing estimates have no paired publications.",
           "% Key: missing drift rounds (intermittent/gapped), 192--255 (biased), 128--175 (short).",
           "% Recovery starts at 176 for short drift, at 320 otherwise; last round 511."]
    for regime in REGIMES:
        if regime != REGIMES[0]:
            tex.append(r"\midrule")
        for m in METHODS:
            entire, drift, key, rec = [focused[regime.name, w, m] for w in ("all", "drift", "key", "recovery")]
            pct = f'{entire["publication_pct"]:.2f}'
            cells = list(map(format_number, (drift["published_mae"], drift["all_methods_common_mae"],
                                             key["published_mae"], rec["published_mae"])))
            md.append("| " + " | ".join([zh[regime.name], LABELS[m], pct,
                                         format_number(entire["published_mae"]), *cells]) + " |")
            tex.append(" & ".join([regime.label if m == METHODS[0] else "", LABELS[m], pct,
                                   *(c if c != "—" else r"\textemdash{}" for c in cells)]) + r"\\")
    (folder/"ref_regime_table_rows.tex").write_text("\n".join(tex)+"\n", encoding="utf8")
    md.extend(["", "## History 的配对差", "",
        "差值为每个世界在两种方法共同发布轮次上的 History MAE 减去比较方法 MAE。"
        "表内为 32 个差值的均值和逐项双侧 95% Student 区间，自由度 31。负值表示 History 误差较低。"
        "零共同轮次留空。四场景漂移期内对每个固定比较方法另算 Bonferroni 同时区间，见 ref_regime_pairs.csv。", ""])
    comparators = [m for m in METHODS if m != "history"]
    md += ["| 场景 | 窗口 | "+" | ".join(LABELS[m] for m in comparators)+" |",
           "|---|---|"+"---:|"*len(comparators)]
    for regime in REGIMES:
        for w, phase in (("drift","漂移"), ("key","关键"), ("recovery","恢复")):
            md.append("| " + " | ".join([zh[regime.name], phase,
                                         *(format_interval(contrasts[regime.name,w,m]) for m in comparators)]) + " |")
    md.extend(["", "## 诚实工人的误罚与恢复", "",
        "主场景统计从未漂移的 33 人，零漂移对照统计全部 100 人。高噪声组由每世界预设标准差最高的 25 人构成。"
        "分母是该组在指定窗口真正接受的检查数。表中误降权要求回执失败且整数权重确实下降。"
        "每名工人在每个窗口取首次误降权，后续任意一次检查使整数权重达到或超过该次处罚前的权重即记恢复。"
        "截至 511 轮仍未达到目标者右删失。恢复中位数用 Kaplan–Meier 估计，按两次审计的轮号之差计时，恢复后的权重从下一轮发布生效。", "",
        "| 场景 | 工人 | 噪声 | 漂移期失败 / 已查 | 实际降权 / 已查 | 首罚后已恢复 / 首罚人数 | 右删失 | 恢复中位轮数 |",
        "|---|---|---|---:|---:|---:|---:|---:|"])
    for r in honest:
        if (r["window"],r["method"],r["prior_checks"]) != ("drift","history","all") or r["noise"] == "other_75":
            continue
        md.append(f'| {zh[r["regime"]]} | {"零漂移对照" if r["arm"] == "zero_drift" else "主场景未偏移"} | '
                  f'{"高噪声" if r["noise"] == "highest_25" else "全部"} | {r["failed_audits"]}/{r["honest_audits"]} | '
                  f'{r["lowered_audits"]}/{r["honest_audits"]} | {r["restored"]}/{r["first_penalties"]} | '
                  f'{r["censored"]} | {r["km_median_rounds"] if r["km_median_rounds"] is not None else "未达到"} |')
    biased = contrasts["biased","key","direct_ref"]
    biased_control = next(r for r in pairs if (r["regime"], r["window"], r["arm"], r["method"])
                          == ("biased", "key", "zero_drift", "direct_ref"))
    bias_readout = ("直接发布参考的平均误差更低" if biased["lower95"] > 0 else
                    "History 聚合的平均误差更低" if biased["upper95"] < 0 else "配对区间包含零")
    gap_share = statistics.fmean(r["gapped_unshifted_weight_share"] for r in diagnostics
                                 if r["gapped_unshifted_weight_share"] is not None)
    short_checked = statistics.fmean(r["distinct_shifted_checked"] for r in diagnostics
                                     if (r["regime"],r["arm"]) == ("short","shifted_67"))
    md.extend(["", "## 复核 §3.2 所关注的结果", "",
        f'- 成段缺测的 96 轮中，33 名诚实工人所占 History 发布权重平均为 {gap_share:.2%}。'
        '每次重复中，这一占比在整个缺测段逐轮相同。Direct-Ref 在该段的发布数为零。',
        f'- 偏置窗口内 History 减 Direct-Ref 为 {format_interval(biased)}。'
        f'参考与多数工人同向偏移时，{bias_readout}。相同偏置窗口的零漂移对照差为 {format_interval(biased_control)}。',
        f'- 短期漂移的 48 轮内，History 每次平均查到 {short_checked:.2f}/67 名不同的漂移工人。'
        '恢复前 48 轮和表 5 原恢复窗 320–511 的结果也列入逐次 CSV 与汇总 JSON。', "",
        "原始输入、逐轮发布和回执、逐次误差及可比较轮数、全部区间和恢复个案随附。"
        "诚实工人 CSV 按噪声与受罚前的检查数（0、1、至少 2）给出数据。所有方法均为纯数值回放。"])
    (folder/"ref_regime_report.md").write_text("\n".join(md)+"\n", encoding="utf8")


def verify_matching_reports(trajectories):
    """Check reference blindness of report-only methods and same-round timing of a new bias."""
    for arm in ARMS:
        reference_case = trajectories["gapped", arm]
        for regime in REGIMES:
            case = trajectories[regime.name, arm]
            for t, (a, b) in enumerate(zip(reference_case, case, strict=True)):
                if arm == "shifted_67" and regime.name == "short" and t >= ONSET:
                    continue  # RPTD has cumulative memory after a different report history.
                if (a["rptd"], a["equal"]) != (b["rptd"], b["equal"]):
                    raise ValueError("A report-only method changed after a reference-only intervention")
        biased = trajectories["biased", arm]
        for t in range(193):
            if any(reference_case[t][m] != biased[t][m] for m in AUDITED):
                raise ValueError("A new reference affected an aggregate before its first eligible update")


def score_experiment(scratch, folder, bundle):
    """Validate every world, combine raw traces and write all phase-one results to a fresh folder."""
    folder.mkdir()
    original, beta = load_published_control()
    world_scores, penalties, diagnostics = [], [], []
    counts = defaultdict(Counter)
    total_rounds = 0
    with compressed_text_writer(folder/"ref_regime_inputs.json.gz") as inputs, \
            compressed_text_writer(folder/"ref_regime_rounds.csv.gz") as rounds:
        inputs.write('{"report_grid":0.01,"worlds":[')
        csv.writer(rounds, lineterminator="\n").writerow(ROUND_FIELDS)
        for index, world in enumerate(common.WORLDS):
            source_text = (scratch/f"{world}.json").read_text(encoding="utf8")
            raw = json.loads(source_text)
            if raw["world"] != world:
                raise ValueError("Mismatched input world")
            inputs.write(("," if index else "") + source_text)
            world_trace = scratch/f"{world}.csv"
            with world_trace.open(encoding="utf8", newline="") as source:
                shutil.copyfileobj(source, rounds)
            trajectories = {}
            groups = itertools.groupby(read_world_rows(world_trace), lambda r: (r["regime"], r["arm"]))
            for key, records in groups:
                if key in trajectories:
                    raise ValueError(f"Duplicate regime/arm in {world}")
                trajectories[key] = list(records)
            if set(trajectories) != {(g.name, a) for g in REGIMES for a in ARMS}:
                raise ValueError(f"Incomplete regime/arm pairing in {world}")
            verify_matching_reports(trajectories)
            verify_published_control(trajectories["short", "zero_drift"], original[world], beta[world])
            for regime, arm in itertools.product(REGIMES, ARMS):
                rows = trajectories[regime.name, arm]
                diagnostics.append(verify_releases(raw, rows, regime, arm))
                total_rounds += len(rows)
                world_scores.extend(score_windows(rows, regime, arm, world))
                honest_penalties(rows, raw, regime, arm, counts, penalties)
        inputs.write("]}\n")
    summary, pairs = summarize_scores(world_scores)
    honest = summarize_honest(counts, penalties)
    write_csv(folder/"ref_regime_worlds.csv", world_scores)
    write_csv(folder/"ref_regime_pairs.csv", pairs)
    write_csv(folder/"ref_regime_honest.csv", honest)
    write_csv(folder/"ref_regime_penalties.csv.gz", penalties)
    render_tables(folder, summary, pairs, honest, diagnostics)
    import cryptography
    sources = [bundle, HERE/common.TRACE, HERE/"equal_budget_worlds.csv", HERE/"run_common_drift.py",
               HERE/"equal_budget_replay.py", Path(__file__).resolve()]
    payload = dict(
        design=dict(worlds=list(common.WORLDS), rounds=ROUNDS, workers=100,
                    arms=list(ARMS), stage="B: each policy's native weight-dependent lock and common nonce",
                    quorum=2, grid=.01, inclusive_tolerance=2., initial_reputation=.5, omega_min=.05,
                    gamma=2, q_omega=1000, hold_lambda=1., history_eta=.5, max_audits_when_available=1,
                    max_audits_when_missing=0, scoring_target="saved latent truth; never an input to a policy",
                    cohort="original nested 67-worker draw; signed intervention fixed positive in all worlds",
                    reference_noise_sd=.35, report_noise_sd="original shuffled 100-point grid 0.7 through 2.6",
                    regime_windows={r.name: dict(worker_drift=[128,r.drift_stop-1], worker_offset=r.offset,
                            reference_available=("round % 5 == 0" if r.name=="intermittent" else
                                                      "outside [224,319]" if r.name=="gapped" else "all"),
                            reference_bias=([192,255,6] if r.name=="biased" else None),
                            key=("missing rounds during drift" if r.name in ("intermittent","gapped") else
                                 "[192,255]" if r.name=="biased" else "[128,175]"),
                            recovery=[r.drift_stop,511]) for r in REGIMES}),
        statistics=dict(unit="one paired world", direction="History MAE minus comparator MAE on paired releases",
                        interval="two-sided individual Student t", df=31, critical=common.T975_31,
                        drift_family="four regimes separately per fixed comparator and shifted arm (Bonferroni)",
                        drift_family_critical=2.6519126890307296, missing_mae=None,
                        honest_cohort="all 100 in zero-drift controls; only never-shifted 33 in shifted worlds",
                        high_noise="25 largest original sigma values per world; remaining 75 form other band",
                        first_penalty="first failed audit in the window that strictly lowers the integer weight",
                        restoration="first later audit with integer weight >= pre-penalty weight; censor at t=511",
                        median="Kaplan-Meier pooled by worker-world within stratum, without an independence-based CI"),
        validation=dict(complete_worlds=len(common.WORLDS), scheduled_world_regime_arm_rounds=total_rounds,
                        independently_reconstructed_weighted_releases=total_rounds*len(AUDITED),
                        paper_control_rounds_reproduced=len(common.WORLDS)*ROUNDS,
                        paper_control_outputs=["Equal", "RPTD", "Hold", "History", "Direct-Ref"],
                        paper_control_native_audit_streams=["Hold", "History", "Beta-Rate"],
                        archived_beta_phase_maes_checked=2*len(common.WORLDS), archived_mae_abs_tolerance=1e-12,
                        gapped_weight_constancy_repetitions=32),
        software=dict(python=sys.version.split()[0], cryptography=cryptography.__version__),
        source_sha256={p.name:file_digest(p) for p in sources},
        output_sha256={p.name:file_digest(p) for p in sorted(folder.iterdir())},
        method_summary=summary, history_audit_diagnostics_by_world=diagnostics)
    (folder/"ref_regime_summary.json").write_text(json.dumps(payload,indent=2,allow_nan=False)+"\n",encoding="utf8")


def main():
    """Run a complete verified replay from the bundled inputs and install only the new research outputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=4, choices=range(1,33), metavar="1..32")
    parser.add_argument("--from-inputs", type=Path, default=HERE/"common_drift_inputs.zip")
    parser.add_argument("--output-dir", type=Path, default=HERE)
    args = parser.parse_args()
    output, bundle = args.output_dir.resolve(), args.from_inputs.resolve()
    output.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(prefix="ref_", dir=output) as tmp:
        scratch = Path(tmp)
        project, staged = scratch/"inputs", scratch/"results"
        common.unpack_sources(bundle, project)
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            jobs = [pool.submit(replay_world,(project,scratch,w)) for w in common.WORLDS]
            for index, job in enumerate(as_completed(jobs), 1):
                print(f"{index}/32 paired repetitions: {job.result()}", flush=True)
        score_experiment(scratch, staged, bundle)
        for path in staged.iterdir():
            os.replace(path, output/path.name)
        print("Verified 32 repetitions, four regimes and their matched zero-drift controls.", flush=True)


if __name__ == "__main__":
    main()
