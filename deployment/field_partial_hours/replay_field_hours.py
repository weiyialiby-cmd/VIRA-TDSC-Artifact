"""Replay natural-hour field calendars from initialization and archive releases and post-release receipts."""

import argparse
from concurrent.futures import ProcessPoolExecutor
import csv
from fractions import Fraction
import hashlib

from field_protocol import (BINARY_METHODS, CONTROL_METHODS, DATA, METHODS, PROTOTYPE_INTERVAL,
                            SITES, archive_text, archived_seeds, load_hours, require)
from native import epa, graded, transfer
from native.data import CONFIG
from native.rptd import QuorumRptd
from native.vira_cloud.wire import execute_lock


class JeffreysRate(graded.BetaRate):
    """Track completed binary receipts with a symmetric Jeffreys prior."""

    def predict(self):
        """Return (0.5 + cumulative passes)/(1 + cumulative completed audits)."""
        return (.5 + self.passes) / (1 + self.receipts)


class WeightPolicy:
    """Cache the integer publish weight of each device until its next completed receipt."""

    def __init__(self, method, workers):
        """Initialize one fresh policy with neutral reliability in every physical device slot."""
        self.method = method
        self.is_beta = method in ("Beta11", "BetaHalf")
        self.weights = [self.map_weight(.5)] * workers
        if self.is_beta:
            prior = graded.BetaRate if method == "Beta11" else JeffreysRate
            self.states = [prior() for _ in range(workers)]
        elif method != "Equal":
            spec = graded.METHODS["BinaryHistory" if method == "History" else method]
            self.states = [graded.FeedbackState(spec) for _ in range(workers)]
        else:
            self.states = []

    @staticmethod
    def map_weight(reputation):
        """Apply the frozen ties-to-even coefficient map to a posterior reliability."""
        return round(CONFIG["q_omega"] * (CONFIG["omega_min"] + (1-CONFIG["omega_min"])*reputation**CONFIG["gamma"]))

    def reputation(self, device, t):
        """Read the pre-publication reliability of one device for natural hour t."""
        if self.method == "Equal":
            return .5
        state = self.states[device]
        return state.predict() if self.is_beta else state.authorize(t)[0]

    def observe(self, device, bit, grade, t):
        """Apply a completed audit after release and cache its weight for the next hour."""
        if self.method == "Equal":
            return
        if self.is_beta:
            self.states[device].observe(bit)
        else:
            score = grade if self.method == "GradedHold" else bit
            self.states[device].observe(score, t)
        self.weights[device] = self.map_weight(self.reputation(device, t+1))


def prepare_panel(site, seed, rows, panel):
    """Use the original task/nonce domains, R5 encoding and selector inputs on the full calendar."""
    _, _, _, tolerance, workers = SITES[site]
    task = ("VIRA-GRADED-NEW-DATA/EPA-NC/" + seed if site == "epa_nc"
            else f"VIRA-ADAPTIVE-REAL-TRANSFER-20261115/{site}/evaluation/{seed}")
    config = dict(CONFIG, workers=workers, n_cap=workers, n_min=2, tolerance=tolerance,
                  interval=list(PROTOTYPE_INTERVAL), rounds=len(rows))
    require((config["b_cap"], config["q_audit"], config["q_y"], config["initial_reputation"],
             config["omega_min"], config["gamma"], config["q_omega"]) == (2, .67, 100, .5, .05, 2, 1000),
            "Original audit or weight settings changed")
    episodes = []
    for t, row in enumerate(rows):
        reports = [None if v is None else float(Fraction(v)) for v in row[panel]]
        ref = row["control_reference" if panel == "control" else "reference"]
        anchor = None if ref is None else float(Fraction(ref))
        nonce = hashlib.sha256(f"{task}/{t}/selection_nonce".encode()).hexdigest()[:32]
        episodes.append(dict(reports=reports, anchor=anchor, selection_nonce=nonce,
                             capacity=config["b_cap"] if t % 4 == 0 else 0))
    return episodes, transfer.prepared_hours(episodes, config, task)


def release_weighted(lock, weights):
    """Compute the original centigrid-weighted release with the pre-receipt device weights."""
    if not lock["released"]:
        return None
    ordered = [weights[i] for i in lock["order"]]
    return sum(w*v for w, v in zip(ordered, lock["values"])) / (100 * sum(ordered))


def deliver_receipts(policy, identities, outcomes, t):
    """Deliver only selected post-release feedback and serialize device:bit:update-in-quarters."""
    events = []
    for i in identities:
        audit = outcomes[i]
        bit, grade = audit["bit"], audit["grade"]
        policy.observe(i, bit, grade, t)
        quarters = int(4 * (grade if policy.method == "GradedHold" else bit))
        events.append(f"{i}:{bit}:{quarters}")
    return "|".join(events)


def run_scenario(site, rows, panel, episodes, locks, quorum, rptd_quorum, configuration, writer):
    """Start fresh method states and archive every warmup and evaluation row for each audit stream."""
    workers = SITES[site][4]
    methods = CONTROL_METHODS if panel == "control" else METHODS
    stages = ("B",) if panel == "control" else ("A", "B")
    policies = {s: {m: WeightPolicy(m, workers) for m in methods if m != "RPTD"} for s in stages}
    rptd = QuorumRptd(rptd_quorum)
    audit = epa.audit_result if site == "epa_nc" else graded.audit_result
    for t, (row, episode, prepared) in enumerate(zip(rows, episodes, locks, strict=True)):
        order = prepared["order"]
        lock = dict(prepared, released=len(order) >= quorum)
        accepted = [None]*6  # The archived RPTD adapter pads EPA's three physical slots.
        for i, value in zip(order, lock["values"]):
            accepted[i] = value / 100
        rptd_step = rptd.finish(accepted)
        eligible_audit = lock["released"] and bool(lock["count"])
        outcomes = {i: audit(episode["reports"][i], episode["anchor"], SITES[site][3])
                    for i in order} if eligible_audit else {}
        shared_ids = []
        if eligible_audit:
            _, positions = execute_lock(lock, policies["B"]["Equal"].weights)
            shared_ids = [order[j] for j in positions]
        qualified = sum(v is not None for v in episode["reports"])
        metadata = dict(panel=panel, configuration=configuration, quorum=quorum, rptd_quorum=rptd_quorum,
                        evaluation_hour=row["evaluation_hour"], timestamp=row["timestamp"], reference=episode["anchor"],
                        qualified=qualified, admitted=len(order), r5_rejected=qualified-len(order),
                        lock_order="|".join(map(str, order)), rptd_reason=rptd_step["reason"])
        for stage in stages:
            trace = dict(metadata, stage=stage, release_RPTD=rptd_step["aggregate"])
            for method, policy in policies[stage].items():
                trace["release_"+method] = release_weighted(lock, policy.weights)
                identities = shared_ids
                if eligible_audit and stage == "B" and method != "Equal":
                    _, positions = execute_lock(lock, policy.weights)
                    identities = [order[j] for j in positions]
                trace["audit_"+method] = deliver_receipts(policy, identities, outcomes, t)
            if stage == "A":
                require(all(trace["audit_"+m] == trace["audit_Equal"] for m in BINARY_METHODS),
                        f"Shared audit stream diverged at {site}/{t}")
            writer.writerow(trace)


TRACE_FIELDS = (["panel", "configuration", "quorum", "rptd_quorum", "stage", "evaluation_hour", "timestamp",
                 "reference", "qualified", "admitted", "r5_rejected", "lock_order", "rptd_reason"]
                + ["release_"+m for m in METHODS] + ["audit_"+m for m in METHODS if m != "RPTD"])


def replay_seed(task):
    """Archive a complete site/seed to one atomic CSV, with the original seed identified in seeds.csv."""
    site, index, seed = task
    rows = load_hours(site)
    panels = ["publisher"] if site == "epa_nc" else ["control", "independent", "paired"]
    path = DATA / "traces" / site / f"seed_{index:02}.csv.gz"
    with archive_text(path) as stream:
        writer = csv.DictWriter(stream, fieldnames=TRACE_FIELDS, lineterminator="\n")
        writer.writeheader()
        for panel in panels:
            episodes, locks = prepare_panel(site, seed, rows, panel)
            settings = [(2, 2, "uniform"), (3, 3, "uniform")]
            if panel == "control":
                settings.insert(0, (2, 3, "table4"))
            for quorum, rq, name in settings:
                run_scenario(site, rows, panel, episodes, locks, quorum, rq, name, writer)
    return site, index


if __name__ == "__main__":
    from field_protocol import write_rows
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 13))
    parser.add_argument("--site", choices=list(SITES))
    parser.add_argument("--seed-index", type=int, choices=range(32))
    args = parser.parse_args()
    tasks = [(site, i, seed) for site in SITES for i, seed in enumerate(archived_seeds(site))]
    write_rows(DATA / "seeds.csv", [dict(site=s, seed_index=i, seed=v) for s, i, v in tasks])
    tasks = [(s, i, v) for s, i, v in tasks if (not args.site or s == args.site)
             and (args.seed_index is None or i == args.seed_index)]
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        for site, index in pool.map(replay_seed, tasks):
            if (index+1) % 8 == 0 or args.seed_index is not None:
                print(f"{site}: completed seed {index}", flush=True)
