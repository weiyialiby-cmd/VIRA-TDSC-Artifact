"""Replay the Table 5 population under a shared Equal-audit schedule or native policy locks.

The aggregator sees admitted encoded reports. A participant's reliability state is
updated after release using only its selected binary receipt. Truth and group
membership are read by the scorer, after the policy trajectory has been produced.
"""
import gzip
import hashlib
import json
import statistics
from pathlib import Path

import run_common_drift as common

POLICIES = ("beta_rate", "hold", "history", "window")
MAE_WINDOWS = {
    "drift_mae": common.PHASES["drift"], "recovery_mae": common.PHASES["recovery"],
    "early_drift_mae": (128, 160), "late_drift_mae": (288, 320),
}


class BetaRate:
    """One worker's Beta(1,1) posterior mean for completed binary receipts."""

    def __init__(self):
        """Initialize equal prior success and failure counts."""
        self.passes = 0
        self.receipts = 0

    def predict(self):
        """Give the reliability to map into the next authorized integer weight."""
        return (1 + self.passes) / (2 + self.receipts)

    def observe(self, bit):
        """Count only completed binary feedback, without time decay or a window."""
        if bit is None:
            return
        if type(bit) not in (int, bool) or bit not in (0, 1):
            raise ValueError("Expected a completed binary audit receipt")
        self.passes += bit
        self.receipts += 1


def select_receipt(round_input, weights, adapter):
    """Use the original lock and permutation and return the selected worker and receipt."""
    _, selected = adapter.execute_lock(round_input, weights)
    if len(selected) != 1:
        raise ValueError("The continuous Table 5 schedule requires exactly one selected report")
    index = selected[0]
    return round_input["order"][index], round_input["bits"][index]


def equal_audit_stream(prepared, config, adapter):
    """Select once per round using the native Equal lock with the fixed initial weight."""
    weight = adapter.original_runner.integer_weight(config["initial_reputation"], config["q_omega"],
                                                    config["omega_min"], config["gamma"])
    return [select_receipt(r, [weight] * config["workers"], adapter) for r in prepared]


def simulate_policy(prepared, config, adapter, protocol, method, shared_receipts=None):
    """Return releases, actually consumed receipts, and pre-feedback weights at round 319.

    With shared receipts, use the Equal-selected worker and verify the supplied bit
    against the same round. Otherwise run the native selector on this policy's
    committed weights. Both modes apply the receipt only to subsequent releases.
    """
    family = method.title()
    n = config["workers"]
    states = ([BetaRate() for _ in range(n)] if method == "beta_rate" else
              [adapter.make_state(family, protocol.PLAN["methods"][family]) for _ in range(n)])
    mapping = config["q_omega"], config["omega_min"], config["gamma"]
    integer_weight = adapter.original_runner.integer_weight
    weights = [integer_weight(s.predict(), *mapping) for s in states]
    if shared_receipts is not None and len(shared_receipts) != len(prepared):
        raise ValueError("The shared stream must have one receipt for every prepared round")
    outputs, receipts = [], []
    last_drift_weights = None
    for t, round_input in enumerate(prepared):
        order = round_input["order"]
        if not round_input["released"] or len(order) != n or round_input["count"] != 1:
            raise ValueError("Expected full participation, one publication, and one audit per round")
        if t == 319:
            last_drift_weights = weights.copy()
        numerator = sum(weights[i] * v for i, v in zip(order, round_input["values"], strict=True))
        outputs.append(numerator / (config["q_y"] * sum(weights)))
        if shared_receipts is None:
            worker, bit = select_receipt(round_input, weights, adapter)
        else:
            worker, bit = shared_receipts[t]
            if round_input["bits"][order.index(worker)] != bit:
                raise ValueError(f"Shared binary receipt disagrees with the audited report at round {t}")
        states[worker].observe(bit)
        weights[worker] = integer_weight(states[worker].predict(), *mapping)
        receipts.append((worker, bit))
    return outputs, receipts, last_drift_weights


def score_publications(outputs, truth):
    """Score complete, matched 512-round releases in the four requested intervals."""
    if len(outputs) != 512 or len(truth) != 512:
        raise ValueError("Expected 512 paired publications and truths")
    errors = [abs(x - y) for x, y in zip(outputs, truth, strict=True)]
    return {metric: statistics.mean(errors[start:stop]) for metric, (start, stop) in MAE_WINDOWS.items()}


def replay_world(arguments):
    """Score all seven paired settings of one repetition using the original or bundled inputs."""
    project, world = arguments
    low, adapter, protocol, comparator = common.load_study(Path(project))
    manifest = json.loads((low / "test/manifest.json").read_bytes())
    source = comparator.verified_file(low / "test", world + "_inputs.json.gz", manifest)
    with gzip.open(source, "rt", encoding="utf8") as stream:
        data = json.load(stream)["100"]
    evaluation = data["evaluation"]
    truths = evaluation["truth"][:512]
    clean = common.restore_observations(data)
    namespace = protocol.PLAN["namespaces"]["test"]
    assigned = common.assignment_prefix(namespace, world, evaluation["attackers"])
    task = namespace + "/" + world + "/n100_b1_continuous"
    config = protocol.config_for(100, 1)
    if tuple(config[k] for k in ("initial_reputation", "q_omega", "omega_min", "gamma")) != (.5, 1000, .05, 2):
        raise ValueError("The numerical weight mapping or initial reputation differs from Table 5")
    rows = []
    for profile, count in common.CASES:
        members = set(assigned[:count])
        episodes = common.apply_drift(data["episodes"], clean, members, profile, evaluation["sign"],
                                      protocol.centigrid_clamped)
        prepared = adapter.prepare_rounds(episodes, config, task)
        shared = equal_audit_stream(prepared, config, adapter)
        label = dict(world=world, profile=profile, shifted=count)
        for stage, schedule in (("A", shared), ("B", None)):
            for method in POLICIES:
                outputs, receipts, weights = simulate_policy(prepared, config, adapter, protocol, method, schedule)
                if stage == "A" and receipts != shared:
                    raise ValueError(f"Shared schedule mismatch for {world}, {profile}, {count}, {method}")
                # Worker numbers 0..99 and binary verdicts each occupy exactly one byte.
                digest = hashlib.sha256(bytes(v for receipt in receipts for v in receipt)).hexdigest()
                share = sum(w for i, w in enumerate(weights) if i not in members) / sum(weights)
                rows.append(dict(**label, stage=stage, method=method, **score_publications(outputs, truths),
                                 unshifted_weight_share_319=share, audit_stream_sha256=digest))
        references = [episode["anchor"] for episode in episodes]
        rows.append(dict(**label, stage="B", method="direct_ref", **score_publications(references, truths),
                         unshifted_weight_share_319=None, audit_stream_sha256=None))
    return rows
