"""Reputation dynamics (§2.12, §2.16)."""

import math
from typing import Dict, List, Optional

from carat.core.types import AuditIndexedReputationUpdate


class ReputationManager:
    """
    Manages worker reputation states across rounds.

    Uses audit-indexed updates:
        R^[0] = r0
        R^[k] = (1-eta) * R^[k-1] + eta * Z^[k]
    """

    def __init__(self, eta: float = 0.1, r0: float = 0.5) -> None:
        """Create an audit-indexed reputation store with validated parameters."""
        if not 0.0 < eta <= 1.0:
            raise ValueError("eta must be in (0, 1]")
        if not 0.0 <= r0 <= 1.0:
            raise ValueError("r0 must be in [0, 1]")
        self.eta = eta
        self.r0 = r0
        self._worker_reputations: Dict[int, float] = {}
        self._worker_audit_counts: Dict[int, int] = {}

    def get_reputation(self, worker_id: int) -> float:
        """Get current reputation for a worker."""
        return self._worker_reputations.get(worker_id, self.r0)

    def get_audit_count(self, worker_id: int) -> int:
        """Get number of audits for a worker."""
        return self._worker_audit_counts.get(worker_id, 0)

    def update_audited(self, worker_id: int, audit_bit: int) -> float:
        """
        Update reputation after audit.

        Uses audit-indexed formula: R^[k] = (1-eta) * R^[k-1] + eta * Z^[k]
        """
        reputation_update = update_audit_indexed_reputation(
            reputation_before_audit=self.get_reputation(worker_id),
            audit_result=audit_bit,
            reputation_learning_rate=self.eta,
            previous_actual_audit_count=self.get_audit_count(worker_id),
        )
        self._worker_reputations[worker_id] = reputation_update.reputation_after_audit
        self._worker_audit_counts[worker_id] = reputation_update.actual_audit_count
        return reputation_update.reputation_after_audit

    def update_unaudited(self, worker_id: int) -> float:
        """Update reputation for unaudited worker (no change)."""
        return self.get_reputation(worker_id)


def update_reputation_ewma(r_prev: float, z: int, eta: float) -> float:
    """Apply one validated exponentially weighted audit update."""
    return update_audit_indexed_reputation(r_prev, z, eta, 0).reputation_after_audit


def update_audit_indexed_reputation(
    reputation_before_audit: float,
    audit_result: int,
    reputation_learning_rate: float,
    previous_actual_audit_count: int,
) -> AuditIndexedReputationUpdate:
    """Apply one audit result and increment the actual-audit index exactly once.

    The first call with ``previous_actual_audit_count=0`` produces ``R^[1]``.
    Unaudited rounds must not call this function. Invalid scores, non-binary
    audit results, learning rates, or negative counts raise ``ValueError``.
    """
    if not 0.0 <= reputation_before_audit <= 1.0:
        raise ValueError("reputation_before_audit must be in [0, 1]")
    if audit_result not in (0, 1):
        raise ValueError("audit_result must be either 0 or 1")
    if not 0.0 < reputation_learning_rate <= 1.0:
        raise ValueError("reputation_learning_rate must be in (0, 1]")
    if previous_actual_audit_count < 0:
        raise ValueError("previous_actual_audit_count must be nonnegative")

    if reputation_learning_rate == 1.0:
        reputation_after_audit = float(audit_result)
    else:
        reputation_after_audit = (
            (1.0 - reputation_learning_rate) * reputation_before_audit
            + reputation_learning_rate * audit_result
        )
    return AuditIndexedReputationUpdate(
        previous_actual_audit_count=previous_actual_audit_count,
        actual_audit_count=previous_actual_audit_count + 1,
        reputation_before_audit=reputation_before_audit,
        audit_result=audit_result,
        reputation_after_audit=reputation_after_audit,
    )


def update_audit_indexed(r_prev_k: float, z_k: int, eta: float) -> float:
    """
    R^[k] = (1-eta)*R^[k-1] + eta*Z^[k] for k >= 1.
    R^[0] = r0 is stored separately.
    """
    return update_audit_indexed_reputation(r_prev_k, z_k, eta, 0).reputation_after_audit


def stationary_expected_reputation(p: float, r0: float, k: int, eta: float) -> float:
    """E[R^[k]] = p + (1-eta)^k * (r0 - p)."""
    if eta == 1.0:
        return p  # expectation over Bernoulli(p) is p
    return p + ((1.0 - eta) ** k) * (r0 - p)


def time_varying_expected_reputation(
    r0: float,
    k: int,
    eta: float,
    pbar: List[float],
) -> float:
    """
    E[R^[k]] = (1-eta)^k * r0 + eta * sum_{j=1..k} (1-eta)^(k-j) * pbar[j].
    pbar is 1-indexed: pbar[j-1] = pbar_i^[j].
    """
    if eta == 1.0:
        if k < 1 or k > len(pbar):
            raise ValueError("eta=1 requires pbar entry for audit k")
        return pbar[k - 1]
    total = ((1.0 - eta) ** k) * r0
    for j in range(1, k + 1):
        if j - 1 >= len(pbar):
            raise ValueError(f"missing pbar[{j}]")
        total += eta * ((1.0 - eta) ** (k - j)) * pbar[j - 1]
    return total


def stationary_variance(p: float, k: int, eta: float) -> float:
    """Var[R^[k]] for independent Bernoulli(p) audits."""
    if eta == 1.0:
        return p * (1.0 - p)
    denom = 1.0 - (1.0 - eta) ** 2
    if denom == 0:
        return 0.0
    return (eta**2) * p * (1.0 - p) * (1.0 - (1.0 - eta) ** (2 * k)) / denom


def audits_for_epsilon_gap(eta: float, epsilon: float) -> int:
    """k >= ceil(log(epsilon) / log(1-eta)); eta=1 => k >= 1."""
    if eta == 1.0:
        return 1
    if not (0.0 < eta < 1.0):
        raise ValueError("eta must be in (0,1] for gap computation")
    if epsilon <= 0 or epsilon >= 1:
        raise ValueError("epsilon must be in (0,1)")
    return math.ceil(math.log(epsilon) / math.log(1.0 - eta))


def compute_one_step_reputation(
    initial_reputation_score: float,
    audit_result: Optional[int],
    reputation_learning_rate: float,
    was_audited: bool,
) -> float:
    """Compute the non-cumulative One-Step baseline for one worker-round.

    Unaudited workers retain the configured initial score. Audited workers use
    exactly one validated audit update and do not inherit prior-round state.
    """
    if not 0.0 <= initial_reputation_score <= 1.0:
        raise ValueError("initial_reputation_score must be in [0, 1]")
    if not 0.0 < reputation_learning_rate <= 1.0:
        raise ValueError("reputation_learning_rate must be in (0, 1]")
    if not was_audited:
        if audit_result is not None:
            raise ValueError("audit_result must be None when was_audited is false")
        return initial_reputation_score
    if audit_result not in (0, 1):
        raise ValueError("audit_result must be binary for an audited worker")
    if reputation_learning_rate == 1.0:
        return float(audit_result)
    return (
        (1.0 - reputation_learning_rate) * initial_reputation_score
        + reputation_learning_rate * audit_result
    )


def one_step_reputation(r0: float, z: Optional[int], eta: float, audited: bool) -> float:
    """Preserve the legacy One-Step API while enforcing the same validated rule."""
    normalized_audit_result = z if audited else None
    return compute_one_step_reputation(r0, normalized_audit_result, eta, audited)


def audit_bit(canonical_y: float, anchor: float, delta: float) -> int:
    """z = 1 if |canonical_y - a| <= Delta else 0."""
    return 1 if abs(canonical_y - anchor) <= delta else 0
