"""Reliability weights (§2.2)."""

from __future__ import annotations

import math

from carat.core.types import FrozenWeightAssignment


def compute_real_and_integer_weight(
    reputation_score: float,
    minimum_real_weight: float,
    reputation_exponent: float,
    integer_weight_scale: int,
) -> FrozenWeightAssignment:
    """Compute the platform-frozen real weight and its scaled integer form.

    Reputation must already be a valid score in ``[0, 1]``. The configuration
    must guarantee a minimum integer weight of at least one; invalid state is
    rejected rather than silently clamped or assigned a default weight.
    """
    numeric_values = (reputation_score, minimum_real_weight, reputation_exponent)
    if not all(math.isfinite(value) for value in numeric_values):
        raise ValueError("weight inputs must be finite")
    if not 0.0 <= reputation_score <= 1.0:
        raise ValueError("reputation_score must be in [0, 1]")
    if not 0.0 < minimum_real_weight <= 1.0:
        raise ValueError("minimum_real_weight must be in (0, 1]")
    if reputation_exponent < 0.0:
        raise ValueError("reputation_exponent must be nonnegative")
    if integer_weight_scale <= 0:
        raise ValueError("integer_weight_scale must be positive")
    if integer_weight_scale * minimum_real_weight < 1.0:
        raise ValueError("configuration cannot guarantee minimum integer weight of one")

    assigned_real_weight = minimum_real_weight + (
        1.0 - minimum_real_weight
    ) * reputation_score**reputation_exponent
    assigned_integer_weight = round(integer_weight_scale * assigned_real_weight)
    if assigned_integer_weight < 1:
        raise ValueError("computed minimum integer weight must be at least one")
    return FrozenWeightAssignment(assigned_real_weight, assigned_integer_weight)


def real_weight(reputation: float, omega_min: float, gamma: float) -> float:
    """Return the real reliability weight while preserving the legacy API."""
    if not 0.0 <= reputation <= 1.0:
        raise ValueError("reputation must be in [0, 1]")
    if not 0.0 <= omega_min <= 1.0:
        raise ValueError("omega_min must be in [0, 1]")
    if gamma < 0.0:
        raise ValueError("gamma must be nonnegative")
    return omega_min + (1.0 - omega_min) * reputation**gamma


def integer_weight(reputation: float, q_omega: int, omega_min: float, gamma: float) -> int:
    """Return the scaled integer reliability weight through the strict API."""
    assignment = compute_real_and_integer_weight(reputation, omega_min, gamma, q_omega)
    return assignment.assigned_integer_weight


def validate_min_integer_weight(q_omega: int, omega_min: float) -> bool:
    """Q_omega * omega_min >= 1 ensures omega_int >= 1 for legal reputations."""
    return q_omega > 0 and 0.0 < omega_min <= 1.0 and q_omega * omega_min >= 1
