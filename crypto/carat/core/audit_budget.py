"""Unified audit budget K (§2.10)."""

import math
from typing import Optional

from carat.core.types import AnchorStatus


def compute_realized_audit_count(
    accepted_report_count: int,
    anchor_status: AnchorStatus,
    audit_ratio: float,
    audit_capacity: int,
) -> int:
    """Compute the only allowed realized audit count for a locked report set.

    Valid no-anchor and verification-failed states both produce zero audits but
    remain distinct in the supplied ``anchor_status``. Invalid budgets raise
    ``ValueError`` instead of being interpreted as an empty audit.
    """
    if accepted_report_count < 0:
        raise ValueError("accepted_report_count must be nonnegative")
    if not 0.0 <= audit_ratio <= 1.0:
        raise ValueError("audit_ratio must be in [0, 1]")
    if audit_capacity < 0:
        raise ValueError("audit_capacity must be nonnegative")
    if not isinstance(anchor_status, AnchorStatus):
        raise ValueError("anchor_status must be an AnchorStatus")
    if anchor_status != AnchorStatus.VALID_ANCHOR or accepted_report_count == 0:
        return 0
    return min(
        accepted_report_count,
        audit_capacity,
        math.ceil(audit_ratio * accepted_report_count),
    )


def compute_k(
    n_t: int,
    chi: int,
    q_t: float,
    b_cap: int,
    anchor_status: AnchorStatus = AnchorStatus.VALID_ANCHOR,
) -> int:
    """Return the legacy ``K`` value using the unified realized-count function."""
    if chi not in (0, 1):
        raise ValueError("chi must be either 0 or 1")
    effective_anchor_status = anchor_status
    if chi == 0 and anchor_status != AnchorStatus.VERIFICATION_FAILED:
        effective_anchor_status = AnchorStatus.VALID_NO_ANCHOR
    return compute_realized_audit_count(n_t, effective_anchor_status, q_t, b_cap)


def effective_selection_probability(k_t: int, n_t: int) -> Optional[float]:
    """q_eff = K_t / n_t if n_t > 0 else NA (None)."""
    if n_t <= 0:
        return None
    return k_t / n_t
