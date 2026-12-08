"""Post-lock audit selection driven by anchor state and future randomness."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Optional, Set, Tuple

from carat.core.audit_budget import compute_realized_audit_count
from carat.core.types import AnchorStatus
from carat.io.canonical import canonical_hash_hex
from carat.protocol.anchors import AnchorStateRecord


@dataclass(frozen=True)
class AuditSelection:
    """Record the deterministic selection inputs, status, count, and selected PIDs."""

    task_id: str
    round_id: int
    audit_seed: str
    audit_selected_report_count: int
    selected_pids: Tuple[str, ...]
    accepted_report_count: int
    anchor_status: AnchorStatus

    @property
    def round_index(self) -> int:
        """Expose the previous round field name for compatibility."""
        return self.round_id

    @property
    def k_audit(self) -> int:
        """Expose the previous audit-count field name for compatibility."""
        return self.audit_selected_report_count

    @property
    def n_accepted(self) -> int:
        """Expose the previous accepted-count field name for compatibility."""
        return self.accepted_report_count

    def get_effective_selection_probability(self) -> float:
        """Return the empirical selection probability, using zero for an empty set."""
        if self.accepted_report_count == 0:
            return 0.0
        return self.audit_selected_report_count / self.accepted_report_count


class AuditSelector:
    """Select locked pseudonyms exactly once through the Stage 1 budget rule."""

    def __init__(
        self,
        task_id: str,
        round_index: int,
        q_audit: float,
        b_cap: int,
    ) -> None:
        """Create a task-round selector with validated budget parameters."""
        if not task_id or round_index < 0:
            raise ValueError("task_id and nonnegative round_index are required")
        if not 0.0 <= q_audit <= 1.0 or b_cap < 0:
            raise ValueError("q_audit and b_cap are invalid")
        self.task_id = task_id
        self.round_index = round_index
        self.q_audit = q_audit
        self.b_cap = b_cap
        self._selection: Optional[AuditSelection] = None

    def compute_k(self, n_accepted: int, has_anchor: bool) -> int:
        """Preserve the legacy boolean API while delegating to the Stage 1 rule."""
        anchor_status = (
            AnchorStatus.VALID_ANCHOR
            if has_anchor
            else AnchorStatus.VALID_NO_ANCHOR
        )
        return compute_realized_audit_count(
            n_accepted,
            anchor_status,
            self.q_audit,
            self.b_cap,
        )

    def select(
        self,
        accepted_pids: List[str],
        locked_root: str,
        anchor_state: AnchorStateRecord,
        future_randomness: str,
    ) -> AuditSelection:
        """Derive a reproducible permutation after lock, anchor, and beacon reveal."""
        if self._selection is not None:
            raise ValueError("audit set is already selected")
        if not locked_root or not future_randomness:
            raise ValueError("locked_root and future_randomness are required")
        if anchor_state.task_id != self.task_id or anchor_state.round_index != self.round_index:
            raise ValueError("anchor state context does not match selector")
        if len(set(accepted_pids)) != len(accepted_pids):
            raise ValueError("accepted_pids must be unique")

        accepted_report_count = len(accepted_pids)
        audit_selected_report_count = compute_realized_audit_count(
            accepted_report_count,
            anchor_state.status,
            self.q_audit,
            self.b_cap,
        )
        audit_seed = canonical_hash_hex(
            "AuditSelectionSeed",
            (
                ("task_id", self.task_id),
                ("round_index", self.round_index),
                ("locked_root", locked_root),
                ("anchor_record_hash", anchor_state.record_hash),
                ("future_randomness", future_randomness),
            ),
        )
        selected_pids = self._select_pids(
            accepted_pids,
            audit_seed,
            audit_selected_report_count,
        )
        self._selection = AuditSelection(
            task_id=self.task_id,
            round_id=self.round_index,
            audit_seed=audit_seed,
            audit_selected_report_count=audit_selected_report_count,
            selected_pids=tuple(selected_pids),
            accepted_report_count=accepted_report_count,
            anchor_status=anchor_state.status,
        )
        return self._selection

    def _select_pids(self, pids: List[str], seed: str, count: int) -> List[str]:
        """Order PIDs by SHA-256-derived keys and return the first requested count."""
        ordered_candidates = []
        for index, pid in enumerate(sorted(pids)):
            permutation_key = canonical_hash_hex(
                "AuditPermutationKey",
                (("seed", seed), ("index", index), ("pid", pid)),
            )
            ordered_candidates.append((permutation_key, pid))
        ordered_candidates.sort()
        return [pid for _, pid in ordered_candidates[:count]]

    def get_selection(self) -> Optional[AuditSelection]:
        """Return the immutable selection record, if created."""
        return self._selection

    def is_selected(self, pid: str) -> bool:
        """Return whether a PID belongs to the selected audit set."""
        return bool(self._selection and pid in self._selection.selected_pids)

    def get_selected_count(self) -> int:
        """Return the selected report count, or zero before selection."""
        return self._selection.audit_selected_report_count if self._selection else 0

    def get_selected_pids(self) -> Set[str]:
        """Return a set copy of selected pseudonyms."""
        return set(self._selection.selected_pids) if self._selection else set()


def generate_public_randomness(round_index: int, seed: Optional[str] = None) -> str:
    """Generate deterministic simulation beacon material without using Python hash."""
    if round_index < 0:
        raise ValueError("round_index must be nonnegative")
    randomness_input = "public_randomness|{0}|{1}".format(
        round_index, seed or "default"
    )
    return hashlib.sha256(randomness_input.encode("utf-8")).hexdigest()
