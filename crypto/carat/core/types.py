"""Core data types for CARAT-MCS."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class AnchorStatus(str, Enum):
    VALID_ANCHOR = "VALID_ANCHOR"
    VALID_NO_ANCHOR = "VALID_NO_ANCHOR"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"


class ProtocolPhase(str, Enum):
    TASK_INITIALIZATION = "task_initialization"
    PSEUDONYM_AND_WEIGHT = "pseudonym_issuance_and_weight_freezing"
    REPORT_SUBMISSION = "report_submission"
    ACCEPTED_SET_LOCKING = "accepted_set_formation_and_locking"
    ANCHOR_REVELATION = "anchor_state_revelation_and_audit_selection"
    HOMOMORPHIC_AGGREGATION = "homomorphic_aggregation"
    ANONYMOUS_AUDIT = "anonymous_anchor_auditing"
    REPUTATION_UPDATE = "causal_reputation_update"


class AttackDecisionMode(str, Enum):
    """Distinguish paired exogenous attacks from method-responsive stress tests."""

    PAIRED_EXOGENOUS = "paired_exogenous"
    METHOD_RESPONSIVE = "method_responsive"


class ProofAssuranceLevel(str, Enum):
    """State what a range-proof backend actually guarantees."""

    MOCK_DEBUG_ONLY = "mock_debug_only"
    MODULE_ONLY_UNBOUND = "module_only_unbound"
    PAILLIER_CIPHERTEXT_BOUND = "paillier_ciphertext_bound"


@dataclass(frozen=True)
class TaskDescriptor:
    task_id: str
    round_index: int
    y_lower: float
    y_upper: float
    q_y: int
    q_omega: int
    n_min: int
    n_max: int
    q_audit: float
    b_cap: int
    omega_min: float = 0.05
    gamma: float = 2.0
    eta: float = 0.10
    r0: float = 0.50


@dataclass(frozen=True)
class EncodedReportValue:
    """Record clipping and quantization separately for one candidate report."""

    candidate_value: float
    encoded_integer_before_clip: int
    canonical_integer: int
    canonical_value: float
    admissible_value: float
    was_clipped: bool
    clipping_error: float
    quantization_error: float


@dataclass(frozen=True)
class FrozenWeightAssignment:
    """Hold the platform-computed real and scaled integer reliability weights."""

    assigned_real_weight: float
    assigned_integer_weight: int


@dataclass(frozen=True)
class AuditIndexedReputationUpdate:
    """Describe one reputation transition indexed by actual audits, not rounds."""

    previous_actual_audit_count: int
    actual_audit_count: int
    reputation_before_audit: float
    audit_result: int
    reputation_after_audit: float


@dataclass(frozen=True)
class RatioOrNA:
    """Represent a defined ratio or an explicit not-applicable reason."""

    value: Optional[float]
    reason: Optional[str]


@dataclass
class WorkerState:
    worker_id: int
    reputation: float
    audit_count: int = 0


@dataclass(frozen=True)
class CanonicalReport:
    worker_id: int
    y_int: int
    canonical_y: float


@dataclass
class RoundResult:
    round_index: int
    completed: bool
    abort_reason: Optional[str] = None
    x_hat: Optional[float] = None
    n_accepted: int = 0
    k_audit: int = 0


@dataclass
class ExperimentRunMetadata:
    seed: int
    config_hash: str
    git_commit: Optional[str] = None
    method: str = "carat_mcs"
    extra: Dict[str, Any] = field(default_factory=dict)
