"""R6 admission boundary for signed ciphertext-bound validity reports.

The module validates complete signed report bodies before an accepted-set lock.
It deliberately exposes no plaintext field and delegates the actual range and
same-plaintext statement to the frozen R5 proof provider.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from typing import Mapping, Sequence

from carat.crypto.ciphertext_bound_range_proof import (
    CiphertextBoundRangeProofPrototype,
    RangeProofWitness,
)
from carat.crypto.keys import PaillierPublicKey
from carat.crypto.paillier_backend import PaillierBackend
from carat.crypto.signatures import sign, verify
from carat.io.canonical import canonical_hash_hex, canonical_serialize
from carat.protocol.events import EventLog, EventType


MAX_RANGE_PROOF_BYTES = 262_144


@dataclass(frozen=True)
class SignedEncryptedReport:
    """Carry the complete canonical R6 report body and its digest signature."""

    run_id: str
    task_id: str
    round_id: int
    pid: str
    q_y: int
    interval_version: str
    ciphertext: bytes
    commitment: bytes
    range_proof: bytes
    signature: bytes

    def canonical_body(self) -> bytes:
        """Serialize every protocol field that the report digest must bind."""
        return canonical_serialize(
            "R6SignedEncryptedReportBody",
            (
                ("run_id", self.run_id),
                ("task_id", self.task_id),
                ("round_id", self.round_id),
                ("pid", self.pid),
                ("Q_y", self.q_y),
                ("interval_version", self.interval_version),
                ("ciphertext", self.ciphertext),
                ("commitment", self.commitment),
                ("range_proof", self.range_proof),
            ),
        )

    @property
    def report_digest(self) -> str:
        """Return SHA-256 over the complete canonical report body."""
        return hashlib.sha256(self.canonical_body()).hexdigest()

    def resign(self, private_key: bytes) -> "SignedEncryptedReport":
        """Return the same body signed over its recomputed digest bytes."""
        return replace(self, signature=sign(bytes.fromhex(self.report_digest), private_key))

    def verify_signature(self, trusted_public_key: bytes) -> bool:
        """Verify that the trusted PID key signed the exact report digest."""
        return verify(bytes.fromhex(self.report_digest), self.signature, trusted_public_key)

    def canonical_wire_bytes(self) -> bytes:
        """Serialize the complete signed wire object for communication accounting."""
        return canonical_serialize(
            "R6SignedEncryptedReport",
            (("body", self.canonical_body()), ("report_digest", self.report_digest),
             ("signature", self.signature)),
        )


@dataclass(frozen=True)
class ReportValidationResult:
    """Record one deterministic report-admission outcome and verification stage."""

    report_digest: str
    pid: str
    accepted: bool
    reason: str
    proof_verification_attempted: bool


@dataclass(frozen=True)
class ProtectedPathCounters:
    """Separate cheap rejection, proof work, and final admission counts."""

    received_count: int
    cheap_reject_count: int
    proof_verification_count: int
    proof_failure_count: int
    accepted_count: int
    rejected_count: int
    malformed_or_oversized_count: int


@dataclass(frozen=True)
class ProtectedBatchOutcome:
    """Return canonical accepted order, root, per-report results, and counters."""

    accepted_reports: tuple[SignedEncryptedReport, ...]
    accepted_list_root: str
    results: tuple[ReportValidationResult, ...]
    counters: ProtectedPathCounters


@dataclass(frozen=True)
class ProtectedAggregateResult:
    """Freeze a homomorphic weighted numerator and its decoded aggregate."""

    encrypted_numerator: bytes
    integer_numerator: int
    integer_denominator: int
    aggregate_value: float


def _proof_context(report: SignedEncryptedReport) -> dict[str, object]:
    """Build the exact R5 transcript context bound by an R6 report."""
    return {
        "run_id": report.run_id,
        "task_id": report.task_id,
        "round_id": report.round_id,
        "pid_or_report_digest": report.pid,
        "q_y": report.q_y,
        "interval_version": report.interval_version,
    }


def _verify_proof_job(
    public_key: PaillierPublicKey,
    interval: tuple[int, int],
    report: SignedEncryptedReport,
) -> bool:
    """Verify one proof in an isolated process without private key or plaintext."""
    provider = CiphertextBoundRangeProofPrototype(PaillierBackend(public_key))
    return provider.verify_range(
        report.ciphertext,
        report.commitment,
        interval,
        report.range_proof,
        _proof_context(report),
    )


def create_signed_encrypted_report(
    provider: CiphertextBoundRangeProofPrototype,
    signing_private_key: bytes,
    canonical_integer: int,
    interval: tuple[int, int],
    run_id: str,
    task_id: str,
    round_id: int,
    pid: str,
    q_y: int,
    interval_version: str,
) -> SignedEncryptedReport:
    """Encrypt, commit, prove, serialize, digest, and sign one canonical integer.

    The provider uses the Paillier public key and the worker's encryption and
    commitment witnesses; report generation does not require a decryption key.
    Out-of-range values fail during real proof construction and never become a
    signed protected report.
    """
    while True:
        encryption_randomness = secrets.randbelow(provider.backend.public_key.n - 1) + 1
        if math.gcd(encryption_randomness, provider.backend.public_key.n) == 1:
            break
    ciphertext_object = provider.backend.encrypt_integer(
        canonical_integer,
        randomness=encryption_randomness,
    )
    ciphertext = provider.backend.serialize(ciphertext_object)
    opening = provider.create_commitment(canonical_integer)
    unsigned = SignedEncryptedReport(
        run_id=run_id,
        task_id=task_id,
        round_id=round_id,
        pid=pid,
        q_y=q_y,
        interval_version=interval_version,
        ciphertext=ciphertext,
        commitment=opening.commitment,
        range_proof=b"",
        signature=b"",
    )
    proof = provider.prove_range(
        ciphertext,
        opening.commitment,
        interval,
        _proof_context(unsigned),
        RangeProofWitness(
            canonical_integer,
            encryption_randomness,
            opening.randomness,
        ),
    )
    return replace(unsigned, range_proof=proof).resign(signing_private_key)


class ProtectedReportAdmission:
    """Fail closed before lock and preserve canonical order across process counts."""

    def __init__(
        self,
        provider: CiphertextBoundRangeProofPrototype,
        interval: tuple[int, int],
        expected_context: Mapping[str, object],
        trusted_public_key_by_pid: Mapping[str, bytes],
        event_log: EventLog | None = None,
    ) -> None:
        """Freeze proof parameters, round context, and trusted PID signing keys."""
        self.provider = provider
        self.interval = interval
        self.expected_context = dict(expected_context)
        self.trusted_public_key_by_pid = dict(trusted_public_key_by_pid)
        self.event_log = event_log
        self._consumed_report_digests: set[str] = set()
        self._consumed_pids: set[str] = set()

    def _cheap_rejection_reason(self, report: SignedEncryptedReport) -> str | None:
        """Reject size, context, identity, encoding, signature, and replay cheaply."""
        if not isinstance(report.range_proof, bytes) or len(report.range_proof) > MAX_RANGE_PROOF_BYTES:
            return "PROOF_TOO_LARGE"
        expected = self.expected_context
        if (
            report.run_id != expected.get("run_id")
            or report.task_id != expected.get("task_id")
            or report.round_id != expected.get("round_id")
            or report.q_y != expected.get("q_y")
            or report.interval_version != expected.get("interval_version")
        ):
            return "CONTEXT_MISMATCH"
        trusted_key = self.trusted_public_key_by_pid.get(report.pid)
        if trusted_key is None:
            return "UNTRUSTED_PID"
        try:
            parsed = json.loads(report.range_proof.decode("utf-8"))
            canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
            return "MALFORMED_PROOF"
        if canonical != report.range_proof:
            return "NONCANONICAL_PROOF"
        if not report.verify_signature(trusted_key):
            return "INVALID_SIGNATURE"
        if report.report_digest in self._consumed_report_digests:
            return "REPORT_REPLAY"
        if report.pid in self._consumed_pids:
            return "PID_ALREADY_SUBMITTED"
        return None

    def verify_batch(
        self,
        reports: Sequence[SignedEncryptedReport],
        process_count: int = 1,
        executor: ProcessPoolExecutor | None = None,
    ) -> ProtectedBatchOutcome:
        """Verify a batch and commit accepted digests only in canonical order.

        Expensive proof jobs may complete in any order. Their booleans are joined
        to the original candidates and all state mutation occurs afterward in
        `(pid, report_digest)` order, making 1/4/8-process results identical.
        """
        if process_count not in (1, 4, 8):
            raise ValueError("process_count must be 1, 4, or 8")
        indexed_reports = list(enumerate(reports))
        if self.event_log is not None:
            for report in reports:
                self.event_log.record(EventType.REPORT_RECEIVED, {
                    "pid": report.pid,
                    "report_digest": report.report_digest,
                })
        cheap_reason_by_index: dict[int, str] = {}
        proof_candidates: list[tuple[int, SignedEncryptedReport]] = []
        for index, report in indexed_reports:
            reason = self._cheap_rejection_reason(report)
            if reason is None:
                proof_candidates.append((index, report))
                if self.event_log is not None:
                    self.event_log.record(EventType.REPORT_CHEAP_VALIDATED, {
                        "pid": report.pid,
                        "report_digest": report.report_digest,
                    })
                    self.event_log.record(EventType.REPORT_SIGNATURE_VERIFIED, {
                        "pid": report.pid,
                        "report_digest": report.report_digest,
                    })
            else:
                cheap_reason_by_index[index] = reason

        # A batch with multiple validly signed bodies for one PID is equivocal.
        # Reject every such body so input or completion order cannot choose which
        # report reaches the immutable accepted-set lock.
        candidate_count_by_pid = Counter(report.pid for _, report in proof_candidates)
        equivocal_pids = {
            pid for pid, candidate_count in candidate_count_by_pid.items()
            if candidate_count > 1
        }
        if equivocal_pids:
            retained_candidates = []
            for index, report in proof_candidates:
                if report.pid in equivocal_pids:
                    cheap_reason_by_index[index] = "DUPLICATE_PID"
                else:
                    retained_candidates.append((index, report))
            proof_candidates = retained_candidates

        if process_count == 1 or len(proof_candidates) < 2:
            proof_results = [
                _verify_proof_job(self.provider.backend.public_key, self.interval, report)
                for _, report in proof_candidates
            ]
        elif executor is not None:
            proof_results = list(executor.map(
                _verify_proof_job,
                (self.provider.backend.public_key for _ in proof_candidates),
                (self.interval for _ in proof_candidates),
                (report for _, report in proof_candidates),
            ))
        else:
            with ProcessPoolExecutor(max_workers=process_count) as local_executor:
                proof_results = list(local_executor.map(
                    _verify_proof_job,
                    (self.provider.backend.public_key for _ in proof_candidates),
                    (self.interval for _ in proof_candidates),
                    (report for _, report in proof_candidates),
                ))
        proof_valid_by_index = {
            index: valid for (index, _), valid in zip(proof_candidates, proof_results)
        }

        accepted: list[SignedEncryptedReport] = []
        result_by_index: dict[int, ReportValidationResult] = {}
        for index, report in sorted(indexed_reports, key=lambda item: (
            item[1].pid, item[1].report_digest, item[0]
        )):
            if index in cheap_reason_by_index:
                reason = cheap_reason_by_index[index]
                result_by_index[index] = ReportValidationResult(
                    report.report_digest, report.pid, False, reason, False
                )
                continue
            if not proof_valid_by_index[index]:
                result_by_index[index] = ReportValidationResult(
                    report.report_digest, report.pid, False, "PROOF_INVALID", True
                )
                continue
            if report.report_digest in self._consumed_report_digests:
                result_by_index[index] = ReportValidationResult(
                    report.report_digest, report.pid, False, "REPORT_REPLAY", True
                )
                continue
            self._consumed_report_digests.add(report.report_digest)
            self._consumed_pids.add(report.pid)
            accepted.append(report)
            result_by_index[index] = ReportValidationResult(
                report.report_digest, report.pid, True, "ACCEPTED", True
            )

        if self.event_log is not None:
            for result in (result_by_index[index] for index, _ in indexed_reports):
                if result.proof_verification_attempted:
                    self.event_log.record(EventType.REPORT_PROOF_VERIFIED, {
                        "pid": result.pid,
                        "report_digest": result.report_digest,
                        "proof_valid": result.reason != "PROOF_INVALID",
                    })
                self.event_log.record(
                    EventType.REPORT_ACCEPTED if result.accepted else EventType.REPORT_REJECTED,
                    {
                        "pid": result.pid,
                        "report_digest": result.report_digest,
                        "reason": result.reason,
                    },
                )

        accepted_tuple = tuple(accepted)
        accepted_list_root = canonical_hash_hex(
            "R6ProtectedAcceptedListRoot",
            (
                ("run_id", self.expected_context["run_id"]),
                ("task_id", self.expected_context["task_id"]),
                ("round_id", self.expected_context["round_id"]),
                ("ordered_pid_digest_pairs", tuple(
                    (report.pid, report.report_digest) for report in accepted_tuple
                )),
            ),
        )
        results = tuple(result_by_index[index] for index, _ in indexed_reports)
        cheap_reject_count = len(cheap_reason_by_index)
        proof_failure_count = sum(not valid for valid in proof_results)
        malformed_count = sum(
            reason in {"PROOF_TOO_LARGE", "MALFORMED_PROOF", "NONCANONICAL_PROOF"}
            for reason in cheap_reason_by_index.values()
        )
        counters = ProtectedPathCounters(
            received_count=len(reports),
            cheap_reject_count=cheap_reject_count,
            proof_verification_count=len(proof_candidates),
            proof_failure_count=proof_failure_count,
            accepted_count=len(accepted_tuple),
            rejected_count=len(reports) - len(accepted_tuple),
            malformed_or_oversized_count=malformed_count,
        )
        return ProtectedBatchOutcome(accepted_tuple, accepted_list_root, results, counters)


def aggregate_protected_reports(
    reports: Sequence[SignedEncryptedReport],
    assigned_integer_weight_by_pid: Mapping[str, int],
    integer_report_scale: int,
    backend: PaillierBackend,
) -> ProtectedAggregateResult:
    """Homomorphically aggregate accepted ciphertexts without report plaintexts.

    The backend private key is used only once for the final weighted numerator.
    Per-report ciphertexts are never decrypted on the aggregation path.
    """
    if not reports:
        raise ValueError("at least one protected report is required")
    if integer_report_scale <= 0:
        raise ValueError("integer_report_scale must be positive")
    expected_pids = {report.pid for report in reports}
    if set(assigned_integer_weight_by_pid) != expected_pids:
        raise ValueError("weight mapping must exactly match accepted report PIDs")
    encrypted_numerator = None
    denominator = 0
    for report in reports:
        weight = assigned_integer_weight_by_pid[report.pid]
        if isinstance(weight, bool) or not isinstance(weight, int) or weight <= 0:
            raise ValueError("platform integer weights must be positive integers")
        ciphertext = backend.deserialize(report.ciphertext)
        weighted = backend.scalar_mul(ciphertext, weight)
        encrypted_numerator = weighted if encrypted_numerator is None else backend.add(
            encrypted_numerator, weighted
        )
        denominator += weight
    if encrypted_numerator is None:
        raise RuntimeError("protected aggregate was not constructed")
    integer_numerator = backend.signed_decode(backend.decrypt_residue(encrypted_numerator))
    return ProtectedAggregateResult(
        encrypted_numerator=backend.serialize(encrypted_numerator),
        integer_numerator=integer_numerator,
        integer_denominator=denominator,
        aggregate_value=integer_numerator / (integer_report_scale * denominator),
    )
