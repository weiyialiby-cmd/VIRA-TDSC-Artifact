"""Compatibility helpers for canonical Ed25519 receipt signatures."""
from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Optional

from carat.crypto.signatures import sign, verify
from carat.io.canonical import canonical_serialize


class ReceiptConsumptionStore:
    """Persist accepted protocol-object identifiers in a hash-chained JSONL ledger."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        self._consumed: set[tuple[str, str, str]] = set()
        self._previous_record_hash = "0" * 64
        if self.path is not None and self.path.exists():
            self._load()

    def _load(self) -> None:
        previous = "0" * 64
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            claimed_hash = record.pop("record_hash")
            if record.get("previous_record_hash") != previous:
                raise ValueError("receipt consumption ledger hash chain is broken")
            actual_hash = hashlib.sha256(
                json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if actual_hash != claimed_hash:
                raise ValueError("receipt consumption ledger record hash is invalid")
            key = (record["run_id"], record["receipt_type"], record["receipt_id"])
            if key in self._consumed:
                raise ValueError("duplicate receipt consumption record")
            self._consumed.add(key)
            previous = claimed_hash
        self._previous_record_hash = previous

    def is_consumed(self, run_id: str, receipt_type: str, receipt_id: str) -> bool:
        with self._lock:
            return (run_id, receipt_type, receipt_id) in self._consumed

    def consume(
        self,
        run_id: str,
        receipt_type: str,
        receipt_id: str,
        context: Mapping[str, object],
    ) -> bool:
        """Atomically accept an identifier once and durably append its context."""
        if not run_id or not receipt_type or not receipt_id:
            return False
        key = (run_id, receipt_type, receipt_id)
        with self._lock:
            if key in self._consumed:
                return False
            record = {
                "run_id": run_id,
                "receipt_type": receipt_type,
                "receipt_id": receipt_id,
                **dict(context),
                "consumed_at": datetime.now(timezone.utc).isoformat(),
                "previous_record_hash": self._previous_record_hash,
            }
            record_hash = hashlib.sha256(
                json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if self.path is not None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(json.dumps({**record, "record_hash": record_hash}, sort_keys=True) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            self._consumed.add(key)
            self._previous_record_hash = record_hash
            return True


@dataclass(frozen=True)
class SignedReceipt:
    """Store canonical receipt bytes and their real Ed25519 signature."""

    task_id: str
    round_index: int
    canonical_payload: bytes
    signature: bytes
    signing_public_key: bytes
    timestamp: datetime

    def verify_signature(self, public_key: bytes) -> bool:
        """Verify payload bytes against the expected public key."""
        return public_key == self.signing_public_key and verify(
            self.canonical_payload,
            self.signature,
            public_key,
        )


def sign_receipt(receipt_data: bytes, private_key: bytes) -> bytes:
    """Sign already-canonical receipt bytes with Ed25519."""
    return sign(receipt_data, private_key)


def create_aggregate_receipt_signature(
    task_id: str,
    round_index: int,
    merkle_root: str,
    numerator_int: int,
    denominator_int: int,
    x_hat: float,
    private_key: bytes,
) -> bytes:
    """Sign canonical aggregate receipt fields with Ed25519."""
    payload = canonical_serialize(
        "AggregateReceipt",
        (
            ("task_id", task_id),
            ("round_index", round_index),
            ("merkle_root", merkle_root),
            ("numerator_int", numerator_int),
            ("denominator_int", denominator_int),
            ("x_hat", x_hat),
        ),
    )
    return sign_receipt(payload, private_key)


def create_audit_receipt_signature(
    task_id: str,
    round_index: int,
    merkle_root: str,
    audit_seed: str,
    batch_hash: str,
    anchor_context_hash: str,
    results_hash: str,
    private_key: bytes,
) -> bytes:
    """Sign canonical audit receipt context with Ed25519."""
    payload = canonical_serialize(
        "AuditReceiptContext",
        (
            ("task_id", task_id),
            ("round_index", round_index),
            ("merkle_root", merkle_root),
            ("audit_seed", audit_seed),
            ("batch_hash", batch_hash),
            ("anchor_context_hash", anchor_context_hash),
            ("results_hash", results_hash),
        ),
    )
    return sign_receipt(payload, private_key)


def create_pseudonym_credential_signature(
    task_id: str,
    round_index: int,
    pid: str,
    worker_id: int,
    expiry: datetime,
    private_key: bytes,
) -> bytes:
    """Sign canonical platform-private credential fields with Ed25519."""
    payload = canonical_serialize(
        "PseudonymCredential",
        (
            ("task_id", task_id),
            ("round_index", round_index),
            ("pid", pid),
            ("worker_id", worker_id),
            ("expiry", expiry),
        ),
    )
    return sign_receipt(payload, private_key)


def create_anchor_record_signature(
    task_id: str,
    round_index: int,
    status: str,
    record_hash: str,
    private_key: bytes,
) -> bytes:
    """Sign canonical anchor state context with Ed25519."""
    payload = canonical_serialize(
        "AnchorStateRecord",
        (
            ("task_id", task_id),
            ("round_index", round_index),
            ("status", status),
            ("record_hash", record_hash),
        ),
    )
    return sign_receipt(payload, private_key)


def verify_receipt_integrity(
    receipt: SignedReceipt,
    expected_task_id: str,
    expected_round_index: int,
    now: Optional[datetime] = None,
) -> bool:
    """Verify receipt context, age, and real signature without hidden defaults."""
    if receipt.task_id != expected_task_id or receipt.round_index != expected_round_index:
        return False
    comparison_time = now or datetime.now(timezone.utc)
    receipt_time = receipt.timestamp
    if receipt_time.tzinfo is None:
        return False
    if abs((comparison_time - receipt_time).total_seconds()) > 3600:
        return False
    return receipt.verify_signature(receipt.signing_public_key)
