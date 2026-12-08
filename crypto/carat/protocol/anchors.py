"""Three-state anchor revelation with explicit verification-failure records."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from carat.core.types import AnchorStatus
from carat.crypto.signatures import Ed25519KeyPair, generate_keypair, sign, verify
from carat.io.canonical import canonical_hash_hex, canonical_serialize
from carat.protocol.receipts import ReceiptConsumptionStore


_DEFAULT_ANCHOR_SIGNING_KEYPAIR = generate_keypair()


@dataclass(frozen=True)
class AnchorMessage:
    """Carry a signed-placeholder anchor or an authenticated no-anchor notice."""

    task_id: str
    round_index: int
    a_t: Optional[float]
    delta_t: float
    location: str
    time_window: str
    source_id: str
    signature: bytes
    signing_public_key: bytes
    run_id: str = "legacy-run"
    data_root: str = "legacy-data-root"
    anchor_version: int = 1
    valid_from: Optional[datetime] = None
    expires_at: Optional[datetime] = None

    def canonical_bytes(self) -> bytes:
        """Serialize every anchor field covered by its Ed25519 signature."""
        return canonical_serialize(
            "AnchorMessage",
            (
                ("task_id", self.task_id),
                ("run_id", self.run_id),
                ("data_root", self.data_root),
                ("anchor_version", self.anchor_version),
                ("round_index", self.round_index),
                ("anchor_value", self.a_t),
                ("delta_t", self.delta_t),
                ("location", self.location),
                ("time_window", self.time_window),
                ("source_id", self.source_id),
                ("valid_from", self.valid_from),
                ("expires_at", self.expires_at),
            ),
        )

    def to_canonical_record(self) -> str:
        """Hash the complete anchor message without conflating zero with no anchor."""
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


@dataclass(frozen=True)
class AnchorFailureRecord:
    """Preserve evidence that a received anchor message failed verification."""

    task_id: str
    round_id: int
    status: AnchorStatus
    received_message_hash: str


@dataclass(frozen=True)
class AnchorStateRecord:
    """Represent valid anchor, valid no-anchor, or verification failure distinctly."""

    task_id: str
    round_index: int
    status: AnchorStatus
    anchor_value: Optional[float] = None
    delta_t: Optional[float] = None
    source_id: Optional[str] = None
    received_message_hash: Optional[str] = None
    record_hash: str = ""

    def __post_init__(self) -> None:
        """Compute the immutable canonical state hash and validate state fields."""
        if self.status == AnchorStatus.VALID_ANCHOR and self.anchor_value is None:
            raise ValueError("VALID_ANCHOR requires anchor_value")
        if self.status == AnchorStatus.VERIFICATION_FAILED and not self.received_message_hash:
            raise ValueError("VERIFICATION_FAILED requires received_message_hash")
        if not self.record_hash:
            if self.status == AnchorStatus.VERIFICATION_FAILED:
                fields = (
                    ("task_id", self.task_id),
                    ("round_index", self.round_index),
                    ("status", self.status),
                    ("received_message_hash", self.received_message_hash),
                )
            elif self.status == AnchorStatus.VALID_NO_ANCHOR:
                fields = (
                    ("task_id", self.task_id),
                    ("round_index", self.round_index),
                    ("status", self.status),
                )
            else:
                fields = (
                    ("task_id", self.task_id),
                    ("round_index", self.round_index),
                    ("status", self.status),
                    ("anchor_value", self.anchor_value),
                    ("delta_t", self.delta_t),
                    ("source_id", self.source_id),
                )
            object.__setattr__(
                self,
                "record_hash",
                canonical_hash_hex("AnchorStateRecord", fields),
            )

    @property
    def received_hash(self) -> Optional[str]:
        """Expose the previous failure-hash field name for compatibility."""
        return self.received_message_hash

    @property
    def anchor_failure_record(self) -> Optional[AnchorFailureRecord]:
        """Return a structured failure record only for verification failures."""
        if self.status != AnchorStatus.VERIFICATION_FAILED:
            return None
        return AnchorFailureRecord(
            task_id=self.task_id,
            round_id=self.round_index,
            status=self.status,
            received_message_hash=self.received_message_hash or "",
        )


class AnchorManager:
    """Verify and reveal exactly one three-state anchor record per round."""

    def __init__(
        self,
        task_id: str,
        round_index: int,
        trusted_public_key: Optional[bytes] = None,
        *,
        run_id: str = "legacy-run",
        data_root: str = "legacy-data-root",
        anchor_version: int = 1,
        receipt_store: Optional[ReceiptConsumptionStore] = None,
        now_provider: Optional[Callable[[], datetime]] = None,
    ) -> None:
        """Create a manager scoped to one task, round, and trusted anchor key."""
        self.task_id = task_id
        self.round_index = round_index
        self._state_record: Optional[AnchorStateRecord] = None
        self.trusted_public_key = (
            trusted_public_key or _DEFAULT_ANCHOR_SIGNING_KEYPAIR.public_key
        )
        self.run_id = run_id
        self.data_root = data_root
        self.anchor_version = anchor_version
        self.receipt_store = receipt_store
        self.now_provider = now_provider or (lambda: datetime.now(timezone.utc))

    def process_anchor(self, anchor: AnchorMessage) -> AnchorStateRecord:
        """Verify one message and preserve failures instead of treating them as no-anchor."""
        if self._state_record is not None:
            raise ValueError("anchor state is already revealed")
        if self._verify_anchor(anchor):
            anchor_status = (
                AnchorStatus.VALID_ANCHOR
                if anchor.a_t is not None
                else AnchorStatus.VALID_NO_ANCHOR
            )
            self._state_record = AnchorStateRecord(
                task_id=self.task_id,
                round_index=self.round_index,
                status=anchor_status,
                anchor_value=anchor.a_t,
                delta_t=anchor.delta_t,
                source_id=anchor.source_id,
            )
        else:
            received_message_hash = canonical_hash_hex(
                "ReceivedAnchorMessage",
                (
                    ("message", anchor.canonical_bytes()),
                    ("signature", anchor.signature),
                    ("signing_public_key", anchor.signing_public_key),
                ),
            )
            self._state_record = AnchorStateRecord(
                task_id=self.task_id,
                round_index=self.round_index,
                status=AnchorStatus.VERIFICATION_FAILED,
                received_message_hash=received_message_hash,
            )
        return self._state_record

    def _verify_anchor(self, anchor: AnchorMessage) -> bool:
        """Verify context, finite values, and the Stage 2 integrity placeholder."""
        if (
            anchor.task_id != self.task_id
            or anchor.round_index != self.round_index
            or anchor.run_id != self.run_id
            or anchor.data_root != self.data_root
            or anchor.anchor_version != self.anchor_version
        ):
            return False
        if not math.isfinite(anchor.delta_t) or anchor.delta_t < 0.0:
            return False
        if anchor.a_t is not None and not math.isfinite(anchor.a_t):
            return False
        if not anchor.location or not anchor.time_window or not anchor.source_id:
            return False
        now = self.now_provider()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        if anchor.valid_from is None or anchor.expires_at is None:
            return False
        valid_from = anchor.valid_from
        expires_at = anchor.expires_at
        if valid_from.tzinfo is None or expires_at.tzinfo is None:
            return False
        if valid_from > now or expires_at < now or expires_at <= valid_from:
            return False
        if anchor.signing_public_key != self.trusted_public_key:
            return False
        if not verify(
            anchor.canonical_bytes(),
            anchor.signature,
            self.trusted_public_key,
        ):
            return False
        if self.receipt_store is None:
            return True
        message_id = canonical_hash_hex(
            "AnchorMessageId",
            (("message", anchor.canonical_bytes()), ("signature", anchor.signature)),
        )
        return self.receipt_store.consume(
            anchor.run_id,
            "anchor",
            message_id,
            {
                "task_id": anchor.task_id,
                "round_id": anchor.round_index,
                "data_root": anchor.data_root,
                "accepted_list_root": "",
                "receipt_hash": message_id,
            },
        )

    def get_state_record(self) -> Optional[AnchorStateRecord]:
        """Return the revealed anchor state, if any."""
        return self._state_record

    def has_anchor(self) -> bool:
        """Return whether a verified anchor value is available."""
        return bool(
            self._state_record
            and self._state_record.status == AnchorStatus.VALID_ANCHOR
        )

    def get_anchor_value(self) -> Optional[float]:
        """Return the anchor value only for a valid anchor state."""
        return self._state_record.anchor_value if self.has_anchor() else None

    def get_delta(self) -> Optional[float]:
        """Return audit tolerance only for a valid anchor state."""
        return self._state_record.delta_t if self.has_anchor() else None

    def should_audit(self) -> bool:
        """Request auditing only for a valid anchor state."""
        return self.has_anchor()


def create_anchor_message(
    task_id: str,
    round_index: int,
    a_t: Optional[float],
    delta_t: float,
    location: str,
    time_window: str,
    source_id: str,
    signing_keypair: Optional[Ed25519KeyPair] = None,
    *,
    run_id: str = "legacy-run",
    data_root: str = "legacy-data-root",
    anchor_version: int = 1,
    valid_from: Optional[datetime] = None,
    expires_at: Optional[datetime] = None,
) -> AnchorMessage:
    """Create an anchor message signed by the configured Ed25519 source key."""
    resolved_keypair = signing_keypair or _DEFAULT_ANCHOR_SIGNING_KEYPAIR
    created_at = datetime.now(timezone.utc)
    resolved_valid_from = valid_from or created_at - timedelta(minutes=1)
    resolved_expires_at = expires_at or created_at + timedelta(hours=1)
    unsigned_message = AnchorMessage(
        task_id=task_id,
        round_index=round_index,
        a_t=a_t,
        delta_t=delta_t,
        location=location,
        time_window=time_window,
        source_id=source_id,
        signature=b"",
        signing_public_key=resolved_keypair.public_key,
        run_id=run_id,
        data_root=data_root,
        anchor_version=anchor_version,
        valid_from=resolved_valid_from,
        expires_at=resolved_expires_at,
    )
    return AnchorMessage(
        task_id=task_id,
        round_index=round_index,
        a_t=a_t,
        delta_t=delta_t,
        location=location,
        time_window=time_window,
        source_id=source_id,
        signature=sign(unsigned_message.canonical_bytes(), resolved_keypair.private_key),
        signing_public_key=resolved_keypair.public_key,
        run_id=unsigned_message.run_id,
        data_root=unsigned_message.data_root,
        anchor_version=unsigned_message.anchor_version,
        valid_from=unsigned_message.valid_from,
        expires_at=unsigned_message.expires_at,
    )
