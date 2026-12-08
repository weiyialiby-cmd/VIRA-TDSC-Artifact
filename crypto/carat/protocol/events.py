"""Immutable, machine-verifiable event records for one CARAT-MCS round."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from carat.io.canonical import canonical_hash_hex


class EventType(str, Enum):
    """Protocol milestones and report-admission outcomes."""

    TASK_VALIDATED = "TASK_VALIDATED"
    PSEUDONYMS_ISSUED = "PSEUDONYMS_ISSUED"
    WEIGHTS_FROZEN = "WEIGHTS_FROZEN"
    SUBMISSION_OPENED = "SUBMISSION_OPENED"
    REPORT_RECEIVED = "REPORT_RECEIVED"
    REPORT_CHEAP_VALIDATED = "REPORT_CHEAP_VALIDATED"
    REPORT_SIGNATURE_VERIFIED = "REPORT_SIGNATURE_VERIFIED"
    REPORT_PROOF_VERIFIED = "REPORT_PROOF_VERIFIED"
    REPORT_ACCEPTED = "REPORT_ACCEPTED"
    REPORT_REJECTED = "REPORT_REJECTED"
    ACCEPTED_SET_LOCKED = "ACCEPTED_SET_LOCKED"
    ANCHOR_REVEALED = "ANCHOR_REVEALED"
    FUTURE_RANDOMNESS_REVEALED = "FUTURE_RANDOMNESS_REVEALED"
    AUDIT_SELECTED = "AUDIT_SELECTED"
    AGGREGATION_FINALIZED = "AGGREGATION_FINALIZED"
    AUDIT_COMPLETED = "AUDIT_COMPLETED"
    REPUTATION_UPDATED = "REPUTATION_UPDATED"
    ROUND_COMPLETED = "ROUND_COMPLETED"
    ROUND_ABORTED = "ROUND_ABORTED"

    # Compatibility aliases for the previous prototype API.
    ANCHOR_STATE_REVEALED = "ANCHOR_REVEALED"
    AUDIT_SET_SELECTED = "AUDIT_SELECTED"
    AGGREGATE_REQUESTED = "AGGREGATION_FINALIZED"
    AGGREGATE_RECEIPT_VERIFIED = "AGGREGATION_FINALIZED"
    AGGREGATE_RELEASED = "AGGREGATION_FINALIZED"
    AUDIT_BATCH_SENT = "AUDIT_COMPLETED"
    AUDIT_RECEIPT_VERIFIED = "AUDIT_COMPLETED"


def _hash_event_payload(payload: Dict[str, Any]) -> str:
    """Hash an event payload through the shared canonical binary serializer."""
    return canonical_hash_hex(
        "ProtocolEventPayload",
        (("payload", payload),),
    )


@dataclass(frozen=True)
class ProtocolEvent:
    """Store one immutable event with context, sequence, time, and payload hash."""

    task_id: str
    round_id: int
    event_sequence_number: int
    timestamp: datetime
    event_type: EventType
    payload_hash: str
    payload: Dict[str, Any]
    previous_event_hash: str = "0" * 64
    event_hash: str = ""

    @property
    def round_index(self) -> int:
        """Expose the previous round field name for repository compatibility."""
        return self.round_id

    @property
    def data(self) -> Dict[str, Any]:
        """Expose the previous payload field name for repository compatibility."""
        return self.payload

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the event without adding long-term identity information."""
        return {
            "task_id": self.task_id,
            "round_id": self.round_id,
            "event_sequence_number": self.event_sequence_number,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type.value,
            "payload_hash": self.payload_hash,
            "payload": dict(self.payload),
            "previous_event_hash": self.previous_event_hash,
            "event_hash": self.event_hash,
        }


class EventLog:
    """Append-only event log for a single task-round context."""

    def __init__(
        self,
        task_id: str,
        round_id: Optional[int] = None,
        round_index: Optional[int] = None,
    ) -> None:
        """Create an empty log, accepting ``round_index`` only as a legacy alias."""
        resolved_round_id = round_id if round_id is not None else round_index
        if not task_id:
            raise ValueError("task_id must not be empty")
        if resolved_round_id is None or resolved_round_id < 0:
            raise ValueError("round_id must be nonnegative")
        self.task_id = task_id
        self.round_id = resolved_round_id
        self.events: List[ProtocolEvent] = []

    @property
    def round_index(self) -> int:
        """Expose the previous round field name for repository compatibility."""
        return self.round_id

    def record(
        self,
        event_type: EventType,
        payload: Optional[Dict[str, Any]] = None,
        timestamp: Optional[datetime] = None,
    ) -> ProtocolEvent:
        """Create and append the next event with a consecutive sequence number."""
        event = create_event(
            event_type=event_type,
            round_index=self.round_id,
            task_id=self.task_id,
            data=payload,
            timestamp=timestamp,
        )
        return self.append(event)

    def append(self, event: ProtocolEvent) -> ProtocolEvent:
        """Append a context-matching event and assign sequence/time monotonically."""
        if event.task_id != self.task_id or event.round_id != self.round_id:
            raise ValueError("event task_id and round_id must match the event log")
        if self.events and self.events[-1].event_type in (
            EventType.ROUND_COMPLETED,
            EventType.ROUND_ABORTED,
        ):
            raise ValueError("cannot append events after a terminal round event")
        if event.event_type == EventType.ROUND_COMPLETED:
            if not self.events or self.events[-1].event_type != EventType.REPUTATION_UPDATED:
                raise ValueError("ROUND_COMPLETED must follow REPUTATION_UPDATED")

        event_timestamp = event.timestamp
        if event_timestamp.tzinfo is None:
            event_timestamp = event_timestamp.replace(tzinfo=timezone.utc)
        if self.events and event_timestamp <= self.events[-1].timestamp:
            event_timestamp = self.events[-1].timestamp + timedelta(microseconds=1)

        previous_event_hash = self.events[-1].event_hash if self.events else "0" * 64
        sequence_number = len(self.events) + 1
        payload_hash = _hash_event_payload(event.payload)
        event_hash = canonical_hash_hex(
            "ProtocolEvent",
            (
                ("task_id", self.task_id),
                ("round_id", self.round_id),
                ("event_sequence_number", sequence_number),
                ("timestamp", event_timestamp),
                ("event_type", event.event_type),
                ("payload_hash", payload_hash),
                ("previous_event_hash", previous_event_hash),
            ),
        )
        stored_event = replace(
            event,
            event_sequence_number=sequence_number,
            timestamp=event_timestamp,
            payload_hash=payload_hash,
            previous_event_hash=previous_event_hash,
            event_hash=event_hash,
        )
        self.events.append(stored_event)
        return stored_event

    def validate_temporal_order(self) -> bool:
        """Validate the strict lock, anchor, beacon, and selection subsequence."""
        required_types = (
            EventType.ACCEPTED_SET_LOCKED,
            EventType.ANCHOR_REVEALED,
            EventType.FUTURE_RANDOMNESS_REVEALED,
            EventType.AUDIT_SELECTED,
        )
        matching_events = [self.get_event_by_type(event_type) for event_type in required_types]
        if any(event is None for event in matching_events):
            return False
        sequence_numbers = [event.event_sequence_number for event in matching_events]
        timestamps = [event.timestamp for event in matching_events]
        return sequence_numbers == sorted(sequence_numbers) and all(
            earlier < later for earlier, later in zip(timestamps, timestamps[1:])
        )

    def validate_complete_round_order(self) -> bool:
        """Validate every required successful-round milestone in protocol order."""
        required_types = (
            EventType.TASK_VALIDATED,
            EventType.PSEUDONYMS_ISSUED,
            EventType.WEIGHTS_FROZEN,
            EventType.SUBMISSION_OPENED,
            EventType.REPORT_RECEIVED,
            EventType.ACCEPTED_SET_LOCKED,
            EventType.ANCHOR_REVEALED,
            EventType.FUTURE_RANDOMNESS_REVEALED,
            EventType.AUDIT_SELECTED,
            EventType.AGGREGATION_FINALIZED,
            EventType.AUDIT_COMPLETED,
            EventType.REPUTATION_UPDATED,
            EventType.ROUND_COMPLETED,
        )
        events = [self.get_event_by_type(event_type) for event_type in required_types]
        if any(event is None for event in events):
            return False
        sequence_numbers = [event.event_sequence_number for event in events]
        return sequence_numbers == sorted(sequence_numbers) and len(set(sequence_numbers)) == len(
            sequence_numbers
        )

    def get_event_by_type(self, event_type: EventType) -> Optional[ProtocolEvent]:
        """Return the first event of the requested type, if present."""
        for event in self.events:
            if event.event_type == event_type:
                return event
        return None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the round log and both order-validation results."""
        return {
            "task_id": self.task_id,
            "round_id": self.round_id,
            "events": [event.to_dict() for event in self.events],
            "temporal_order_valid": self.validate_temporal_order(),
            "complete_round_order_valid": self.validate_complete_round_order(),
        }


def create_event(
    event_type: EventType,
    round_index: int,
    task_id: str,
    data: Optional[Dict[str, Any]] = None,
    timestamp: Optional[datetime] = None,
) -> ProtocolEvent:
    """Create an unsequenced event; ``EventLog.append`` assigns its final sequence."""
    payload = dict(data or {})
    event_timestamp = timestamp or datetime.now(timezone.utc)
    if event_timestamp.tzinfo is None:
        event_timestamp = event_timestamp.replace(tzinfo=timezone.utc)
    return ProtocolEvent(
        task_id=task_id,
        round_id=round_index,
        event_sequence_number=0,
        timestamp=event_timestamp,
        event_type=event_type,
        payload_hash=_hash_event_payload(payload),
        payload=payload,
        previous_event_hash="0" * 64,
        event_hash="",
    )
