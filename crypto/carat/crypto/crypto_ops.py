"""Measured operation ledger for the Stage 3 cryptographic prototype."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Dict, List


@dataclass(frozen=True)
class CryptoOperationRecord:
    """Record measured time and byte counts for one completed crypto operation."""

    operation: str
    timestamp: datetime
    input_size: int
    output_size: int
    wall_time_ns: int
    cpu_time_ns: int
    bytes: int

    def to_dict(self) -> Dict[str, object]:
        """Serialize the record with an ISO-8601 timestamp for persistent logs."""
        serialized_record = asdict(self)
        serialized_record["timestamp"] = self.timestamp.isoformat()
        return serialized_record


class CryptoOperationLogger:
    """Collect successful cryptographic operation measurements in call order."""

    def __init__(self) -> None:
        """Create an empty in-memory ledger without writing external files."""
        self._records: List[CryptoOperationRecord] = []

    @property
    def records(self) -> List[CryptoOperationRecord]:
        """Return a copy so callers cannot mutate the stored operation sequence."""
        return list(self._records)

    def record(
        self,
        operation: str,
        input_size: int,
        output_size: int,
        wall_time_ns: int,
        cpu_time_ns: int,
    ) -> CryptoOperationRecord:
        """Append one successful operation using measured sizes and clock deltas."""
        if not operation:
            raise ValueError("operation must not be empty")
        if min(input_size, output_size, wall_time_ns, cpu_time_ns) < 0:
            raise ValueError("operation measurements must be nonnegative")
        operation_record = CryptoOperationRecord(
            operation=operation,
            timestamp=datetime.now(timezone.utc),
            input_size=input_size,
            output_size=output_size,
            wall_time_ns=wall_time_ns,
            cpu_time_ns=cpu_time_ns,
            bytes=input_size + output_size,
        )
        self._records.append(operation_record)
        return operation_record

    def clear(self) -> None:
        """Remove collected measurements without affecting the crypto backend."""
        self._records = []


@dataclass(frozen=True)
class ProtocolCountLedger:
    """Keep received, accepted, and selected-audit counts as distinct observations."""

    received_report_count: int
    accepted_report_count: int
    audit_selected_report_count: int

    def __post_init__(self) -> None:
        """Reject counts outside ``0 <= K <= accepted <= received``."""
        if not (
            0
            <= self.audit_selected_report_count
            <= self.accepted_report_count
            <= self.received_report_count
        ):
            raise ValueError(
                "protocol counts require 0 <= audit <= accepted <= received"
            )
