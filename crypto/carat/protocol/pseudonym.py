"""Round-fresh pseudonyms and platform-private credentials."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Set, Tuple

from carat.crypto.signatures import Ed25519KeyPair, generate_keypair, sign, verify
from carat.io.canonical import canonical_hash_hex, canonical_serialize


@dataclass(frozen=True)
class PublicPseudonymReportReference:
    """Expose only the round pseudonym and its locked report digest."""

    pid: str
    report_digest: str


@dataclass(frozen=True)
class PseudonymCredential:
    """Keep the long-term worker binding in a platform-private credential."""

    task_id: str
    round_index: int
    pid: str
    worker_id: int
    expiry: datetime
    signature: bytes
    signing_public_key: bytes
    run_id: str = "legacy-run"
    data_root: str = "legacy-data-root"

    def canonical_bytes(self) -> bytes:
        """Serialize every signed credential field in a fixed order."""
        return canonical_serialize(
            "PseudonymCredential",
            (
                ("task_id", self.task_id),
                ("run_id", self.run_id),
                ("data_root", self.data_root),
                ("round_index", self.round_index),
                ("pid", self.pid),
                ("worker_id", self.worker_id),
                ("expiry", self.expiry),
            ),
        )

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        """Return whether the private credential is past its expiry time."""
        comparison_time = now or datetime.now(timezone.utc)
        if comparison_time.tzinfo is None:
            comparison_time = comparison_time.replace(tzinfo=timezone.utc)
        return comparison_time > self.expiry

    def verify_signature(self, platform_public_key: bytes) -> bool:
        """Verify the credential against the expected platform Ed25519 key."""
        return platform_public_key == self.signing_public_key and verify(
            self.canonical_bytes(),
            self.signature,
            platform_public_key,
        )


class PseudonymManager:
    """Issue one unique pseudonym per worker-round and keep mappings private."""

    def __init__(
        self,
        task_id: str,
        signing_keypair: Optional[Ed25519KeyPair] = None,
        *,
        run_id: str = "legacy-run",
        data_root: str = "legacy-data-root",
    ) -> None:
        """Create a task-scoped registry with a real platform signing key."""
        if not task_id:
            raise ValueError("task_id must not be empty")
        self.task_id = task_id
        self.run_id = run_id
        self.data_root = data_root
        self._pid_by_worker_round: Dict[Tuple[int, int], str] = {}
        self._worker_by_pid: Dict[str, int] = {}
        self._round_by_pid: Dict[str, int] = {}
        self._round_pids: Dict[int, Set[str]] = {}
        self._signing_keypair = signing_keypair or generate_keypair()

    def generate_pid(
        self,
        worker_id: int,
        round_index: int,
        nonce: Optional[str] = None,
    ) -> str:
        """Generate one task/round/worker/nonce-bound pseudonym.

        A worker cannot receive two pseudonyms in one round, and a generated PID
        cannot be reused in any other round. The worker mapping remains private.
        """
        if round_index < 0:
            raise ValueError("round_index must be nonnegative")
        worker_round_key = (round_index, worker_id)
        if worker_round_key in self._pid_by_worker_round:
            raise ValueError(
                "Worker {0} already has pseudonym in round {1}".format(worker_id, round_index)
            )
        pseudonym_nonce = nonce or secrets.token_hex(16)
        if not pseudonym_nonce:
            raise ValueError("nonce must not be empty")
        pid = canonical_hash_hex(
            "RoundPseudonym",
            (
                ("task_id", self.task_id),
                ("run_id", self.run_id),
                ("data_root", self.data_root),
                ("round_index", round_index),
                ("worker_id", worker_id),
                ("nonce", pseudonym_nonce),
            ),
        )[:32]
        if pid in self._worker_by_pid:
            raise ValueError("Pseudonym collision or cross-round reuse detected")

        self._pid_by_worker_round[worker_round_key] = pid
        self._worker_by_pid[pid] = worker_id
        self._round_by_pid[pid] = round_index
        self._round_pids.setdefault(round_index, set()).add(pid)
        return pid

    def create_credential(
        self,
        worker_id: int,
        round_index: int,
        pid: str,
        expiry_hours: int = 1,
    ) -> PseudonymCredential:
        """Create a platform-private placeholder credential for an issued PID."""
        if expiry_hours <= 0:
            raise ValueError("expiry_hours must be positive")
        if self._pid_by_worker_round.get((round_index, worker_id)) != pid:
            raise ValueError("pid is not issued to this worker and round")
        expiry = datetime.now(timezone.utc) + timedelta(hours=expiry_hours)
        unsigned_credential = PseudonymCredential(
            task_id=self.task_id,
            round_index=round_index,
            pid=pid,
            worker_id=worker_id,
            expiry=expiry,
            signature=b"",
            signing_public_key=self._signing_keypair.public_key,
            run_id=self.run_id,
            data_root=self.data_root,
        )
        return PseudonymCredential(
            task_id=unsigned_credential.task_id,
            round_index=unsigned_credential.round_index,
            pid=unsigned_credential.pid,
            worker_id=unsigned_credential.worker_id,
            expiry=unsigned_credential.expiry,
            signature=sign(
                unsigned_credential.canonical_bytes(),
                self._signing_keypair.private_key,
            ),
            signing_public_key=self._signing_keypair.public_key,
            run_id=unsigned_credential.run_id,
            data_root=unsigned_credential.data_root,
        )

    def create_public_reference(
        self,
        pid: str,
        report_digest: str,
    ) -> PublicPseudonymReportReference:
        """Create the only public PID/report structure, excluding worker identity."""
        if pid not in self._worker_by_pid:
            raise ValueError("unknown pseudonym")
        if not report_digest:
            raise ValueError("report_digest must not be empty")
        return PublicPseudonymReportReference(pid=pid, report_digest=report_digest)

    def map_pid_to_worker(self, pid: str) -> int:
        """Resolve a PID through the platform-private mapping."""
        if pid not in self._worker_by_pid:
            raise ValueError("Unknown pseudonym: {0}".format(pid))
        return self._worker_by_pid[pid]

    def is_pid_unique_in_round(self, pid: str, round_index: int) -> bool:
        """Return whether the PID is registered exactly for the requested round."""
        return pid in self._round_pids.get(round_index, set())

    def clear_round(self, round_index: int) -> None:
        """Remove private mappings for a completed round without touching others."""
        for pid in tuple(self._round_pids.get(round_index, set())):
            worker_id = self._worker_by_pid.pop(pid)
            self._round_by_pid.pop(pid, None)
            self._pid_by_worker_round.pop((round_index, worker_id), None)
        self._round_pids.pop(round_index, None)

    def get_round_pseudonyms(self, round_index: int) -> Set[str]:
        """Return a copy of the issued PID set for one round."""
        return set(self._round_pids.get(round_index, set()))
