"""Independent R5 ciphertext-bound integer range-proof prototype.

This module composes a classical Pedersen bit-decomposition range proof with a
Sigma proof that one Paillier ciphertext and one Pedersen commitment contain
the same signed canonical integer.  It is intentionally not wired into the
formal runner.  The implementation is a research prototype, not an audited
production proof system.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
from dataclasses import dataclass
from typing import Mapping

from carat.crypto.paillier_backend import PaillierBackend, PaillierCiphertext
from carat.io.canonical import canonical_serialize


PROTOCOL_ID = "CARAT-MCS-R5-CBRP-V1"
RANGE_PROOF_STATUS = "PROTOTYPE_IMPLEMENTED"
PROTOTYPE_ONLY = True
FULL_CRYPTO = False
CHALLENGE_BITS = 128
STATISTICAL_SLACK_BITS = 64

# RFC 5114 section 2.3: 2048-bit MODP with a 256-bit prime-order subgroup.
_P_HEX = (
    "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4"
    "435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA"
    "3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E672"
    "5B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8"
    "BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D525267"
    "35488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D9"
    "67E144E5140564251CCACB83E6B486F6B3CA3F7971506026C0B857F6"
    "89962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103"
    "A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE9"
    "1E1A1597"
)
PEDERSEN_P = int(_P_HEX, 16)
PEDERSEN_Q = int("8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3", 16)
PEDERSEN_G = int(
    "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A"
    "1A0BA12510DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1"
    "BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931"
    "C77A57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED38"
    "64E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1"
    "FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14"
    "C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB"
    "64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C3"
    "2F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F"
    "6CC41659",
    16,
)
_GROUP_BYTES = (PEDERSEN_P.bit_length() + 7) // 8
_COMMITMENT_MAGIC = b"CARAT-R5-PEDERSEN-V1\x00"

_CONTEXT_FIELDS = (
    "run_id",
    "task_id",
    "round_id",
    "pid_or_report_digest",
    "q_y",
    "interval_version",
)


def _hash_to_subgroup() -> int:
    """Derive H transparently without publishing or retaining log_G(H)."""
    material = b"".join(
        hashlib.sha512(
            b"CARAT-MCS-R5-PEDERSEN-H-V1\x00" + counter.to_bytes(4, "big")
        ).digest()
        for counter in range(4)
    )
    candidate = int.from_bytes(material, "big") % PEDERSEN_P
    value = pow(candidate, (PEDERSEN_P - 1) // PEDERSEN_Q, PEDERSEN_P)
    if value in (0, 1) or pow(value, PEDERSEN_Q, PEDERSEN_P) != 1:
        raise RuntimeError("failed to derive the R5 Pedersen subgroup generator")
    return value


PEDERSEN_H = _hash_to_subgroup()


@dataclass(frozen=True)
class RangeProofWitness:
    """Secret opening shared by Paillier encryption and Pedersen commitment."""

    canonical_integer: int
    paillier_randomness: int
    commitment_randomness: int


@dataclass(frozen=True)
class CommitmentOpening:
    """Return value for commitment creation; the blinding remains prover-only."""

    commitment: bytes
    randomness: int


class CiphertextBoundRangeProofPrototype:
    """Create and verify the frozen R5 composite non-interactive proof."""

    is_mock = False
    prototype_only = PROTOTYPE_ONLY
    full_crypto = FULL_CRYPTO
    range_proof_status = RANGE_PROOF_STATUS

    def __init__(self, paillier_backend: PaillierBackend) -> None:
        """Use only the backend public key during verification."""
        if not isinstance(paillier_backend, PaillierBackend):
            raise TypeError("paillier_backend must be PaillierBackend")
        self.backend = paillier_backend
        if pow(PEDERSEN_G, PEDERSEN_Q, PEDERSEN_P) != 1:
            raise RuntimeError("RFC 5114 generator is outside the prime-order subgroup")

    def create_commitment(
        self,
        canonical_integer: int,
        randomness: int | None = None,
    ) -> CommitmentOpening:
        """Commit to one signed integer in the fixed Pedersen group."""
        self._require_int(canonical_integer, "canonical_integer")
        if randomness is None:
            randomness = secrets.randbelow(PEDERSEN_Q)
        self._require_int(randomness, "randomness")
        if not 0 <= randomness < PEDERSEN_Q:
            raise ValueError("commitment randomness must be in [0,Q)")
        value = (
            self._pow_signed(PEDERSEN_G, canonical_integer, PEDERSEN_P)
            * pow(PEDERSEN_H, randomness, PEDERSEN_P)
        ) % PEDERSEN_P
        return CommitmentOpening(self._serialize_commitment(value), randomness)

    def prove_range(
        self,
        ciphertext: bytes,
        commitment: bytes,
        interval: tuple[int, int],
        context: Mapping[str, object],
        witness: RangeProofWitness,
    ) -> bytes:
        """Prove range membership and Paillier/commitment plaintext equality."""
        public = self._validate_public(ciphertext, commitment, interval, context)
        self._validate_witness(public, witness)
        statement_digest = self._statement_digest(public)
        membership = self._prove_membership(public, witness, statement_digest)
        equality = self._prove_equality(public, witness, statement_digest)
        proof = {
            "equality": equality,
            "membership": membership,
            "protocol": PROTOCOL_ID,
            "statement_digest": statement_digest.hex(),
        }
        return self._canonical_json(proof)

    def verify_range(
        self,
        ciphertext: bytes,
        commitment: bytes,
        interval: tuple[int, int],
        proof: bytes,
        context: Mapping[str, object],
    ) -> bool:
        """Verify without a private key, plaintext, opening, or plaintext callback."""
        try:
            public = self._validate_public(ciphertext, commitment, interval, context)
            parsed = self._parse_proof(proof)
            statement_digest = self._statement_digest(public)
            if parsed["statement_digest"] != statement_digest.hex():
                return False
            return self._verify_membership(
                public, parsed["membership"], statement_digest
            ) and self._verify_equality(public, parsed["equality"], statement_digest)
        except (KeyError, TypeError, ValueError, OverflowError, json.JSONDecodeError):
            return False

    def prove_membership_component(
        self,
        ciphertext: bytes,
        commitment: bytes,
        interval: tuple[int, int],
        context: Mapping[str, object],
        witness: RangeProofWitness,
    ) -> dict:
        """Expose the real membership component solely for R5 microbenchmarking."""
        public = self._validate_public(ciphertext, commitment, interval, context)
        self._validate_witness(public, witness)
        return self._prove_membership(public, witness, self._statement_digest(public))

    def prove_equality_component(
        self,
        ciphertext: bytes,
        commitment: bytes,
        interval: tuple[int, int],
        context: Mapping[str, object],
        witness: RangeProofWitness,
    ) -> dict:
        """Expose the real equality component solely for R5 microbenchmarking."""
        public = self._validate_public(ciphertext, commitment, interval, context)
        self._validate_witness(public, witness)
        return self._prove_equality(public, witness, self._statement_digest(public))

    def assemble_proof(
        self,
        ciphertext: bytes,
        commitment: bytes,
        interval: tuple[int, int],
        context: Mapping[str, object],
        membership: dict,
        equality: dict,
    ) -> bytes:
        """Assemble already-generated real components for R5 microbenchmarking."""
        public = self._validate_public(ciphertext, commitment, interval, context)
        statement_digest = self._statement_digest(public)
        proof = {
            "equality": equality,
            "membership": membership,
            "protocol": PROTOCOL_ID,
            "statement_digest": statement_digest.hex(),
        }
        return self._canonical_json(proof)

    def canonical_statement(
        self,
        ciphertext: bytes,
        commitment: bytes,
        interval: tuple[int, int],
        context: Mapping[str, object],
    ) -> bytes:
        """Expose the exact frozen public-statement bytes for test vectors."""
        public = self._validate_public(ciphertext, commitment, interval, context)
        return self._statement_serialization(public)

    @staticmethod
    def serialize_component(component: dict) -> bytes:
        """Return the same canonical JSON representation used inside full proofs."""
        return CiphertextBoundRangeProofPrototype._canonical_json(component)

    def _validate_public(self, ciphertext, commitment, interval, context) -> dict:
        if not isinstance(ciphertext, bytes) or not isinstance(commitment, bytes):
            raise TypeError("ciphertext and commitment must be bytes")
        ciphertext_object = self.backend.deserialize(ciphertext)
        commitment_value = self._deserialize_commitment(commitment)
        if not isinstance(interval, tuple) or len(interval) != 2:
            raise TypeError("interval must be a two-integer tuple")
        lower, upper = interval
        self._require_int(lower, "lower bound")
        self._require_int(upper, "upper bound")
        if lower > upper:
            raise ValueError("lower bound exceeds upper bound")
        half_modulus = self.backend.public_key.n // 2
        if not (-half_modulus < lower <= upper < half_modulus):
            raise ValueError("interval violates signed Paillier no-wrap semantics")
        if upper - lower >= PEDERSEN_Q:
            raise ValueError("interval width exceeds the Pedersen message domain")
        max_abs = max(abs(lower), abs(upper), 1)
        alpha_bound = 1 << (
            max_abs.bit_length() + CHALLENGE_BITS + STATISTICAL_SLACK_BITS
        )
        response_bound = alpha_bound + ((1 << CHALLENGE_BITS) - 1) * max_abs
        if response_bound >= PEDERSEN_Q:
            raise ValueError(
                "interval is too wide for integer-consistent equality responses"
            )
        normalized_context = self._normalize_context(context)
        return {
            "ciphertext_bytes": ciphertext,
            "ciphertext": ciphertext_object,
            "commitment_bytes": commitment,
            "commitment": commitment_value,
            "lower": lower,
            "upper": upper,
            "context": normalized_context,
        }

    def _validate_witness(self, public: dict, witness: RangeProofWitness) -> None:
        if not isinstance(witness, RangeProofWitness):
            raise TypeError("witness must be RangeProofWitness")
        value = witness.canonical_integer
        rho = witness.paillier_randomness
        blinding = witness.commitment_randomness
        for item, name in ((value, "canonical_integer"), (rho, "paillier_randomness"), (blinding, "commitment_randomness")):
            self._require_int(item, name)
        if not public["lower"] <= value <= public["upper"]:
            raise ValueError("witness is outside the public interval")
        n = self.backend.public_key.n
        if not 1 <= rho < n or math.gcd(rho, n) != 1:
            raise ValueError("Paillier randomness is outside Z_N*")
        if not 0 <= blinding < PEDERSEN_Q:
            raise ValueError("commitment randomness is outside Z_Q")
        expected_commitment = self.create_commitment(value, blinding).commitment
        if expected_commitment != public["commitment_bytes"]:
            raise ValueError("commitment witness does not open the public commitment")
        expected_ciphertext = self._encrypt_with_randomness(value, rho)
        if expected_ciphertext != public["ciphertext"]:
            raise ValueError("Paillier witness does not open the public ciphertext")

    def _prove_membership(self, public: dict, witness: RangeProofWitness, digest: bytes) -> dict:
        lower_offset = witness.canonical_integer - public["lower"]
        upper_offset = public["upper"] - witness.canonical_integer
        bit_count = max(1, (public["upper"] - public["lower"]).bit_length())
        lower_target = (
            public["commitment"]
            * self._pow_signed(PEDERSEN_G, -public["lower"], PEDERSEN_P)
        ) % PEDERSEN_P
        upper_target = (
            pow(PEDERSEN_G, public["upper"], PEDERSEN_P)
            * self._inverse(public["commitment"], PEDERSEN_P)
        ) % PEDERSEN_P
        lower = self._prove_decomposition(
            lower_offset, witness.commitment_randomness, lower_target,
            bit_count, "lower", digest,
        )
        upper = self._prove_decomposition(
            upper_offset, (-witness.commitment_randomness) % PEDERSEN_Q,
            upper_target, bit_count, "upper", digest,
        )
        return {"bit_count": bit_count, "lower": lower, "upper": upper}

    def _prove_decomposition(self, value, target_randomness, target, bit_count, side, digest):
        bits = [(value >> index) & 1 for index in range(bit_count)]
        blindings = [secrets.randbelow(PEDERSEN_Q) for _ in range(bit_count - 1)]
        subtotal = sum((1 << index) * item for index, item in enumerate(blindings)) % PEDERSEN_Q
        final_weight = 1 << (bit_count - 1)
        blindings.append(((target_randomness - subtotal) * self._inverse(final_weight, PEDERSEN_Q)) % PEDERSEN_Q)
        entries = []
        reconstructed = 1
        for index, (bit, blinding) in enumerate(zip(bits, blindings)):
            bit_commitment = (pow(PEDERSEN_G, bit, PEDERSEN_P) * pow(PEDERSEN_H, blinding, PEDERSEN_P)) % PEDERSEN_P
            reconstructed = (reconstructed * pow(bit_commitment, 1 << index, PEDERSEN_P)) % PEDERSEN_P
            entries.append(self._prove_bit(bit, blinding, bit_commitment, side, index, digest))
        if reconstructed != target:
            raise RuntimeError("bit commitments do not reconstruct the derived commitment")
        return entries

    def _prove_bit(self, bit, blinding, commitment, side, index, digest):
        statements = (
            commitment,
            (commitment * self._inverse(PEDERSEN_G, PEDERSEN_P)) % PEDERSEN_P,
        )
        real = bit
        simulated = 1 - real
        challenges = [0, 0]
        responses = [0, 0]
        announcements = [0, 0]
        challenges[simulated] = secrets.randbelow(PEDERSEN_Q)
        responses[simulated] = secrets.randbelow(PEDERSEN_Q)
        announcements[simulated] = (
            pow(PEDERSEN_H, responses[simulated], PEDERSEN_P)
            * self._inverse(pow(statements[simulated], challenges[simulated], PEDERSEN_P), PEDERSEN_P)
        ) % PEDERSEN_P
        nonce = secrets.randbelow(PEDERSEN_Q)
        announcements[real] = pow(PEDERSEN_H, nonce, PEDERSEN_P)
        challenge = self._bit_challenge(digest, side, index, commitment, announcements)
        challenges[real] = (challenge - challenges[simulated]) % PEDERSEN_Q
        responses[real] = (nonce + challenges[real] * blinding) % PEDERSEN_Q
        return {
            "B": self._hex(commitment), "c0": self._hex(challenges[0]),
            "c1": self._hex(challenges[1]), "t0": self._hex(announcements[0]),
            "t1": self._hex(announcements[1]), "z0": self._hex(responses[0]),
            "z1": self._hex(responses[1]),
        }

    def _prove_equality(self, public: dict, witness: RangeProofWitness, digest: bytes) -> dict:
        n = self.backend.public_key.n
        n_squared = self.backend.public_key.n_squared
        max_abs = max(abs(public["lower"]), abs(public["upper"]), 1)
        alpha_bits = max_abs.bit_length() + CHALLENGE_BITS + STATISTICAL_SLACK_BITS
        alpha_bound = 1 << alpha_bits
        alpha = secrets.randbelow(2 * alpha_bound + 1) - alpha_bound
        paillier_nonce = self._random_coprime(n)
        commitment_nonce = secrets.randbelow(PEDERSEN_Q)
        a_paillier = (
            self._pow_signed(self.backend.public_key.g, alpha, n_squared)
            * pow(paillier_nonce, n, n_squared)
        ) % n_squared
        a_commitment = (
            self._pow_signed(PEDERSEN_G, alpha, PEDERSEN_P)
            * pow(PEDERSEN_H, commitment_nonce, PEDERSEN_P)
        ) % PEDERSEN_P
        challenge = self._equality_challenge(digest, a_paillier, a_commitment)
        z_m = alpha + challenge * witness.canonical_integer
        z_r = (paillier_nonce * pow(witness.paillier_randomness, challenge, n)) % n
        z_s = (commitment_nonce + challenge * witness.commitment_randomness) % PEDERSEN_Q
        return {
            "a_commitment": self._hex(a_commitment),
            "a_paillier": self._hex(a_paillier),
            "z_m": self._signed_hex(z_m), "z_r": self._hex(z_r),
            "z_s": self._hex(z_s),
        }

    def _verify_membership(self, public, proof, digest):
        if set(proof) != {"bit_count", "lower", "upper"}:
            return False
        bit_count = proof["bit_count"]
        expected_count = max(1, (public["upper"] - public["lower"]).bit_length())
        if type(bit_count) is not int or bit_count != expected_count:
            return False
        if not isinstance(proof["lower"], list) or not isinstance(proof["upper"], list):
            return False
        lower_target = (public["commitment"] * self._pow_signed(PEDERSEN_G, -public["lower"], PEDERSEN_P)) % PEDERSEN_P
        upper_target = (pow(PEDERSEN_G, public["upper"], PEDERSEN_P) * self._inverse(public["commitment"], PEDERSEN_P)) % PEDERSEN_P
        return self._verify_decomposition(proof["lower"], lower_target, "lower", digest, bit_count) and self._verify_decomposition(proof["upper"], upper_target, "upper", digest, bit_count)

    def _verify_decomposition(self, entries, target, side, digest, bit_count):
        if len(entries) != bit_count:
            return False
        reconstructed = 1
        for index, entry in enumerate(entries):
            if not self._verify_bit(entry, side, index, digest):
                return False
            commitment = self._parse_hex(entry["B"])
            reconstructed = (reconstructed * pow(commitment, 1 << index, PEDERSEN_P)) % PEDERSEN_P
        return reconstructed == target

    def _verify_bit(self, proof, side, index, digest):
        required = {"B", "c0", "c1", "t0", "t1", "z0", "z1"}
        if not isinstance(proof, dict) or set(proof) != required:
            return False
        values = {name: self._parse_hex(proof[name]) for name in required}
        for name in ("B", "t0", "t1"):
            if not self._valid_group_element(values[name]):
                return False
        for name in ("c0", "c1", "z0", "z1"):
            if not 0 <= values[name] < PEDERSEN_Q:
                return False
        announcements = (values["t0"], values["t1"])
        challenge = self._bit_challenge(digest, side, index, values["B"], announcements)
        if (values["c0"] + values["c1"]) % PEDERSEN_Q != challenge:
            return False
        statements = (values["B"], (values["B"] * self._inverse(PEDERSEN_G, PEDERSEN_P)) % PEDERSEN_P)
        for branch in (0, 1):
            left = pow(PEDERSEN_H, values[f"z{branch}"], PEDERSEN_P)
            right = (announcements[branch] * pow(statements[branch], values[f"c{branch}"], PEDERSEN_P)) % PEDERSEN_P
            if left != right:
                return False
        return True

    def _verify_equality(self, public, proof, digest):
        required = {"a_commitment", "a_paillier", "z_m", "z_r", "z_s"}
        if not isinstance(proof, dict) or set(proof) != required:
            return False
        a_commitment = self._parse_hex(proof["a_commitment"])
        a_paillier = self._parse_hex(proof["a_paillier"])
        z_m = self._parse_signed_hex(proof["z_m"])
        z_r = self._parse_hex(proof["z_r"])
        z_s = self._parse_hex(proof["z_s"])
        n = self.backend.public_key.n
        n_squared = self.backend.public_key.n_squared
        if not self._valid_group_element(a_commitment):
            return False
        if not 1 <= a_paillier < n_squared or math.gcd(a_paillier, n) != 1:
            return False
        if not 1 <= z_r < n or math.gcd(z_r, n) != 1 or not 0 <= z_s < PEDERSEN_Q:
            return False
        max_abs = max(abs(public["lower"]), abs(public["upper"]), 1)
        alpha_bound = 1 << (max_abs.bit_length() + CHALLENGE_BITS + STATISTICAL_SLACK_BITS)
        response_bound = alpha_bound + ((1 << CHALLENGE_BITS) - 1) * max_abs
        if abs(z_m) > response_bound:
            return False
        challenge = self._equality_challenge(digest, a_paillier, a_commitment)
        left_paillier = (self._pow_signed(self.backend.public_key.g, z_m, n_squared) * pow(z_r, n, n_squared)) % n_squared
        right_paillier = (a_paillier * pow(public["ciphertext"].value, challenge, n_squared)) % n_squared
        if left_paillier != right_paillier:
            return False
        left_commitment = (self._pow_signed(PEDERSEN_G, z_m, PEDERSEN_P) * pow(PEDERSEN_H, z_s, PEDERSEN_P)) % PEDERSEN_P
        right_commitment = (a_commitment * pow(public["commitment"], challenge, PEDERSEN_P)) % PEDERSEN_P
        return left_commitment == right_commitment

    def _statement_digest(self, public: dict) -> bytes:
        encoded = self._statement_serialization(public)
        return hashlib.sha256(b"CARAT-MCS-R5-STATEMENT-HASH-V1\x00" + encoded).digest()

    def _statement_serialization(self, public: dict) -> bytes:
        """Return the injective canonical encoding shared by prover and verifier."""
        pk = self.backend.public_key
        context = public["context"]
        return canonical_serialize(
            "CARAT-R5-RangeStatement-V1",
            (("protocol", PROTOCOL_ID), ("paillier_n", pk.n), ("paillier_g", pk.g),
             ("paillier_n_squared", pk.n_squared), ("ciphertext", public["ciphertext_bytes"]),
             ("commitment", public["commitment_bytes"]), ("lower", public["lower"]),
             ("upper", public["upper"]), *( (name, context[name]) for name in _CONTEXT_FIELDS )),
        )

    def _bit_challenge(self, digest, side, index, commitment, announcements):
        encoded = canonical_serialize(
            "CARAT-R5-BitOR-Challenge-V1",
            (("statement_digest", digest), ("side", side), ("index", index),
             ("bit_commitment", commitment), ("announcement_0", announcements[0]),
             ("announcement_1", announcements[1])),
        )
        return int.from_bytes(hashlib.sha256(b"CARAT-MCS-R5-BIT-OR-FS-V1\x00" + encoded).digest(), "big") % PEDERSEN_Q

    @staticmethod
    def _equality_challenge(digest, a_paillier, a_commitment):
        encoded = canonical_serialize(
            "CARAT-R5-Equality-Challenge-V1",
            (("statement_digest", digest), ("a_paillier", a_paillier),
             ("a_commitment", a_commitment)),
        )
        value = int.from_bytes(hashlib.sha256(b"CARAT-MCS-R5-EQUALITY-FS-V1\x00" + encoded).digest(), "big")
        return value & ((1 << CHALLENGE_BITS) - 1)

    def _encrypt_with_randomness(self, value: int, randomness: int) -> PaillierCiphertext:
        n = self.backend.public_key.n
        residue = value % n
        message_component = (1 + residue * n) % self.backend.public_key.n_squared
        result = (message_component * pow(randomness, n, self.backend.public_key.n_squared)) % self.backend.public_key.n_squared
        return PaillierCiphertext(result, n)

    @staticmethod
    def _normalize_context(context: Mapping[str, object]) -> dict:
        if not isinstance(context, Mapping) or set(context) != set(_CONTEXT_FIELDS):
            raise ValueError("context must contain exactly the frozen R5 fields")
        result = dict(context)
        for name in ("run_id", "task_id", "pid_or_report_digest", "interval_version"):
            if not isinstance(result[name], str) or not result[name]:
                raise ValueError(f"{name} must be a non-empty string")
        round_id = result["round_id"]
        q_y = result["q_y"]
        if isinstance(round_id, bool) or not isinstance(round_id, int):
            raise TypeError("round_id must be an integer")
        if isinstance(q_y, bool) or not isinstance(q_y, int):
            raise TypeError("q_y must be an integer")
        if round_id < 0 or q_y <= 0:
            raise ValueError("round_id must be nonnegative and q_y must be positive")
        return result

    @staticmethod
    def _parse_proof(proof: bytes) -> dict:
        if not isinstance(proof, bytes):
            raise TypeError("proof must be bytes")
        parsed = json.loads(proof.decode("utf-8"))
        if not isinstance(parsed, dict) or set(parsed) != {"equality", "membership", "protocol", "statement_digest"}:
            raise ValueError("proof has an invalid top-level schema")
        if parsed["protocol"] != PROTOCOL_ID or CiphertextBoundRangeProofPrototype._canonical_json(parsed) != proof:
            raise ValueError("proof encoding is not canonical")
        if not isinstance(parsed["statement_digest"], str) or len(parsed["statement_digest"]) != 64:
            raise ValueError("statement digest is malformed")
        return parsed

    @staticmethod
    def _canonical_json(value: object) -> bytes:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")

    @staticmethod
    def _serialize_commitment(value: int) -> bytes:
        return _COMMITMENT_MAGIC + value.to_bytes(_GROUP_BYTES, "big")

    @staticmethod
    def _deserialize_commitment(data: bytes) -> int:
        if len(data) != len(_COMMITMENT_MAGIC) + _GROUP_BYTES or not data.startswith(_COMMITMENT_MAGIC):
            raise ValueError("commitment encoding is not canonical")
        value = int.from_bytes(data[len(_COMMITMENT_MAGIC):], "big")
        if not CiphertextBoundRangeProofPrototype._valid_group_element(value):
            raise ValueError("commitment is outside the Pedersen subgroup")
        return value

    @staticmethod
    def _valid_group_element(value: int) -> bool:
        return type(value) is int and 1 <= value < PEDERSEN_P and pow(value, PEDERSEN_Q, PEDERSEN_P) == 1

    @staticmethod
    def _pow_signed(base: int, exponent: int, modulus: int) -> int:
        if exponent >= 0:
            return pow(base, exponent, modulus)
        return pow(CiphertextBoundRangeProofPrototype._inverse(base, modulus), -exponent, modulus)

    @staticmethod
    def _inverse(value: int, modulus: int) -> int:
        """Use Python's non-recursive modular inverse for 2048-bit group values."""
        old_r, new_r = value % modulus, modulus
        old_s, new_s = 1, 0
        while new_r:
            quotient = old_r // new_r
            old_r, new_r = new_r, old_r - quotient * new_r
            old_s, new_s = new_s, old_s - quotient * new_s
        if old_r != 1:
            raise ValueError("value has no modular inverse")
        return old_s % modulus

    @staticmethod
    def _random_coprime(modulus: int) -> int:
        while True:
            value = secrets.randbelow(modulus - 1) + 1
            if math.gcd(value, modulus) == 1:
                return value

    @staticmethod
    def _hex(value: int) -> str:
        return format(value, "x")

    @staticmethod
    def _signed_hex(value: int) -> str:
        return ("-" if value < 0 else "") + format(abs(value), "x")

    @staticmethod
    def _parse_hex(value: object) -> int:
        if not isinstance(value, str) or not value or value != value.lower():
            raise ValueError("integer hex is malformed")
        if value != "0" and value.startswith("0"):
            raise ValueError("integer hex has a leading zero")
        if any(character not in "0123456789abcdef" for character in value):
            raise ValueError("integer hex contains a non-hex character")
        return int(value, 16)

    @staticmethod
    def _parse_signed_hex(value: object) -> int:
        if not isinstance(value, str) or not value:
            raise ValueError("signed integer hex is malformed")
        negative = value.startswith("-")
        magnitude = CiphertextBoundRangeProofPrototype._parse_hex(value[1:] if negative else value)
        if negative and magnitude == 0:
            raise ValueError("negative zero is noncanonical")
        return -magnitude if negative else magnitude

    @staticmethod
    def _require_int(value: object, name: str) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an integer")
