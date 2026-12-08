"""Real integer-domain Paillier backend for the Stage 3 prototype."""

from __future__ import annotations

import hashlib
import math
import secrets
import time
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import rsa

from carat.crypto.crypto_ops import CryptoOperationLogger
from carat.crypto.keys import (
    PaillierPrivateKey,
    PaillierPublicKey,
    lcm,
    mod_inverse,
)
from carat.crypto.signed_encoding import signed_decode, signed_embed


_SERIALIZATION_MAGIC = b"CMPC"
_SERIALIZATION_VERSION = 1
_MODULUS_FINGERPRINT_BYTES = 16
_LENGTH_FIELD_BYTES = 4


@dataclass(frozen=True)
class PaillierCiphertext:
    """Bind one Paillier ciphertext integer to its plaintext modulus."""

    value: int
    modulus_n: int


class PaillierBackend:
    """Perform real Paillier operations without floating-point encoders.

    The backend owns one key context. Public operations accept and return only
    Python integers or ``PaillierCiphertext`` objects. Signed values are embedded
    explicitly modulo ``N``; report and weight scales remain protocol arguments.
    """

    def __init__(
        self,
        public_key: PaillierPublicKey,
        private_key: Optional[PaillierPrivateKey] = None,
        operation_logger: Optional[CryptoOperationLogger] = None,
    ) -> None:
        """Create a key-scoped backend and validate public/private consistency."""
        if public_key.n <= 2 or public_key.g != public_key.n + 1:
            raise ValueError("public key must use a valid Paillier modulus and g=N+1")
        if public_key.n_squared != public_key.n * public_key.n:
            raise ValueError("public key n_squared is inconsistent")
        if private_key is not None and private_key.public_key != public_key:
            raise ValueError("private key does not match the public key")
        self.public_key = public_key
        self.private_key = private_key
        self.operation_logger = operation_logger or CryptoOperationLogger()

    @classmethod
    def generate_keypair(
        cls,
        bits: int = 2048,
        operation_logger: Optional[CryptoOperationLogger] = None,
    ) -> "PaillierBackend":
        """Generate a real keypair using OpenSSL-backed prime generation.

        ``bits`` is the target bit length of ``N`` and defaults to 2048. Values
        below 1024 are rejected because they are unsuitable even for this real
        prototype. Rare prime pairs with a noninvertible Paillier lambda are
        discarded and regenerated.
        """
        cls._require_integer(bits, "bits")
        if bits < 1024:
            raise ValueError("bits must be at least 1024 for the real backend")
        while True:
            rsa_private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=bits,
            )
            private_numbers = rsa_private_key.private_numbers()
            p = private_numbers.p
            q = private_numbers.q
            modulus_n = p * q
            lambda_value = lcm(p - 1, q - 1)
            if modulus_n.bit_length() != bits or math.gcd(lambda_value, modulus_n) != 1:
                continue
            public_key = PaillierPublicKey(
                n=modulus_n,
                g=modulus_n + 1,
                n_squared=modulus_n * modulus_n,
            )
            private_key = PaillierPrivateKey(
                public_key=public_key,
                lambda_val=lambda_value,
                mu=mod_inverse(lambda_value, modulus_n),
                p=p,
                q=q,
            )
            return cls(public_key, private_key, operation_logger)

    def encrypt_integer(
        self,
        value: int,
        randomness: Optional[int] = None,
    ) -> PaillierCiphertext:
        """Encrypt one signed integer after explicit residue embedding.

        Caller-supplied randomness must lie in ``[1, N)`` and be coprime to
        ``N``. Invalid values fail; they are never silently replaced.
        """
        self._require_integer(value, "value")
        residue = signed_embed(value, self.public_key.n)
        encryption_randomness = self._resolve_randomness(randomness)
        input_size = len(self._encode_signed_integer(value)) + len(
            self._encode_unsigned_integer(encryption_randomness)
        )
        wall_start = time.perf_counter_ns()
        cpu_start = time.process_time_ns()
        # With g=N+1, g^m mod N^2 = 1 + mN mod N^2.
        message_component = (1 + residue * self.public_key.n) % self.public_key.n_squared
        randomness_component = pow(
            encryption_randomness,
            self.public_key.n,
            self.public_key.n_squared,
        )
        ciphertext = PaillierCiphertext(
            value=(message_component * randomness_component) % self.public_key.n_squared,
            modulus_n=self.public_key.n,
        )
        self._record_operation(
            "encrypt",
            input_size,
            len(self._encode_ciphertext_bytes(ciphertext)),
            wall_start,
            cpu_start,
        )
        return ciphertext

    def decrypt_residue(self, ciphertext: PaillierCiphertext) -> int:
        """Decrypt a valid ciphertext to its unsigned residue in ``[0, N)``."""
        self._require_private_key()
        self._validate_ciphertext(ciphertext)
        wall_start = time.perf_counter_ns()
        cpu_start = time.process_time_ns()
        powered_ciphertext = pow(
            ciphertext.value,
            self.private_key.lambda_val,
            self.public_key.n_squared,
        )
        l_value = (powered_ciphertext - 1) // self.public_key.n
        residue = (l_value * self.private_key.mu) % self.public_key.n
        self._record_operation(
            "decrypt",
            len(self._encode_ciphertext_bytes(ciphertext)),
            len(self._encode_unsigned_integer(residue)),
            wall_start,
            cpu_start,
        )
        return residue

    def signed_decode(self, residue: int) -> int:
        """Decode one residue using the protocol half-modulus convention."""
        self._require_integer(residue, "residue")
        return signed_decode(residue, self.public_key.n)

    def add(
        self,
        ciphertext_a: PaillierCiphertext,
        ciphertext_b: PaillierCiphertext,
    ) -> PaillierCiphertext:
        """Homomorphically add two ciphertext plaintexts in one key context."""
        self._validate_ciphertext(ciphertext_a)
        self._validate_ciphertext(ciphertext_b)
        return PaillierCiphertext(
            value=(ciphertext_a.value * ciphertext_b.value) % self.public_key.n_squared,
            modulus_n=self.public_key.n,
        )

    def scalar_mul(
        self,
        ciphertext: PaillierCiphertext,
        integer: int,
    ) -> PaillierCiphertext:
        """Homomorphically multiply a plaintext by a signed integer scalar."""
        self._validate_ciphertext(ciphertext)
        self._require_integer(integer, "integer")
        wall_start = time.perf_counter_ns()
        cpu_start = time.process_time_ns()
        if integer >= 0:
            scaled_value = pow(ciphertext.value, integer, self.public_key.n_squared)
        else:
            inverse_ciphertext = mod_inverse(
                ciphertext.value,
                self.public_key.n_squared,
            )
            scaled_value = pow(inverse_ciphertext, -integer, self.public_key.n_squared)
        scaled_ciphertext = PaillierCiphertext(scaled_value, self.public_key.n)
        self._record_operation(
            "scalar_mul",
            len(self._encode_ciphertext_bytes(ciphertext))
            + len(self._encode_signed_integer(integer)),
            len(self._encode_ciphertext_bytes(scaled_ciphertext)),
            wall_start,
            cpu_start,
        )
        return scaled_ciphertext

    def rerandomize(
        self,
        ciphertext: PaillierCiphertext,
        randomness: Optional[int] = None,
    ) -> PaillierCiphertext:
        """Multiply by a fresh encryption of zero while preserving plaintext."""
        self._validate_ciphertext(ciphertext)
        rerandomization_value = self._resolve_randomness(randomness)
        wall_start = time.perf_counter_ns()
        cpu_start = time.process_time_ns()
        zero_encryption = pow(
            rerandomization_value,
            self.public_key.n,
            self.public_key.n_squared,
        )
        rerandomized_ciphertext = PaillierCiphertext(
            value=(ciphertext.value * zero_encryption) % self.public_key.n_squared,
            modulus_n=self.public_key.n,
        )
        self._record_operation(
            "rerandomize",
            len(self._encode_ciphertext_bytes(ciphertext))
            + len(self._encode_unsigned_integer(rerandomization_value)),
            len(self._encode_ciphertext_bytes(rerandomized_ciphertext)),
            wall_start,
            cpu_start,
        )
        return rerandomized_ciphertext

    def serialize(self, ciphertext: PaillierCiphertext) -> bytes:
        """Serialize one ciphertext with version, modulus fingerprint, and length."""
        self._validate_ciphertext(ciphertext)
        wall_start = time.perf_counter_ns()
        cpu_start = time.process_time_ns()
        serialized_ciphertext = self._encode_ciphertext_bytes(ciphertext)
        self._record_operation(
            "serialize",
            len(self._encode_unsigned_integer(ciphertext.value)),
            len(serialized_ciphertext),
            wall_start,
            cpu_start,
        )
        return serialized_ciphertext

    def deserialize(self, serialized_ciphertext: bytes) -> PaillierCiphertext:
        """Deserialize canonical bytes and reject malformed or foreign-key data."""
        if not isinstance(serialized_ciphertext, bytes):
            raise TypeError("serialized_ciphertext must be bytes")
        wall_start = time.perf_counter_ns()
        cpu_start = time.process_time_ns()
        header_size = (
            len(_SERIALIZATION_MAGIC)
            + 1
            + _MODULUS_FINGERPRINT_BYTES
            + _LENGTH_FIELD_BYTES
        )
        if len(serialized_ciphertext) < header_size:
            raise ValueError("serialized ciphertext format is truncated")
        position = 0
        if serialized_ciphertext[: len(_SERIALIZATION_MAGIC)] != _SERIALIZATION_MAGIC:
            raise ValueError("serialized ciphertext format has invalid magic")
        position += len(_SERIALIZATION_MAGIC)
        if serialized_ciphertext[position] != _SERIALIZATION_VERSION:
            raise ValueError("serialized ciphertext format has unsupported version")
        position += 1
        modulus_fingerprint = serialized_ciphertext[
            position : position + _MODULUS_FINGERPRINT_BYTES
        ]
        position += _MODULUS_FINGERPRINT_BYTES
        if modulus_fingerprint != self._modulus_fingerprint():
            raise ValueError("serialized ciphertext modulus does not match backend")
        ciphertext_length = int.from_bytes(
            serialized_ciphertext[position : position + _LENGTH_FIELD_BYTES],
            "big",
        )
        position += _LENGTH_FIELD_BYTES
        if ciphertext_length != self._ciphertext_width_bytes():
            raise ValueError("serialized ciphertext length is not canonical")
        if len(serialized_ciphertext) != position + ciphertext_length:
            raise ValueError("serialized ciphertext length does not match payload")
        ciphertext = PaillierCiphertext(
            value=int.from_bytes(serialized_ciphertext[position:], "big"),
            modulus_n=self.public_key.n,
        )
        self._validate_ciphertext(ciphertext)
        self._record_operation(
            "deserialize",
            len(serialized_ciphertext),
            len(self._encode_unsigned_integer(ciphertext.value)),
            wall_start,
            cpu_start,
        )
        return ciphertext

    def _resolve_randomness(self, randomness: Optional[int]) -> int:
        """Return valid caller randomness or generate a system-random coprime."""
        if randomness is not None:
            self._require_integer(randomness, "randomness")
            if not 1 <= randomness < self.public_key.n or math.gcd(
                randomness, self.public_key.n
            ) != 1:
                raise ValueError("randomness must be in [1, N) and coprime to N")
            return randomness
        while True:
            candidate = secrets.randbelow(self.public_key.n - 1) + 1
            if math.gcd(candidate, self.public_key.n) == 1:
                return candidate

    def _validate_ciphertext(self, ciphertext: PaillierCiphertext) -> None:
        """Reject wrong-key, out-of-range, or non-unit ciphertext integers."""
        if not isinstance(ciphertext, PaillierCiphertext):
            raise TypeError("ciphertext must be PaillierCiphertext")
        if ciphertext.modulus_n != self.public_key.n:
            raise ValueError("ciphertext modulus does not match backend")
        if not 1 <= ciphertext.value < self.public_key.n_squared:
            raise ValueError("ciphertext value is outside [1, N^2)")
        if math.gcd(ciphertext.value, self.public_key.n) != 1:
            raise ValueError("ciphertext is not in the Paillier multiplicative group")

    def _require_private_key(self) -> None:
        """Fail decryption when this backend has only a public key."""
        if self.private_key is None:
            raise ValueError("private key is required for decryption")

    @staticmethod
    def _require_integer(value: object, field_name: str) -> None:
        """Reject booleans and non-integer objects at the cryptographic boundary."""
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("{0} must be an integer".format(field_name))

    @staticmethod
    def _unsigned_integer_size(value: int) -> int:
        """Return the actual minimal unsigned byte length, including zero."""
        return max(1, (value.bit_length() + 7) // 8)

    @classmethod
    def _encode_unsigned_integer(cls, value: int) -> bytes:
        """Construct the minimal unsigned bytes used for size measurements."""
        return value.to_bytes(cls._unsigned_integer_size(value), "big")

    @classmethod
    def _encode_signed_integer(cls, value: int) -> bytes:
        """Construct an explicit sign byte followed by unsigned magnitude bytes."""
        sign_byte = b"\x01" if value < 0 else b"\x00"
        return sign_byte + cls._encode_unsigned_integer(abs(value))

    def _ciphertext_width_bytes(self) -> int:
        """Return the fixed byte width needed for residues modulo ``N^2``."""
        return (self.public_key.n_squared.bit_length() + 7) // 8

    def _encode_ciphertext_bytes(self, ciphertext: PaillierCiphertext) -> bytes:
        """Construct the canonical bytes whose measured length enters the ledger."""
        ciphertext_bytes = ciphertext.value.to_bytes(
            self._ciphertext_width_bytes(),
            "big",
        )
        return (
            _SERIALIZATION_MAGIC
            + bytes([_SERIALIZATION_VERSION])
            + self._modulus_fingerprint()
            + len(ciphertext_bytes).to_bytes(_LENGTH_FIELD_BYTES, "big")
            + ciphertext_bytes
        )

    def _modulus_fingerprint(self) -> bytes:
        """Return a fixed public-key fingerprint embedded in serialized data."""
        modulus_bytes = self._encode_unsigned_integer(self.public_key.n)
        return hashlib.sha256(modulus_bytes).digest()[:_MODULUS_FINGERPRINT_BYTES]

    def _record_operation(
        self,
        operation: str,
        input_size: int,
        output_size: int,
        wall_start_ns: int,
        cpu_start_ns: int,
    ) -> None:
        """Record measured clock deltas and the actual byte representations used."""
        self.operation_logger.record(
            operation=operation,
            input_size=input_size,
            output_size=output_size,
            wall_time_ns=time.perf_counter_ns() - wall_start_ns,
            cpu_time_ns=time.process_time_ns() - cpu_start_ns,
        )
