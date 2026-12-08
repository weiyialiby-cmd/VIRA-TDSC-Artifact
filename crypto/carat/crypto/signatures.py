"""Raw-key Ed25519 signatures for CARAT-MCS protocol objects."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


@dataclass(frozen=True)
class Ed25519KeyPair:
    """Store raw 32-byte Ed25519 private and public key material."""

    private_key: bytes
    public_key: bytes


def generate_keypair() -> Ed25519KeyPair:
    """Generate one Ed25519 keypair using the cryptography backend."""
    private_key_object = Ed25519PrivateKey.generate()
    public_key_object = private_key_object.public_key()
    return Ed25519KeyPair(
        private_key=private_key_object.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        public_key=public_key_object.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
    )


def sign(message: bytes, private_key: bytes) -> bytes:
    """Sign exact message bytes with a raw Ed25519 private key."""
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    if not isinstance(private_key, bytes) or len(private_key) != 32:
        raise ValueError("private_key must be 32 raw Ed25519 bytes")
    return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Return whether a raw Ed25519 public key validates the exact message bytes."""
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    if not isinstance(signature, bytes) or len(signature) != 64:
        return False
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
