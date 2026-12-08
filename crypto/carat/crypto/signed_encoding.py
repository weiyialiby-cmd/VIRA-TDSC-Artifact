"""Signed Paillier plaintext decoding (§2.4)."""

from __future__ import annotations


def signed_embed(signed_integer: int, modulus_n: int) -> int:
    """Embed one signed integer into its unambiguous residue modulo ``modulus_n``.

    Values outside ``[-floor(N/2), floor((N-1)/2)]`` are rejected because they
    cannot be decoded uniquely by the protocol's signed convention.
    """
    if modulus_n <= 2:
        raise ValueError("modulus_n must be greater than two")
    minimum_integer = -(modulus_n // 2)
    maximum_integer = (modulus_n - 1) // 2
    if not minimum_integer <= signed_integer <= maximum_integer:
        raise ValueError("signed_integer is outside the unambiguous signed range")
    return signed_integer % modulus_n


def embed(integer: int, modulus_n: int) -> int:
    """Embed a signed integer using the Stage 3 public API name."""
    return signed_embed(integer, modulus_n)


def signed_decode(residue: int, modulus_n: int) -> int:
    """
    If residue <= floor((N-1)/2): decode as residue.
    Else: decode as residue - N.
    """
    if modulus_n <= 2:
        raise ValueError("modulus_n must be greater than two")
    if not 0 <= residue < modulus_n:
        raise ValueError("residue must be in [0, modulus_n)")
    half = (modulus_n - 1) // 2
    if residue <= half:
        return residue
    return residue - modulus_n


def public_no_wrap_satisfied(
    n_max: int,
    q_omega: int,
    y_max: int,
    modulus_n: int,
) -> bool:
    """Return whether the public aggregate magnitude is below half the modulus."""
    if n_max < 0 or q_omega <= 0 or y_max < 0 or modulus_n <= 2:
        return False
    return n_max * q_omega * y_max < modulus_n // 2
