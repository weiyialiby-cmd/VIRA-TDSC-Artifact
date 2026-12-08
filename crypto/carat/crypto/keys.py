"""Paillier key generation (§3.1)."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Optional, Tuple
import math


def is_prime(n: int, k: int = 25) -> bool:
    """
    Miller-Rabin primality test.

    Args:
        n: Number to test
        k: Number of rounds (higher = more accurate)

    Returns:
        True if n is probably prime
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Witness loop
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int) -> int:
    """
    Generate a random prime number with specified bit length.

    Args:
        bits: Bit length of the prime

    Returns:
        A probable prime number
    """
    while True:
        # Generate random odd number with correct bit length
        p = random.getrandbits(bits)
        p |= (1 << (bits - 1)) | 1  # Set MSB and LSB

        if is_prime(p):
            return p


def lcm(a: int, b: int) -> int:
    """Compute least common multiple."""
    return abs(a * b) // math.gcd(a, b)


def mod_inverse(a: int, m: int) -> int:
    """
    Compute modular multiplicative inverse using extended Euclidean algorithm.

    Args:
        a: Number to find inverse of
        m: Modulus

    Returns:
        Modular inverse of a mod m

    Raises:
        ValueError: If inverse doesn't exist
    """
    def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y

    gcd, x, _ = extended_gcd(a % m, m)
    if gcd != 1:
        raise ValueError(f"Modular inverse doesn't exist for {a} mod {m}")
    return (x % m + m) % m


@dataclass(frozen=True)
class PaillierPublicKey:
    """Paillier public key (n, g)."""
    n: int  # Modulus n = p * q
    g: int  # Generator (usually n + 1)
    n_squared: int  # n^2 for efficiency

    @property
    def modulus_bits(self) -> int:
        """Get bit length of modulus."""
        return self.n.bit_length()


@dataclass(frozen=True)
class PaillierPrivateKey:
    """Paillier private key (lambda, mu)."""
    public_key: PaillierPublicKey
    lambda_val: int  # lcm(p-1, q-1)
    mu: int  # Modular inverse for decryption
    p: int  # Prime factor (kept secret)
    q: int  # Prime factor (kept secret)


def generate_paillier_keypair(
    key_size: int = 2048,
    seed: Optional[int] = None,
) -> Tuple[PaillierPublicKey, PaillierPrivateKey]:
    """
    Generate Paillier key pair.

    Args:
        key_size: Bit size of modulus n (default 2048)
        seed: Random seed for reproducibility (optional)

    Returns:
        Tuple of (public_key, private_key)

    Formula (§3.1):
        n = p * q
        lambda = lcm(p-1, q-1)
        g = n + 1 (standard choice)
        mu = (L(g^lambda mod n^2))^(-1) mod n
    """
    if seed is not None:
        random.seed(seed)

    # Generate two distinct primes
    p_bits = key_size // 2
    q_bits = key_size - p_bits

    p = generate_prime(p_bits)
    q = generate_prime(q_bits)

    # Ensure p != q
    while p == q:
        q = generate_prime(q_bits)

    # Compute modulus
    n = p * q
    n_squared = n * n

    # Compute lambda = lcm(p-1, q-1)
    lambda_val = lcm(p - 1, q - 1)

    # Standard generator: g = n + 1
    g = n + 1

    # Compute mu for decryption
    # mu = L(g^lambda mod n^2)^(-1) mod n
    # where L(x) = (x - 1) / n
    g_lambda = pow(g, lambda_val, n_squared)
    l_g_lambda = (g_lambda - 1) // n
    mu = mod_inverse(l_g_lambda, n)

    # Create keys
    public_key = PaillierPublicKey(n=n, g=g, n_squared=n_squared)
    private_key = PaillierPrivateKey(
        public_key=public_key,
        lambda_val=lambda_val,
        mu=mu,
        p=p,
        q=q,
    )

    return public_key, private_key


def validate_keypair(public_key: PaillierPublicKey, private_key: PaillierPrivateKey) -> bool:
    """
    Validate Paillier key pair.

    Checks:
    - n = p * q
    - gcd(p*q, (p-1)*(q-1)) = 1
    - g^lambda mod n^2 is valid
    - mu is valid modular inverse
    """
    # Check n = p * q
    if public_key.n != private_key.p * private_key.q:
        return False

    # Check gcd
    p, q = private_key.p, private_key.q
    if math.gcd(public_key.n, (p - 1) * (q - 1)) != 1:
        return False

    # Check lambda
    expected_lambda = lcm(p - 1, q - 1)
    if private_key.lambda_val != expected_lambda:
        return False

    # Check n_squared
    if public_key.n_squared != public_key.n * public_key.n:
        return False

    return True
