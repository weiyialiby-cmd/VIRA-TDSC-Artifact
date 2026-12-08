"""Canonical binary serialization for every signed or hashed protocol object."""

from __future__ import annotations

import hashlib
import math
import struct
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Tuple


_MAGIC = b"CARAT-CANONICAL-V1\x00"


def _length_prefix(payload: bytes) -> bytes:
    """Prefix bytes with an unsigned eight-byte big-endian length."""
    return len(payload).to_bytes(8, "big") + payload


def _encode_integer(integer_value: int) -> bytes:
    """Encode an integer as sign byte plus minimal big-endian magnitude."""
    sign = b"\x01" if integer_value < 0 else b"\x00"
    magnitude = abs(integer_value)
    magnitude_bytes = magnitude.to_bytes(
        max(1, (magnitude.bit_length() + 7) // 8),
        "big",
    )
    return sign + magnitude_bytes


def _encode_value(value: Any) -> bytes:
    """Encode one supported value without repr or insertion-order dependence."""
    if value is None:
        return b"N"
    if isinstance(value, bool):
        return b"B" + (b"\x01" if value else b"\x00")
    if isinstance(value, int):
        return b"I" + _length_prefix(_encode_integer(value))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("canonical floats must be finite")
        return b"F" + struct.pack(">d", value)
    if isinstance(value, bytes):
        return b"Y" + _length_prefix(value)
    if isinstance(value, str):
        return b"S" + _length_prefix(value.encode("utf-8"))
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("canonical datetimes must be timezone-aware")
        utc_value = value.astimezone(timezone.utc)
        datetime_bytes = utc_value.isoformat(timespec="microseconds").encode("ascii")
        return b"T" + _length_prefix(datetime_bytes)
    if isinstance(value, Enum):
        return b"E" + _length_prefix(str(value.value).encode("utf-8"))
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("canonical mapping keys must be strings")
        encoded_items = []
        for key in sorted(value, key=lambda item: item.encode("utf-8")):
            encoded_key = key.encode("utf-8")
            encoded_items.append(_length_prefix(encoded_key) + _length_prefix(_encode_value(value[key])))
        return b"M" + len(encoded_items).to_bytes(8, "big") + b"".join(encoded_items)
    if isinstance(value, Sequence):
        encoded_values = [_length_prefix(_encode_value(item)) for item in value]
        return b"L" + len(encoded_values).to_bytes(8, "big") + b"".join(encoded_values)
    raise TypeError("unsupported canonical value type: {0}".format(type(value).__name__))


def canonical_serialize(
    object_type: str,
    ordered_fields: Iterable[Tuple[str, Any]],
) -> bytes:
    """Serialize a typed object using caller-declared field order and binary rules."""
    if not object_type:
        raise ValueError("object_type must not be empty")
    field_items = tuple(ordered_fields)
    field_names = [field_name for field_name, _ in field_items]
    if any(not field_name for field_name in field_names):
        raise ValueError("canonical field names must not be empty")
    if len(set(field_names)) != len(field_names):
        raise ValueError("canonical field names must be unique")
    encoded_fields = []
    for field_name, field_value in field_items:
        encoded_name = field_name.encode("utf-8")
        encoded_fields.append(
            _length_prefix(encoded_name) + _length_prefix(_encode_value(field_value))
        )
    return (
        _MAGIC
        + _length_prefix(object_type.encode("utf-8"))
        + len(encoded_fields).to_bytes(8, "big")
        + b"".join(encoded_fields)
    )


def canonical_hash_hex(
    object_type: str,
    ordered_fields: Iterable[Tuple[str, Any]],
) -> str:
    """Return SHA-256 over canonical bytes for one typed object."""
    return hashlib.sha256(canonical_serialize(object_type, ordered_fields)).hexdigest()

