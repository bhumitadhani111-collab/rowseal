"""Associated data that binds a ciphertext to the place it was written.

The AAD covers (tenant, table, column, primary key, format version). Each field is written with a
4-byte big-endian length prefix, so no two different tuples can produce the same byte string.
"""

from __future__ import annotations


def length_prefixed(*parts: bytes) -> bytes:
    """Concatenate parts, each preceded by its length as 4 big-endian bytes."""
    out = bytearray()
    for part in parts:
        out += len(part).to_bytes(4, "big")
        out += part
    return bytes(out)


def _encode_pk(pk: int | str) -> bytes:
    if isinstance(pk, bool) or not isinstance(pk, int | str):
        raise TypeError("primary key must be int or str")
    tag = b"i" if isinstance(pk, int) else b"s"
    return tag + str(pk).encode("utf-8")


def build_aad(tenant: str, table: str, column: str, pk: int | str, version: int) -> bytes:
    """Canonical AAD for one encrypted cell."""
    return length_prefixed(
        tenant.encode("utf-8"),
        table.encode("utf-8"),
        column.encode("utf-8"),
        _encode_pk(pk),
        version.to_bytes(2, "big"),
    )


def naive_concat(*fields: str) -> bytes:
    """Plain concatenation. Ambiguous, kept only so a test can show the collision it allows."""
    return "".join(fields).encode("utf-8")
