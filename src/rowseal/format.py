"""Versioned ciphertext layout and its strict parser.

    magic "RSEL" (4) | version (1) | kek id length (1) | kek id | kek version (4, big endian)
    | dek id (16) | nonce (12) | ciphertext and 16-byte GCM tag

The KEK id and version are informational: reading resolves keys through the DEK record, so a KEK
rotation never has to rewrite a data row.
"""

from __future__ import annotations

from dataclasses import dataclass

from rowseal.errors import FormatError

MAGIC = b"RSEL"
FORMAT_VERSION = 1
DEK_ID_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16


@dataclass(frozen=True)
class Sealed:
    version: int
    kek_id: str
    kek_version: int
    dek_id: bytes
    nonce: bytes
    ciphertext: bytes  # includes the GCM tag


def pack(
    kek_id: str,
    kek_version: int,
    dek_id: bytes,
    nonce: bytes,
    ciphertext: bytes,
    version: int = FORMAT_VERSION,
) -> bytes:
    kek_bytes = kek_id.encode("utf-8")
    if not 0 < len(kek_bytes) < 256:
        raise FormatError("kek id must be 1 to 255 bytes")
    if len(dek_id) != DEK_ID_LEN or len(nonce) != NONCE_LEN:
        raise FormatError("dek id must be 16 bytes and nonce 12 bytes")
    if len(ciphertext) <= TAG_LEN:
        raise FormatError("ciphertext must carry a tag and at least one byte")
    return (
        MAGIC
        + bytes([version, len(kek_bytes)])
        + kek_bytes
        + kek_version.to_bytes(4, "big")
        + dek_id
        + nonce
        + ciphertext
    )


def parse(blob: bytes) -> Sealed:
    """Parse a blob, raising FormatError for anything that is not exactly a v1 record."""
    if not isinstance(blob, bytes | bytearray | memoryview):
        raise FormatError("ciphertext must be bytes")
    blob = bytes(blob)
    if len(blob) < 6 or blob[:4] != MAGIC:
        raise FormatError("bad magic")
    version = blob[4]
    if version != FORMAT_VERSION:
        raise FormatError(f"unsupported format version {version}")
    kek_len = blob[5]
    pos = 6
    fixed = kek_len + 4 + DEK_ID_LEN + NONCE_LEN + TAG_LEN + 1
    if kek_len == 0 or len(blob) < pos + fixed:
        raise FormatError("truncated header")
    try:
        kek_id = blob[pos : pos + kek_len].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FormatError("kek id is not valid utf-8") from exc
    pos += kek_len
    kek_version = int.from_bytes(blob[pos : pos + 4], "big")
    pos += 4
    dek_id = blob[pos : pos + DEK_ID_LEN]
    pos += DEK_ID_LEN
    nonce = blob[pos : pos + NONCE_LEN]
    pos += NONCE_LEN
    return Sealed(version, kek_id, kek_version, dek_id, nonce, blob[pos:])


def with_dek_id(blob: bytes, dek_id: bytes) -> bytes:
    """Return blob with its header pointing at another DEK (used to plant faults)."""
    s = parse(blob)
    return pack(s.kek_id, s.kek_version, dek_id, s.nonce, s.ciphertext, s.version)
