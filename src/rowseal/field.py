"""Encrypt and decrypt single values, bound to their (tenant, table, column, primary key)."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from rowseal import format as fmt
from rowseal.aad import build_aad
from rowseal.envelope import Dek, Envelope
from rowseal.errors import FormatError, IntegrityError

Value = str | int | bytes

_STR, _INT, _BYTES = b"s", b"i", b"b"


def encode_value(value: Value) -> bytes:
    """Type-tagged plaintext so a round trip returns the same Python type."""
    if isinstance(value, bool):
        raise TypeError("bool is not a supported field type")
    if isinstance(value, str):
        return _STR + value.encode("utf-8")
    if isinstance(value, int):
        width = max(1, (value.bit_length() + 8) // 8)
        return _INT + value.to_bytes(width, "big", signed=True)
    if isinstance(value, bytes):
        return _BYTES + value
    raise TypeError(f"unsupported field type {type(value).__name__}")


def decode_value(data: bytes) -> Value:
    tag, body = data[:1], data[1:]
    if tag == _STR:
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FormatError("stored string is not valid utf-8") from exc
    if tag == _INT and body:
        return int.from_bytes(body, "big", signed=True)
    if tag == _BYTES:
        return body
    raise FormatError("unknown plaintext type tag")


class FieldCipher:
    def __init__(self, envelope: Envelope) -> None:
        self.envelope = envelope

    def encrypt(self, tenant: str, table: str, column: str, pk: int | str, value: Value) -> bytes:
        """Encrypt under the tenant's active DEK (which may roll over when its budget is spent)."""
        dek = self.envelope.dek_for_encrypt(tenant)
        return self._seal(dek, table, column, pk, value)

    def encrypt_with(self, dek: Dek, table: str, column: str, pk: int | str, value: Value) -> bytes:
        """Encrypt under a specific DEK, charging its budget. Used by DEK rotation."""
        self.envelope.charge(dek)
        return self._seal(dek, table, column, pk, value)

    def _seal(self, dek: Dek, table: str, column: str, pk: int | str, value: Value) -> bytes:
        nonce = os.urandom(fmt.NONCE_LEN)
        aad = build_aad(dek.tenant, table, column, pk, fmt.FORMAT_VERSION)
        ct = AESGCM(dek.key).encrypt(nonce, encode_value(value), aad)
        return fmt.pack(dek.kek_id, dek.kek_version, dek.dek_id, nonce, ct)

    def decrypt(self, tenant: str, table: str, column: str, pk: int | str, blob: bytes) -> Value:
        """Raises FormatError, IntegrityError or KeyDestroyed; never unauthenticated data."""
        sealed = fmt.parse(blob)
        dek = self.envelope.dek_for_decrypt(tenant, sealed.dek_id, sealed.kek_id)
        aad = build_aad(tenant, table, column, pk, sealed.version)
        try:
            plain = AESGCM(dek.key).decrypt(sealed.nonce, sealed.ciphertext, aad)
        except InvalidTag:
            raise IntegrityError(
                f"authentication failed for {table}.{column} of row {pk} (tenant {tenant})"
            ) from None
        return decode_value(plain)
