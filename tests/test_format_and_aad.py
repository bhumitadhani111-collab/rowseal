import struct

import pytest

from rowseal import format as fmt
from rowseal.aad import build_aad, length_prefixed, naive_concat
from rowseal.errors import FormatError


def hand_built(version: int = 1) -> bytes:
    kek = b"kek-acme"
    return (
        b"RSEL"
        + bytes([version, len(kek)])
        + kek
        + struct.pack(">I", 7)
        + bytes(range(16))
        + bytes(range(100, 112))
        + b"\xaa" * 20
    )


def test_hand_built_header_parses_to_exact_fields():
    sealed = fmt.parse(hand_built())
    assert sealed.version == 1
    assert sealed.kek_id == "kek-acme"
    assert sealed.kek_version == 7
    assert sealed.dek_id == bytes(range(16))
    assert sealed.nonce == bytes(range(100, 112))
    assert sealed.ciphertext == b"\xaa" * 20


def test_pack_matches_hand_built_layout():
    packed = fmt.pack("kek-acme", 7, bytes(range(16)), bytes(range(100, 112)), b"\xaa" * 20)
    assert packed == hand_built()


def test_unknown_format_version_is_rejected():
    with pytest.raises(FormatError, match="unsupported format version 2"):
        fmt.parse(hand_built(version=2))


def test_bad_magic_is_rejected():
    with pytest.raises(FormatError, match="bad magic"):
        fmt.parse(b"XXXX" + hand_built()[4:])


def test_every_truncation_is_rejected():
    blob = hand_built()
    minimum = len(blob) - 20 + 17  # header plus a 16-byte tag and one ciphertext byte
    for n in range(len(blob)):
        if n < minimum:
            with pytest.raises(FormatError):
                fmt.parse(blob[:n])


def test_non_bytes_input_is_rejected():
    with pytest.raises(FormatError):
        fmt.parse("not bytes")  # type: ignore[arg-type]


def test_with_dek_id_changes_only_the_dek_id():
    edited = fmt.with_dek_id(hand_built(), b"\x01" * 16)
    sealed = fmt.parse(edited)
    assert sealed.dek_id == b"\x01" * 16
    assert sealed.nonce == bytes(range(100, 112))
    assert len(edited) == len(hand_built())


def test_naive_concatenation_is_ambiguous_but_canonical_aad_is_not():
    assert naive_concat("t1", "2x") == naive_concat("t12", "x")
    assert build_aad("t1", "2x", "c", 1, 1) != build_aad("t12", "x", "c", 1, 1)
    assert length_prefixed(b"t1", b"2x") != length_prefixed(b"t12", b"x")


def test_aad_is_length_prefixed_and_hand_checkable():
    assert length_prefixed(b"ab", b"") == b"\x00\x00\x00\x02ab\x00\x00\x00\x00"
    aad = build_aad("a", "b", "c", 5, 1)
    assert aad == (
        b"\x00\x00\x00\x01a\x00\x00\x00\x01b\x00\x00\x00\x01c\x00\x00\x00\x02i5\x00\x00\x00\x02\x00\x01"
    )


def test_aad_separates_integer_and_string_primary_keys():
    assert build_aad("t", "u", "c", 1, 1) != build_aad("t", "u", "c", "1", 1)


def test_aad_includes_format_version():
    assert build_aad("t", "u", "c", 1, 1) != build_aad("t", "u", "c", 1, 2)
