import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from rowseal import format as fmt
from rowseal.aad import build_aad
from rowseal.errors import FormatError, IntegrityError
from rowseal.field import decode_value, encode_value
from tests.conftest import build_world

TENANTS = ["t1", "t12", "acme"]


@pytest.fixture(scope="module")
def shared_world():
    world = build_world()
    for tenant in TENANTS:
        world.envelope.create_tenant(tenant)
    world.conn.commit()
    yield world
    world.conn.close()


@pytest.mark.parametrize(
    "value", ["hello", "", "naïve ✓", 0, 42, -42, 2**70, -(2**70), b"", b"\x00\xff"]
)
def test_round_trip_for_str_int_and_bytes(shared_world, value):
    cipher = shared_world.cipher
    blob = cipher.encrypt("acme", "employees", "salary", 9, value)
    result = cipher.decrypt("acme", "employees", "salary", 9, blob)
    assert result == value
    assert type(result) is type(value)


def test_bool_and_floats_are_rejected(shared_world):
    with pytest.raises(TypeError):
        shared_world.cipher.encrypt("acme", "t", "c", 1, True)
    with pytest.raises(TypeError):
        shared_world.cipher.encrypt("acme", "t", "c", 1, 1.5)  # type: ignore[arg-type]


def test_encoding_boundaries():
    assert decode_value(encode_value(127)) == 127
    assert decode_value(encode_value(128)) == 128
    assert decode_value(encode_value(-129)) == -129
    with pytest.raises(FormatError):
        decode_value(b"?abc")


def test_ciphertext_is_randomised(shared_world):
    cipher = shared_world.cipher
    a = cipher.encrypt("acme", "employees", "salary", 1, 100)
    b = cipher.encrypt("acme", "employees", "salary", 1, 100)
    assert a != b


locations = st.tuples(
    st.sampled_from(TENANTS),
    st.text(max_size=5),
    st.text(max_size=5),
    st.one_of(st.integers(), st.text(max_size=5)),
)


@settings(max_examples=300, deadline=None, derandomize=True)
@given(
    src=locations,
    dst=locations,
    value=st.one_of(st.text(max_size=20), st.integers(), st.binary(max_size=20)),
)
def test_ciphertext_moved_to_any_other_location_fails_authentication(shared_world, src, dst, value):
    assume(src != dst)
    blob = shared_world.cipher.encrypt(src[0], src[1], src[2], src[3], value)
    with pytest.raises(IntegrityError):
        shared_world.cipher.decrypt(dst[0], dst[1], dst[2], dst[3], blob)


def test_ciphertext_at_its_own_location_still_decrypts(shared_world):
    blob = shared_world.cipher.encrypt("t1", "tab", "col", "k", "x")
    assert shared_world.cipher.decrypt("t1", "tab", "col", "k", blob) == "x"


def test_same_tenant_other_dek_fails_the_tag(shared_world):
    world = shared_world
    blob = world.cipher.encrypt("t1", "tab", "col", 1, "secret")
    second = world.envelope.new_dek("t1")
    edited = fmt.with_dek_id(blob, second.dek_id)
    with pytest.raises(IntegrityError, match="authentication failed"):
        world.cipher.decrypt("t1", "tab", "col", 1, edited)


def test_unknown_dek_and_flipped_bits_fail(shared_world):
    cipher = shared_world.cipher
    blob = cipher.encrypt("acme", "tab", "col", 1, "secret")
    with pytest.raises(IntegrityError, match="unknown DEK"):
        cipher.decrypt("acme", "tab", "col", 1, fmt.with_dek_id(blob, b"\x09" * 16))
    flipped = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(IntegrityError):
        cipher.decrypt("acme", "tab", "col", 1, flipped)
    with pytest.raises(FormatError):
        cipher.decrypt("acme", "tab", "col", 1, b"junk")


def test_tenant_component_of_the_aad_binds_on_its_own(shared_world):
    """One DEK, one table, column and key: only the tenant in the AAD differs.

    Cross-tenant moves through the API are refused earlier (the DEK belongs to another tenant), so
    this checks the AEAD layer directly with a key both tenants' AADs share.
    """
    world = shared_world
    blob = world.cipher.encrypt("t1", "tab", "col", 7, "secret")
    sealed = fmt.parse(blob)
    key = world.envelope.dek_for_decrypt("t1", sealed.dek_id, sealed.kek_id).key
    own = build_aad("t1", "tab", "col", 7, sealed.version)
    other = build_aad("t12", "tab", "col", 7, sealed.version)
    assert own != other
    assert AESGCM(key).decrypt(sealed.nonce, sealed.ciphertext, own)
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(sealed.nonce, sealed.ciphertext, other)
