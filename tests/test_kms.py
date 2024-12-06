import base64
import os
import stat

import pytest

from rowseal.errors import IntegrityError, KeyDestroyed, KmsError
from rowseal.kms import FileKms, MemoryKms, passphrase_from_env


@pytest.fixture(params=["memory", "file"])
def kms(request, tmp_path):
    if request.param == "memory":
        return MemoryKms()
    return FileKms.create(tmp_path / "kms.json", "pass", n=2**4)


def test_wrap_unwrap_round_trip_and_context_binding(kms):
    kms.create_kek("k")
    wrapped = kms.wrap("k", b"secret", b"ctx")
    assert wrapped.version == 1
    assert kms.unwrap("k", 1, wrapped.blob, b"ctx") == b"secret"
    with pytest.raises(IntegrityError):
        kms.unwrap("k", 1, wrapped.blob, b"other")


def test_rotate_keeps_old_versions_usable_until_destroyed(kms):
    kms.create_kek("k")
    old = kms.wrap("k", b"x")
    assert kms.rotate("k") == 2
    assert kms.current_version("k") == 2
    assert kms.wrap("k", b"x").version == 2
    assert kms.unwrap("k", 1, old.blob) == b"x"
    kms.destroy_version("k", 1)
    assert kms.versions("k") == {1: False, 2: True}
    with pytest.raises(KeyDestroyed):
        kms.unwrap("k", 1, old.blob)


def test_current_version_cannot_be_destroyed_alone(kms):
    kms.create_kek("k")
    with pytest.raises(KmsError, match="rotate first"):
        kms.destroy_version("k", 1)


def test_destroy_kek_is_final_and_idempotent(kms):
    kms.create_kek("k")
    wrapped = kms.wrap("k", b"x")
    kms.destroy_kek("k")
    kms.destroy_kek("k")
    with pytest.raises(KeyDestroyed):
        kms.unwrap("k", 1, wrapped.blob)
    with pytest.raises(KeyDestroyed):
        kms.wrap("k", b"y")
    with pytest.raises(KeyDestroyed):
        kms.rotate("k")


def test_unknown_and_duplicate_keks(kms):
    with pytest.raises(KmsError):
        kms.wrap("missing", b"x")
    kms.create_kek("k")
    with pytest.raises(KmsError):
        kms.create_kek("k")


def test_file_kms_reopens_with_state(tmp_path):
    path = tmp_path / "kms.json"
    kms = FileKms.create(path, "pass", n=2**4)
    kms.create_kek("k")
    blob = kms.wrap("k", b"payload", b"c").blob
    kms.rotate("k")
    reopened = FileKms.open(path, "pass")
    assert reopened.versions("k") == {1: True, 2: True}
    assert reopened.unwrap("k", 1, blob, b"c") == b"payload"
    reopened.destroy_version("k", 1)
    assert FileKms.open(path, "pass").versions("k") == {1: False, 2: True}


def test_wrong_passphrase_fails_to_open(tmp_path):
    path = tmp_path / "kms.json"
    FileKms.create(path, "right", n=2**4).create_kek("k")
    with pytest.raises(KmsError, match="wrong passphrase"):
        FileKms.open(path, "wrong")


def test_file_never_contains_raw_kek_bytes(tmp_path):
    path = tmp_path / "kms.json"
    kms = FileKms.create(path, "pass", n=2**4)
    kms.create_kek("a")
    kms.rotate("a")
    kms.create_kek("b")
    raw = path.read_bytes()
    keys = [k for ring in kms._keys.values() for k in ring.values() if k is not None]
    assert len(keys) == 3
    for key in keys:
        for form in (key, key.hex().encode(), base64.b64encode(key), base64.urlsafe_b64encode(key)):
            assert form not in raw


def test_create_refuses_to_overwrite(tmp_path):
    path = tmp_path / "kms.json"
    FileKms.create(path, "p", n=2**4)
    with pytest.raises(KmsError, match="already exists"):
        FileKms.create(path, "p", n=2**4)


def test_open_reports_unreadable_file(tmp_path):
    with pytest.raises(KmsError):
        FileKms.open(tmp_path / "missing.json", "p")


def test_passphrase_comes_from_the_environment(monkeypatch):
    monkeypatch.delenv("ROWSEAL_PASSPHRASE", raising=False)
    with pytest.raises(KmsError, match="ROWSEAL_PASSPHRASE"):
        passphrase_from_env()
    monkeypatch.setenv("ROWSEAL_PASSPHRASE", "s3cret")
    assert passphrase_from_env() == "s3cret"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_kms_file_is_owner_only_and_stays_so_after_every_write(tmp_path):
    path = tmp_path / "kms.json"
    kms = FileKms.create(path, "pass", n=2**4)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    kms.create_kek("k")
    kms.rotate("k")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not (tmp_path / "kms.json.tmp").exists()


def test_kms_file_is_fsynced_before_it_replaces_the_old_one(tmp_path, monkeypatch):
    calls = []
    real_fsync, real_replace = os.fsync, os.replace
    monkeypatch.setattr(os, "fsync", lambda fd: (calls.append("fsync"), real_fsync(fd))[1])
    monkeypatch.setattr(
        os, "replace", lambda a, b: (calls.append("replace"), real_replace(a, b))[1]
    )
    FileKms.create(tmp_path / "kms.json", "pass", n=2**4)
    assert calls[:2] == ["fsync", "replace"]
