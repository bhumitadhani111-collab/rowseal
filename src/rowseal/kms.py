"""Key management: versioned KEKs that wrap and unwrap small secrets.

`Kms` is the interface. `MemoryKms` is an in-memory fake. `FileKms` keeps the same state in a JSON
file in which every KEK version is itself AES-GCM encrypted under a master key derived with scrypt
from a passphrase, so the file never holds a raw KEK.
"""

from __future__ import annotations

import base64
import json
import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import NamedTuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from rowseal.aad import length_prefixed
from rowseal.errors import IntegrityError, KeyDestroyed, KmsError

PASSPHRASE_ENV = "ROWSEAL_PASSPHRASE"
_NONCE = 12


class Wrapped(NamedTuple):
    version: int
    blob: bytes


class Kms(ABC):
    """Interface for a service that holds KEKs and never reveals them."""

    @abstractmethod
    def create_kek(self, kek_id: str) -> int:
        """Create a KEK with version 1 and return the version."""

    @abstractmethod
    def current_version(self, kek_id: str) -> int: ...

    @abstractmethod
    def versions(self, kek_id: str) -> dict[int, bool]:
        """Map each version to True when it is still usable, False when destroyed."""

    @abstractmethod
    def wrap(self, kek_id: str, plaintext: bytes, context: bytes = b"") -> Wrapped:
        """Wrap under the current version; `context` is authenticated but not stored."""

    @abstractmethod
    def unwrap(self, kek_id: str, version: int, blob: bytes, context: bytes = b"") -> bytes: ...

    @abstractmethod
    def rotate(self, kek_id: str) -> int:
        """Add a new current version and return it. Older versions stay usable."""

    @abstractmethod
    def destroy_version(self, kek_id: str, version: int) -> None:
        """Destroy one non-current version. Idempotent."""

    @abstractmethod
    def destroy_kek(self, kek_id: str) -> None:
        """Destroy every version of the KEK. Idempotent."""


class _Keyring(Kms):
    """Shared logic; subclasses decide how (and whether) state is persisted."""

    def __init__(self) -> None:
        # kek_id -> {version: key bytes, or None once destroyed}
        self._keys: dict[str, dict[int, bytes | None]] = {}

    def _persist(self) -> None:  # pragma: no cover - overridden
        pass

    def _ring(self, kek_id: str) -> dict[int, bytes | None]:
        try:
            return self._keys[kek_id]
        except KeyError:
            raise KmsError(f"unknown KEK {kek_id!r}") from None

    def create_kek(self, kek_id: str) -> int:
        if kek_id in self._keys:
            raise KmsError(f"KEK {kek_id!r} already exists")
        self._keys[kek_id] = {1: AESGCM.generate_key(256)}
        self._persist()
        return 1

    def current_version(self, kek_id: str) -> int:
        return max(self._ring(kek_id))

    def versions(self, kek_id: str) -> dict[int, bool]:
        return {v: k is not None for v, k in sorted(self._ring(kek_id).items())}

    def _key(self, kek_id: str, version: int) -> bytes:
        ring = self._ring(kek_id)
        if version not in ring:
            raise KmsError(f"KEK {kek_id!r} has no version {version}")
        key = ring[version]
        if key is None:
            raise KeyDestroyed(f"KEK {kek_id!r} version {version} was destroyed")
        return key

    @staticmethod
    def _wrap_aad(kek_id: str, version: int, context: bytes) -> bytes:
        return length_prefixed(
            b"rowseal.wrap", kek_id.encode(), version.to_bytes(4, "big"), context
        )

    def wrap(self, kek_id: str, plaintext: bytes, context: bytes = b"") -> Wrapped:
        version = self.current_version(kek_id)
        key = self._key(kek_id, version)
        nonce = os.urandom(_NONCE)
        aad = self._wrap_aad(kek_id, version, context)
        return Wrapped(version, nonce + AESGCM(key).encrypt(nonce, plaintext, aad))

    def unwrap(self, kek_id: str, version: int, blob: bytes, context: bytes = b"") -> bytes:
        key = self._key(kek_id, version)
        aad = self._wrap_aad(kek_id, version, context)
        try:
            return AESGCM(key).decrypt(blob[:_NONCE], blob[_NONCE:], aad)
        except InvalidTag:
            raise IntegrityError("wrapped key failed authentication") from None

    def rotate(self, kek_id: str) -> int:
        ring = self._ring(kek_id)
        if ring[max(ring)] is None:
            raise KeyDestroyed(f"KEK {kek_id!r} was destroyed")
        version = max(ring) + 1
        ring[version] = AESGCM.generate_key(256)
        self._persist()
        return version

    def destroy_version(self, kek_id: str, version: int) -> None:
        ring = self._ring(kek_id)
        if version not in ring:
            raise KmsError(f"KEK {kek_id!r} has no version {version}")
        if version == max(ring) and ring[version] is not None:
            raise KmsError("the current version cannot be destroyed; rotate first")
        ring[version] = None
        self._persist()

    def destroy_kek(self, kek_id: str) -> None:
        ring = self._ring(kek_id)
        for version in ring:
            ring[version] = None
        self._persist()


class MemoryKms(_Keyring):
    """Process-local fake for tests and demos."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _fsync_directory(directory: Path) -> None:
    """Make a rename durable. A no-op where directories cannot be opened (Windows)."""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def passphrase_from_env(name: str = PASSPHRASE_ENV) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise KmsError(f"set the {name} environment variable to the KMS passphrase")
    return value


class FileKms(_Keyring):
    """File-backed KMS. KEKs are encrypted under a scrypt-derived master key."""

    FORMAT = 1
    CHECK = b"rowseal-kms-check"

    def __init__(self, path: Path, master: bytes, kdf: dict[str, object]) -> None:
        super().__init__()
        self._path = Path(path)
        self._master = master
        self._kdf = kdf

    @staticmethod
    def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
        return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))

    @classmethod
    def create(cls, path: Path, passphrase: str, *, n: int = 2**15) -> FileKms:
        path = Path(path)
        if path.exists():
            raise KmsError(f"{path} already exists")
        salt = os.urandom(16)
        kdf: dict[str, object] = {"name": "scrypt", "n": n, "r": 8, "p": 1, "salt": _b64(salt)}
        kms = cls(path, cls._derive(passphrase, salt, n, 8, 1), kdf)
        kms._persist()
        return kms

    @classmethod
    def open(cls, path: Path, passphrase: str) -> FileKms:
        path = Path(path)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            kdf = doc["kdf"]
            master = cls._derive(
                passphrase, _unb64(kdf["salt"]), int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
            )
            check = _unb64(doc["check"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise KmsError(f"cannot read KMS file {path}: {exc}") from exc
        try:
            AESGCM(master).decrypt(check[:_NONCE], check[_NONCE:], b"check")
        except InvalidTag:
            raise KmsError("wrong passphrase for the KMS file") from None
        kms = cls(path, master, kdf)
        for kek_id, versions in doc["keks"].items():
            ring: dict[int, bytes | None] = {}
            for version, entry in versions.items():
                if entry is None:
                    ring[int(version)] = None
                    continue
                blob = _unb64(entry)
                aad = cls._file_aad(kek_id, int(version))
                try:
                    ring[int(version)] = AESGCM(master).decrypt(blob[:_NONCE], blob[_NONCE:], aad)
                except InvalidTag:
                    raise KmsError(f"KEK {kek_id!r} version {version} is corrupt") from None
            kms._keys[kek_id] = ring
        return kms

    @staticmethod
    def _file_aad(kek_id: str, version: int) -> bytes:
        return length_prefixed(b"rowseal.kms.file", kek_id.encode(), version.to_bytes(4, "big"))

    def _seal(self, plaintext: bytes, aad: bytes) -> str:
        nonce = os.urandom(_NONCE)
        return _b64(nonce + AESGCM(self._master).encrypt(nonce, plaintext, aad))

    def _persist(self) -> None:
        keks = {
            kek_id: {
                str(version): None
                if key is None
                else self._seal(key, self._file_aad(kek_id, version))
                for version, key in sorted(ring.items())
            }
            for kek_id, ring in sorted(self._keys.items())
        }
        doc = {
            "format": self.FORMAT,
            "kdf": self._kdf,
            "check": self._seal(self.CHECK, b"check"),
            "keks": keks,
        }
        data = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")
        tmp = self._path.with_name(self._path.name + ".tmp")
        # the KEK store: owner-only from creation, and on disk before it replaces the old file
        tmp.unlink(missing_ok=True)  # a leftover from a crash could carry looser permissions
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, self._path)
        _fsync_directory(self._path.parent)
