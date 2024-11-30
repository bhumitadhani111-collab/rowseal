"""Envelope encryption: per-tenant DEKs wrapped by the tenant's KEK.

Plaintext DEKs live only in a TTL cache keyed by DEK id; everything persistent is wrapped.
"""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from rowseal.aad import length_prefixed
from rowseal.budget import Budget
from rowseal.clock import Clock, SystemClock
from rowseal.errors import BudgetExceeded, IntegrityError, KeyDestroyed, KmsError
from rowseal.format import DEK_ID_LEN
from rowseal.kms import Kms
from rowseal.store import DekRow, Store

BLIND_INDEX_LEN = 16


@dataclass(frozen=True)
class Secret:
    tenant: str
    key: bytes = field(repr=False)  # raw key bytes must not leak into tracebacks or logs


@dataclass(frozen=True)
class Dek(Secret):
    dek_id: bytes
    kek_id: str
    kek_version: int


class DekCache:
    """Cache with a time-to-live measured on an injected clock."""

    def __init__(self, ttl: float, clock: Clock) -> None:
        self.ttl = ttl
        self._clock = clock
        self._items: dict[bytes, tuple[float, Secret]] = {}

    def get(self, key: bytes) -> Secret | None:
        entry = self._items.get(key)
        if entry is None:
            return None
        if self._clock.now() >= entry[0]:
            del self._items[key]
            return None
        return entry[1]

    def put(self, key: bytes, value: Secret) -> None:
        self._items[key] = (self._clock.now() + self.ttl, value)

    def discard_tenant(self, tenant: str) -> None:
        for key in [k for k, (_, v) in self._items.items() if v.tenant == tenant]:
            del self._items[key]

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)


def _dek_context(tenant: str, dek_id: bytes) -> bytes:
    return length_prefixed(b"dek", tenant.encode("utf-8"), dek_id)


def _blind_context(tenant: str) -> bytes:
    return length_prefixed(b"blind", tenant.encode("utf-8"))


class Envelope:
    """Creates, wraps, caches and retires the keys of every tenant.

    Writes go to the store's open transaction; the caller commits.
    """

    def __init__(
        self,
        kms: Kms,
        store: Store,
        *,
        clock: Clock | None = None,
        cache_ttl: float = 300.0,
        budget: Budget | None = None,
    ) -> None:
        self.kms = kms
        self.store = store
        self.clock = clock or SystemClock()
        self.cache = DekCache(cache_ttl, self.clock)
        self.budget = budget or Budget()

    # tenants and DEK lifecycle
    def create_tenant(self, tenant: str) -> Dek:
        kek_id = f"kek-{tenant}"
        self.kms.create_kek(kek_id)
        self.store.add_tenant(tenant, kek_id)
        blind = self.kms.wrap(kek_id, os.urandom(32), _blind_context(tenant))
        self.store.set_blind_key(tenant, blind.blob, blind.version)
        self.store.audit(self.timestamp(), tenant, "tenant_created", kek_id)
        return self.new_dek(tenant)

    def timestamp(self) -> int:
        return int(self.clock.now())

    def _tenant(self, tenant: str):
        row = self.store.get_tenant(tenant)
        if row is None:
            raise KmsError(f"unknown tenant {tenant!r}")
        return row

    def _live_tenant(self, tenant: str):
        row = self._tenant(tenant)
        if row.shredded_at is not None:
            raise KeyDestroyed(f"tenant {tenant!r} was crypto-shredded")
        return row

    def new_dek(self, tenant: str) -> Dek:
        """Create a DEK and make it the tenant's only active one."""
        row = self._live_tenant(tenant)
        key = AESGCM.generate_key(256)
        dek_id = os.urandom(DEK_ID_LEN)
        wrapped = self.kms.wrap(row.kek_id, key, _dek_context(tenant, dek_id))
        self.store.add_dek(dek_id, tenant, row.kek_id, wrapped.version, wrapped.blob)
        dek = Dek(tenant, key, dek_id, row.kek_id, wrapped.version)
        self.cache.put(dek_id, dek)
        return dek

    def _load(self, rec: DekRow) -> Dek:
        cached = self.cache.get(rec.dek_id)
        if isinstance(cached, Dek):
            return cached
        if rec.wrapped is None or rec.state == "retired":
            raise KeyDestroyed(f"DEK {rec.dek_id.hex()[:8]} was retired")
        key = self.kms.unwrap(
            rec.kek_id, rec.kek_version, rec.wrapped, _dek_context(rec.tenant, rec.dek_id)
        )
        dek = Dek(rec.tenant, key, rec.dek_id, rec.kek_id, rec.kek_version)
        self.cache.put(rec.dek_id, dek)
        return dek

    def dek_for_encrypt(self, tenant: str) -> Dek:
        """The tenant's active DEK, rolled over first when its budget is spent. Charges one use."""
        self._live_tenant(tenant)
        rec = self.store.active_dek(tenant)
        if rec is None:
            dek = self.new_dek(tenant)
        else:
            if self.budget.exhausted(rec.uses):
                dek = self.new_dek(tenant)
                self.store.audit(self.timestamp(), tenant, "dek_rollover", dek.dek_id.hex()[:8])
            else:
                dek = self._load(rec)
        try:
            self.charge(dek)
        except BudgetExceeded:
            # another writer spent the last use after we read the row: roll over and retry
            dek = self.new_dek(tenant)
            self.store.audit(self.timestamp(), tenant, "dek_rollover", dek.dek_id.hex()[:8])
            self.charge(dek)
        return dek

    def charge(self, dek: Dek) -> None:
        """Count one encryption under dek in the database; raises BudgetExceeded at the limit."""
        if not self.store.increment_uses(dek.dek_id, self.budget.limit):
            raise BudgetExceeded(
                f"DEK {dek.dek_id.hex()[:8]} reached its limit of {self.budget.limit}"
            )

    def dek_for_decrypt(self, tenant: str, dek_id: bytes, kek_id: str) -> Dek:
        """Resolve the DEK a ciphertext names, refusing any that is not this tenant's."""
        cached = self.cache.get(dek_id)
        if isinstance(cached, Dek):
            if cached.tenant != tenant or cached.kek_id != kek_id:
                raise IntegrityError("ciphertext names a DEK that is not this tenant's")
            return cached
        rec = self.store.get_dek(dek_id)
        if rec is None:
            raise IntegrityError("ciphertext names an unknown DEK")
        if rec.tenant != tenant or rec.kek_id != kek_id:
            raise IntegrityError("ciphertext names a DEK that is not this tenant's")
        if self._tenant(tenant).shredded_at is not None:
            raise KeyDestroyed(f"tenant {tenant!r} was crypto-shredded")
        return self._load(rec)

    # blind index
    def _blind_key(self, tenant: str) -> bytes:
        cached = self.cache.get(b"blind:" + tenant.encode("utf-8"))
        if cached is not None:
            return cached.key
        row = self._live_tenant(tenant)
        if row.blind_key is None or row.blind_kek_version is None:
            raise KeyDestroyed(f"tenant {tenant!r} has no blind index key")
        key = self.kms.unwrap(
            row.kek_id, row.blind_kek_version, row.blind_key, _blind_context(tenant)
        )
        self.cache.put(b"blind:" + tenant.encode("utf-8"), Secret(tenant, key))
        return key

    def blind_index(self, tenant: str, table: str, column: str, value: str) -> bytes:
        """HMAC-SHA256 under the tenant's blind key, truncated to 16 bytes, for equality search."""
        message = length_prefixed(table.encode(), column.encode(), value.strip().lower().encode())
        digest = hmac.new(self._blind_key(tenant), message, "sha256").digest()
        return digest[:BLIND_INDEX_LEN]

    # rotation and shredding support
    def rewrap_tenant(self, tenant: str) -> int:
        """Re-wrap every live DEK and the blind key under the KEK's current version."""
        row = self._live_tenant(tenant)
        count = 0
        current = self.kms.current_version(row.kek_id)
        for rec in self.store.deks(tenant):
            if rec.wrapped is None or rec.kek_version == current:
                continue
            ctx = _dek_context(tenant, rec.dek_id)
            key = self.kms.unwrap(rec.kek_id, rec.kek_version, rec.wrapped, ctx)
            new = self.kms.wrap(rec.kek_id, key, ctx)
            self.store.rewrap_dek(rec.dek_id, new.version, new.blob)
            count += 1
        if row.blind_key is not None and row.blind_kek_version != current:
            ctx = _blind_context(tenant)
            key = self.kms.unwrap(row.kek_id, row.blind_kek_version, row.blind_key, ctx)
            new = self.kms.wrap(row.kek_id, key, ctx)
            self.store.set_blind_key(tenant, new.blob, new.version)
            count += 1
        self.cache.discard_tenant(tenant)
        return count

    def retire_other_deks(self, tenant: str, keep: bytes) -> int:
        """Discard the key material of every DEK of the tenant except `keep`."""
        retired = 0
        for rec in self.store.deks(tenant):
            if rec.dek_id != keep and rec.state != "retired":
                self.store.retire_dek(rec.dek_id)
                retired += 1
        self.cache.discard_tenant(tenant)
        self.cache.put(keep, self._load(self.store.get_dek(keep)))
        return retired

    def shred_tenant(self, tenant: str) -> bool:
        """Destroy the tenant's KEK for good. Returns False when it was already shredded."""
        row = self._tenant(tenant)
        if row.shredded_at is not None:
            return False
        self.kms.destroy_kek(row.kek_id)
        for rec in self.store.deks(tenant):
            self.store.retire_dek(rec.dek_id)
        self.store.mark_shredded(tenant, self.timestamp())
        self.store.audit(self.timestamp(), tenant, "tenant_shredded", row.kek_id)
        self.cache.discard_tenant(tenant)
        return True
