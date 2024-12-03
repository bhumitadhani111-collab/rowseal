"""Rotation and shredding.

* KEK rotation re-wraps DEKs under a new KEK version and never touches a data row.
* DEK rotation re-encrypts rows in batches. Each batch and its checkpoint commit in one transaction,
  rows already under the new DEK are skipped, and the old DEK is retired only after a verification
  pass, so a crash at any point can be resumed by running the same call again.
* Crypto-shredding destroys the tenant's KEK and records an audit event.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from rowseal import format as fmt
from rowseal.envelope import Envelope
from rowseal.errors import FormatError, IntegrityError, RotationError, RowsealError
from rowseal.field import FieldCipher
from rowseal.repo import Repository


class CrashInjected(RowsealError):
    """Raised by a FaultPlan to simulate the process dying at that point."""


@dataclass
class FaultPlan:
    """Counts writes and batch commits and raises CrashInjected at the configured count."""

    crash_after_writes: int | None = None
    crash_after_commits: int | None = None
    writes: int = 0
    commits: int = 0

    def on_write(self) -> None:
        self.writes += 1
        if self.crash_after_writes is not None and self.writes >= self.crash_after_writes:
            raise CrashInjected(f"crash after write {self.writes}")

    def on_commit(self) -> None:
        self.commits += 1
        if self.crash_after_commits is not None and self.commits >= self.crash_after_commits:
            raise CrashInjected(f"crash after batch commit {self.commits}")


@dataclass(frozen=True)
class KekRotation:
    old_version: int
    new_version: int
    rewrapped: int
    destroyed_versions: list[int]


@dataclass
class DekRotation:
    new_dek_id: bytes
    resumed: bool
    rows_rewritten: int = 0
    batches: int = 0
    retired: int = 0
    resumed_from: tuple[str, int] | None = None
    failures: list[str] = field(default_factory=list)


def rotate_kek(envelope: Envelope, tenant: str) -> KekRotation:
    """Rotate the tenant's KEK, re-wrap every key under it, then destroy the old versions."""
    store, kms = envelope.store, envelope.kms
    row = store.get_tenant(tenant)
    if row is None:
        raise RowsealError(f"unknown tenant {tenant!r}")
    old = kms.current_version(row.kek_id)
    new = kms.rotate(row.kek_id)
    rewrapped = envelope.rewrap_tenant(tenant)
    store.audit(
        envelope.timestamp(), tenant, "kek_rotated", f"v{old} -> v{new}, {rewrapped} keys rewrapped"
    )
    store.conn.commit()
    in_use = store.kek_versions_in_use(row.kek_id)
    destroyed = []
    for version, usable in kms.versions(row.kek_id).items():
        if usable and version != new and version not in in_use:
            kms.destroy_version(row.kek_id, version)
            destroyed.append(version)
    return KekRotation(old, new, rewrapped, destroyed)


def _migrate_row(
    cipher: FieldCipher, tenant: str, table: str, pk: int, blobs, new_dek
) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for col, blob in blobs.items():
        if blob is None:
            continue
        try:
            if fmt.parse(blob).dek_id == new_dek.dek_id:
                continue
            value = cipher.decrypt(tenant, table, col, pk, blob)
        except (FormatError, IntegrityError) as exc:
            raise RotationError(f"{table} row {pk} column {col} cannot be read: {exc}") from exc
        out[col] = cipher.encrypt_with(new_dek, table, col, pk, value)
    return out


def verify_tenant_on_dek(repo: Repository, cipher: FieldCipher, tenant: str, dek_id: bytes) -> None:
    """Every encrypted value of the tenant must decrypt and name `dek_id`."""
    bad = []
    for table in sorted(repo.specs):
        for pk, blobs in repo.rows_after(tenant, table, -1, None):
            for col, blob in blobs.items():
                if blob is None:
                    continue
                try:
                    named = fmt.parse(blob).dek_id
                    cipher.decrypt(tenant, table, col, pk, blob)
                except RowsealError as exc:
                    bad.append(f"{table}#{pk}.{col}: {exc}")
                    continue
                if named != dek_id:
                    bad.append(f"{table}#{pk}.{col}: still under an old DEK")
    if bad:
        raise RotationError("verification failed: " + "; ".join(bad[:5]))


def rotate_dek(
    repo: Repository,
    cipher: FieldCipher,
    tenant: str,
    *,
    batch: int = 50,
    fault: FaultPlan | None = None,
) -> DekRotation:
    """Start or resume a DEK rotation for one tenant and run it to completion."""
    if batch < 1:
        raise ValueError("batch must be at least 1")
    envelope = repo.envelope
    store = envelope.store
    conn = store.conn
    fault = fault or FaultPlan()

    job = store.get_rotation(tenant)
    if job is None:
        new = envelope.new_dek(tenant)
        store.start_rotation(tenant, new.dek_id)
        store.audit(envelope.timestamp(), tenant, "dek_rotation_started", new.dek_id.hex()[:8])
        conn.commit()
        job = store.get_rotation(tenant)
        result = DekRotation(new.dek_id, resumed=False)
    else:
        rec = store.get_dek(job.new_dek_id)
        new = envelope.dek_for_decrypt(tenant, job.new_dek_id, rec.kek_id)
        result = DekRotation(new.dek_id, resumed=True, resumed_from=(job.table_name, job.last_pk))

    done = job.rows_done
    for table in sorted(repo.specs):
        if table < job.table_name:
            continue
        last = job.last_pk if table == job.table_name else -1
        while True:
            rows = repo.rows_after(tenant, table, last, batch)
            if not rows:
                break
            try:
                for pk, blobs in rows:
                    changed = _migrate_row(cipher, tenant, table, pk, blobs, new)
                    if changed:
                        repo.update_blobs(table, pk, changed)
                        result.rows_rewritten += 1
                        fault.on_write()
                last = rows[-1][0]
                done += len(rows)
                store.set_checkpoint(tenant, table, last, done)
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            result.batches += 1
            fault.on_commit()

    try:
        verify_tenant_on_dek(repo, cipher, tenant, new.dek_id)
    except RotationError:
        store.set_checkpoint(tenant, "", -1, 0)
        conn.commit()
        raise
    result.retired = envelope.retire_other_deks(tenant, new.dek_id)
    store.end_rotation(tenant)
    store.audit(
        envelope.timestamp(), tenant, "dek_rotation_completed", f"{result.retired} DEKs retired"
    )
    conn.commit()
    return result


def shred_tenant(envelope: Envelope, tenant: str) -> bool:
    """Crypto-shred a tenant. Idempotent; returns False if it was already shredded."""
    shredded = envelope.shred_tenant(tenant)
    envelope.store.conn.commit()
    return shredded
