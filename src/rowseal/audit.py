"""Decrypt-all audit: try every encrypted value of every tenant and report what fails."""

from __future__ import annotations

from dataclasses import dataclass, field

from rowseal.errors import KeyDestroyed, RowsealError
from rowseal.field import FieldCipher
from rowseal.repo import Repository


@dataclass
class TenantReport:
    tenant: str
    shredded: bool
    rows: int = 0
    ok: int = 0
    integrity_failed: int = 0
    key_destroyed: int = 0
    failures: list[tuple[str, int, str, str]] = field(default_factory=list)  # table,id,col,error


def verify_all(repo: Repository, cipher: FieldCipher) -> list[TenantReport]:
    """One report per tenant. A row is `ok` only when all its encrypted columns decrypt."""
    reports = []
    for tenant in repo.envelope.store.tenants():
        report = TenantReport(tenant.tenant, tenant.shredded_at is not None)
        for table in sorted(repo.specs):
            for pk, blobs in repo.rows_after(tenant.tenant, table, -1, None):
                report.rows += 1
                state = "ok"
                for col, blob in blobs.items():
                    if blob is None:
                        continue
                    try:
                        cipher.decrypt(tenant.tenant, table, col, pk, blob)
                    except KeyDestroyed:
                        state = "destroyed" if state == "ok" else state
                    except RowsealError as exc:
                        state = "integrity"
                        report.failures.append((table, pk, col, type(exc).__name__))
                if state == "ok":
                    report.ok += 1
                elif state == "destroyed":
                    report.key_destroyed += 1
                else:
                    report.integrity_failed += 1
        reports.append(report)
    return reports
