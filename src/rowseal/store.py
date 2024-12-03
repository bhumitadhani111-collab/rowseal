"""SQLite tables that hold rowseal's own state: tenants, wrapped DEKs, rotation checkpoints, audit.

Methods never commit; the caller decides where the transaction boundary is.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

SCHEMA = """
CREATE TABLE IF NOT EXISTS rowseal_tenants (
    tenant TEXT PRIMARY KEY,
    kek_id TEXT NOT NULL,
    blind_key BLOB,
    blind_kek_version INTEGER,
    shredded_at INTEGER
);
CREATE TABLE IF NOT EXISTS rowseal_deks (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    dek_id BLOB NOT NULL UNIQUE,
    tenant TEXT NOT NULL,
    kek_id TEXT NOT NULL,
    kek_version INTEGER NOT NULL,
    wrapped BLOB,
    state TEXT NOT NULL CHECK (state IN ('active', 'decrypt_only', 'retired')),
    uses INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rowseal_rotation (
    tenant TEXT PRIMARY KEY,
    new_dek_id BLOB NOT NULL,
    table_name TEXT NOT NULL,
    last_pk INTEGER NOT NULL,
    rows_done INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rowseal_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class TenantRow:
    tenant: str
    kek_id: str
    blind_key: bytes | None
    blind_kek_version: int | None
    shredded_at: int | None


@dataclass(frozen=True)
class DekRow:
    dek_id: bytes
    tenant: str
    kek_id: str
    kek_version: int
    wrapped: bytes | None
    state: str
    uses: int


@dataclass(frozen=True)
class RotationJob:
    tenant: str
    new_dek_id: bytes
    table_name: str
    last_pk: int
    rows_done: int  # rows scanned so far, including rows already under the new DEK


_DEK_COLS = "dek_id, tenant, kek_id, kek_version, wrapped, state, uses"


class Store:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def create_schema(self) -> None:
        for statement in SCHEMA.split(";"):
            if statement.strip():
                self.conn.execute(statement)

    # tenants
    def add_tenant(self, tenant: str, kek_id: str) -> None:
        self.conn.execute(
            "INSERT INTO rowseal_tenants (tenant, kek_id) VALUES (?, ?)", (tenant, kek_id)
        )

    def get_tenant(self, tenant: str) -> TenantRow | None:
        row = self.conn.execute(
            "SELECT tenant, kek_id, blind_key, blind_kek_version, shredded_at "
            "FROM rowseal_tenants WHERE tenant = ?",
            (tenant,),
        ).fetchone()
        return TenantRow(*row) if row else None

    def tenants(self) -> list[TenantRow]:
        rows = self.conn.execute(
            "SELECT tenant, kek_id, blind_key, blind_kek_version, shredded_at "
            "FROM rowseal_tenants ORDER BY tenant"
        ).fetchall()
        return [TenantRow(*r) for r in rows]

    def set_blind_key(self, tenant: str, wrapped: bytes | None, version: int | None) -> None:
        self.conn.execute(
            "UPDATE rowseal_tenants SET blind_key = ?, blind_kek_version = ? WHERE tenant = ?",
            (wrapped, version, tenant),
        )

    def mark_shredded(self, tenant: str, ts: int) -> None:
        self.conn.execute(
            "UPDATE rowseal_tenants SET shredded_at = ?, blind_key = NULL WHERE tenant = ?",
            (ts, tenant),
        )

    # DEKs
    def add_dek(
        self, dek_id: bytes, tenant: str, kek_id: str, kek_version: int, wrapped: bytes
    ) -> None:
        self.conn.execute(
            "UPDATE rowseal_deks SET state = 'decrypt_only' WHERE tenant = ? AND state = 'active'",
            (tenant,),
        )
        self.conn.execute(
            "INSERT INTO rowseal_deks (dek_id, tenant, kek_id, kek_version, wrapped, state) "
            "VALUES (?, ?, ?, ?, ?, 'active')",
            (dek_id, tenant, kek_id, kek_version, wrapped),
        )

    def get_dek(self, dek_id: bytes) -> DekRow | None:
        row = self.conn.execute(
            f"SELECT {_DEK_COLS} FROM rowseal_deks WHERE dek_id = ?", (dek_id,)
        ).fetchone()
        return DekRow(*row) if row else None

    def active_dek(self, tenant: str) -> DekRow | None:
        row = self.conn.execute(
            f"SELECT {_DEK_COLS} FROM rowseal_deks WHERE tenant = ? AND state = 'active'",
            (tenant,),
        ).fetchone()
        return DekRow(*row) if row else None

    def deks(self, tenant: str) -> list[DekRow]:
        rows = self.conn.execute(
            f"SELECT {_DEK_COLS} FROM rowseal_deks WHERE tenant = ? ORDER BY seq", (tenant,)
        ).fetchall()
        return [DekRow(*r) for r in rows]

    def increment_uses(self, dek_id: bytes, limit: int) -> bool:
        """Atomically count one encryption; returns False when the DEK is at the limit.

        The increment and the limit check are one UPDATE, so concurrent writers cannot lose a
        count or step past the limit. One statement per call; no follow-up read.
        """
        cur = self.conn.execute(
            "UPDATE rowseal_deks SET uses = uses + 1 WHERE dek_id = ? AND uses < ?",
            (dek_id, limit),
        )
        return cur.rowcount == 1

    def rewrap_dek(self, dek_id: bytes, kek_version: int, wrapped: bytes) -> None:
        self.conn.execute(
            "UPDATE rowseal_deks SET kek_version = ?, wrapped = ? WHERE dek_id = ?",
            (kek_version, wrapped, dek_id),
        )

    def retire_dek(self, dek_id: bytes) -> None:
        self.conn.execute(
            "UPDATE rowseal_deks SET state = 'retired', wrapped = NULL WHERE dek_id = ?", (dek_id,)
        )

    def kek_versions_in_use(self, kek_id: str) -> set[int]:
        rows = self.conn.execute(
            "SELECT DISTINCT kek_version FROM rowseal_deks "
            "WHERE kek_id = ? AND wrapped IS NOT NULL "
            "UNION SELECT blind_kek_version FROM rowseal_tenants "
            "WHERE kek_id = ? AND blind_key IS NOT NULL",
            (kek_id, kek_id),
        ).fetchall()
        return {r[0] for r in rows if r[0] is not None}

    # rotation checkpoints
    def get_rotation(self, tenant: str) -> RotationJob | None:
        row = self.conn.execute(
            "SELECT tenant, new_dek_id, table_name, last_pk, rows_done "
            "FROM rowseal_rotation WHERE tenant = ?",
            (tenant,),
        ).fetchone()
        return RotationJob(*row) if row else None

    def start_rotation(self, tenant: str, new_dek_id: bytes) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO rowseal_rotation VALUES (?, ?, '', -1, 0)", (tenant, new_dek_id)
        )

    def set_checkpoint(self, tenant: str, table: str, last_pk: int, rows_done: int) -> None:
        self.conn.execute(
            "UPDATE rowseal_rotation SET table_name = ?, last_pk = ?, rows_done = ? "
            "WHERE tenant = ?",
            (table, last_pk, rows_done, tenant),
        )

    def end_rotation(self, tenant: str) -> None:
        self.conn.execute("DELETE FROM rowseal_rotation WHERE tenant = ?", (tenant,))

    # audit
    def audit(self, ts: int, tenant: str, event: str, detail: str = "") -> None:
        self.conn.execute(
            "INSERT INTO rowseal_audit (ts, tenant, event, detail) VALUES (?, ?, ?, ?)",
            (ts, tenant, event, detail),
        )

    def audit_events(self, tenant: str | None = None) -> list[tuple[int, str, str, str]]:
        sql = "SELECT ts, tenant, event, detail FROM rowseal_audit"
        args: tuple[str, ...] = ()
        if tenant is not None:
            sql += " WHERE tenant = ?"
            args = (tenant,)
        return [tuple(r) for r in self.conn.execute(sql + " ORDER BY id", args).fetchall()]
