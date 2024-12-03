"""SQLite repository helper that declares which columns of a table are encrypted.

Every table has an integer primary key `id` and a `tenant` column. Encrypted columns are BLOBs. A
blind index column, when declared, stores a per-tenant HMAC of an encrypted text column.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from rowseal.envelope import Envelope
from rowseal.errors import RowsealError
from rowseal.field import FieldCipher, Value

_IDENT = re.compile(r"^[a-z_][a-z0-9_]*$")


@dataclass(frozen=True)
class TableSpec:
    name: str
    plain: Mapping[str, str] = field(default_factory=dict)  # column -> SQL type
    encrypted: tuple[str, ...] = ()
    blind: Mapping[str, str] = field(default_factory=dict)  # encrypted column -> index column

    def __post_init__(self) -> None:
        names = [self.name, *self.plain, *self.encrypted, *self.blind.values()]
        for name in names:
            if not _IDENT.match(name):
                raise ValueError(f"invalid SQL identifier {name!r}")
        for src in self.blind:
            if src not in self.encrypted:
                raise ValueError(f"blind index source {src!r} is not an encrypted column")

    def ddl(self) -> str:
        cols = ["id INTEGER PRIMARY KEY", "tenant TEXT NOT NULL"]
        cols += [f"{c} {t}" for c, t in self.plain.items()]
        cols += [f"{c} BLOB" for c in self.encrypted]
        cols += [f"{c} BLOB" for c in self.blind.values()]
        cols_sql = ", ".join(cols)
        index = ""
        for idx in self.blind.values():
            index += (
                f"; CREATE INDEX IF NOT EXISTS {self.name}_{idx} ON {self.name} (tenant, {idx})"
            )
        return f"CREATE TABLE IF NOT EXISTS {self.name} ({cols_sql}){index}"


class Repository:
    def __init__(
        self,
        conn: sqlite3.Connection,
        envelope: Envelope,
        cipher: FieldCipher,
        specs: list[TableSpec],
    ) -> None:
        self.conn = conn
        self.envelope = envelope
        self.cipher = cipher
        self.specs = {s.name: s for s in specs}

    def create_schema(self) -> None:
        for spec in self.specs.values():
            for statement in spec.ddl().split(";"):
                self.conn.execute(statement)

    def spec(self, table: str) -> TableSpec:
        try:
            return self.specs[table]
        except KeyError:
            raise RowsealError(f"table {table!r} is not declared") from None

    # writes
    def insert(
        self, tenant: str, table: str, values: Mapping[str, Value | None], *, commit: bool = True
    ) -> int:
        spec = self.spec(table)
        unknown = set(values) - set(spec.plain) - set(spec.encrypted)
        if unknown:
            raise RowsealError(f"unknown columns for {table}: {sorted(unknown)}")
        started = not self.conn.in_transaction
        if started:
            # take the write lock before reading MAX(id), so two writers cannot pick the same id
            self.conn.execute("BEGIN IMMEDIATE")
        try:
            pk = self._insert_row(tenant, table, spec, values)
        except BaseException:
            if started:
                self.conn.rollback()
            raise
        if commit:
            self.conn.commit()
        return pk

    def _insert_row(
        self, tenant: str, table: str, spec: TableSpec, values: Mapping[str, Value | None]
    ) -> int:
        pk = self.conn.execute(f"SELECT COALESCE(MAX(id), 0) + 1 FROM {table}").fetchone()[0]
        row: dict[str, object] = {"id": pk, "tenant": tenant}
        for col in spec.plain:
            row[col] = values.get(col)
        for col in spec.encrypted:
            value = values.get(col)
            row[col] = None if value is None else self.cipher.encrypt(tenant, table, col, pk, value)
        for src, idx in spec.blind.items():
            value = values.get(src)
            if isinstance(value, str):
                row[idx] = self.envelope.blind_index(tenant, table, src, value)
        names = ", ".join(row)
        marks = ", ".join("?" for _ in row)
        self.conn.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", tuple(row.values()))
        return pk

    def update_blobs(self, table: str, pk: int, blobs: Mapping[str, bytes]) -> None:
        """Replace ciphertexts of one row (no commit). Used by rotation."""
        spec = self.spec(table)
        for col in blobs:
            if col not in spec.encrypted:
                raise RowsealError(f"{col!r} is not an encrypted column of {table}")
        sets = ", ".join(f"{c} = ?" for c in blobs)
        self.conn.execute(f"UPDATE {table} SET {sets} WHERE id = ?", (*blobs.values(), pk))

    # reads
    def tenant_of(self, table: str, pk: int) -> str:
        row = self.conn.execute(f"SELECT tenant FROM {table} WHERE id = ?", (pk,)).fetchone()
        if row is None:
            raise RowsealError(f"no row {pk} in {table}")
        return row[0]

    def blob(self, table: str, pk: int, column: str) -> bytes | None:
        if column not in self.spec(table).encrypted:
            raise RowsealError(f"{column!r} is not an encrypted column of {table}")
        row = self.conn.execute(f"SELECT {column} FROM {table} WHERE id = ?", (pk,)).fetchone()
        return None if row is None else row[0]

    def set_blob(self, table: str, pk: int, column: str, blob: bytes) -> None:
        """Overwrite a ciphertext as an attacker with write access would (no commit)."""
        self.update_blobs(table, pk, {column: blob})

    def get(self, table: str, pk: int) -> dict[str, object]:
        """Return the row with every encrypted column decrypted."""
        spec = self.spec(table)
        cols = ["tenant", *spec.plain, *spec.encrypted]
        row = self.conn.execute(
            f"SELECT {', '.join(cols)} FROM {table} WHERE id = ?", (pk,)
        ).fetchone()
        if row is None:
            raise RowsealError(f"no row {pk} in {table}")
        data = dict(zip(cols, row, strict=True))
        tenant = data["tenant"]
        for col in spec.encrypted:
            if data[col] is not None:
                data[col] = self.cipher.decrypt(tenant, table, col, pk, data[col])
        return {"id": pk, **data}

    def rows_after(
        self, tenant: str, table: str, after_pk: int, limit: int | None
    ) -> list[tuple[int, dict[str, bytes | None]]]:
        """Encrypted columns of the tenant's rows with id > after_pk, ordered by id."""
        spec = self.spec(table)
        cols = ", ".join(spec.encrypted)
        sql = f"SELECT id, {cols} FROM {table} WHERE tenant = ? AND id > ? ORDER BY id"
        args: tuple[object, ...] = (tenant, after_pk)
        if limit is not None:
            sql += " LIMIT ?"
            args += (limit,)
        out = []
        for row in self.conn.execute(sql, args).fetchall():
            out.append((row[0], dict(zip(spec.encrypted, row[1:], strict=True))))
        return out

    def iter_ids(self, tenant: str, table: str) -> Iterator[int]:
        self.spec(table)
        for (pk,) in self.conn.execute(
            f"SELECT id FROM {table} WHERE tenant = ? ORDER BY id", (tenant,)
        ).fetchall():
            yield pk

    def count(self, tenant: str, table: str) -> int:
        self.spec(table)
        return self.conn.execute(
            f"SELECT COUNT(*) FROM {table} WHERE tenant = ?", (tenant,)
        ).fetchone()[0]

    def find_by_blind(self, tenant: str, table: str, column: str, value: str) -> list[int]:
        """Ids of the tenant's rows whose encrypted text `column` equals value."""
        spec = self.spec(table)
        if column not in spec.blind:
            raise RowsealError(f"{column!r} has no blind index in {table}")
        idx = spec.blind[column]
        probe = self.envelope.blind_index(tenant, table, column, value)
        rows = self.conn.execute(
            f"SELECT id FROM {table} WHERE tenant = ? AND {idx} = ? ORDER BY id", (tenant, probe)
        ).fetchall()
        return [r[0] for r in rows]
