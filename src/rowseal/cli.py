"""Command line interface: init, demo, rotate-kek, rotate-dek, shred, verify."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import typer

from rowseal.audit import verify_all
from rowseal.envelope import Envelope
from rowseal.errors import RowsealError
from rowseal.field import FieldCipher
from rowseal.fixtures import HR_SPECS, TENANT_SIZES, plant_faults, seed_database
from rowseal.kms import FileKms, passphrase_from_env
from rowseal.repo import Repository
from rowseal.rotate import CrashInjected, FaultPlan, rotate_dek, rotate_kek, shred_tenant
from rowseal.store import Store

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Per-tenant field encryption.")

KMS_FILE = "kms.json"
DB_FILE = "hr.db"


@dataclass
class Session:
    envelope: Envelope
    repo: Repository
    cipher: FieldCipher
    store: Store


def _directory(ctx: typer.Context) -> Path:
    return ctx.obj["dir"]


@app.callback()
def main(
    ctx: typer.Context,
    directory: Path = typer.Option(
        Path("rowseal-data"),
        "--dir",
        envvar="ROWSEAL_DIR",
        help="Directory with kms.json and hr.db.",
    ),
) -> None:
    ctx.obj = {"dir": directory}


def _build(conn: sqlite3.Connection, kms: FileKms) -> Session:
    store = Store(conn)
    envelope = Envelope(kms, store)
    cipher = FieldCipher(envelope)
    return Session(envelope, Repository(conn, envelope, cipher, HR_SPECS), cipher, store)


@contextmanager
def _session(directory: Path, *, create: bool = False) -> Iterator[Session]:
    kms_path, db_path = directory / KMS_FILE, directory / DB_FILE
    conn = None
    created = completed = False
    try:
        passphrase = passphrase_from_env()
        if create:
            if kms_path.exists() or db_path.exists():
                raise RowsealError(f"{directory} already holds a rowseal setup")
            created = True
            directory.mkdir(parents=True, exist_ok=True)
            kms = FileKms.create(kms_path, passphrase)
        else:
            if not kms_path.exists() or not db_path.exists():
                raise RowsealError(f"no rowseal setup in {directory}; run `rowseal init` first")
            kms = FileKms.open(kms_path, passphrase)
        conn = sqlite3.connect(db_path)
        session = _build(conn, kms)
        if create:
            session.store.create_schema()
            session.repo.create_schema()
            conn.commit()
        yield session
        completed = True
    except RowsealError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from None
    finally:
        if conn is not None:
            conn.close()
        if created and not completed:
            # a failed init or demo leaves nothing behind, so it can simply be run again
            for leftover in (kms_path, kms_path.with_name(KMS_FILE + ".tmp"), db_path):
                leftover.unlink(missing_ok=True)
            db_path.with_name(DB_FILE + "-journal").unlink(missing_ok=True)


@app.command()
def init(
    ctx: typer.Context,
    tenant: list[str] = typer.Option([], "--tenant", help="Tenant to create (repeatable)."),
) -> None:
    """Create the KMS file and an empty database."""
    with _session(_directory(ctx), create=True) as s:
        for name in tenant:
            s.envelope.create_tenant(name)
        s.store.conn.commit()
    typer.echo(f"created {_directory(ctx) / KMS_FILE} and {_directory(ctx) / DB_FILE}")


@app.command()
def demo(
    ctx: typer.Context,
    plant: bool = typer.Option(True, "--plant/--no-plant", help="Plant two corrupted rows."),
) -> None:
    """Seed an HR database with 3 tenants and 400 employees."""
    with _session(_directory(ctx), create=True) as s:
        seed_database(s.repo)
        sizes = ", ".join(f"{t} {n}" for t, n in TENANT_SIZES.items())
        typer.echo(
            f"seeded {len(TENANT_SIZES)} tenants, {sum(TENANT_SIZES.values())} employees ({sizes})"
        )
        if plant:
            faults = plant_faults(s.repo)
            for f in faults:
                typer.echo(f"planted fault: employees row {f.row_id} {f.column}: {f.description}")


@app.command("rotate-kek")
def rotate_kek_cmd(ctx: typer.Context, tenant: str = typer.Option(..., "--tenant")) -> None:
    """Rotate a tenant's KEK and re-wrap its DEKs without touching data rows."""
    with _session(_directory(ctx)) as s:
        r = rotate_kek(s.envelope, tenant)
    typer.echo(f"tenant {tenant}: KEK version {r.old_version} -> {r.new_version}")
    typer.echo(f"  re-wrapped {r.rewrapped} keys, data rows untouched")
    typer.echo(f"  destroyed old KEK versions: {r.destroyed_versions or 'none'}")


@app.command("rotate-dek")
def rotate_dek_cmd(
    ctx: typer.Context,
    tenant: str = typer.Option(..., "--tenant"),
    batch: int = typer.Option(50, "--batch", min=1),
    crash_after: int | None = typer.Option(
        None, "--crash-after", min=1, help="Simulate a crash after this many batch commits."
    ),
) -> None:
    """Re-encrypt a tenant's rows under a new DEK; run again to resume after a crash."""
    plan = FaultPlan(crash_after_commits=crash_after)
    with _session(_directory(ctx)) as s:
        try:
            r = rotate_dek(s.repo, s.cipher, tenant, batch=batch, fault=plan)
        except CrashInjected as exc:
            job = s.store.get_rotation(tenant)
            typer.echo(f"tenant {tenant}: simulated crash ({exc})")
            if job is not None:
                typer.echo(
                    f"  checkpoint: {job.table_name} row {job.last_pk}, "
                    f"{job.rows_done} rows scanned"
                )
            typer.echo("  run the same command again to resume")
            raise typer.Exit(3) from None
    if r.resumed and r.resumed_from is not None:
        typer.echo(f"tenant {tenant}: resumed from {r.resumed_from[0]} row {r.resumed_from[1]}")
    else:
        typer.echo(f"tenant {tenant}: new DEK {r.new_dek_id.hex()[:8]}")
    rows = "row" if r.rows_rewritten == 1 else "rows"
    batches = "batch" if r.batches == 1 else "batches"
    typer.echo(f"  rewrote {r.rows_rewritten} {rows} in {r.batches} {batches}")
    typer.echo(f"  verification passed, retired {r.retired} old DEK(s)")


@app.command()
def shred(ctx: typer.Context, tenant: str = typer.Option(..., "--tenant")) -> None:
    """Destroy a tenant's KEK. Its data can never be read again."""
    with _session(_directory(ctx)) as s:
        done = shred_tenant(s.envelope, tenant)
    typer.echo(f"tenant {tenant}: KEK destroyed" if done else f"tenant {tenant}: already shredded")


@app.command()
def verify(ctx: typer.Context) -> None:
    """Decrypt every encrypted value and report per tenant. Exits 1 on integrity failures."""
    with _session(_directory(ctx)) as s:
        reports = verify_all(s.repo, s.cipher)
    header = ("tenant", "status", "rows", "ok", "integrity", "destroyed")
    lines = [header] + [
        (
            r.tenant,
            "shredded" if r.shredded else "active",
            str(r.rows),
            str(r.ok),
            str(r.integrity_failed),
            str(r.key_destroyed),
        )
        for r in reports
    ]
    widths = [max(len(row[i]) for row in lines) for i in range(len(header))]
    for row in lines:
        typer.echo("  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)).rstrip())
    failed = [(r.tenant, *f) for r in reports for f in r.failures]
    for tenant, table, pk, col, error in failed:
        typer.echo(f"FAIL {tenant} {table} row {pk} {col}: {error}")
    if failed:
        raise typer.Exit(1)
