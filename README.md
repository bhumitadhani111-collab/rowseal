# rowseal

[![CI](https://github.com/bhumitadhani111-collab/rowseal/actions/workflows/ci.yml/badge.svg)](https://github.com/bhumitadhani111-collab/rowseal/actions/workflows/ci.yml)

![rowseal](assets/hero.png)

rowseal is a Python library and CLI for per-tenant envelope encryption of database fields. Each tenant has its own key-encryption key (KEK) and data-encryption keys (DEKs), every value is sealed with AES-256-GCM whose associated data names the tenant, table, column and row, and keys can be rotated or destroyed without taking the database offline. The storage layer is SQLite; the KMS is an interface with an in-memory fake and a file-backed implementation.

## The problem

A multi-tenant HR system stores national IDs, salaries and bank details for many customers in one database. Enterprise customers ask for their own keys, rotation, and deletion by key destruction when the contract ends. Home-grown field encryption usually fails in two ways. First, the ciphertext is not bound to its row: a buggy job or an attacker with write access can copy one employee's encrypted salary onto another employee, or one tenant's onto another's, and the application decrypts it without complaint. Second, a rotation job that crashes halfway leaves some rows under the old key and some under the new one, with no record of which.

rowseal binds each ciphertext to its location through AEAD associated data, and makes rotation a checkpointed, idempotent job that is tested by crashing it at every commit and every write. All data in this repository is synthetic: three invented companies, 400 invented employees, ID numbers in an invented format, bank accounts with the invented country code `XX`.

## How it works

```mermaid
flowchart LR
    app["Application write<br/>(tenant, table, column, row id, value)"] --> aad["Canonical AAD<br/>length-prefixed fields"]
    aad --> gcm["AES-256-GCM<br/>tenant DEK, random 96-bit nonce"]
    gcm --> row[("SQLite row<br/>magic, versions, DEK id,<br/>nonce, ciphertext, tag")]
    budget["Per-DEK budget<br/>rollover at the limit"] --> gcm
    kms["KMS<br/>tenant KEK versions"] -- "wraps and unwraps" --> deks[("Wrapped DEKs<br/>and blind-index key")]
    deks -- "TTL cache" --> gcm
    rot["Rotation and shred jobs<br/>checkpoint per batch"] -- "re-encrypt rows" --> row
    rot -- "re-wrap DEKs, destroy KEK" --> kms
    rot --> chk[("Checkpoints<br/>and audit log")]
    chk -- "resume" --> rot
```

* `rowseal.format` defines the ciphertext layout: magic, format version, KEK id and version, DEK id, 96-bit nonce, ciphertext and tag. The parser is strict and raises `FormatError` on anything else.
* `rowseal.aad` builds the associated data from (tenant, table, column, primary key, format version), each field with a 4-byte length prefix.
* `rowseal.kms` has the `Kms` interface, `MemoryKms`, and `FileKms`, whose KEKs are encrypted under a master key derived with scrypt from the passphrase in `ROWSEAL_PASSPHRASE`.
* `rowseal.envelope` creates tenants, wraps DEKs under the tenant KEK, caches unwrapped DEKs by DEK id with a TTL on an injected clock, and computes the blind index.
* `rowseal.field` and `rowseal.repo` are the encrypt/decrypt API and a SQLite repository that declares which columns of a table are encrypted.
* `rowseal.budget` holds the per-DEK limit (default 2^32, the NIST SP 800-38D limit for random nonces). The count lives in the database and is advanced by an atomic `uses = uses + 1` guarded by the limit, so several writer processes share one count and the limit forces a new DEK.
* `rowseal.rotate` implements KEK rotation, resumable DEK rotation and crypto-shredding. `rowseal.audit` is the decrypt-all check behind `rowseal verify`.

## Quick start

Python 3.12 or newer.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

export ROWSEAL_PASSPHRASE='choose a passphrase'
rowseal demo                                           # 3 tenants, 400 employees, 2 planted faults
rowseal verify                                         # decrypt everything, report per tenant
rowseal rotate-dek --tenant acme --batch 50 --crash-after 2   # simulate a crash
rowseal rotate-dek --tenant acme --batch 50            # resume
rowseal rotate-kek --tenant beta
rowseal shred --tenant beta
```

State lives in `./rowseal-data` (`kms.json` and `hr.db`); use `--dir` or `ROWSEAL_DIR` to change it. `rowseal init [--tenant NAME]...` creates an empty setup, and `rowseal demo --no-plant` seeds the same data without the two corrupted rows.

Using the library:

```python
import sqlite3
from rowseal.envelope import Envelope
from rowseal.field import FieldCipher
from rowseal.kms import MemoryKms
from rowseal.store import Store

conn = sqlite3.connect(":memory:")
store = Store(conn)
store.create_schema()
envelope = Envelope(MemoryKms(), store)
envelope.create_tenant("acme")
cipher = FieldCipher(envelope)

blob = cipher.encrypt("acme", "employees", "salary", 42, 73_500)
cipher.decrypt("acme", "employees", "salary", 42, blob)  # 73500
cipher.decrypt("acme", "employees", "salary", 43, blob)  # raises IntegrityError
```

## Example output

Real output of `rowseal demo`, a DEK rotation for `acme` that crashes after its second batch commit and is then resumed, a KEK rotation and a crypto-shred for `beta`, and the final `rowseal verify` audit. The two failures in `gamma` are the planted rows: row 291 holds a salary ciphertext copied from an acme row, and row 292 has a header edited to name an acme DEK.

```text
$ rowseal demo
seeded 3 tenants, 400 employees (acme 150, beta 140, gamma 110)
planted fault: employees row 291 salary: ciphertext copied from an acme row
planted fault: employees row 292 iban: header edited to point at an acme DEK
(exit 0)
$ rowseal rotate-dek --tenant acme --batch 50 --crash-after 2
tenant acme: simulated crash (crash after batch commit 2)
  checkpoint: employees row 100, 100 rows scanned
  run the same command again to resume
(exit 3)
$ rowseal rotate-dek --tenant acme --batch 50
tenant acme: resumed from employees row 100
  rewrote 50 rows in 1 batch
  verification passed, retired 1 old DEK(s)
(exit 0)
$ rowseal rotate-kek --tenant beta
tenant beta: KEK version 1 -> 2
  re-wrapped 2 keys, data rows untouched
  destroyed old KEK versions: [1]
(exit 0)
$ rowseal shred --tenant beta
tenant beta: KEK destroyed
(exit 0)
$ rowseal verify
tenant  status    rows  ok   integrity  destroyed
acme    active    150   150  0          0
beta    shredded  140   0    0          140
gamma   active    110   108  2          0
FAIL gamma employees row 291 salary: IntegrityError
FAIL gamma employees row 292 iban: IntegrityError
(exit 1)
```

## Design decisions

* **Associated data instead of row checks in application code.** Binding (tenant, table, column, primary key) into the GCM tag means a moved ciphertext fails authentication wherever it is read, with no reliance on the caller. The cost is that a primary key can never change in place: updating an id means re-encrypting the row. Length prefixes are used instead of a separator because plain concatenation is ambiguous (`("t1", "2x")` and `("t12", "x")` give the same bytes); a test shows the collision.
* **The ciphertext header is a hint, not an authority.** It carries the KEK id and version for diagnostics, but decryption resolves keys through the DEK record. That is what lets KEK rotation re-wrap DEKs with zero writes to data rows. The KEK id is still checked against the DEK record, and the DEK's tenant must match the caller's tenant, which is why a header edited to name another tenant's DEK fails before any decryption.
* **Rotation commits a batch and its checkpoint in one transaction.** A crash loses at most the open batch, rows already under the new DEK are skipped on resume, and the old DEK is retired only after a full verification pass decrypts every value. The cost is one transaction per batch; writers that insert during rotation use the new DEK because it is already the active one.
* **Rotation counts scanned rows and rewritten rows separately.** The checkpoint stores the last row id and how many rows have been scanned, including rows that were already under the new DEK. The summary line reports the rows rewritten and batches committed by that run only, so a resumed run reports fewer rows than the checkpoint total.
* **One unreadable row blocks DEK rotation for its tenant.** A row that fails to parse or authenticate (such as the planted `gamma` rows) makes `rotate-dek` stop with a `RotationError` naming it, on every run, until the row is repaired or removed. There is no skip or quarantine path, because retiring the old DEK with an unreadable row left behind would destroy the only key that might still read it. The checkpoint and old DEK are kept, so nothing is lost by the failure.
* **Crypto-shredding destroys the KEK, not the data.** Ciphertext stays in the table and backups, and becomes unreadable once every KEK version is destroyed. The shred is two steps (destroy in the KMS, then mark the tenant and write the audit event) and can be re-run if the process dies between them. Backups of the KMS file taken before the shred would defeat it, so they must follow the same retention rule.
* **Blind index for equality search on email.** HMAC-SHA256 under a per-tenant key that is separate from the DEKs, truncated to 16 bytes. It supports exact lookups only, and an index value reveals whether two rows in the same tenant share an email; different tenants produce unrelated values for the same address.
* **The KEK store is written owner-only and durably.** `kms.json` is created with mode 0600, flushed with fsync, and renamed over the previous file, so a crash leaves either the old or the new file. Failed `init` and `demo` runs remove the files they created, so they can be repeated.
* **Row ids come from `MAX(id) + 1` under a write lock.** `Repository.insert` opens an immediate transaction before choosing the id, so concurrent writers wait for each other (SQLite's busy timeout applies) instead of colliding. Inserts inside a caller's own transaction use that transaction's lock.
* **A per-DEK counter, not a probabilistic argument.** With random 96-bit nonces a key should encrypt at most 2^32 values. The counter is stored with the DEK, so a restart does not reset it, and a spent DEK is replaced by a new active DEK while the old one remains decrypt-only.

## Testing

```bash
pytest -q
```

110 tests, a few seconds on a laptop. They include a 300-case Hypothesis property that moves a ciphertext to another tenant, table, column or primary key and requires `IntegrityError` every time (a separate test checks the tenant field of the AAD on its own, with one shared key), a two-writer test that shows the per-DEK count is shared, and crash tests that stop DEK rotation after each of the 4 batch commits and after each of 20 single writes, then again on 120 rows at the batch edges, and inside the start (before the job row is written) and finish (verification, retirement, final commit) phases, restart from a fresh connection, and compare the result with an uninterrupted run. The CLI tests run with `COLUMNS=80`, strip ANSI codes and collapse whitespace before asserting.

Lint and format: `ruff check .` and `ruff format --check .`.

## Project layout

```text
src/rowseal/
  aad.py        canonical associated data, plus the naive form kept for a test
  audit.py      decrypt-all verification per tenant
  budget.py     per-DEK limit (the count is in the database)
  clock.py      system and manual clocks
  cli.py        init, demo, rotate-kek, rotate-dek, shred, verify
  envelope.py   tenants, DEK wrapping, TTL cache, blind index
  errors.py     exception hierarchy
  field.py      encrypt and decrypt single values
  fixtures.py   seeded synthetic HR data and fault planting
  format.py     ciphertext layout and strict parser
  kms.py        Kms interface, MemoryKms, FileKms
  repo.py       SQLite repository with declared encrypted columns
  rotate.py     KEK rotation, resumable DEK rotation, crypto-shred
  store.py      SQLite tables for keys, checkpoints and the audit log
tests/          pytest and Hypothesis suites
```

## License

MIT

## Maintainer

Maintained by **Bhumi Ashokbhai Tadhani**.

- **Email:** [bhumiat32@gmail.com](mailto:bhumiat32@gmail.com)
- **LinkedIn:** [linkedin.com/in/b-t-0135823aa](https://www.linkedin.com/in/b-t-0135823aa)