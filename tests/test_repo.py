import pytest

from rowseal.errors import RowsealError
from rowseal.fixtures import generate_employees
from rowseal.repo import TableSpec


def test_insert_and_get_round_trip_with_types(seeded):
    emp = next(e for e in generate_employees() if e.tenant == "acme")
    row = seeded.repo.get("employees", 1)
    assert row["tenant"] == "acme"
    assert row["full_name"] == emp.full_name
    assert row["salary"] == emp.salary and isinstance(row["salary"], int)
    assert row["national_id"] == emp.national_id
    assert row["email"] == emp.email


def test_encrypted_columns_do_not_hold_plaintext(seeded):
    emp = next(e for e in generate_employees() if e.tenant == "acme")
    raw = seeded.conn.execute(
        "SELECT national_id, iban, email FROM employees WHERE id = 1"
    ).fetchone()
    assert emp.national_id.encode() not in raw[0]
    assert emp.iban.encode() not in raw[1]
    assert emp.email.encode() not in raw[2]


def test_blind_index_finds_exactly_the_matching_employee(seeded):
    wanted = seeded.repo.get("employees", 7)
    hits = seeded.repo.find_by_blind("acme", "employees", "email", wanted["email"])
    assert hits == [7]
    assert seeded.repo.find_by_blind("acme", "employees", "email", wanted["email"].upper()) == [7]
    assert seeded.repo.find_by_blind("acme", "employees", "email", "nobody@acme.example") == []


def test_same_email_in_two_tenants_has_different_index_values(seeded):
    a = seeded.repo.insert("acme", "employees", {"email": "shared@x.example"})
    b = seeded.repo.insert("beta", "employees", {"email": "shared@x.example"})
    idx = dict(
        seeded.conn.execute("SELECT id, email_idx FROM employees WHERE id IN (?, ?)", (a, b))
    )
    assert len(idx[a]) == 16 and len(idx[b]) == 16
    assert idx[a] != idx[b]
    assert seeded.repo.find_by_blind("acme", "employees", "email", "shared@x.example") == [a]
    assert seeded.repo.find_by_blind("beta", "employees", "email", "shared@x.example") == [b]


def test_blind_index_key_is_separate_from_the_dek(seeded):
    dek = seeded.envelope.dek_for_encrypt("acme")
    key = seeded.envelope._blind_key("acme")
    assert key != dek.key and len(key) == 32


def test_null_encrypted_values_stay_null(seeded):
    pk = seeded.repo.insert("acme", "employees", {"full_name": "No Salary"})
    assert seeded.repo.get("employees", pk)["salary"] is None


def test_unknown_table_and_column_are_rejected(seeded):
    with pytest.raises(RowsealError):
        seeded.repo.insert("acme", "nope", {})
    with pytest.raises(RowsealError):
        seeded.repo.insert("acme", "employees", {"bogus": 1})


def test_table_spec_validates_identifiers():
    with pytest.raises(ValueError):
        TableSpec("bad name")
    with pytest.raises(ValueError):
        TableSpec("t", encrypted=("a",), blind={"b": "b_idx"})


def test_blob_and_find_by_blind_reject_columns_that_do_not_qualify(seeded):
    with pytest.raises(RowsealError, match="not an encrypted column"):
        seeded.repo.blob("employees", 1, "id")
    with pytest.raises(RowsealError, match="not an encrypted column"):
        seeded.repo.blob("employees", 1, "id; DROP TABLE employees")
    with pytest.raises(RowsealError, match="no blind index"):
        seeded.repo.find_by_blind("acme", "employees", "salary", "x")
    with pytest.raises(RowsealError, match="no blind index"):
        seeded.repo.find_by_blind("acme", "employees", "nope", "x")


def test_insert_takes_the_write_lock_before_choosing_an_id(make_world, tmp_path):
    world = make_world(str(tmp_path / "w.db"))
    world.envelope.create_tenant("acme")
    world.conn.commit()
    seen: list[str] = []
    world.conn.set_trace_callback(seen.append)
    pk = world.repo.insert("acme", "employees", {"full_name": "A B", "email": "a@acme.example"})
    world.conn.set_trace_callback(None)
    assert pk == 1
    assert seen[0] == "BEGIN IMMEDIATE"
    assert next(i for i, q in enumerate(seen) if "MAX(id)" in q) > 0


def test_second_connection_gets_the_next_id_not_a_collision(make_world, tmp_path):
    path = str(tmp_path / "w.db")
    first = make_world(path)
    first.envelope.create_tenant("acme")
    first.conn.commit()
    second = make_world(path, first.kms, schema=False)
    ids = [
        first.repo.insert("acme", "employees", {"full_name": "A"}),
        second.repo.insert("acme", "employees", {"full_name": "B"}),
        first.repo.insert("acme", "employees", {"full_name": "C"}),
    ]
    assert ids == [1, 2, 3]


def test_a_failed_insert_does_not_keep_the_write_lock(make_world, tmp_path):
    world = make_world(str(tmp_path / "w.db"))
    world.envelope.create_tenant("acme")
    world.conn.commit()
    with pytest.raises(Exception):  # noqa: B017 - any failure after the lock is taken
        world.repo.insert("ghost", "employees", {"full_name": "X", "salary": 1})
    assert not world.conn.in_transaction
