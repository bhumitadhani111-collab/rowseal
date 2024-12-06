from rowseal import format as fmt
from rowseal.audit import verify_all
from rowseal.fixtures import TENANT_SIZES, generate_employees, plant_faults, seed_database


def test_generator_is_deterministic_and_sized():
    a, b = generate_employees(), generate_employees()
    assert a == b
    assert len(a) == 400 == sum(TENANT_SIZES.values())
    assert generate_employees(seed=8) != a
    assert all(e.iban.startswith("XX") and e.national_id.startswith("NX-") for e in a)
    assert all(e.email.endswith(f"@{e.tenant}.example") for e in a)
    assert len({e.email for e in a}) == 400


def test_full_demo_database_verifies_clean_without_planting(make_world):
    world = make_world()
    seed_database(world.repo)
    reports = {r.tenant: r for r in verify_all(world.repo, world.cipher)}
    assert {t: (r.rows, r.ok) for t, r in reports.items()} == {
        "acme": (150, 150),
        "beta": (140, 140),
        "gamma": (110, 110),
    }


def test_the_two_planted_rows_fail_verification_and_are_reported_by_row_id(make_world):
    world = make_world()
    seed_database(world.repo)
    faults = plant_faults(world.repo)
    reports = {r.tenant: r for r in verify_all(world.repo, world.cipher)}

    assert [(f.row_id, f.column) for f in faults] == [(291, "salary"), (292, "iban")]
    assert reports["gamma"].failures == [
        ("employees", 291, "salary", "IntegrityError"),
        ("employees", 292, "iban", "IntegrityError"),
    ]
    assert (reports["gamma"].rows, reports["gamma"].ok, reports["gamma"].integrity_failed) == (
        110,
        108,
        2,
    )
    assert reports["acme"].ok == 150 and reports["beta"].ok == 140


def test_planted_header_really_names_another_tenants_dek(make_world):
    world = make_world()
    seed_database(world.repo)
    plant_faults(world.repo)
    named = fmt.parse(world.repo.blob("employees", 292, "iban")).dek_id
    assert world.store.get_dek(named).tenant == "acme"


def test_format_error_counts_as_an_integrity_failure(seeded):
    seeded.repo.set_blob("employees", 3, "iban", b"garbage")
    seeded.conn.commit()
    reports = {r.tenant: r for r in verify_all(seeded.repo, seeded.cipher)}
    assert reports["acme"].failures == [("employees", 3, "iban", "FormatError")]
    assert reports["acme"].integrity_failed == 1
