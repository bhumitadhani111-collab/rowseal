import copy
import shutil

import pytest

from rowseal import format as fmt
from rowseal import rotate as rotate_module
from rowseal.envelope import Envelope
from rowseal.errors import RotationError
from rowseal.fixtures import seed_database
from rowseal.rotate import CrashInjected, FaultPlan, rotate_dek
from rowseal.store import Store
from tests.conftest import build_world, small_employees

BATCH = 6
ACME_ROWS = 20


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """A seeded file database and its KMS, copied for every run."""
    path = tmp_path_factory.mktemp("tpl") / "hr.db"
    world = build_world(str(path))
    seed_database(world.repo, small_employees(ACME_ROWS))
    world.conn.close()
    return path, world.kms


def decrypted_rows(world, tenant):
    return [world.repo.get("employees", pk) for pk in world.repo.iter_ids(tenant, "employees")]


def raw_blobs(world, tenant):
    return world.repo.rows_after(tenant, "employees", -1, None)


def check_finished(world, tenant, expected):
    assert decrypted_rows(world, tenant) == expected
    active = world.store.active_dek(tenant)
    for _, blobs in raw_blobs(world, tenant):
        assert {fmt.parse(b).dek_id for b in blobs.values()} == {active.dek_id}
    states = sorted(d.state for d in world.store.deks(tenant))
    assert states == ["active", "retired"]
    assert world.store.get_rotation(tenant) is None


def run_with_crash(template, tmp_path, label, **fault_kwargs):
    src, kms = template
    path = tmp_path / f"{label}.db"
    shutil.copy(src, path)
    kms = copy.deepcopy(kms)
    first = build_world(str(path), kms, schema=False)
    crashed = False
    result = None
    try:
        result = rotate_dek(
            first.repo, first.cipher, "acme", batch=BATCH, fault=FaultPlan(**fault_kwargs)
        )
    except CrashInjected:
        crashed = True
    finally:
        first.conn.close()  # the process "dies": uncommitted work is rolled back
    second = build_world(str(path), kms, schema=False)
    if crashed:
        result = rotate_dek(second.repo, second.cipher, "acme", batch=BATCH)
    return second, crashed, result


@pytest.fixture
def uninterrupted(template, tmp_path):
    world, crashed, result = run_with_crash(template, tmp_path, "clean")
    yield world, result
    world.conn.close()


def test_uninterrupted_rotation_rewrites_every_row_in_batches(uninterrupted):
    world, result = uninterrupted
    assert not result.resumed
    assert result.rows_rewritten == ACME_ROWS
    assert result.batches == 4  # 20 rows in batches of 6
    assert result.retired == 1
    originals = [e for e in small_employees(ACME_ROWS) if e.tenant == "acme"]
    expected = decrypted_rows(world, "acme")
    assert [r["salary"] for r in expected] == [e.salary for e in originals]
    assert [r["email"] for r in expected] == [e.email for e in originals]
    check_finished(world, "acme", expected)
    events = [e[2] for e in world.store.audit_events("acme")]
    assert events[-2:] == ["dek_rotation_started", "dek_rotation_completed"]


def test_other_tenants_are_not_modified(template, tmp_path):
    world, _, _ = run_with_crash(template, tmp_path, "others")
    src = build_world(str(template[0]), template[1], schema=False)
    try:
        for tenant in ("beta", "gamma"):
            assert raw_blobs(world, tenant) == raw_blobs(src, tenant)
    finally:
        world.conn.close()
        src.conn.close()


def test_crash_after_every_batch_commit_resumes_to_the_same_result(
    template, tmp_path, uninterrupted
):
    reference, _ = uninterrupted
    expected = decrypted_rows(reference, "acme")
    for n in range(1, 5):
        world, crashed, result = run_with_crash(template, tmp_path, f"c{n}", crash_after_commits=n)
        try:
            assert crashed
            assert result.resumed
            assert len(world.store.deks("acme")) == 2  # resuming never makes a third DEK
            check_finished(world, "acme", expected)
        finally:
            world.conn.close()


def test_crash_after_every_single_write_resumes_to_the_same_result(
    template, tmp_path, uninterrupted
):
    reference, _ = uninterrupted
    expected = decrypted_rows(reference, "acme")
    for n in range(1, ACME_ROWS + 1):
        world, crashed, result = run_with_crash(template, tmp_path, f"w{n}", crash_after_writes=n)
        try:
            assert crashed
            assert len(world.store.deks("acme")) == 2
            check_finished(world, "acme", expected)
        finally:
            world.conn.close()


def test_checkpoint_is_persisted_and_names_the_last_committed_row(template, tmp_path):
    src, kms = template
    path = tmp_path / "cp.db"
    shutil.copy(src, path)
    world = build_world(str(path), copy.deepcopy(kms), schema=False)
    with pytest.raises(CrashInjected):
        rotate_dek(
            world.repo, world.cipher, "acme", batch=BATCH, fault=FaultPlan(crash_after_commits=2)
        )
    world.conn.close()
    again = build_world(str(path), kms, schema=False)
    try:
        job = again.store.get_rotation("acme")
        assert (job.table_name, job.last_pk, job.rows_done) == ("employees", 12, 12)
        result = rotate_dek(again.repo, again.cipher, "acme", batch=BATCH)
        assert result.resumed_from == ("employees", 12)
        assert result.rows_rewritten == 8
    finally:
        again.conn.close()


def test_running_a_finished_rotation_again_is_a_fresh_rotation(uninterrupted):
    world, _ = uninterrupted
    expected = decrypted_rows(world, "acme")
    result = rotate_dek(world.repo, world.cipher, "acme", batch=BATCH)
    assert not result.resumed and result.rows_rewritten == ACME_ROWS
    check_finished_after_second(world, expected)


def check_finished_after_second(world, expected):
    assert decrypted_rows(world, "acme") == expected
    assert [d.state for d in world.store.deks("acme")].count("retired") == 2


def test_rotation_stops_on_a_row_that_fails_authentication(seeded):
    world = seeded
    acme_salary = world.repo.blob("employees", 1, "salary")
    world.repo.set_blob("employees", 2, "salary", acme_salary)
    world.conn.commit()
    with pytest.raises(RotationError, match="employees row 2 column salary"):
        rotate_dek(world.repo, world.cipher, "acme", batch=50)
    job = world.store.get_rotation("acme")
    assert job is not None  # the job stays resumable; old DEK is not retired
    assert {d.state for d in world.store.deks("acme")} == {"active", "decrypt_only"}


def test_batch_size_must_be_positive(seeded):
    with pytest.raises(ValueError):
        rotate_dek(seeded.repo, seeded.cipher, "acme", batch=0)


@pytest.fixture(scope="module")
def big_template(tmp_path_factory):
    """120 acme rows: three batches of 50 (50, 50, 20), so batch edges and a short tail are hit."""
    path = tmp_path_factory.mktemp("big") / "hr.db"
    world = build_world(str(path))
    seed_database(world.repo, small_employees(120))
    world.conn.close()
    return path, world.kms


def test_crash_on_larger_data_at_batch_edges_and_around_them(big_template, tmp_path):
    reference, _, _ = run_with_crash(big_template, tmp_path, "bigref")
    expected = decrypted_rows(reference, "acme")
    reference.conn.close()
    assert len(expected) == 120
    cases = [{"crash_after_commits": n} for n in (1, 2, 3)]
    cases += [{"crash_after_writes": n} for n in (1, 49, 50, 51, 99, 100, 101, 119, 120)]
    for i, kwargs in enumerate(cases):
        src, kms = big_template
        path = tmp_path / f"big{i}.db"
        shutil.copy(src, path)
        kms = copy.deepcopy(kms)
        first = build_world(str(path), kms, schema=False)
        with pytest.raises(CrashInjected):
            rotate_dek(first.repo, first.cipher, "acme", batch=50, fault=FaultPlan(**kwargs))
        first.conn.close()
        second = build_world(str(path), kms, schema=False)
        try:
            rotate_dek(second.repo, second.cipher, "acme", batch=50)
            assert len(second.store.deks("acme")) == 2
            check_finished(second, "acme", expected)
        finally:
            second.conn.close()


def crash_in(monkeypatch, target, name):
    """Make `target.name` die the way a killed process would: before it does anything."""

    def die(*args, **kwargs):
        raise CrashInjected(f"crash in {name}")

    monkeypatch.setattr(target, name, die)


@pytest.mark.parametrize(
    ("target", "name", "rotation_row_survives"),
    [
        (Store, "start_rotation", False),  # new DEK created, job row never written
        (rotate_module, "verify_tenant_on_dek", True),  # all batches committed, verify dies
        (Envelope, "retire_other_deks", True),  # verified, dies before retiring
        (Store, "end_rotation", True),  # retired in the open transaction, dies before the commit
    ],
)
def test_crash_in_start_or_finish_phases_resumes_to_the_same_result(
    template, tmp_path, uninterrupted, monkeypatch, target, name, rotation_row_survives
):
    reference, _ = uninterrupted
    expected = decrypted_rows(reference, "acme")
    src, kms = template
    path = tmp_path / f"{name}.db"
    shutil.copy(src, path)
    kms = copy.deepcopy(kms)
    first = build_world(str(path), kms, schema=False)
    with monkeypatch.context() as m:
        crash_in(m, target, name)
        with pytest.raises(CrashInjected):
            rotate_dek(first.repo, first.cipher, "acme", batch=BATCH)
    first.conn.close()  # uncommitted work is rolled back
    second = build_world(str(path), kms, schema=False)
    try:
        assert (second.store.get_rotation("acme") is not None) == rotation_row_survives
        result = rotate_dek(second.repo, second.cipher, "acme", batch=BATCH)
        assert result.resumed == rotation_row_survives
        assert len(second.store.deks("acme")) == 2  # a crash never leaves a third DEK
        check_finished(second, "acme", expected)
    finally:
        second.conn.close()
