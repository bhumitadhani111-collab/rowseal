import pytest

from rowseal.audit import verify_all
from rowseal.errors import KeyDestroyed
from rowseal.rotate import shred_tenant


def test_shred_makes_one_tenant_unreadable_and_leaves_the_others(seeded):
    world = seeded
    beta_ids = list(world.repo.iter_ids("beta", "employees"))
    world.repo.get("employees", beta_ids[0])  # warm the DEK cache first

    assert shred_tenant(world.envelope, "beta") is True

    for pk in beta_ids:
        with pytest.raises(KeyDestroyed):
            world.repo.get("employees", pk)
    for tenant in ("acme", "gamma"):
        for pk in world.repo.iter_ids(tenant, "employees"):
            assert world.repo.get("employees", pk)["tenant"] == tenant

    reports = {r.tenant: r for r in verify_all(world.repo, world.cipher)}
    assert (reports["beta"].rows, reports["beta"].key_destroyed, reports["beta"].ok) == (20, 20, 0)
    assert reports["beta"].shredded and not reports["acme"].shredded
    for tenant in ("acme", "gamma"):
        r = reports[tenant]
        assert (r.rows, r.ok, r.integrity_failed, r.key_destroyed) == (20, 20, 0, 0)


def test_shred_destroys_the_kek_and_records_an_audit_event(seeded):
    world = seeded
    shred_tenant(world.envelope, "beta")
    assert world.kms.versions("kek-beta") == {1: False}
    events = world.store.audit_events("beta")
    assert [e[2] for e in events][-1] == "tenant_shredded"
    assert events[-1][0] == 1_000  # the injected clock
    assert world.store.get_tenant("beta").shredded_at == 1_000
    assert all(d.wrapped is None for d in world.store.deks("beta"))


def test_shred_is_idempotent(seeded):
    assert shred_tenant(seeded.envelope, "beta") is True
    assert shred_tenant(seeded.envelope, "beta") is False
    events = [e[2] for e in seeded.store.audit_events("beta")]
    assert events.count("tenant_shredded") == 1


def test_a_shredded_tenant_cannot_encrypt_or_search(seeded):
    shred_tenant(seeded.envelope, "beta")
    with pytest.raises(KeyDestroyed):
        seeded.repo.insert("beta", "employees", {"salary": 1})
    with pytest.raises(KeyDestroyed):
        seeded.repo.find_by_blind("beta", "employees", "email", "a@b.example")


def test_shred_after_a_crash_between_kms_and_database_can_be_finished(seeded):
    world = seeded
    world.kms.destroy_kek("kek-beta")  # the KMS step happened, the bookkeeping did not
    world.envelope.cache.clear()  # the process restarted
    pk = next(world.repo.iter_ids("beta", "employees"))
    with pytest.raises(KeyDestroyed):
        world.repo.get("employees", pk)
    assert shred_tenant(world.envelope, "beta") is True
    assert world.store.get_tenant("beta").shredded_at is not None
