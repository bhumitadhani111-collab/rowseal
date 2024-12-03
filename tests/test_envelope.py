import pytest

from rowseal.budget import Budget
from rowseal.envelope import Secret
from rowseal.errors import BudgetExceeded, KmsError
from rowseal.format import parse
from rowseal.kms import MemoryKms


class CountingKms(MemoryKms):
    def __init__(self):
        super().__init__()
        self.unwraps = 0

    def unwrap(self, *args, **kwargs):
        self.unwraps += 1
        return super().unwrap(*args, **kwargs)


def test_dek_cache_hits_until_ttl_then_unwraps_again(make_world):
    kms = CountingKms()
    world = make_world(kms=kms, cache_ttl=60)
    world.envelope.create_tenant("acme")
    world.conn.commit()
    blob = world.cipher.encrypt("acme", "t", "c", 1, "v")
    world.envelope.cache.clear()

    world.cipher.decrypt("acme", "t", "c", 1, blob)
    world.cipher.decrypt("acme", "t", "c", 1, blob)
    assert kms.unwraps == 1
    world.clock.advance(59)
    world.cipher.decrypt("acme", "t", "c", 1, blob)
    assert kms.unwraps == 1
    world.clock.advance(2)
    world.cipher.decrypt("acme", "t", "c", 1, blob)
    assert kms.unwraps == 2


def test_dek_is_wrapped_at_rest_and_bound_to_its_id(make_world):
    world = make_world()
    dek = world.envelope.create_tenant("acme")
    rec = world.store.get_dek(dek.dek_id)
    assert dek.key not in rec.wrapped
    assert rec.state == "active" and rec.kek_version == 1
    assert len(dek.key) == 32


def test_budget_of_50_rolls_over_on_the_51st_encryption(make_world):
    world = make_world(budget=Budget(limit=50))
    world.envelope.create_tenant("acme")
    ids = [parse(world.cipher.encrypt("acme", "t", "c", i, "v")).dek_id for i in range(51)]
    assert len(set(ids[:50])) == 1
    assert ids[50] != ids[0]
    states = {d.dek_id: d.state for d in world.store.deks("acme")}
    assert states[ids[0]] == "decrypt_only" and states[ids[50]] == "active"
    assert world.store.get_dek(ids[0]).uses == 50
    assert [e[2] for e in world.store.audit_events("acme")].count("dek_rollover") == 1


def test_budget_counter_survives_a_restart(make_world, tmp_path):
    path = str(tmp_path / "db.sqlite")
    kms = MemoryKms()
    first = make_world(path, kms, budget=Budget(limit=3))
    first.envelope.create_tenant("acme")
    for i in range(2):
        first.cipher.encrypt("acme", "t", "c", i, "v")
    first.conn.commit()
    second = make_world(path, kms, budget=Budget(limit=3), schema=False)
    a = parse(second.cipher.encrypt("acme", "t", "c", 5, "v")).dek_id
    b = parse(second.cipher.encrypt("acme", "t", "c", 6, "v")).dek_id
    assert a != b  # one use left after two before the restart


def test_two_writers_share_one_counter(make_world, tmp_path):
    path = str(tmp_path / "db.sqlite")
    kms = MemoryKms()
    a = make_world(path, kms, budget=Budget(limit=4))
    a.envelope.create_tenant("acme")
    a.conn.commit()
    b = make_world(path, kms, budget=Budget(limit=4), schema=False)
    first = parse(a.cipher.encrypt("acme", "t", "c", 0, "v")).dek_id  # both load the DEK now
    a.conn.commit()
    ids = [first]
    for i, writer in enumerate([b, a, b, a, b], start=1):
        ids.append(parse(writer.cipher.encrypt("acme", "t", "c", i, "v")).dek_id)
        writer.conn.commit()
    assert len(set(ids[:4])) == 1  # four uses across both writers fill the DEK
    assert ids[4] != ids[0]  # the fifth use, from either process, rolled over
    assert a.store.get_dek(ids[0]).uses == 4


def test_encrypt_with_refuses_past_the_limit(make_world):
    world = make_world(budget=Budget(limit=2))
    dek = world.envelope.create_tenant("acme")
    world.cipher.encrypt_with(dek, "t", "c", 1, "a")
    world.cipher.encrypt_with(dek, "t", "c", 2, "b")
    with pytest.raises(BudgetExceeded):
        world.cipher.encrypt_with(dek, "t", "c", 3, "c")


def test_budget_default_is_two_to_the_32_and_limit_is_validated():
    assert Budget().limit == 2**32
    with pytest.raises(ValueError):
        Budget(limit=0)


def test_ten_thousand_encryptions_use_unique_nonces(make_world):
    world = make_world()
    world.envelope.create_tenant("acme")
    blobs = [world.cipher.encrypt("acme", "t", "c", 1, "same") for _ in range(10_000)]
    parsed = [parse(b) for b in blobs]
    assert len({p.nonce for p in parsed}) == 10_000
    assert len({p.dek_id for p in parsed}) == 1


def test_unknown_tenant_is_refused(make_world):
    world = make_world()
    with pytest.raises(KmsError, match="unknown tenant"):
        world.cipher.encrypt("nobody", "t", "c", 1, "v")


def test_repr_of_keys_does_not_show_key_bytes(make_world):
    world = make_world()
    dek = world.envelope.create_tenant("acme")
    blind = world.envelope._blind_key("acme")
    for obj in (dek, world.envelope.cache.get(dek.dek_id), Secret("acme", dek.key)):
        text = repr(obj)
        assert dek.key.hex() not in text and repr(dek.key) not in text and "key=" not in text
    assert "acme" in repr(dek) and repr(blind) not in repr(dek)


def test_an_encryption_costs_three_statements(make_world):
    world = make_world()
    world.envelope.create_tenant("acme")
    world.cipher.encrypt("acme", "t", "c", 1, "warm")  # warm the DEK cache
    seen: list[str] = []
    world.conn.set_trace_callback(seen.append)
    world.cipher.encrypt("acme", "t", "c", 2, "v")
    world.conn.set_trace_callback(None)
    # tenant liveness check, active DEK row, then one atomic counter UPDATE (no read-back)
    assert len(seen) == 3
    assert seen[2].startswith("UPDATE rowseal_deks SET uses = uses + 1")
