from rowseal.rotate import rotate_kek


def snapshot(conn):
    return conn.execute("SELECT * FROM employees ORDER BY id").fetchall()


def test_kek_rotation_rewraps_deks_without_touching_data_rows(seeded):
    world = seeded
    world.envelope.new_dek("acme")  # a second DEK to re-wrap
    world.conn.commit()
    before = snapshot(world.conn)
    statements: list[str] = []
    world.conn.set_trace_callback(statements.append)

    result = rotate_kek(world.envelope, "acme")

    world.conn.set_trace_callback(None)
    assert not [
        s for s in statements if "employees" in s.lower() and not s.lower().startswith("select")
    ]
    assert snapshot(world.conn) == before
    assert (result.old_version, result.new_version) == (1, 2)
    assert result.rewrapped == 3  # two DEKs and the blind index key
    assert result.destroyed_versions == [1]
    assert world.kms.versions("kek-acme") == {1: False, 2: True}
    assert {d.kek_version for d in world.store.deks("acme")} == {2}


def test_every_row_still_decrypts_after_the_old_kek_is_destroyed(seeded):
    world = seeded
    rotate_kek(world.envelope, "acme")
    world.envelope.cache.clear()
    for pk in world.repo.iter_ids("acme", "employees"):
        assert world.repo.get("employees", pk)["tenant"] == "acme"
    email = world.repo.get("employees", 3)["email"]
    assert world.repo.find_by_blind("acme", "employees", "email", email) == [3]


def test_other_tenants_keks_are_untouched(seeded):
    rotate_kek(seeded.envelope, "acme")
    assert seeded.kms.current_version("kek-beta") == 1
    assert seeded.kms.versions("kek-beta") == {1: True}


def test_rotation_is_audited_and_can_repeat(seeded):
    rotate_kek(seeded.envelope, "acme")
    second = rotate_kek(seeded.envelope, "acme")
    assert (second.old_version, second.new_version) == (2, 3)
    assert second.destroyed_versions == [2]
    events = [e[2] for e in seeded.store.audit_events("acme")]
    assert events.count("kek_rotated") == 2
