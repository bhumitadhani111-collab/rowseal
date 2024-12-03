from __future__ import annotations

import sqlite3
from dataclasses import dataclass

import pytest

from rowseal.budget import Budget
from rowseal.clock import ManualClock
from rowseal.envelope import Envelope
from rowseal.field import FieldCipher
from rowseal.fixtures import HR_SPECS, generate_employees, seed_database
from rowseal.kms import Kms, MemoryKms
from rowseal.repo import Repository
from rowseal.store import Store


@dataclass
class World:
    conn: sqlite3.Connection
    kms: Kms
    store: Store
    envelope: Envelope
    cipher: FieldCipher
    repo: Repository
    clock: ManualClock


def build_world(
    path: str = ":memory:",
    kms: Kms | None = None,
    *,
    budget: Budget | None = None,
    clock: ManualClock | None = None,
    cache_ttl: float = 300.0,
    schema: bool = True,
) -> World:
    conn = sqlite3.connect(path)
    kms = kms if kms is not None else MemoryKms()
    clock = clock or ManualClock(1_000)
    store = Store(conn)
    envelope = Envelope(kms, store, clock=clock, cache_ttl=cache_ttl, budget=budget)
    cipher = FieldCipher(envelope)
    repo = Repository(conn, envelope, cipher, HR_SPECS)
    if schema:
        store.create_schema()
        repo.create_schema()
        conn.commit()
    return World(conn, kms, store, envelope, cipher, repo, clock)


def small_employees(per_tenant: int):
    """The first `per_tenant` generated employees of each tenant."""
    seen: dict[str, int] = {}
    out = []
    for emp in generate_employees():
        seen[emp.tenant] = seen.get(emp.tenant, 0) + 1
        if seen[emp.tenant] <= per_tenant:
            out.append(emp)
    return out


@pytest.fixture
def make_world():
    """Factory for worlds; every connection is closed at teardown."""
    made: list[World] = []

    def factory(*args, **kwargs) -> World:
        world = build_world(*args, **kwargs)
        made.append(world)
        return world

    yield factory
    for world in made:
        world.conn.close()


@pytest.fixture
def seeded(make_world) -> World:
    """Three tenants with 20 employees each, in memory."""
    world = make_world()
    seed_database(world.repo, small_employees(20))
    return world
