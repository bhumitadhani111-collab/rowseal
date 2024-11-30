"""Synthetic HR data: three fictional tenant companies and 400 employees, from a seeded generator.

Everything is invented. National IDs use the made-up format `NX-<4 digits>-<4 digits>-<letter>`,
bank accounts use the invented country code `XX`, and emails sit under the reserved `.example` TLD.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from rowseal import format as fmt
from rowseal.repo import Repository, TableSpec

EMPLOYEES = TableSpec(
    name="employees",
    plain={"full_name": "TEXT", "department": "TEXT"},
    encrypted=("national_id", "salary", "iban", "email"),
    blind={"email": "email_idx"},
)
HR_SPECS = [EMPLOYEES]

TENANT_SIZES = {"acme": 150, "beta": 140, "gamma": 110}

FIRST = [
    "Aiko",
    "Bruno",
    "Chidi",
    "Dara",
    "Elif",
    "Farid",
    "Greta",
    "Hana",
    "Ilan",
    "Jorge",
    "Katya",
    "Liam",
    "Mira",
    "Nils",
    "Odile",
    "Pavel",
    "Quinn",
    "Rosa",
    "Sven",
    "Tala",
]
LAST = [
    "Abara",
    "Brandt",
    "Castell",
    "Dvorak",
    "Eklund",
    "Farouk",
    "Gallo",
    "Haddad",
    "Ivanov",
    "Jansen",
    "Kovac",
    "Laurent",
    "Moreau",
    "Novak",
    "Okafor",
    "Petrov",
    "Quist",
    "Rinaldi",
    "Sato",
    "Tanaka",
]
DEPARTMENTS = ["Engineering", "Finance", "Operations", "Sales", "Support", "People"]


@dataclass(frozen=True)
class Employee:
    tenant: str
    full_name: str
    department: str
    national_id: str
    salary: int
    iban: str
    email: str

    def values(self) -> dict[str, object]:
        return {
            "full_name": self.full_name,
            "department": self.department,
            "national_id": self.national_id,
            "salary": self.salary,
            "iban": self.iban,
            "email": self.email,
        }


def generate_employees(seed: int = 7) -> list[Employee]:
    """Deterministic employees for every tenant in TENANT_SIZES (400 in total)."""
    rng = random.Random(seed)
    out: list[Employee] = []
    for tenant, size in TENANT_SIZES.items():
        for n in range(1, size + 1):
            first, last = rng.choice(FIRST), rng.choice(LAST)
            letters = "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(4))
            out.append(
                Employee(
                    tenant=tenant,
                    full_name=f"{first} {last}",
                    department=rng.choice(DEPARTMENTS),
                    national_id=(
                        f"NX-{rng.randrange(10000):04d}-{rng.randrange(10000):04d}-"
                        f"{rng.choice('ABCDEFGHJK')}"
                    ),
                    salary=rng.randrange(28, 160) * 1000 + rng.randrange(0, 1000, 50),
                    iban=(
                        f"XX{rng.randrange(100):02d} {letters} "
                        f"{rng.randrange(10000):04d} {rng.randrange(10000):04d} "
                        f"{rng.randrange(100):02d}"
                    ),
                    email=f"{first}.{last}.{n}@{tenant}.example".lower(),
                )
            )
    return out


def seed_database(repo: Repository, employees: list[Employee] | None = None) -> None:
    """Create each tenant's keys and insert every employee in one transaction."""
    employees = employees if employees is not None else generate_employees()
    repo.create_schema()
    for tenant in TENANT_SIZES:
        repo.envelope.create_tenant(tenant)
    for emp in employees:
        repo.insert(emp.tenant, "employees", emp.values(), commit=False)
    repo.conn.commit()


@dataclass(frozen=True)
class PlantedFault:
    row_id: int
    column: str
    description: str


def plant_faults(repo: Repository) -> list[PlantedFault]:
    """Corrupt two gamma rows the way a buggy job or an attacker with write access would.

    1. The first gamma row's salary ciphertext is replaced by the first acme row's.
    2. The second gamma row's IBAN header is edited to name an acme DEK.
    """
    acme_id = next(repo.iter_ids("acme", "employees"))
    gamma_ids = list(repo.iter_ids("gamma", "employees"))
    swapped, retargeted = gamma_ids[0], gamma_ids[1]
    repo.set_blob("employees", swapped, "salary", repo.blob("employees", acme_id, "salary"))
    acme_dek = fmt.parse(repo.blob("employees", acme_id, "iban")).dek_id
    repo.set_blob(
        "employees",
        retargeted,
        "iban",
        fmt.with_dek_id(repo.blob("employees", retargeted, "iban"), acme_dek),
    )
    repo.conn.commit()
    return [
        PlantedFault(swapped, "salary", "ciphertext copied from an acme row"),
        PlantedFault(retargeted, "iban", "header edited to point at an acme DEK"),
    ]
