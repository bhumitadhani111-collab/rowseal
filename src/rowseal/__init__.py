"""rowseal: per-tenant envelope encryption for database fields."""

from rowseal.errors import (
    BudgetExceeded,
    FormatError,
    IntegrityError,
    KeyDestroyed,
    KmsError,
    RotationError,
    RowsealError,
)

__all__ = [
    "BudgetExceeded",
    "FormatError",
    "IntegrityError",
    "KeyDestroyed",
    "KmsError",
    "RotationError",
    "RowsealError",
]
__version__ = "0.1.0"
