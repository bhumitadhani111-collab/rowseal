"""Exception hierarchy. Every failure rowseal raises on purpose derives from RowsealError."""


class RowsealError(Exception):
    """Base class for all rowseal errors."""


class FormatError(RowsealError):
    """A ciphertext blob is not a well-formed rowseal v1 record."""


class IntegrityError(RowsealError):
    """Authentication failed: the ciphertext was altered or does not belong at this location."""


class KeyDestroyed(RowsealError):
    """The key needed to read the data has been destroyed (rotated away or crypto-shredded)."""


class KmsError(RowsealError):
    """The key management service refused or could not perform an operation."""


class BudgetExceeded(RowsealError):
    """A DEK has reached its invocation limit and may not encrypt again."""


class RotationError(RowsealError):
    """A rotation job found data it cannot safely re-encrypt or verify."""
