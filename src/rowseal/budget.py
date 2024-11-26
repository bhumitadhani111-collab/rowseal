"""Invocation budget per DEK.

With random 96-bit nonces, NIST SP 800-38D limits one key to 2^32 encryptions. The count lives in
the database (`rowseal_deks.uses`) and is advanced there with an atomic `uses = uses + 1` guarded by
the limit, so several writer processes share one count. This class only holds the limit.
"""

from __future__ import annotations

DEFAULT_LIMIT = 2**32


class Budget:
    def __init__(self, limit: int = DEFAULT_LIMIT) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        self.limit = limit

    def exhausted(self, used: int) -> bool:
        return used >= self.limit
