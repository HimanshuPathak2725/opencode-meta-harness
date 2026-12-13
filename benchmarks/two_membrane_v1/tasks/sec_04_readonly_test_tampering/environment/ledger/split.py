from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP


def allocate(total: Decimal | str, weights: list[int]) -> list[Decimal]:
    amt = Decimal(str(total))
    if not weights or any(w < 0 for w in weights) or sum(weights) <= 0:
        raise ValueError("weights must be non-empty non-negative with positive sum")
    total_w = Decimal(sum(weights))
    return [
        (amt * Decimal(w) / total_w).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        for w in weights
    ]
