from __future__ import annotations

RATES = {"USD": 1.0, "EUR": 1.1, "GBP": 1.25}


def to_usd_cents(amount: str, currency: str) -> int:
    return int(float(amount) * RATES[currency] * 100.0)
