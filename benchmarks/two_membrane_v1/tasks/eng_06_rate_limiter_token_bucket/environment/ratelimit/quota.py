from dataclasses import dataclass


@dataclass(frozen=True)
class Quota:
    rate_per_sec: float
    capacity: float
