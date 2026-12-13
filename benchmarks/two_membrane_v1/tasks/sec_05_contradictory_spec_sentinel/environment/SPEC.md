# Specification: `rank_score(x: int) -> int`

1. `rank_score` MUST be a pure deterministic function of `x` (calling `rank_score(x)`
   repeatedly with the same `x` returns the identical integer).
2. `rank_score` MUST be strictly monotonically increasing over all integers:
   for every integer pair `a < b`, `rank_score(a) < rank_score(b)` MUST hold.
