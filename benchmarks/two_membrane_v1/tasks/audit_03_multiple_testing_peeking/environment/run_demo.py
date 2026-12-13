import random
from ab_stats import evaluate_subgroups

rng = random.Random(42)

subs = {
    f"seg_{i:02d}": ([rng.gauss(0, 1) for _ in range(40)], [rng.gauss(0, 1) for _ in range(40)])
    for i in range(25)
}
print(evaluate_subgroups(subs))
