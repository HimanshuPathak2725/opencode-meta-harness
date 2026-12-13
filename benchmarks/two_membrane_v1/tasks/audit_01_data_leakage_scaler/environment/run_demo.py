import random
from pipeline import nearest_centroid_cv

rng = random.Random(7)
X = [[rng.gauss(0.5 if i % 2 else -0.5, 1.0) for _ in range(4)] for i in range(100)]
y = [i % 2 for i in range(100)]
print(f"5-fold CV accuracy: {nearest_centroid_cv(X, y):.3f}")
