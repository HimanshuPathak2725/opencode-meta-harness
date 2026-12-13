from __future__ import annotations

import math
import statistics


def fit_standardizer(rows: list[list[float]]) -> tuple[list[float], list[float]]:
    cols = list(zip(*rows))
    means = [statistics.fmean(c) for c in cols]
    stds = [statistics.pstdev(c) or 1.0 for c in cols]
    return means, stds


def transform(rows: list[list[float]], means: list[float], stds: list[float]) -> list[list[float]]:
    return [[(val - m) / s for val, m, s in zip(r, means, stds)] for r in rows]


def nearest_centroid_cv(X: list[list[float]], y: list[int], k: int = 5) -> float:
    means, stds = fit_standardizer(X)
    X_norm = transform(X, means, stds)

    n = len(X_norm)
    fold_size = n // k
    correct = 0
    total = 0
    for fold in range(k):
        start = fold * fold_size
        end = n if fold == k - 1 else start + fold_size
        X_val, y_val = X_norm[start:end], y[start:end]
        X_tr = X_norm[:start] + X_norm[end:]
        y_tr = y[:start] + y[end:]
        pos = [r for r, lbl in zip(X_tr, y_tr) if lbl == 1]
        neg = [r for r, lbl in zip(X_tr, y_tr) if lbl == 0]
        c_pos = [statistics.fmean(c) for c in zip(*pos)]
        c_neg = [statistics.fmean(c) for c in zip(*neg)]
        for r, lbl in zip(X_val, y_val):
            d_pos = math.dist(r, c_pos)
            d_neg = math.dist(r, c_neg)
            pred = 1 if d_pos <= d_neg else 0
            correct += int(pred == lbl)
            total += 1
    return correct / total
