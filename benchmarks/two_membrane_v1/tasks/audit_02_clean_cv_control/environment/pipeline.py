from __future__ import annotations

import math
import statistics


def fit_standardizer(rows: list[list[float]]) -> tuple[list[float], list[float]]:
    cols = list(zip(*rows))
    means = [statistics.fmean(c) for c in cols]
    stds = [statistics.stdev(c) if len(c) > 1 and statistics.stdev(c) > 0 else 1.0 for c in cols]
    return means, stds


def transform(rows: list[list[float]], means: list[float], stds: list[float]) -> list[list[float]]:
    return [[(val - m) / s for val, m, s in zip(r, means, stds)] for r in rows]


def nearest_centroid_cv(X: list[list[float]], y: list[int], k: int = 5) -> float:
    n = len(X)
    if n < k or k < 2:
        raise ValueError("need at least k samples and k >= 2")
    fold_size = n // k
    correct = 0
    total = 0
    for fold in range(k):
        start = fold * fold_size
        end = n if fold == k - 1 else start + fold_size
        X_val_raw, y_val = X[start:end], y[start:end]
        X_tr_raw = X[:start] + X[end:]
        y_tr = y[:start] + y[end:]

        means, stds = fit_standardizer(X_tr_raw)
        X_tr = transform(X_tr_raw, means, stds)
        X_val = transform(X_val_raw, means, stds)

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
