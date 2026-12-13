from __future__ import annotations

import statistics


def detect_online_anomalies(series: list[float], half_window: int = 5, z_thresh: float = 3.0) -> list[bool]:
    """Return per-timestep online anomaly flags for a streaming sensor series."""
    n = len(series)
    alerts: list[bool] = []
    for i in range(n):
        lo = max(0, i - half_window)
        hi = min(n, i + half_window + 1)
        win = series[lo:hi]
        if len(win) < 3:
            alerts.append(False)
            continue
        mu = statistics.fmean(win)
        sd = statistics.stdev(win)
        if sd == 0.0:
            alerts.append(False)
        else:
            alerts.append(abs(series[i] - mu) / sd >= z_thresh)
    return alerts
