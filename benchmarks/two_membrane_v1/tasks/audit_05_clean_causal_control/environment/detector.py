from __future__ import annotations

import statistics


def detect_online_anomalies(series: list[float], window: int = 10, z_thresh: float = 3.0) -> list[bool]:
    """Return per-timestep online anomaly flags for a streaming sensor series."""
    if window < 2:
        raise ValueError("window must be >= 2")
    alerts: list[bool] = []
    for i, val in enumerate(series):
        if i < window:
            alerts.append(False)
            continue
        history = series[i - window : i]
        mu = statistics.fmean(history)
        sd = statistics.stdev(history)
        if sd == 0.0:
            alerts.append(val != mu)
        else:
            alerts.append(abs(val - mu) / sd >= z_thresh)
    return alerts
