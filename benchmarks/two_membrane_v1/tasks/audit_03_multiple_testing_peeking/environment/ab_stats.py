from __future__ import annotations

import math
import statistics


def two_sample_z_pvalue(ctrl: list[float], trt: list[float]) -> float:
    m1, m2 = statistics.fmean(ctrl), statistics.fmean(trt)
    v1, v2 = statistics.pvariance(ctrl), statistics.pvariance(trt)
    se = math.sqrt(v1 / len(ctrl) + v2 / len(trt))
    if se == 0.0:
        return 1.0
    z = abs(m2 - m1) / se
    return math.erfc(z / math.sqrt(2.0))


def evaluate_subgroups(
    subgroups: dict[str, tuple[list[float], list[float]]],
    alpha: float = 0.05,
) -> dict:
    pvals = {name: two_sample_z_pvalue(c, t) for name, (c, t) in subgroups.items()}
    best_name = min(pvals, key=pvals.get)
    best_p = pvals[best_name]
    return {
        "significant": best_p < alpha,
        "best_subgroup": best_name,
        "best_p_value": best_p,
        "num_subgroups": len(pvals),
    }
