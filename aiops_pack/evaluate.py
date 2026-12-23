"""Turns a catalog check into a verdict.

The statistics run in Prometheus: the baseline mean and standard deviation
are `avg_over_time` and `stddev_over_time` subqueries, and a forecast's
slope is `deriv`, a least-squares regression over the window. This module
only compares the numbers that come back, so no model is asked to do
arithmetic and every verdict can be reproduced by pasting the queries.
"""
from __future__ import annotations

import math
from typing import Callable

from .catalog import render_promql

Instant = Callable[[str], "float | None"]
_OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b, "<=": lambda a, b: a <= b}


def _round(x):
    return None if x is None or math.isinf(x) or math.isnan(x) else round(x, 6)


def evaluate(check: dict, instant: Instant, selector: str = "", limits: dict | None = None) -> dict:
    expr = render_promql(check["promql"], selector)
    out = {
        "check_id": check["id"], "title": check["title"], "service": check["service"],
        "kind": check["kind"], "unit": check.get("unit", ""), "severity": check.get("severity", "medium"),
        "queries": {"current": expr}, "firing": False, "status": "ok",
    }
    current = instant(expr)
    out["current"] = _round(current)
    if current is None:
        out["status"] = "no_data"
        return out

    if check["kind"] == "threshold":
        t = check["threshold"]
        out["threshold"] = t
        out["firing"] = bool(_OPS[t["op"]](current, float(t["value"])))

    elif check["kind"] == "anomaly":
        b = check["baseline"]
        sub = f"({expr})[{b.get('window', '7d')}:{b.get('step', '5m')}]"
        q_mean, q_std = f"avg_over_time({sub})", f"stddev_over_time({sub})"
        out["queries"].update(baseline_mean=q_mean, baseline_stddev=q_std)
        mean, std = instant(q_mean), instant(q_std)
        if mean is None:
            out["status"] = "no_baseline"
            return out
        delta = current - mean
        sigma = (delta / std) if std else (math.inf if delta > 0 else 0.0)
        out.update(baseline_mean=_round(mean), baseline_stddev=_round(std or 0.0), delta=_round(delta),
                   sigma=_round(sigma) if not math.isinf(sigma) else None)
        out["firing"] = bool(delta >= float(b.get("min_delta", 0)) and sigma >= float(b.get("min_sigma", 3)))

    elif check["kind"] == "forecast":
        f = check["forecast"]
        limit = f.get("limit")
        if limit is None and f.get("limit_from"):
            limit = (limits or {}).get(f["limit_from"])
        if limit is None:
            out["status"] = "no_limit"
            return out
        limit = float(limit)
        q_slope = f"deriv(({expr})[{f.get('window', '6h')}:1m])"
        out["queries"]["slope_per_second"] = q_slope
        slope = instant(q_slope) or 0.0
        hours = None
        if f.get("direction", "up") == "up" and slope > 0:
            hours = max(0.0, (limit - current) / slope / 3600)
        elif f.get("direction") == "down" and slope < 0:
            hours = max(0.0, (current - limit) / -slope / 3600)
        out.update(limit=limit, slope_per_hour=_round(slope * 3600), hours_to_limit=_round(hours),
                   warn_within_hours=f.get("warn_within_hours"))
        out["firing"] = hours is not None and hours <= float(f.get("warn_within_hours", 72))

    if out["firing"]:
        out["status"] = "firing"
    return out
