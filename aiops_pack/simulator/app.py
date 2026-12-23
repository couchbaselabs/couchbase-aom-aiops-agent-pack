"""A stand-in for Prometheus, Alertmanager and Couchbase Server.

It plays one scripted incident so the pack runs end to end with nothing
else installed: a SQL++ request doing a primary index scan saturates the
Index node, query latency and errors follow, and four alerts fire. Killing
that request clears the incident. Separately, the data disk is filling.

It does not evaluate PromQL. It recognises the queries the catalog's checks
produce and answers those; anything else returns no data. It is a demo and
test fixture, not a model of Couchbase.
"""
from __future__ import annotations

import re
import time
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .. import catalog
from ..catalog import render_promql

RUNAWAY_ID = "req-7f3a9c21"
RUNAWAY_SQL = "SELECT o.* FROM `orders` AS o WHERE o.customer_email LIKE '%@example.com' ORDER BY o.created_at"

# check id -> (incident current, recovered current, baseline mean, baseline stddev)
ANOMALY = {
    "query_slow_ratio": (0.42, 0.04, 0.03, 0.02),
    "query_active_requests": (180, 25, 22, 8),
    "query_error_rate": (6.5, 0.5, 0.4, 0.3),
    "index_scan_latency": (48e6, 5e6, 4e6, 1.5e6),
    "node_cpu": (96, 41, None, None),
}
# check id -> (current, slope per second); unaffected by the incident
FORECAST = {
    "disk_data_growth": (430e9, 1.1e6),
    "memory_free": (9e9, -2000.0),
    "kv_connections": (12000, 0.05),
}
NODES = [
    ("cb-data-1", ["kv"]), ("cb-data-2", ["kv"]), ("cb-index-1", ["index"]),
    ("cb-query-1", ["n1ql"]), ("cb-query-2", ["n1ql"]),
]

_LABELS = re.compile(r"\{[^}]*\}")


def _norm(q: str) -> str:
    return re.sub(r"\s+", " ", _LABELS.sub("", q)).strip()


def build() -> Starlette:
    state = {"incident": True, "started": time.time() - 900, "actions": []}

    def table() -> dict[str, float]:
        """PromQL (label matchers removed) -> value, for the current phase."""
        t: dict[str, float] = {}
        for cid, chk in catalog.load_checks().items():
            expr = _norm(render_promql(chk["promql"], ""))
            if cid in ANOMALY:
                inc, rec, mean, std = ANOMALY[cid]
                t[expr] = inc if state["incident"] else rec
                if chk["kind"] == "anomaly":
                    b = chk["baseline"]
                    sub = f"({expr})[{b.get('window', '7d')}:{b.get('step', '5m')}]"
                    t[f"avg_over_time({sub})"], t[f"stddev_over_time({sub})"] = mean, std
            elif cid in FORECAST:
                cur, slope = FORECAST[cid]
                t[expr] = cur
                t[f"deriv(({expr})[{chk['forecast'].get('window', '6h')}:1m])"] = slope
        return t

    async def prom_query(request: Request):
        q = request.query_params.get("query", "")
        value = table().get(_norm(q))
        result = [] if value is None else [{"metric": {}, "value": [time.time(), str(value)]}]
        return JSONResponse({"status": "success", "data": {"resultType": "vector", "result": result}})

    async def alerts(request: Request):
        if not state["incident"]:
            return JSONResponse([])
        t0 = state["started"]

        def alert(name, service, instance, severity, offset, summary):
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0 + offset))
            return {"labels": {"alertname": name, "service": service, "instance": instance,
                               "severity": severity, "cluster": "demo-cluster"},
                    "annotations": {"summary": summary}, "startsAt": ts, "status": {"state": "active"}}

        return JSONResponse([
            alert("CouchbaseIndexNodeCPUHigh", "index", "cb-index-1", "critical", 0, "Index node CPU above 90% for 5 minutes"),
            alert("CouchbaseQueryLatencyHigh", "query", "cb-query-1", "warning", 60, "Over 30% of SQL++ requests slower than 1s"),
            alert("CouchbaseQueryLatencyHigh", "query", "cb-query-2", "warning", 75, "Over 30% of SQL++ requests slower than 1s"),
            alert("OrdersApiErrorRateHigh", "app", "orders-api", "critical", 180, "orders-api 5xx rate above 5%"),
        ])

    async def pools_default(request: Request):
        return JSONResponse({
            "balanced": True, "rebalanceStatus": "none",
            "nodes": [{"hostname": f"{h}:8091", "otpNode": f"ns_1@{h}", "services": s,
                       "status": "healthy", "clusterMembership": "active"} for h, s in NODES],
        })

    async def query_service(request: Request):
        body = await request.json()
        stmt = re.sub(r"\s+", " ", str(body.get("statement", ""))).strip()
        if stmt.upper().startswith("DELETE FROM SYSTEM:ACTIVE_REQUESTS"):
            hit = state["incident"] and body.get("$rid") == RUNAWAY_ID
            if hit:
                state["incident"] = False
            state["actions"].append({"action": "kill_query", "request_id": body.get("$rid"), "applied": hit})
            return JSONResponse({"status": "success", "results": [], "metrics": {"mutationCount": 1 if hit else 0}})
        diags = {re.sub(r"\s+", " ", d["statement"]).strip(): n for n, d in catalog.load_diagnostics().items()}
        name = diags.get(stmt)
        rows: list[dict] = []
        if name == "longest_running_requests" and state["incident"]:
            rows = [
                {"requestId": RUNAWAY_ID, "statement": RUNAWAY_SQL, "elapsedTime": "14m52.3s",
                 "node": "cb-query-1:8091", "users": "orders-reporting", "primaryScan": 48211376, "state": "running"},
                {"requestId": "req-11b0", "statement": "SELECT META().id FROM `orders` WHERE status = $1",
                 "elapsedTime": "2.1s", "node": "cb-query-2:8091", "users": "orders-api", "state": "running"},
            ]
        elif name == "primary_index_scans":
            rows = [{"statement": RUNAWAY_SQL, "executions": 3, "slowest": "21m4.0s"}]
        elif name == "slowest_completed_requests":
            rows = [{"requestId": "req-6e01", "statement": RUNAWAY_SQL, "elapsedTime": "21m4.0s",
                     "resultCount": 0, "errorCount": 1, "node": "cb-query-1:8091"}]
        return JSONResponse({"status": "success", "results": rows, "metrics": {"resultCount": len(rows)}})

    async def controller(request: Request):
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        state["actions"].append({"action": request.url.path, **form})
        return JSONResponse({})

    async def sim_state(request: Request):
        return JSONResponse(state)

    async def sim_reset(request: Request):
        state.update(incident=True, started=time.time() - 900, actions=[])
        return JSONResponse(state)

    return Starlette(routes=[
        Route("/api/v1/query", prom_query),
        Route("/api/v2/alerts", alerts),
        Route("/pools/default", pools_default),
        Route("/query/service", query_service, methods=["POST"]),
        Route("/controller/{action}", controller, methods=["POST"]),
        Route("/simulator/state", sim_state),
        Route("/simulator/reset", sim_reset, methods=["POST"]),
        Route("/healthz", lambda r: JSONResponse({"status": "ok"})),
    ])


def create_app() -> Starlette:
    return build()
