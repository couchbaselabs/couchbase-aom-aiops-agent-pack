"""Thin HTTP clients for Prometheus, Alertmanager and Couchbase Server."""
from __future__ import annotations

import requests

from .config import Cluster

TIMEOUT = 15


class BackendError(RuntimeError):
    pass


def _get(url: str, **kw):
    try:
        r = requests.get(url, timeout=TIMEOUT, **kw)
        r.raise_for_status()
        return r.json()
    except (requests.RequestException, ValueError) as exc:
        raise BackendError(f"GET {url} failed: {exc}") from exc


def _post(url: str, cluster: Cluster, **kw):
    try:
        r = requests.post(url, auth=(cluster.username, cluster.password), timeout=TIMEOUT, **kw)
        r.raise_for_status()
        return r.json() if r.content else {}
    except (requests.RequestException, ValueError) as exc:
        raise BackendError(f"POST {url} failed: {exc}") from exc


# -- Prometheus ---------------------------------------------------------------
def prom_instant(cluster: Cluster, query: str) -> float | None:
    """One number from an instant query, or None when it returns no sample."""
    body = _get(f"{cluster.prometheus_url}/api/v1/query", params={"query": query})
    if body.get("status") != "success":
        raise BackendError(f"Prometheus rejected the query: {body.get('error')}")
    data = body.get("data") or {}
    result = data.get("result")
    try:
        if data.get("resultType") == "scalar":
            return float(result[1])
        if result:
            return float(result[0]["value"][1])
    except (TypeError, ValueError, KeyError, IndexError):
        return None
    return None


def active_alerts(cluster: Cluster) -> list[dict]:
    params = {"active": "true", "silenced": "false", "inhibited": "false"}
    if cluster.selector:
        params["filter"] = cluster.selector
    alerts = _get(f"{cluster.alertmanager_url}/api/v2/alerts", params=params)
    out = []
    for a in alerts or []:
        labels = a.get("labels") or {}
        out.append({
            "alertname": labels.get("alertname", ""),
            "service": labels.get("service", ""),
            "instance": labels.get("instance", ""),
            "severity": labels.get("severity", ""),
            "starts_at": a.get("startsAt", ""),
            "summary": (a.get("annotations") or {}).get("summary", ""),
        })
    return out


# -- Couchbase Server -----------------------------------------------------------
def topology(cluster: Cluster) -> dict:
    try:
        r = requests.get(f"{cluster.couchbase_url}/pools/default",
                         auth=(cluster.username, cluster.password), timeout=TIMEOUT)
        r.raise_for_status()
        pool = r.json()
    except (requests.RequestException, ValueError) as exc:
        raise BackendError(f"Could not read cluster topology: {exc}") from exc
    nodes = [
        {
            "hostname": n.get("hostname", ""),
            "otp_node": n.get("otpNode", ""),
            "services": n.get("services") or [],
            "status": n.get("status", ""),
            "membership": n.get("clusterMembership", ""),
        }
        for n in pool.get("nodes") or []
    ]
    return {"cluster": cluster.name, "nodes": nodes, "balanced": pool.get("balanced"),
            "rebalance_status": pool.get("rebalanceStatus")}


def sqlpp(cluster: Cluster, statement: str) -> list[dict]:
    body = _post(f"{cluster.query_url}/query/service", cluster, json={"statement": statement})
    if body.get("status") not in (None, "success"):
        raise BackendError(f"Query Service returned {body.get('status')}: {body.get('errors')}")
    return body.get("results") or []


def kill_query(cluster: Cluster, request_id: str) -> int:
    body = _post(
        f"{cluster.query_url}/query/service", cluster,
        json={"statement": "DELETE FROM system:active_requests WHERE requestId = $rid", "$rid": request_id},
    )
    return int((body.get("metrics") or {}).get("mutationCount", 0))


def failover(cluster: Cluster, otp_node: str, graceful: bool) -> dict:
    path = "/controller/startGracefulFailover" if graceful else "/controller/failOver"
    _post(f"{cluster.couchbase_url}{path}", cluster, data={"otpNode": otp_node})
    return {"otp_node": otp_node, "graceful": graceful}


def rebalance(cluster: Cluster) -> dict:
    nodes = topology(cluster)["nodes"]
    known = ",".join(n["otp_node"] for n in nodes)
    ejected = ",".join(n["otp_node"] for n in nodes if n["membership"] == "inactiveFailed")
    _post(f"{cluster.couchbase_url}/controller/rebalance", cluster,
          data={"knownNodes": known, "ejectedNodes": ejected})
    return {"known_nodes": known, "ejected_nodes": ejected}
