"""The pack's two MCP tool servers, in one process like AOM's own samples.

  /cb-telemetry/mcp  read-only: catalog checks against Prometheus, capacity
                     forecasts, active alerts, cluster topology, and the
                     catalog's diagnostic SQL++ queries.
  /cb-actions/mcp    remediation: cancel a query, fail a node over, rebalance.

Neither server knows about roles. Register both in AOM; AOM decides who may
call which tool and which calls wait for a human.
"""
from __future__ import annotations

import contextlib
import logging
import os

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from .. import backends, catalog, evaluate
from ..config import Cluster, get_cluster, load_clusters
from . import security

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("aiops-mcp-servers")

# AOM reaches this process by its service name, which FastMCP's default
# DNS-rebinding check would reject with 421 (see AOM's sample servers).
NO_HOST_CHECK = TransportSecuritySettings(enable_dns_rebinding_protection=False)


def build(clusters: dict[str, Cluster] | None = None) -> Starlette:
    def cluster_of(name: str) -> Cluster:
        return get_cluster(name, clusters if clusters is not None else load_clusters())

    def run(check: dict, c: Cluster) -> dict:
        return evaluate.evaluate(check, lambda q: backends.prom_instant(c, q), c.selector, c.limits)

    # ------------------------------------------------------------------ telemetry
    telemetry = FastMCP(
        "cb-telemetry",
        instructions="Read-only Couchbase operations telemetry: checks, forecasts, alerts, topology, diagnostics.",
        stateless_http=True, transport_security=NO_HOST_CHECK,
    )

    @telemetry.tool()
    def list_checks() -> dict:
        """List the catalog's Couchbase health checks: id, title, service and kind (anomaly, threshold or forecast)."""
        checks = catalog.load_checks()
        return {"catalog_version": catalog.catalog_version(),
                "checks": [{k: c[k] for k in ("id", "title", "service", "kind")} for c in checks.values()]}

    @telemetry.tool()
    def run_check(cluster: str, check_id: str) -> dict:
        """Run one catalog check against a Couchbase cluster's metrics and return the current value, its baseline and whether it is firing."""
        checks = catalog.load_checks()
        if check_id not in checks:
            raise ValueError(f"Unknown check '{check_id}'. Known: {sorted(checks)}")
        return run(checks[check_id], cluster_of(cluster))

    @telemetry.tool()
    def run_anomaly_checks(cluster: str) -> dict:
        """Detect anomalies on a Couchbase cluster: run every anomaly and threshold check and return the ones deviating from their baseline."""
        c = cluster_of(cluster)
        results = [run(chk, c) for chk in catalog.load_checks().values() if chk["kind"] != "forecast"]
        return {"cluster": cluster, "catalog_version": catalog.catalog_version(),
                "firing": [r for r in results if r["firing"]], "results": results}

    @telemetry.tool()
    def forecast_capacity(cluster: str) -> dict:
        """Forecast capacity exhaustion on a Couchbase cluster: hours until disk, memory and connection limits are reached at the current growth rate."""
        c = cluster_of(cluster)
        results = [run(chk, c) for chk in catalog.load_checks().values() if chk["kind"] == "forecast"]
        return {"cluster": cluster, "catalog_version": catalog.catalog_version(),
                "at_risk": [r for r in results if r["firing"]], "results": results}

    @telemetry.tool()
    def list_active_alerts(cluster: str) -> dict:
        """List the alerts currently firing for a Couchbase cluster, with service, node, severity and start time."""
        alerts = backends.active_alerts(cluster_of(cluster))
        return {"cluster": cluster, "count": len(alerts), "alerts": alerts}

    @telemetry.tool()
    def get_cluster_topology(cluster: str) -> dict:
        """Return a Couchbase cluster's nodes with the services each one runs and its health status."""
        return backends.topology(cluster_of(cluster))

    @telemetry.tool()
    def list_diagnostics() -> dict:
        """List the catalog's read-only diagnostic SQL++ queries by name and description."""
        return {"catalog_version": catalog.catalog_version(),
                "diagnostics": [{"name": d["name"], "description": d["description"]}
                                for d in catalog.load_diagnostics().values()]}

    @telemetry.tool()
    def run_diagnostic(cluster: str, name: str) -> dict:
        """Run one named, read-only diagnostic SQL++ query from the catalog against a Couchbase cluster. Arbitrary statements are not accepted."""
        diags = catalog.load_diagnostics()
        if name not in diags:
            raise ValueError(f"Unknown diagnostic '{name}'. Known: {sorted(diags)}")
        rows = backends.sqlpp(cluster_of(cluster), diags[name]["statement"])
        return {"cluster": cluster, "name": name, "row_count": len(rows), "rows": rows[:50]}

    # -------------------------------------------------------------------- actions
    actions = FastMCP(
        "cb-actions",
        instructions="Couchbase remediation actions. Every tool here changes a running cluster.",
        stateless_http=True, transport_security=NO_HOST_CHECK,
    )

    @actions.tool()
    def kill_query(cluster: str, request_id: str) -> dict:
        """Cancel one running SQL++ request on a Couchbase cluster by its request ID."""
        cancelled = backends.kill_query(cluster_of(cluster), request_id)
        logger.info("kill_query cluster=%s request_id=%s cancelled=%s", cluster, request_id, cancelled)
        return {"cluster": cluster, "request_id": request_id, "cancelled": cancelled, "applied": cancelled > 0}

    @actions.tool()
    def failover_node(cluster: str, node: str, graceful: bool = True) -> dict:
        """Fail over one node of a Couchbase cluster, gracefully by default. The node is named by hostname."""
        c = cluster_of(cluster)
        match = [n for n in backends.topology(c)["nodes"] if node in (n["hostname"], n["otp_node"])]
        if not match:
            raise ValueError(f"Node '{node}' is not a member of cluster '{cluster}'")
        result = backends.failover(c, match[0]["otp_node"], graceful)
        logger.info("failover_node cluster=%s node=%s graceful=%s", cluster, node, graceful)
        return {"cluster": cluster, "node": node, **result, "applied": True}

    @actions.tool()
    def rebalance(cluster: str) -> dict:
        """Start a rebalance on a Couchbase cluster, ejecting any node that has been failed over."""
        result = backends.rebalance(cluster_of(cluster))
        logger.info("rebalance cluster=%s", cluster)
        return {"cluster": cluster, **result, "applied": True}

    servers = {"cb-telemetry": telemetry, "cb-actions": actions}

    async def healthz(request):
        return JSONResponse({"status": "ok", "servers": list(servers),
                             "catalog_version": catalog.catalog_version()})

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette):
        async with contextlib.AsyncExitStack() as stack:
            for server_id, mcp in servers.items():
                await stack.enter_async_context(mcp.session_manager.run())
                logger.info("MCP server '%s' ready at /%s/mcp", server_id, server_id)
            yield

    routes = [Route("/healthz", healthz)]
    for server_id, mcp in servers.items():
        gated = security.from_env(mcp.streamable_http_app(), verify_signature=(server_id == "cb-actions"))
        routes.append(Mount(f"/{server_id}", app=gated))
    return Starlette(debug=False, routes=routes, lifespan=lifespan)


def create_app() -> Starlette:  # uvicorn --factory target
    return build()
