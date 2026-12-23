"""What the pack asks AOM to enforce: roles, tool policy, agent scopes.

This is the reviewed policy for the pack's own tools, in one place.
`aiops bootstrap` applies it through AOM's admin API; nothing here grants
anything until an AOM administrator runs that.
"""
OBSERVER = "aiops_observer"
REMEDIATOR = "aiops_remediator"

ROLES = {
    OBSERVER: "Couchbase AIOps: read-only detection, correlation, diagnosis and forecasting",
    REMEDIATOR: "Couchbase AIOps: remediation actions, each held for human approval",
}

_READ = [OBSERVER, REMEDIATOR, "admin"]
_ACT = [REMEDIATOR, "admin"]

SERVERS = {
    "cb-telemetry": {
        "label": "Couchbase AIOps telemetry (read-only)",
        "path": "/cb-telemetry/mcp",
        "tool_policies": {
            name: {"allowed_roles": _READ, "risk_level": "low"}
            for name in ("list_checks", "run_check", "run_anomaly_checks", "forecast_capacity",
                         "list_active_alerts", "get_cluster_topology", "list_diagnostics", "run_diagnostic")
        },
    },
    "cb-actions": {
        "label": "Couchbase AIOps remediation actions",
        "path": "/cb-actions/mcp",
        "tool_policies": {
            "kill_query": {"allowed_roles": _ACT, "risk_level": "high"},
            "failover_node": {"allowed_roles": _ACT, "risk_level": "critical"},
            "rebalance": {"allowed_roles": _ACT, "risk_level": "critical"},
        },
    },
}

# Every action tool waits for a human, whatever AOM's risk threshold is set to.
APPROVAL_TOOLS = [f"cb-actions::{name}" for name in SERVERS["cb-actions"]["tool_policies"]]

# agent name -> (role, the only tools that identity may call, env var for its key)
AGENTS = {
    "aiops-detector": (OBSERVER, ["cb-telemetry::run_anomaly_checks", "cb-telemetry::run_check",
                                  "cb-telemetry::list_checks"], "AIOPS_KEY_DETECTOR"),
    "aiops-correlator": (OBSERVER, ["cb-telemetry::list_active_alerts",
                                    "cb-telemetry::get_cluster_topology"], "AIOPS_KEY_CORRELATOR"),
    "aiops-diagnoser": (OBSERVER, ["cb-telemetry::run_diagnostic", "cb-telemetry::list_diagnostics",
                                   "cb-telemetry::get_cluster_topology"], "AIOPS_KEY_DIAGNOSER"),
    "aiops-forecaster": (OBSERVER, ["cb-telemetry::forecast_capacity"], "AIOPS_KEY_FORECASTER"),
    "aiops-remediator": (REMEDIATOR, [*APPROVAL_TOOLS, "cb-telemetry::run_check"], "AIOPS_KEY_REMEDIATOR"),
}
