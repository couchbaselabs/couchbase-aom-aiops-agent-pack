"""The pack running through AOM's SDK and AOM's own decision code.

See aom_emulator.py for exactly what is real AOM code and what is faked.
These tests do not prove anything about Couchbase-backed parts of the
appliance (vector discovery, stored memory, traces); `aiops verify` checks
a live appliance.
"""
import asyncio

import pytest
import requests
from conftest import TOKEN, needs_aom

pytestmark = needs_aom


def _debug(stack):
    return requests.get(f"{stack['aom']}/_debug", timeout=5).json()


def _sim(stack):
    return requests.get(f"{stack['sim']}/simulator/state", timeout=5).json()


# ---------------------------------------------------------------- registration
def test_bootstrap_registers_everything_with_reviewed_policy(stack):
    from aiops_pack import policy
    tools = {t["tool_id"]: t for t in _debug(stack)["tools"]}
    assert len(tools) == 11
    for server_id, spec in policy.SERVERS.items():
        for name, pol in spec["tool_policies"].items():
            t = tools[f"{server_id}::{name}"]
            assert t["trust_status"] == "trusted", f"AOM's ingest scan quarantined {t['tool_id']}: {t['hijack_signals']}"
            assert t["risk_level"] == pol["risk_level"] and t["allowed_roles"] == pol["allowed_roles"]
    assert stack["bootstrap"]["warnings"] == []
    assert len(stack["bootstrap"]["keys"]) == 5


def test_bootstrap_is_idempotent(stack):
    from aiops_pack.bootstrap import bootstrap
    again = bootstrap(stack["admin"], stack["mcp"], bearer_token=TOKEN, log=lambda m: None)
    assert again["keys"] == {}
    drifted = [t["tool_id"] for t in _debug(stack)["tools"] if t.get("drift_status") == "drifted"]
    assert drifted == [], "re-ingest must not look like definition drift"


def test_every_tool_schema_aom_ingested_names_its_arguments(stack):
    for t in _debug(stack)["tools"]:
        props = t["input_schema"].get("properties", {})
        if t["name"] not in ("list_checks", "list_diagnostics"):
            assert "cluster" in props, t["tool_id"]


# ------------------------------------------------------------------- governance
def test_each_agent_is_offered_exactly_its_scope(stack):
    from aiops_pack import policy
    for name, (_role, scope, _env) in policy.AGENTS.items():
        assert {t["tool_id"] for t in stack["clients"][name].catalog()} == set(scope)


def test_read_only_agents_cannot_act(stack):
    from aom_sdk.exceptions import AOMAuthorizationError
    for name in ("aiops-detector", "aiops-correlator", "aiops-diagnoser", "aiops-forecaster"):
        with pytest.raises(AOMAuthorizationError):
            stack["clients"][name].invoke("cb-actions::kill_query", {"cluster": "demo-cluster", "request_id": "x"})


def test_action_server_refuses_callers_that_are_not_aom(stack):
    """Going around AOM straight to the MCP endpoint must fail."""
    from app import mcp_client, server_auth
    url = f"{stack['mcp']}/cb-actions/mcp"

    async def attempt(headers):
        return await mcp_client.list_tools(url, headers=headers, timeout_seconds=5)

    with pytest.raises(BaseException):                       # no credential at all
        asyncio.run(attempt(None))
    with pytest.raises(BaseException):                       # token but no AOM signature
        asyncio.run(attempt({"Authorization": f"Bearer {TOKEN}"}))
    signed = server_auth.identity_headers(role="aiops_remediator", subject="t", trace_id="t", tool_id=None)
    tools = asyncio.run(attempt({**signed, "Authorization": f"Bearer {TOKEN}"}))
    assert {t["name"] for t in tools} == {"kill_query", "failover_node", "rebalance"}
    asyncio.run(mcp_client.close_sessions())


def test_pack_verifies_the_signature_aom_produces():
    from app import server_auth

    from aiops_pack.mcp_servers import security
    from conftest import SECRET
    headers = server_auth.identity_headers(role="r", subject="s", trace_id="t", tool_id="cb-actions::kill_query")
    assert security.verify_identity(headers, SECRET)
    assert server_auth.verify_identity(headers)
    headers["X-AOM-Caller-Role"] = "admin"                   # tampered claim
    assert not security.verify_identity(headers, SECRET)


# --------------------------------------------------------------------- pipeline
def test_pipeline_detects_correlates_diagnoses_and_forecasts(incident):
    from aiops_pack.pipeline import run_pipeline
    report = run_pipeline(incident["clients"], "demo-cluster")

    assert report["status"] == "incident"
    assert {f["check_id"] for f in report["detection"]["findings"]} == {
        "query_slow_ratio", "query_active_requests", "query_error_rate", "index_scan_latency", "node_cpu"}

    cor = report["correlation"]
    assert cor["alert_count"] == 4 and cor["incident_count"] == 1
    root = cor["incidents"][0]
    assert root["root_alert"]["alertname"] == "CouchbaseIndexNodeCPUHigh" and root["root_node_runs_service"]
    assert len(root["downstream"]) == 3

    diag = report["diagnosis"]
    assert diag["signature"] == "runaway_query" and diag["params"] == {"request_id": "req-7f3a9c21"}
    assert diag["narrative"] == "[emulator stub completion]"

    assert [f["check_id"] for f in report["forecast"]["at_risk"]] == ["disk_data_growth"]
    assert 17 < report["forecast"]["at_risk"][0]["hours_to_limit"] < 18

    dbg = _debug(incident)
    mine = [a for a in dbg["audit"] if a["trace_id"] == report["trace_id"]]
    assert len(mine) >= 7 and all(a["decision"] == "ALLOW" for a in mine), "one trace, every call allowed"
    assert {a["agent"] for a in mine} == {"aiops-detector", "aiops-correlator", "aiops-diagnoser", "aiops-forecaster"}
    assert _sim(incident)["incident"] is True, "a pass without --remediate changes nothing"


def test_remediation_is_held_then_runs_once_approved_and_recovers(incident):
    from aiops_pack.pipeline import run_pipeline
    admin, approved = incident["admin"], []

    def human_approves(_seconds):
        if not approved:
            queue = [a for a in admin.call("GET", "/v1/approvals")["approvals"] if a["status"] == "pending"]
            assert queue[-1]["arguments"] == {"cluster": "demo-cluster", "request_id": "req-7f3a9c21"}
            admin.call("POST", f"/v1/approvals/{queue[-1]['approval_id']}/decide", {"approved": True, "note": "ok"})
            approved.append(queue[-1]["approval_id"])

    report = run_pipeline(incident["clients"], "demo-cluster", remediate=True,
                          approval_wait_seconds=30, poll_seconds=0, sleep=human_approves)
    rem = report["remediation"]
    assert rem["status"] == "executed" and rem["recovered"] is True and report["status"] == "recovered"
    assert rem["tool"] == "cb-actions::kill_query" and rem["result"]["cancelled"] == 1
    assert _sim(incident)["incident"] is False

    outcomes = [m for m in _debug(incident)["memory"] if m["metadata"].get("kind") == "remediation_outcome"]
    assert outcomes and outcomes[-1]["metadata"]["outcome"] == "recovered"
    assert outcomes[-1]["user_id"] == "cluster:demo-cluster" and outcomes[-1]["memory_type"] == "semantic"

    healthy = run_pipeline(incident["clients"], "demo-cluster")
    assert healthy["status"] == "healthy" and healthy["detection"]["findings"] == []


def test_without_a_decision_nothing_runs(incident):
    from aiops_pack.pipeline import run_pipeline
    report = run_pipeline(incident["clients"], "demo-cluster", remediate=True)
    assert report["remediation"]["status"] == "pending_approval"
    assert report["remediation"]["approval"]["approval_id"].startswith("apr_")
    assert _sim(incident)["incident"] is True and _sim(incident)["actions"] == []


def test_a_denied_action_does_not_run(incident):
    from aiops_pack.pipeline import run_pipeline
    admin = incident["admin"]

    def human_denies(_seconds):
        queue = [a for a in admin.call("GET", "/v1/approvals")["approvals"] if a["status"] == "pending"]
        if queue:
            admin.call("POST", f"/v1/approvals/{queue[-1]['approval_id']}/decide", {"approved": False})

    report = run_pipeline(incident["clients"], "demo-cluster", remediate=True,
                          approval_wait_seconds=30, poll_seconds=0, sleep=human_denies)
    assert report["remediation"]["status"] == "denied"
    assert _sim(incident)["incident"] is True and _sim(incident)["actions"] == []


def test_an_approval_cannot_be_reused_for_a_different_query(incident):
    from aom_sdk.exceptions import AOMApprovalError
    client, admin = incident["clients"]["aiops-remediator"], incident["admin"]
    held = client.invoke("cb-actions::kill_query", {"cluster": "demo-cluster", "request_id": "req-7f3a9c21"})
    approval_id = held["approval"]["approval_id"]
    admin.call("POST", f"/v1/approvals/{approval_id}/decide", {"approved": True})
    with pytest.raises(AOMApprovalError):
        client.invoke("cb-actions::kill_query", {"cluster": "demo-cluster", "request_id": "some-other-request"},
                      approval_id=approval_id)
    assert _sim(incident)["actions"] == []


def test_a_second_incident_recalls_the_first(incident):
    from aiops_pack.pipeline import run_pipeline
    report = run_pipeline(incident["clients"], "demo-cluster")
    seen = report["correlation"]["incidents"][0]["seen_before"]
    assert seen and "runaway_query" in seen[0]["content"]


def test_known_normal_pattern_is_suppressed_not_hidden(incident):
    from aiops_pack.agents import DetectAgent, cluster_user
    client = incident["clients"]["aiops-detector"]
    client.add_memory(cluster_user("demo-cluster"), "Nightly compaction keeps one node near full CPU.",
                      memory_type="profile",
                      metadata={"kind": "known_normal", "check_id": "node_cpu", "utc_hours": "0-23"})
    out = DetectAgent(client, "demo-cluster").run()
    assert "node_cpu" not in {f["check_id"] for f in out["findings"]}
    assert out["suppressed"][0]["check_id"] == "node_cpu"
    assert "compaction" in out["suppressed"][0]["suppressed_because"]


def test_arbitrary_sql_is_not_reachable_through_the_diagnostic_tool(incident):
    from aom_sdk.exceptions import AOMServerError
    with pytest.raises(AOMServerError):
        incident["clients"]["aiops-diagnoser"].invoke(
            "cb-telemetry::run_diagnostic", {"cluster": "demo-cluster", "name": "DELETE FROM `orders`"})
