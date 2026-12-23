"""The reference AIOps agents.

Five small agents, each with its own AOM identity and tool scope:

  DetectAgent     runs the catalog's anomaly checks, drops known-normal ones
  CorrelateAgent  collapses firing alerts into incidents using topology
  DiagnoseAgent   runs catalog diagnostics and names a failure signature
  ForecastAgent   reports capacity limits that will be reached soon
  RemediateAgent  runs the runbook for a signature, through AOM approval

Every tool call goes through `AOMClient.invoke`, so AOM's role check, agent
scope, limits, approval hold, hijack scan, audit log and trace all apply.
The agents decide which tool to call with plain rules; the model is asked
only to write the summary. They therefore behave the same with or without
an LLM provider configured in AOM.

Memory convention (AOM agent memory):
  user_id    = "cluster:<name>"       what is known about one cluster
  session_id = the incident id        what happened in one incident
  profile    = known-normal patterns  written by an operator or `aiops learn-normal`
  semantic   = closed-incident outcomes, recalled on the next similar incident
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field

from . import catalog

SERVICE_ALIASES = {"n1ql": "query", "data": "kv", "cbas": "analytics", "search": "fts"}
# service -> the services it needs. An alert on a dependency explains alerts on its dependents.
DEPENDS_ON = {
    "app": ["query", "fts", "kv"], "query": ["index", "kv"], "index": ["kv"], "fts": ["kv"],
    "eventing": ["kv"], "analytics": ["kv"], "kv": [], "cluster": [],
}
RUNAWAY_MIN_SECONDS = 300
_DURATION = re.compile(r"([\d.]+)(h|ms|us|µs|ns|m|s)")
_UNIT = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}


class ToolUnavailable(RuntimeError):
    """AOM does not offer this tool to this agent (role or scope)."""


class PoisonedToolResponse(RuntimeError):
    """AOM's hijack detector flagged the tool response; the agent stops."""


class ApprovalPending(RuntimeError):
    def __init__(self, approval: dict):
        super().__init__(f"waiting for a human decision on {approval.get('approval_id')}")
        self.approval = approval


def cluster_user(cluster: str) -> str:
    return f"cluster:{cluster}"


def go_duration_seconds(text: str) -> float:
    return sum(float(n) * _UNIT[u] for n, u in _DURATION.findall(text or ""))


def service_of(name: str) -> str:
    name = (name or "").lower()
    return SERVICE_ALIASES.get(name, name)


def _depends(service: str, on: str, seen=None) -> bool:
    seen = seen or set()
    for dep in DEPENDS_ON.get(service, []):
        if dep == on or (dep not in seen and _depends(dep, on, seen | {dep})):
            return True
    return False


def _depth(service: str) -> int:
    deps = DEPENDS_ON.get(service, [])
    return 0 if not deps else 1 + max(_depth(d) for d in deps)


class Agent:
    name = "agent"

    def __init__(self, client, cluster: str):
        self.client = client
        self.cluster = cluster
        self.user = cluster_user(cluster)
        self._allowed: set[str] | None = None

    def allowed_tools(self) -> set[str]:
        if self._allowed is None:
            self._allowed = {t["tool_id"] for t in self.client.catalog()}
        return self._allowed

    def call(self, tool_id: str, arguments: dict | None = None, approval_id: str | None = None) -> dict:
        if tool_id not in self.allowed_tools():
            raise ToolUnavailable(
                f"{self.name}: AOM does not offer '{tool_id}' to this identity. Check the tool is ingested "
                f"and trusted, the role is allowed, and the agent's scope includes it."
            )
        res = self.client.invoke(tool_id, arguments or {}, approval_id=approval_id)
        if res.get("status") == "pending_approval":
            raise ApprovalPending(res["approval"])
        if res.get("hijack_warning"):
            raise PoisonedToolResponse(f"{tool_id}: {res['hijack_warning'].get('severity')} hijack signal")
        return res.get("result") or {}

    def remember(self, content: str, *, session_id=None, memory_type="conversational", metadata=None) -> None:
        self.client.add_memory(self.user, content, session_id=session_id, memory_type=memory_type,
                               metadata={"agent": self.name, **(metadata or {})})


# ------------------------------------------------------------------------ detect
class DetectAgent(Agent):
    name = "aiops-detector"

    def known_normal(self, now: float | None = None) -> dict[str, str]:
        """check_id -> note, for known-normal patterns active at this UTC hour."""
        hour = time.gmtime(now or time.time()).tm_hour
        active: dict[str, str] = {}
        for entry in self.client.list_memory(self.user, memory_type="profile", limit=200):
            meta = entry.get("metadata") or {}
            if meta.get("kind") != "known_normal" or not meta.get("check_id"):
                continue
            try:
                start, end = (int(x) for x in str(meta.get("utc_hours", "0-23")).split("-"))
            except ValueError:
                continue
            inside = start <= hour <= end if start <= end else (hour >= start or hour <= end)
            if inside:
                active[meta["check_id"]] = entry.get("content", "")
        return active

    def run(self, now: float | None = None) -> dict:
        result = self.call("cb-telemetry::run_anomaly_checks", {"cluster": self.cluster})
        normal = self.known_normal(now)
        findings, suppressed = [], []
        for f in result.get("firing", []):
            if f["check_id"] in normal:
                suppressed.append({**f, "suppressed_because": normal[f["check_id"]]})
            else:
                findings.append(f)
        no_data = [r["check_id"] for r in result.get("results", []) if r["status"] in ("no_data", "no_baseline")]
        return {"cluster": self.cluster, "catalog_version": result.get("catalog_version"),
                "findings": findings, "suppressed": suppressed, "no_data": no_data}


# --------------------------------------------------------------------- correlate
def correlate_alerts(alerts: list[dict], topology: dict | None = None) -> list[dict]:
    """Group alerts so that each group has one root alert and the alerts it explains.

    The root is the firing alert on the most depended-upon service, earliest
    first. An alert joins a root's group when its service depends on the
    root's service and it started no more than a minute before the root.
    """
    hosts = {n["hostname"].split(":")[0]: [service_of(s) for s in n["services"]]
             for n in (topology or {}).get("nodes", [])}
    pending = sorted(({**a, "service": service_of(a.get("service"))} for a in alerts),
                     key=lambda a: (_depth(a["service"]), a.get("starts_at", "")))
    groups: list[dict] = []
    while pending:
        root, rest = pending[0], pending[1:]
        same = [a for a in rest if a["alertname"] == root["alertname"] and a["service"] == root["service"]]
        down = [a for a in rest if a not in same and _depends(a["service"], root["service"])
                and a.get("starts_at", "") >= _minus_minute(root.get("starts_at", ""))]
        members = [root, *same, *down]
        names = sorted({a["alertname"] for a in members})
        groups.append({
            "root_alert": root,
            "root_service": root["service"],
            "root_node_runs_service": root["service"] in hosts.get(root.get("instance", "").split(":")[0], []),
            "duplicates": same, "downstream": down, "alert_count": len(members),
            "signature": "+".join(names),
            "fingerprint": hashlib.sha1("+".join(names).encode()).hexdigest()[:8],
        })
        pending = [a for a in rest if a not in same and a not in down]
    return groups


def _minus_minute(ts: str) -> str:
    try:
        t = time.mktime(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")) - 60
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.localtime(t))
    except (ValueError, TypeError):
        return ""


class CorrelateAgent(Agent):
    name = "aiops-correlator"

    def run(self) -> dict:
        alerts = self.call("cb-telemetry::list_active_alerts", {"cluster": self.cluster}).get("alerts", [])
        topology = self.call("cb-telemetry::get_cluster_topology", {"cluster": self.cluster})
        groups = correlate_alerts(alerts, topology)
        for g in groups:
            g["seen_before"] = [
                {"content": m.get("content"), "score": m.get("score")}
                for m in self.client.search_memory(self.user, f"incident {g['signature']}",
                                                   memory_type="semantic", top_k=3)
            ]
        return {"cluster": self.cluster, "alert_count": len(alerts), "incident_count": len(groups),
                "incidents": groups, "topology": topology}


# ---------------------------------------------------------------------- diagnose
class DiagnoseAgent(Agent):
    name = "aiops-diagnoser"

    def run(self, incident: dict | None = None, topology: dict | None = None) -> dict:
        evidence: dict = {"incident_signature": (incident or {}).get("signature")}
        for diag in ("longest_running_requests", "primary_index_scans", "indexes_not_online"):
            evidence[diag] = self.call("cb-telemetry::run_diagnostic",
                                       {"cluster": self.cluster, "name": diag}).get("rows", [])
        topology = topology or self.call("cb-telemetry::get_cluster_topology", {"cluster": self.cluster})
        unhealthy = [n for n in topology.get("nodes", []) if n.get("status") != "healthy"]
        evidence["unhealthy_nodes"] = unhealthy

        signature, params, cause = "unknown", {}, "No failure signature in the catalog matches the evidence."
        scanned = {r.get("statement") for r in evidence["primary_index_scans"]}
        runaway = [r for r in evidence["longest_running_requests"]
                   if go_duration_seconds(r.get("elapsedTime", "")) >= RUNAWAY_MIN_SECONDS
                   and (r.get("primaryScan") or r.get("statement") in scanned)]
        if unhealthy:
            signature, params = "node_unhealthy", {"node": unhealthy[0]["hostname"]}
            cause = f"Node {unhealthy[0]['hostname']} is reported {unhealthy[0]['status']} by the cluster manager."
        elif runaway:
            r = runaway[0]
            signature, params = "runaway_query", {"request_id": r["requestId"]}
            cause = (f"Request {r['requestId']} has run for {r['elapsedTime']} on {r.get('node')} using a "
                     f"primary index scan: {r['statement'][:160]}")
        diagnosis = {"cluster": self.cluster, "signature": signature, "params": params, "cause": cause,
                     "evidence": evidence, "catalog_version": catalog.catalog_version(), "narrative": None}
        diagnosis["narrative"] = self._narrate(incident, diagnosis)
        return diagnosis

    def _narrate(self, incident, diagnosis) -> str | None:
        """Best effort: the diagnosis stands without it."""
        try:
            prompt = catalog.load_prompts()["rca_summary"]["content"].replace(
                "{evidence}", json.dumps({"incident": incident, "cause": diagnosis["cause"],
                                          "signature": diagnosis["signature"],
                                          "evidence": diagnosis["evidence"]}, default=str)[:6000])
            # Exact-match caching only: the prompt embeds fetched data.
            return self.client.complete(prompt, semantic=False).get("response")
        except Exception:  # noqa: BLE001 - no provider, budget refusal, guardrail
            return None


# ---------------------------------------------------------------------- forecast
class ForecastAgent(Agent):
    name = "aiops-forecaster"

    def run(self) -> dict:
        result = self.call("cb-telemetry::forecast_capacity", {"cluster": self.cluster})
        for r in result.get("at_risk", []):
            self.remember(
                f"Forecast: {r['title']} reaches its limit in about {r['hours_to_limit']:.0f} hours "
                f"at {r['slope_per_hour']:.3g} {r['unit']}/hour.",
                memory_type="semantic", metadata={"kind": "forecast", "check_id": r["check_id"]},
            )
        return {"cluster": self.cluster, "at_risk": result.get("at_risk", []), "results": result.get("results", [])}


# --------------------------------------------------------------------- remediate
@dataclass
class Remediation:
    status: str                      # executed | pending_approval | denied | no_runbook | not_applied
    runbook: str | None = None
    tool: str | None = None
    arguments: dict = field(default_factory=dict)
    approval: dict | None = None
    result: dict | None = None
    recovered: bool | None = None
    verification: dict | None = None

    def as_dict(self) -> dict:
        return self.__dict__


class RemediateAgent(Agent):
    name = "aiops-remediator"

    def plan(self, diagnosis: dict) -> tuple[dict, dict] | None:
        runbook = catalog.load_runbooks().get(diagnosis["signature"])
        if not runbook:
            return None
        values = {"cluster": self.cluster, **diagnosis.get("params", {})}
        args = {k: (v.format(**values) if isinstance(v, str) else v)
                for k, v in runbook["action"]["arguments"].items()}
        return runbook, args

    def run(self, diagnosis: dict, *, incident_id: str | None = None, approval_id: str | None = None,
            approval_wait_seconds: float = 0, poll_seconds: float = 5, sleep=time.sleep) -> Remediation:
        planned = self.plan(diagnosis)
        if not planned:
            return Remediation(status="no_runbook")
        runbook, args = planned
        tool = runbook["action"]["tool"]
        out = Remediation(status="pending_approval", runbook=runbook["id"], tool=tool, arguments=args)
        try:
            out.result = self.call(tool, args, approval_id=approval_id)
        except ApprovalPending as held:
            out.approval = held.approval
            approval_id = held.approval["approval_id"]
            deadline = time.time() + approval_wait_seconds
            status = "pending"
            while time.time() < deadline:
                sleep(poll_seconds)
                status = self.client.approval(approval_id)["status"]
                if status != "pending":
                    break
            if status in ("denied", "expired"):
                out.status = "denied"
                self._record(out, diagnosis, incident_id)
                return out
            if status != "approved":
                return out          # still waiting; re-run with approval_id once decided
            out.result = self.call(tool, args, approval_id=approval_id)

        out.status = "executed" if (out.result or {}).get("applied", True) else "not_applied"
        verify = runbook.get("verify")
        if verify and out.status == "executed":
            sleep(float(verify.get("wait_seconds", 0)))
            check = self.call("cb-telemetry::run_check", {"cluster": self.cluster, "check_id": verify["check"]})
            out.verification, out.recovered = check, not check.get("firing", False)
        self._record(out, diagnosis, incident_id)
        return out

    def _record(self, out: Remediation, diagnosis: dict, incident_id) -> None:
        outcome = {"executed": "recovered" if out.recovered else "did not recover"}.get(out.status, out.status)
        self.remember(
            f"Incident signature {diagnosis['signature']}: runbook {out.runbook} ({out.tool}) {outcome}. "
            f"Cause: {diagnosis['cause']}",
            session_id=incident_id, memory_type="semantic",
            metadata={"kind": "remediation_outcome", "signature": diagnosis["signature"],
                      "runbook": out.runbook or "", "outcome": outcome},
        )
