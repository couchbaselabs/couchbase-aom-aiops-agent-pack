"""One pass of the AIOps loop for one cluster: detect, correlate, diagnose,
forecast and, if asked, remediate. Every agent's calls share one AOM trace
ID, so the Traces page shows the whole pass as a single run."""
from __future__ import annotations

import os
import time
import uuid

from . import policy
from .agents import CorrelateAgent, DetectAgent, DiagnoseAgent, ForecastAgent, RemediateAgent


def load_env_file(path: str) -> None:
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k, v)


def tls_verify():
    v = os.getenv("AOM_VERIFY_TLS", "true")
    return False if v.lower() in ("false", "0", "no") else (True if v.lower() in ("true", "1", "yes") else v)


def clients_from_env() -> dict:
    """agent name -> AOMClient, each with that agent's own key."""
    from aom_sdk import AOMClient  # imported here so the catalog and servers work without the SDK

    url = os.getenv("AOM_URL", "https://localhost:8090")
    clients, missing = {}, []
    for name, (_role, _scope, env_var) in policy.AGENTS.items():
        key = os.getenv(env_var)
        if not key:
            missing.append(env_var)
            continue
        clients[name] = AOMClient(url, api_key=key, verify=tls_verify(), agent_id=name)
    if missing:
        raise RuntimeError(f"Missing agent keys: {', '.join(missing)}. Run `aiops bootstrap` first.")
    return clients


def run_pipeline(clients: dict, cluster: str, *, remediate: bool = False, approval_wait_seconds: float = 0,
                 approval_id: str | None = None, poll_seconds: float = 5, sleep=time.sleep) -> dict:
    trace_id = uuid.uuid4().hex
    report: dict = {"cluster": cluster, "trace_id": trace_id, "status": "healthy"}

    def stage(name: str, agent_cls):
        client = clients[name]
        client.session_id = report.get("incident_id") or client.session_id
        return client.run(name=f"{name} {cluster}", trace_id=trace_id), agent_cls(client, cluster)

    run, detector = stage("aiops-detector", DetectAgent)
    with run:
        report["detection"] = detector.run()

    run, correlator = stage("aiops-correlator", CorrelateAgent)
    with run:
        correlation = correlator.run()
    topology = correlation.pop("topology")
    report["correlation"] = correlation

    incident = correlation["incidents"][0] if correlation["incidents"] else None
    if incident or report["detection"]["findings"]:
        report["status"] = "incident"
        fingerprint = incident["fingerprint"] if incident else "metrics"
        report["incident_id"] = f"inc-{time.strftime('%Y%m%dT%H%MZ', time.gmtime())}-{fingerprint}"
        for f in report["detection"]["findings"]:
            detector.remember(
                f"{f['title']} is {f['current']} {f['unit']} against a baseline of {f.get('baseline_mean')}.",
                session_id=report["incident_id"], metadata={"kind": "finding", "check_id": f["check_id"]})

        run, diagnoser = stage("aiops-diagnoser", DiagnoseAgent)
        with run:
            diagnosis = diagnoser.run(incident, topology)
            diagnoser.remember(
                f"Incident {incident['signature'] if incident else 'metric anomaly'} on {cluster}: "
                f"signature {diagnosis['signature']}. {diagnosis['cause']}",
                session_id=report["incident_id"], memory_type="semantic",
                metadata={"kind": "incident_summary", "signature": diagnosis["signature"]})
        report["diagnosis"] = diagnosis

        if remediate:
            run, remediator = stage("aiops-remediator", RemediateAgent)
            with run:
                report["remediation"] = remediator.run(
                    diagnosis, incident_id=report["incident_id"], approval_id=approval_id,
                    approval_wait_seconds=approval_wait_seconds, poll_seconds=poll_seconds, sleep=sleep,
                ).as_dict()
            if report["remediation"].get("recovered"):
                report["status"] = "recovered"

    run, forecaster = stage("aiops-forecaster", ForecastAgent)
    with run:
        report["forecast"] = forecaster.run()
    return report
