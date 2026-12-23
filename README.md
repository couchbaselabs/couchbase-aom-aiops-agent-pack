# Couchbase AIOps agent pack for AOM

Reference AIOps agents for Couchbase Server that do all of their work through
the [Couchbase Agent Operations Manager](https://github.com/couchbaselabs/couchbase-agent-operations-manager)
(AOM): detection, alert correlation, root cause diagnosis, capacity
forecasting and approved remediation.

<img width="1440" height="2607" alt="image" src="https://github.com/user-attachments/assets/ddbf0707-0606-4752-a223-10ef13883112" />

*demo video - https://drive.google.com/file/d/1hY0EVhopo1rFhg9p8X3xlVdigcrMjalg/view?usp=sharing

## Summary

AOM governs what an AI agent may see and do, but it ships no AIOps agents, no
Couchbase telemetry tools and no remediation actions. This pack adds them, so
a Couchbase AIOps loop can run on AOM end to end.

**What it provides**

- **Detection.** Eight checks against Couchbase metrics in Prometheus: five
  that compare the current value with a 7-day baseline or a fixed threshold,
  and three capacity forecasts.
- **Correlation.** Firing alerts collapsed into incidents by service
  dependency and start time, with one root alert per incident.
- **Diagnosis.** Four read-only SQL++ diagnostics and rules that turn the
  evidence into a named failure signature, such as a runaway query.
- **Forecasting.** Hours until disk, memory and connection limits are reached
  at the current growth rate.
- **Remediation.** Runbooks that cancel a query, fail over a node or
  rebalance, each held by AOM until a human approves the exact call, then
  verified with a check.
- **Setup.** One command that applies the roles, per-tool risk levels,
  approval rule and five scoped agent identities to AOM.
- **A simulator** with a scripted incident, for a demo before a real cluster
  is connected.

**Gaps it closes**

| Gap in AOM alone | How the pack closes it | What stays open |
|---|---|---|
| No anomaly detection over Couchbase telemetry | Baseline checks run in Prometheus and are exposed as governed tools | No weekly seasonality model; metric names need checking per server version |
| No alert ingestion or topology model | Alertmanager and cluster topology tools, plus dependency-based grouping | Grouping is rule-based and needs a `service` label on alerts |
| Root cause analysis needs diagnostic tools registered | Catalog diagnostics behind one tool that accepts names only, never arbitrary SQL | No application traces, log search or deploy history |
| No capacity forecasting | Linear forecasts for disk, memory and connections | Straight-line only; no cost optimization |
| No remediation actions or runbook logic | Three action tools and two runbooks, with verification afterwards | No scale-out or pod restart; no automatic rollback |
| No AIOps agents | Five reference agents and a pipeline that shares one trace | Reference quality: one failure signature is exercised end to end |
| Tools reachable around the gateway | Bearer token and verification of AOM's signed caller identity | Off until the two settings are filled in |
| Agents and prompts not under version control | Checks, queries, prompts and runbooks are files; each result carries the catalog version | Not yet published to Agent Catalog |

Ticket enrichment is not covered: the pack has an incident report prompt but
no agent that writes to a ticketing system.

**Status.** Tested against AOM's SDK and AOM's own decision modules with fake
storage, not against a running appliance. Run `aiops verify` after the quick
start to check a live one.

## What is in the pack

The pack supplies what AOM leaves to the agent builder:

| Piece | Where | What it is |
|---|---|---|
| MCP tool servers | `aiops_pack/mcp_servers/` | `cb-telemetry` (8 read-only tools) and `cb-actions` (3 remediation tools), registered in AOM |
| Catalog | `catalog/` | Checks (PromQL), diagnostics (SQL++), prompts and runbooks as files under version control |
| Agents | `aiops_pack/agents.py` | Five agents, each with its own AOM identity scoped to the tools it needs |
| Policy | `aiops_pack/policy.py` | Roles, per-tool risk levels, approval list and agent scopes that `aiops bootstrap` applies to AOM |
| Simulator | `aiops_pack/simulator/` | A scripted incident, so the pack runs before a real cluster is connected |

The statistics run in Prometheus (`avg_over_time`, `stddev_over_time`, `deriv`),
not in a model. Agents choose tools with plain rules and ask the model only to
write the summary, so they behave the same with no LLM provider configured.

## How a pass runs

```
aiops run --cluster X
  aiops-detector    cb-telemetry::run_anomaly_checks     recalls known-normal patterns from memory
  aiops-correlator  list_active_alerts, get_cluster_topology   collapses alerts into incidents
  aiops-diagnoser   run_diagnostic (catalog SQL++ only)   names a failure signature
  aiops-remediator  cb-actions::<runbook tool>            held by AOM until a human approves   (--remediate)
  aiops-forecaster  forecast_capacity                     hours until disk, memory, connection limits
```

Every call is `AOMClient.invoke`, so AOM's role check, agent scope, limits,
approval hold, hijack scan, audit log and trace apply. All five agents share
one trace ID per pass.

Memory uses AOM agent memory with one convention: `user_id` is
`cluster:<name>`, `session_id` is the incident, `profile` entries are
known-normal patterns, and `semantic` entries are incident and remediation
outcomes that the next similar incident recalls.

## Quick start, next to a running AOM

Requires AOM running from its Docker Compose stack, with the admin password set.

```bash
cp .env.example .env            # set AOM_ADMIN_PASSWORD; see the comments for the rest
docker compose up --build -d    # MCP servers on :8200 and the simulator on :8300, on AOM's network

python3 -m venv .venv && . .venv/bin/activate
pip install -e .
pip install /path/to/couchbase-agent-operations-manager/operations-manager/sdk   # the AOM SDK

aiops bootstrap                 # roles, servers, approval rule, five agent identities
aiops verify --cluster demo-cluster
aiops run --cluster demo-cluster --remediate
```

`aiops bootstrap` writes the five agent keys to `.aiops-keys.env` (mode 600,
git-ignored). AOM shows each key once; if the file is lost, rotate the keys
in AOM under Settings, Agent Identities.

The `--remediate` run stops with `pending_approval` and prints an approval ID.
Approve it on AOM's Approvals page, then within AOM's grace window (300
seconds by default) run:

```bash
aiops run --cluster demo-cluster --remediate --approval-id apr_...
```

or pass `--approval-wait 600` on the first run to have the agent wait for the
decision. The approval is bound to the exact arguments shown to the reviewer.

To stop the detector flagging a pattern you expect:

```bash
aiops learn-normal --cluster prod-east --check node_cpu --hours 1-3 --note "Nightly compaction"
```

## What `aiops bootstrap` changes in AOM

- Creates roles `aiops_observer` and `aiops_remediator`.
- Registers `cb-telemetry` and `cb-actions` with a reviewed policy per tool, so
  none lands `unclassified`. Read tools are `low`; `kill_query` is `high`;
  `failover_node` and `rebalance` are `critical`.
- Turns AOM's approval tier on and adds the three action tools to its explicit
  list. Other approval settings are left as they are.
- Issues five agent identities, each scoped to between one and four tools.

It is safe to run again: existing roles, servers and agents are left alone.
A server that already exists is re-ingested, but AOM keeps its stored tool
policy; unregister it in AOM first if the policy in `policy.py` changed.

## Connecting a real cluster

Edit `config/clusters.yaml`: point `prometheus_url`, `alertmanager_url`,
`couchbase_url` (port 8091) and `query_url` (port 8093) at real endpoints, set
`selector` to the label that picks the cluster's series, and set the limits.
Put the Couchbase credentials in `.env`. Then remove the `aiops-simulator`
service from `docker-compose.yml`.

Review before production use:

- **Metric names.** The checks use Couchbase Server 7.x Prometheus names such
  as `n1ql_requests_1000ms` and `sys_cpu_utilization_rate`. Confirm each
  against your server version and scrape configuration.
- **Baselines.** Anomaly checks compare against a 7-day mean and standard
  deviation. They do not model weekly seasonality; use `learn-normal` or a
  recording rule for known cycles.
- **Alert labels.** Correlation reads `alertname`, `service`, `instance` and
  `severity`. Alerts without a `service` label are not grouped.
- **Couchbase permissions.** The read tools need query access to
  `system:active_requests`, `system:completed_requests` and `system:indexes`.
  The action tools need rights to cancel requests, fail over and rebalance.
  Use separate credentials if you want the read path unable to act.
- **Scale-out and pod restarts** are not included; they belong to the
  Kubernetes operator or cloud API and can be added as further `cb-actions`
  tools with their own runbooks.

## Closing the side door

AOM governs a tool only if nothing else can call it. Two settings in `.env`:

- `AIOPS_MCP_BEARER_TOKEN`: both servers refuse calls without it, and
  `aiops bootstrap` stores it in AOM as the servers' credential.
- `AIOPS_AOM_AUTH_SECRET_KEY`: set to AOM's `AUTH_SECRET_KEY`, and `cb-actions`
  also verifies AOM's signed caller-identity headers, refusing unsigned,
  stale or altered calls.

With neither set, anything that can reach port 8200 can call the tools.

## Agent Catalog and Agent Memory

`catalog/tools/*.sqlpp` and `catalog/prompts/*.yaml` follow Couchbase Agent
Catalog's file layouts so `agentc index` can publish them. That has not been
run here: Agent Catalog needs Couchbase Server 8.0 and Python 3.12. Checks
and runbooks are this pack's own YAML.

The diagnostics are executed by `cb-telemetry::run_diagnostic`, by name only,
so they stay behind AOM. A catalog tool that an agent imports and runs in its
own process would bypass AOM.

Memory goes through AOM's memory API. The pack does not call the Couchbase
Agent Memory server.

## Tests

```bash
pip install -e ".[test]"
python -m pytest tests            # 7 unit tests, plus 15 contract tests when the AOM repo is present
python tests/run_local_demo.py    # the whole pack on one machine, no Docker
```

The contract tests look for the AOM repository in a sibling folder, or at
`AOM_REPO`. They run the pack through the real `aom_sdk` and a test double of
the gateway assembled from AOM's own modules: its MCP client, tool-policy
resolution, ingest and response hijack scans, drift detection, agent scope,
approval tier and caller-identity signing. Storage, vector search, login and
the LLM are faked; `tests/aom_emulator.py` lists exactly which is which.

They do not exercise a live appliance. `aiops verify` does: it checks each
agent is offered exactly its scope, that a read-only agent is refused an
action, that a pass runs, and that an action comes back held for approval.

## Layout

```
aiops_pack/   agents, pipeline, policy, bootstrap, CLI, MCP servers, simulator
catalog/      checks/ tools/ prompts/ runbooks/
config/       clusters.yaml
tests/        unit tests, contract tests, AOM emulator, local demo
```
