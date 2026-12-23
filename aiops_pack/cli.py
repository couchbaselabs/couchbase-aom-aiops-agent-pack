"""`aiops` command line: bootstrap AOM, run the agents, verify the wiring."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import catalog, policy
from .pipeline import clients_from_env, load_env_file, run_pipeline, tls_verify


def _summary(report: dict) -> str:
    lines = [f"cluster {report['cluster']}: {report['status'].upper()}   trace {report['trace_id']}"]
    det = report.get("detection", {})
    for f in det.get("findings", []):
        sigma = f" ({f['sigma']} sigma)" if f.get("sigma") is not None else ""
        lines.append(f"  anomaly   {f['check_id']}: {f['current']} {f['unit']}, baseline {f.get('baseline_mean', '-')}{sigma}")
    for f in det.get("suppressed", []):
        lines.append(f"  expected  {f['check_id']}: {f['suppressed_because']}")
    if det.get("no_data"):
        lines.append(f"  no data   {', '.join(det['no_data'])}")
    cor = report.get("correlation", {})
    if cor.get("alert_count"):
        lines.append(f"  alerts    {cor['alert_count']} firing -> {cor['incident_count']} incident(s)")
    for g in cor.get("incidents", []):
        r = g["root_alert"]
        lines.append(f"  incident  root {r['alertname']} on {r['instance']} ({g['root_service']}), "
                     f"explains {len(g['downstream']) + len(g['duplicates'])} other alert(s)")
        if g.get("seen_before"):
            lines.append(f"            seen before: {g['seen_before'][0]['content'][:110]}")
    if "diagnosis" in report:
        d = report["diagnosis"]
        lines.append(f"  diagnosis {d['signature']}: {d['cause']}")
    if "remediation" in report:
        r = report["remediation"]
        lines.append(f"  action    {r['status']}: {r.get('runbook')} via {r.get('tool')} {json.dumps(r.get('arguments'))}")
        if r["status"] == "pending_approval" and r.get("approval"):
            lines.append(f"            approve {r['approval']['approval_id']} on AOM's Approvals page, then re-run with "
                         f"--approval-id {r['approval']['approval_id']}")
        if r.get("recovered") is not None:
            lines.append(f"            verification: {'recovered' if r['recovered'] else 'NOT recovered'}")
    for f in report.get("forecast", {}).get("at_risk", []):
        lines.append(f"  capacity  {f['check_id']}: limit in about {f['hours_to_limit']:.0f} h")
    return "\n".join(lines)


def cmd_bootstrap(args) -> int:
    from .bootstrap import AdminSession, BootstrapError, bootstrap, write_keys
    password = os.getenv("AOM_ADMIN_PASSWORD")
    if not password:
        print("Set AOM_ADMIN_PASSWORD (an AOM administrator's dashboard password).", file=sys.stderr)
        return 2
    try:
        admin = AdminSession(os.getenv("AOM_ADMIN_URL", "https://localhost:3111"),
                             os.getenv("AOM_ADMIN_USERNAME", "admin"), password, verify=tls_verify())
        out = bootstrap(admin, os.getenv("AIOPS_MCP_BASE_URL", "http://aiops-mcp-servers:8200"),
                        bearer_token=os.getenv("AIOPS_MCP_BEARER_TOKEN", ""))
    except BootstrapError as exc:
        print(f"bootstrap failed: {exc}", file=sys.stderr)
        return 1
    write_keys(out["keys"], args.keys_file)
    if out["keys"]:
        print(f"wrote {len(out['keys'])} agent key(s) to {args.keys_file}")
    for w in out["warnings"]:
        print(f"warning: {w}")
    return 0


def cmd_run(args) -> int:
    report = run_pipeline(clients_from_env(), args.cluster, remediate=args.remediate,
                          approval_wait_seconds=args.approval_wait, approval_id=args.approval_id)
    print(json.dumps(report, indent=2, default=str) if args.json else _summary(report))
    return 0


def cmd_learn_normal(args) -> int:
    from .agents import cluster_user
    if args.check not in catalog.load_checks():
        print(f"unknown check '{args.check}'", file=sys.stderr)
        return 2
    client = clients_from_env()["aiops-detector"]
    client.add_memory(cluster_user(args.cluster), args.note, memory_type="profile",
                      metadata={"kind": "known_normal", "check_id": args.check, "utc_hours": args.hours})
    print(f"recorded: {args.check} is expected on {args.cluster} during UTC hours {args.hours}")
    return 0


def cmd_catalog(args) -> int:
    print(f"catalog version {catalog.catalog_version()}")
    for c in catalog.load_checks().values():
        print(f"  check       {c['id']:<26} {c['kind']:<9} {c['title']}")
    for d in catalog.load_diagnostics().values():
        print(f"  diagnostic  {d['name']:<26} {d['description'][:70]}")
    for r in catalog.load_runbooks().values():
        print(f"  runbook     {r['id']:<26} {r['signature']} -> {r['action']['tool']}")
    for p in catalog.load_prompts().values():
        print(f"  prompt      {p['name']:<26} {p['description'][:70]}")
    return 0


def cmd_verify(args) -> int:
    from .verify import verify
    return verify(clients_from_env(), args.cluster)


def main(argv=None) -> int:
    load_env_file(".env")
    load_env_file(os.getenv("AIOPS_KEYS_FILE", ".aiops-keys.env"))
    p = argparse.ArgumentParser(prog="aiops", description="Couchbase AIOps agent pack for AOM")
    sub = p.add_subparsers(dest="command", required=True)

    b = sub.add_parser("bootstrap", help="register roles, servers, approval rules and agents in AOM")
    b.add_argument("--keys-file", default=".aiops-keys.env")
    b.set_defaults(fn=cmd_bootstrap)

    r = sub.add_parser("run", help="one detect, correlate, diagnose, forecast pass")
    r.add_argument("--cluster", required=True)
    r.add_argument("--remediate", action="store_true", help="also run the matching runbook through AOM approval")
    r.add_argument("--approval-wait", type=float, default=0, help="seconds to wait for a human decision")
    r.add_argument("--approval-id", help="an approval already granted for this exact action")
    r.add_argument("--json", action="store_true")
    r.set_defaults(fn=cmd_run)

    n = sub.add_parser("learn-normal", help="record a known-normal pattern so the detector stops flagging it")
    n.add_argument("--cluster", required=True)
    n.add_argument("--check", required=True)
    n.add_argument("--hours", required=True, help="UTC hour range, for example 1-3")
    n.add_argument("--note", required=True)
    n.set_defaults(fn=cmd_learn_normal)

    c = sub.add_parser("catalog", help="list checks, diagnostics, runbooks and prompts")
    c.set_defaults(fn=cmd_catalog)

    v = sub.add_parser("verify", help="check a live AOM enforces the pack's policy")
    v.add_argument("--cluster", required=True)
    v.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except Exception as exc:  # noqa: BLE001 - a CLI should say what failed, not print a traceback
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
