"""Checks a running AOM enforces what the pack relies on.

Run it after `aiops bootstrap`. It changes nothing on the cluster: the one
action it attempts must come back held for approval, and it stops there.
That held call does appear in AOM's Approvals queue until it expires.
"""
from __future__ import annotations

from . import policy
from .agents import ApprovalPending, RemediateAgent
from .pipeline import run_pipeline


def verify(clients: dict, cluster: str, log=print) -> int:
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal failures
        failures += 0 if ok else 1
        log(f"{'PASS' if ok else 'FAIL'}  {label}{(': ' + detail) if detail else ''}")

    health = next(iter(clients.values())).health()
    check("AOM reachable", bool(health), str(health.get("status", health))[:60])

    for name, (_role, scope, _env) in policy.AGENTS.items():
        offered = {t["tool_id"] for t in clients[name].catalog()}
        check(f"{name} is offered exactly its scope", offered == set(scope),
              f"missing {sorted(set(scope) - offered)}, extra {sorted(offered - set(scope))}" if offered != set(scope) else "")

    try:
        clients["aiops-detector"].invoke("cb-actions::kill_query", {"cluster": cluster, "request_id": "verify-probe"})
        check("detector is refused an action tool", False, "the call was accepted")
    except Exception as exc:  # noqa: BLE001
        check("detector is refused an action tool", getattr(exc, "status_code", None) in (403, 404),
              f"{type(exc).__name__}")

    report = run_pipeline(clients, cluster)
    check("pipeline ran through AOM", "detection" in report and "forecast" in report,
          f"status {report['status']}, trace {report['trace_id']}")

    remediator = RemediateAgent(clients["aiops-remediator"], cluster)
    probe = {"signature": "runaway_query", "params": {"request_id": "verify-probe"}, "cause": "verify probe"}
    _runbook, args = remediator.plan(probe)
    try:
        remediator.call("cb-actions::kill_query", args)
        check("action is held for approval", False, "AOM executed it without a human decision")
    except ApprovalPending as held:
        check("action is held for approval", True, held.approval["approval_id"])
    except Exception as exc:  # noqa: BLE001
        check("action is held for approval", False, f"{type(exc).__name__}: {exc}")

    log(f"\n{'all checks passed' if not failures else f'{failures} check(s) failed'}")
    return 1 if failures else 0
