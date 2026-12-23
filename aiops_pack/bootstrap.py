"""Apply the pack's policy to an AOM appliance through its admin API.

Idempotent: roles, servers and agents that already exist are left alone and
reported. Uses a dashboard session (POST /v1/auth/login), the same way
AOM's own AOMAdminClient does, so it needs an AOM administrator account.
"""
from __future__ import annotations

import os

import requests

from . import policy


class BootstrapError(RuntimeError):
    pass


class AdminSession:
    def __init__(self, base_url: str, username: str, password: str, verify=True, timeout: float = 120):
        self.base_url, self.timeout = base_url.rstrip("/"), timeout
        self.http = requests.Session()
        self.http.verify = verify
        self.call("POST", "/v1/auth/login", {"username": username, "password": password})

    def call(self, method: str, path: str, body: dict | None = None, ok=(200, 201)):
        try:
            r = self.http.request(method, f"{self.base_url}{path}", json=body, timeout=self.timeout)
        except requests.RequestException as exc:
            raise BootstrapError(f"Could not reach AOM at {self.base_url}: {exc}") from exc
        if r.status_code not in ok:
            try:
                detail = r.json().get("detail")
            except ValueError:
                detail = r.text[:300]
            raise BootstrapError(f"{method} {path} -> {r.status_code}: {detail}")
        return r.json() if r.content else {}


def bootstrap(admin: AdminSession, mcp_base_url: str, *, bearer_token: str = "", log=print) -> dict:
    """Returns {"keys": {ENV_VAR: api_key}, "warnings": [...]} for newly issued agents."""
    warnings: list[str] = []
    mcp_base_url = mcp_base_url.rstrip("/")

    # 1. roles
    existing_roles = {r["id"] for r in admin.call("GET", "/v1/roles")["roles"]}
    for role_id, description in policy.ROLES.items():
        if role_id in existing_roles:
            log(f"role {role_id}: already present")
        else:
            admin.call("POST", "/v1/roles", {"id": role_id, "description": description})
            log(f"role {role_id}: created")

    # 2. servers, with reviewed per-tool policy so nothing lands unclassified
    servers = {s["server_id"]: s for s in admin.call("GET", "/v1/servers")["servers"]}
    for server_id, spec in policy.SERVERS.items():
        if server_id in servers:
            res = admin.call("POST", f"/v1/servers/{server_id}/reingest")
            log(f"server {server_id}: already registered, re-ingested")
            warnings.append(f"{server_id} was already registered; its stored tool policy was not changed.")
        else:
            body = {
                "server_id": server_id, "label": spec["label"], "owner": "Couchbase AIOps agent pack",
                "mcp_url": f"{mcp_base_url}{spec['path']}", "trust_status": "trusted",
                "default_allowed_roles": [], "tool_policies": spec["tool_policies"],
            }
            if bearer_token:
                body["auth"], body["auth_secret"] = {"mode": "bearer"}, bearer_token
            res = admin.call("POST", "/v1/servers", body)
            if res.get("ingest_error"):
                raise BootstrapError(
                    f"AOM registered {server_id} but could not list its tools at {body['mcp_url']}: "
                    f"{res['ingest_error']}. Is AIOPS_MCP_BASE_URL reachable from the AOM container?")
            log(f"server {server_id}: registered, {res.get('ingested_tools')} tool(s) ingested")

    # 3. confirm what actually landed in AOM's catalog
    tools = {t["tool_id"]: t for t in admin.call("GET", "/v1/catalog")["tools"]}
    for server_id, spec in policy.SERVERS.items():
        for name, pol in spec["tool_policies"].items():
            t = tools.get(f"{server_id}::{name}")
            if not t:
                raise BootstrapError(f"{server_id}::{name} is not in AOM's catalog after ingest")
            if t.get("trust_status") != "trusted":
                warnings.append(f"{t['tool_id']} is {t.get('trust_status')} in AOM; release it on Threat Detection.")
            if t.get("risk_level") != pol["risk_level"] or set(t.get("allowed_roles") or []) != set(pol["allowed_roles"]):
                warnings.append(f"{t['tool_id']} policy in AOM differs from the pack's "
                                f"(risk {t.get('risk_level')}, roles {t.get('allowed_roles')}).")

    # 4. approval tier on, with every action tool listed explicitly
    cfg = dict(admin.call("GET", "/v1/approvals-config")["config"])
    listed = list(dict.fromkeys([*(cfg.get("require_for_tools") or []), *policy.APPROVAL_TOOLS]))
    if not cfg.get("enabled") or listed != cfg.get("require_for_tools"):
        cfg.update(enabled=True, require_for_tools=listed)
        admin.call("PUT", "/v1/approvals-config", {"config": cfg})
        log("approvals: enabled, action tools added to the explicit list")
    else:
        log("approvals: already configured")
    for exempt in set(cfg.get("exempt_roles") or []) & {policy.REMEDIATOR, "admin"}:
        warnings.append(f"role '{exempt}' is exempt from approval in AOM, so its action calls will not be held.")

    # 5. one scoped identity per agent; the key is shown once
    keys: dict[str, str] = {}
    agents = {a["name"] for a in admin.call("GET", "/v1/agents")["agents"]}
    for name, (role, scope, env_var) in policy.AGENTS.items():
        if name in agents:
            log(f"agent {name}: already exists (its key cannot be read back; rotate it in AOM if lost)")
            continue
        res = admin.call("POST", "/v1/agents", {
            "name": name, "role": role, "owner": "Couchbase AIOps agent pack",
            "description": f"Reference agent from the AIOps agent pack ({role})", "allowed_tools": scope,
        })
        keys[env_var] = res["api_key"]
        log(f"agent {name}: issued, scoped to {len(scope)} tool(s)")
    return {"keys": keys, "warnings": warnings}


def write_keys(keys: dict[str, str], path: str = ".aiops-keys.env") -> None:
    if not keys:
        return
    existing = {}
    if os.path.exists(path):
        for line in open(path):
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                existing[k] = v
    existing.update(keys)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("# Agent API keys issued by AOM. Shown once; keep this file out of version control.\n")
        for k, v in existing.items():
            fh.write(f"{k}={v}\n")
