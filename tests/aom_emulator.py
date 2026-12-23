"""A test double for the AOM gateway, built from AOM's own modules.

This is NOT the appliance. It exists because the appliance needs Couchbase
Server and an embedding model, which a unit-test run does not have. To keep
the double honest it imports the real decision code from the AOM repository
wherever that code is free of Couchbase:

  app.mcp_client        how AOM lists and calls downstream MCP tools
  app.rbac_policy       how a registered server's tool policy is resolved
  app.hijack_detection  the metadata scan at ingest, the response scan on invoke
  app.tool_versioning   definition-drift detection
  app.agent_identity    agent scope
  app.approvals         the approval tier: hold, bind to arguments, redeem
  app.server_auth       the signed caller-identity headers
  app.agent_memory      memory document validation

What is faked: storage (dicts), vector search (word overlap), login, and the
LLM. Route paths, payloads, status codes and refusal headers follow
operations-manager/app/main.py at the commit under test.
"""
from __future__ import annotations

import contextlib
import re
import uuid

from app import agent_identity, agent_memory, approvals, hijack_detection, mcp_client, rbac_policy, server_auth, tool_versioning
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", (text or "").lower()))


def build() -> Starlette:
    roles = rbac_policy.ROLES              # the same dict AOM's own validation reads
    servers: dict[str, dict] = {}
    secrets: dict[str, str] = {}
    tools: dict[str, dict] = {}
    agents: dict[str, dict] = {}
    keys: dict[str, dict] = {}                     # api key -> identity
    pending: dict[str, dict] = {}
    memory: list[dict] = []
    state = {"approvals": dict(approvals.DEFAULT_APPROVAL_CONFIG), "audit": [], "spans": []}

    def err(status: int, detail: str, refusal: str | None = None):
        return JSONResponse({"detail": detail}, status_code=status,
                            headers={"X-AOM-Refusal": refusal} if refusal else None)

    def identity(request: Request):
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        return keys.get(token)

    def admin(request: Request) -> bool:
        return request.cookies.get("aom_session") == "test-admin"

    def downstream_headers(server_id: str, ident: dict, trace_id: str, tool_id: str | None) -> dict:
        headers = server_auth.identity_headers(role=ident["role"], subject=ident["subject"],
                                               trace_id=trace_id, tool_id=tool_id)
        if secrets.get(server_id):
            headers["Authorization"] = f"Bearer {secrets[server_id]}"
        return headers

    async def ingest(server: dict) -> dict:
        sid = server["server_id"]
        listed = await mcp_client.list_tools(server["mcp_url"], headers=downstream_headers(
            sid, {"role": "system", "subject": "catalog-ingest"}, "", None))
        drifted = 0
        for t in listed:
            pol = rbac_policy.policy_for(sid, t["name"], default_allowed_roles=server["default_allowed_roles"],
                                         tool_policies=server["tool_policies"])
            tool_id = f"{sid}::{t['name']}"
            doc = {"tool_id": tool_id, "server_id": sid, "name": t["name"], "description": t["description"],
                   "input_schema": t["input_schema"], "allowed_roles": pol["allowed_roles"],
                   "risk_level": pol["risk_level"], "trust_status": "trusted"}
            doc = hijack_detection.apply_metadata_scan(doc, tools.get(tool_id))
            doc = tool_versioning.apply_drift_scan(doc, tools.get(tool_id))
            drifted += doc.get("drift_status") == "drifted"
            tools[tool_id] = doc
        return {"tools": len(listed), "drifted": drifted}

    # ---------------------------------------------------------------- admin surface
    async def login(request: Request):
        resp = JSONResponse({"user": {"username": (await request.json())["username"], "role": "admin"}})
        resp.set_cookie("aom_session", "test-admin")
        return resp

    async def roles_route(request: Request):
        if not admin(request):
            return err(401, "Not signed in")
        if request.method == "POST":
            body = await request.json()
            roles[body["id"]] = body.get("description", "")
            return JSONResponse({"role": body})
        return JSONResponse({"roles": [{"id": r, "description": d} for r, d in roles.items()]})

    async def servers_route(request: Request):
        if not admin(request):
            return err(401, "Not signed in")
        if request.method == "GET":
            return JSONResponse({"servers": list(servers.values())})
        body = await request.json()
        if body["server_id"] in servers:
            return err(409, f"Server '{body['server_id']}' is already registered")
        unknown = [r for r in body.get("default_allowed_roles", []) if r not in roles]
        if unknown:
            return err(400, f"Unknown role(s): {unknown}")
        try:
            policies = rbac_policy.normalize_tool_policies(body.get("tool_policies") or {})
        except ValueError as exc:
            return err(400, str(exc))
        server = {"server_id": body["server_id"], "label": body["label"], "mcp_url": body["mcp_url"],
                  "trust_status": body.get("trust_status", "trusted"),
                  "default_allowed_roles": body.get("default_allowed_roles", []), "tool_policies": policies}
        servers[server["server_id"]] = server
        if body.get("auth_secret"):
            secrets[server["server_id"]] = body["auth_secret"]
        out = {"server": server, "ingested_tools": 0, "drifted_tools": 0, "ingest_error": None}
        try:
            summary = await ingest(server)
            out.update(ingested_tools=summary["tools"], drifted_tools=summary["drifted"])
        except Exception as exc:  # noqa: BLE001
            out["ingest_error"] = mcp_client.exception_text(exc)
        return JSONResponse(out)

    async def reingest(request: Request):
        if not admin(request):
            return err(401, "Not signed in")
        return JSONResponse(await ingest(servers[request.path_params["server_id"]]))

    async def catalog_route(request: Request):
        return JSONResponse({"tools": list(tools.values())}) if admin(request) else err(401, "Not signed in")

    async def approvals_config(request: Request):
        if not admin(request):
            return err(401, "Not signed in")
        if request.method == "PUT":
            state["approvals"] = approvals.normalize_config((await request.json())["config"])
        return JSONResponse({"config": state["approvals"]})

    async def agents_route(request: Request):
        if not admin(request):
            return err(401, "Not signed in")
        if request.method == "GET":
            return JSONResponse({"agents": list(agents.values())})
        body = await request.json()
        if body["role"] not in roles:
            return err(400, f"Unknown role '{body['role']}'")
        role_tools = {t["tool_id"] for t in tools.values() if body["role"] in t["allowed_roles"]}
        scope = agent_identity.normalize_scope(body.get("allowed_tools"), role_tools)
        if body.get("allowed_tools") and not scope:
            return err(400, f"None of those tools are available to role '{body['role']}'")
        api_key = agent_identity.generate_key()
        agent = {"name": body["name"], "role": body["role"], "allowed_tools": scope}
        agents[body["name"]] = agent
        keys[api_key] = {"role": body["role"], "subject": agent_identity.key_prefix(api_key),
                         "allowed_tools": scope, "agent_id": body["name"]}
        return JSONResponse({"agent": agent, "api_key": api_key})

    async def list_pending(request: Request):
        return JSONResponse({"approvals": list(pending.values())}) if admin(request) else err(401, "Not signed in")

    async def decide(request: Request):
        if not admin(request):
            return err(401, "Not signed in")
        approval = pending.get(request.path_params["approval_id"])
        if not approval:
            return err(404, "No such approval - it may have expired")
        if approval["status"] != "pending":
            return err(409, f"This approval is already '{approval['status']}'")
        body = await request.json()
        pending[approval["approval_id"]] = approvals.decide(
            approval, approved=body["approved"], username="test-admin", note=body.get("note"), cfg=state["approvals"])
        return JSONResponse({"approval": pending[approval["approval_id"]]})

    # ---------------------------------------------------------------- agent gateway
    def visible(ident: dict) -> list[dict]:
        allowed = [t for t in tools.values() if t["trust_status"] == "trusted" and ident["role"] in t["allowed_roles"]]
        return agent_identity.filter_to_scope(ident, allowed)

    async def agent_tools(request: Request):
        ident = identity(request)
        return JSONResponse({"role": ident["role"], "tools": visible(ident)}) if ident else err(401, "Invalid API key")

    async def discover(request: Request):
        ident = identity(request)
        if not ident:
            return err(401, "Invalid API key")
        body = await request.json()
        q = _words(body["query"])
        ranked = sorted(visible(ident), key=lambda t: -len(q & _words(t["name"] + " " + t["description"])))
        return JSONResponse({"role": ident["role"], "tools": ranked[: body.get("top_k", 5)], "latency_ms": 1,
                             "trace": {"trace_id": request.headers.get("x-aom-trace-id")}})

    async def invoke(request: Request):
        ident = identity(request)
        if not ident:
            return err(401, "Invalid API key")
        body = await request.json()
        tool_id, args = body["tool_id"], body.get("arguments") or {}
        trace_id = request.headers.get("x-aom-trace-id") or uuid.uuid4().hex

        def audit(decision: str, reason: str):
            state["audit"].append({"tool_id": tool_id, "role": ident["role"], "agent": ident["agent_id"],
                                   "decision": decision, "reason": reason, "trace_id": trace_id})

        tool = tools.get(tool_id)
        if not tool:
            audit("DENY", "unknown tool")
            return err(404, "Unknown tool - it is not in the vetted catalog")
        if not agent_identity.in_scope(ident, tool_id):
            audit("DENY", "outside agent scope")
            return err(403, f"'{tool_id}' is not in this agent's allowed tools", "scope")
        if tool["trust_status"] != "trusted" or ident["role"] not in tool["allowed_roles"]:
            audit("DENY", "role not allowed")
            return err(403, f"Role '{ident['role']}' is not authorized for '{tool_id}'")

        needs, reason = approvals.requires_approval(tool, ident["role"], state["approvals"])
        if needs:
            if body.get("approval_id"):
                approval = pending.get(body["approval_id"])
                usable, why = approvals.redeem(approval, tool_id=tool_id, arguments=args,
                                               role=ident["role"], subject=ident["subject"])
                if not usable:
                    audit("DENY", f"approval: {why}")
                    return err(403, why, "approval")
                pending[approval["approval_id"]] = approvals.consume(approval)
            else:
                held = approvals.new_approval(tool_id=tool_id, arguments=args, role=ident["role"],
                                              subject=ident["subject"], reason=reason, trace_id=trace_id,
                                              server_id=tool["server_id"], risk_level=tool["risk_level"],
                                              cfg=state["approvals"])
                pending[held["approval_id"]] = held
                audit("PENDING", f"held for human approval: {reason}")
                return JSONResponse({"status": "pending_approval", "approval": approvals.public_approval(held),
                                     "detail": f"This call needs a human decision ({reason})."}, status_code=202)

        server = servers[tool["server_id"]]
        try:
            result = await mcp_client.call_tool(server["mcp_url"], tool["name"], args,
                                                headers=downstream_headers(server["server_id"], ident, trace_id, tool_id))
        except Exception as exc:  # noqa: BLE001
            cause = mcp_client.exception_text(exc)
            audit("ERROR", cause)
            return err(502, f"Downstream MCP call failed: {cause}")
        hijack = hijack_detection.scan_response_payload(result)
        audit("ALLOW", "invoked")
        state["spans"].append({"trace_id": trace_id, "kind": "tool_call", "tool_id": tool_id, "agent": ident["agent_id"]})
        return JSONResponse({"role": ident["role"], "tool_id": tool_id, "result": result, "latency_ms": 1,
                             "hijack_warning": hijack if hijack["flagged"] else None,
                             "trace": {"trace_id": trace_id}})

    async def agent_approval(request: Request):
        ident = identity(request)
        approval = pending.get(request.path_params["approval_id"])
        if not ident or not approval or approval["subject"] != ident["subject"] or approval["role"] != ident["role"]:
            return err(404, "No such approval")
        return JSONResponse({"approval": approvals.public_approval(approval)})

    async def memory_route(request: Request):
        ident = identity(request)
        if not ident:
            return err(401, "Invalid API key")
        if request.method == "GET":
            p = request.query_params
            rows = [m for m in memory if m["user_id"] == p["user_id"]
                    and (not p.get("session_id") or m["session_id"] == p["session_id"])
                    and (not p.get("memory_type") or m["memory_type"] == p["memory_type"])]
            return JSONResponse({"user_id": p["user_id"], "entries": rows[::-1], "count": len(rows)})
        body = await request.json()
        doc = agent_memory.build_memory_doc(
            user_id=body["user_id"], content=body["content"], embedding=[], session_id=body.get("session_id"),
            memory_type=body.get("memory_type"), metadata=body.get("metadata"), role=ident["role"],
            subject_label=ident["subject"])
        doc["memory_id"] = agent_memory.new_memory_id(body["user_id"])
        memory.append(doc)
        return JSONResponse({"memory_id": doc["memory_id"], "user_id": doc["user_id"],
                             "memory_type": doc["memory_type"], "created_at": doc["created_at"]})

    async def memory_search(request: Request):
        ident = identity(request)
        if not ident:
            return err(401, "Invalid API key")
        body = await request.json()
        q = _words(body["query"])
        rows = [dict(m, score=len(q & _words(m["content"])) / max(1, len(q))) for m in memory
                if m["user_id"] == body["user_id"]
                and (not body.get("memory_type") or m["memory_type"] == body["memory_type"])]
        rows = sorted((r for r in rows if r["score"] > 0), key=lambda r: -r["score"])[: body.get("top_k", 5)]
        return JSONResponse({"user_id": body["user_id"], "entries": rows, "latency_ms": 1,
                             "trace": {"trace_id": request.headers.get("x-aom-trace-id")}})

    async def complete(request: Request):
        if not identity(request):
            return err(401, "Invalid API key")
        return JSONResponse({"response": "[emulator stub completion]", "cache": {"status": "miss"},
                             "provider": "stub", "model": "stub", "usage": {}, "cost_usd": 0})

    async def debug(request: Request):
        return JSONResponse({"audit": state["audit"], "spans": state["spans"], "memory": memory,
                             "approvals": list(pending.values()), "tools": list(tools.values())})

    @contextlib.asynccontextmanager
    async def lifespan(app):
        yield
        await mcp_client.close_sessions()

    return Starlette(lifespan=lifespan, routes=[
        Route("/api/health", lambda r: JSONResponse({"status": "ok", "emulator": True})),
        Route("/v1/auth/login", login, methods=["POST"]),
        Route("/v1/roles", roles_route, methods=["GET", "POST"]),
        Route("/v1/servers", servers_route, methods=["GET", "POST"]),
        Route("/v1/servers/{server_id}/reingest", reingest, methods=["POST"]),
        Route("/v1/catalog", catalog_route),
        Route("/v1/approvals-config", approvals_config, methods=["GET", "PUT"]),
        Route("/v1/agents", agents_route, methods=["GET", "POST"]),
        Route("/v1/approvals", list_pending),
        Route("/v1/approvals/{approval_id}/decide", decide, methods=["POST"]),
        Route("/v1/agent/tools", agent_tools),
        Route("/v1/agent/approvals/{approval_id}", agent_approval),
        Route("/v1/tools/discover", discover, methods=["POST"]),
        Route("/v1/tools/invoke", invoke, methods=["POST"]),
        Route("/v1/memory", memory_route, methods=["GET", "POST"]),
        Route("/v1/memory/search", memory_search, methods=["POST"]),
        Route("/v1/llm/complete", complete, methods=["POST"]),
        Route("/_debug", debug),
    ])
