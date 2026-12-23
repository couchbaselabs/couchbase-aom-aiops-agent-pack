"""Who may call these MCP servers directly.

AOM decides who may invoke a tool, but that only holds if nothing else can
reach the tool. Two optional checks close the side door:

  - a bearer token that AOM stores as the server's credential, and
  - AOM's signed caller-identity headers, verified with the same HMAC the
    appliance uses (operations-manager/app/server_auth.py).

With neither configured the servers accept any caller that can reach them,
which is acceptable only on a private network next to AOM.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time

IDENTITY_TTL_SECONDS = 300
_FIELDS = ("role", "subject", "trace_id", "tool_id", "issued_at")
_HEADERS = {
    "role": "x-aom-caller-role", "subject": "x-aom-caller-subject", "trace_id": "x-aom-trace-id",
    "tool_id": "x-aom-tool-id", "issued_at": "x-aom-issued-at", "signature": "x-aom-signature",
}


def signature(claims: dict, auth_secret_key: str) -> str:
    key = hashlib.sha256(f"aom-downstream-identity::{auth_secret_key}".encode()).digest()
    material = "|".join(f"{f}={claims.get(f) or ''}" for f in _FIELDS)
    return hmac.new(key, material.encode(), hashlib.sha256).hexdigest()


def verify_identity(headers: dict, auth_secret_key: str, now: float | None = None) -> bool:
    h = {str(k).lower(): v for k, v in headers.items()}
    issued, sig = h.get(_HEADERS["issued_at"]), h.get(_HEADERS["signature"])
    if not issued or not sig:
        return False
    try:
        if abs((now or time.time()) - float(issued)) > IDENTITY_TTL_SECONDS:
            return False
    except (TypeError, ValueError):
        return False
    claims = {f: h.get(_HEADERS[f]) for f in _FIELDS}
    return hmac.compare_digest(signature(claims, auth_secret_key), str(sig))


class CallerGate:
    """ASGI middleware applied in front of an MCP endpoint."""

    def __init__(self, app, *, bearer_token: str = "", auth_secret_key: str = ""):
        self.app = app
        self.bearer_token = bearer_token
        self.auth_secret_key = auth_secret_key

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not (self.bearer_token or self.auth_secret_key):
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        problem = None
        if self.bearer_token and not hmac.compare_digest(
            headers.get("authorization", ""), f"Bearer {self.bearer_token}"
        ):
            problem = "missing or wrong bearer token"
        elif self.auth_secret_key and not verify_identity(headers, self.auth_secret_key):
            problem = "missing, stale or invalid AOM caller-identity signature"
        if problem is None:
            return await self.app(scope, receive, send)
        body = ('{"error": "refused: %s"}' % problem).encode()
        await send({"type": "http.response.start", "status": 401,
                    "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body})


def from_env(app, *, verify_signature: bool):
    return CallerGate(
        app,
        bearer_token=os.getenv("AIOPS_MCP_BEARER_TOKEN", ""),
        auth_secret_key=os.getenv("AIOPS_AOM_AUTH_SECRET_KEY", "") if verify_signature else "",
    )
