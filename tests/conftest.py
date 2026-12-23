"""Test wiring.

Unit tests need nothing but the pack. The contract tests additionally need a
checkout of the AOM repository (AOM_REPO, default: a sibling folder named
couchbase-agent-operations-manager) because they run the pack against AOM's
own SDK and decision modules; they are skipped when it is absent.
"""
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

PACK = Path(__file__).resolve().parent.parent
AOM_REPO = Path(os.getenv("AOM_REPO", PACK.parent / "couchbase-agent-operations-manager"))
AOM_APP = AOM_REPO / "operations-manager"
HAVE_AOM = (AOM_APP / "app" / "mcp_client.py").exists()

SECRET, TOKEN = "contract-test-secret", "contract-test-token"
os.environ["AUTH_SECRET_KEY"] = SECRET               # read by AOM's config at import
os.environ["AIOPS_AOM_AUTH_SECRET_KEY"] = SECRET     # read by the pack's action server
os.environ["AIOPS_MCP_BEARER_TOKEN"] = TOKEN
sys.path.insert(0, str(PACK))
sys.path.insert(0, str(PACK / "tests"))
if HAVE_AOM:
    sys.path.insert(0, str(AOM_APP))
    sys.path.insert(0, str(AOM_APP / "sdk"))

needs_aom = pytest.mark.skipif(not HAVE_AOM, reason=f"AOM repository not found at {AOM_REPO}")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(app) -> str:
    import uvicorn
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    deadline = time.time() + 20
    while not server.started:
        if time.time() > deadline:
            raise RuntimeError("test server did not start")
        time.sleep(0.05)
    return f"http://127.0.0.1:{port}"


@pytest.fixture(scope="session")
def stack():
    """simulator <- pack MCP servers <- AOM emulator, then `aiops bootstrap`."""
    if not HAVE_AOM:
        pytest.skip("AOM repository not available")
    import aom_emulator
    from aom_sdk import AOMClient

    from aiops_pack import policy
    from aiops_pack.bootstrap import AdminSession, bootstrap
    from aiops_pack.config import Cluster
    from aiops_pack.mcp_servers import app as mcp_app
    from aiops_pack.simulator import app as sim_app

    sim = serve(sim_app.build())
    clusters = {"demo-cluster": Cluster("demo-cluster", sim, sim, sim, sim, "u", "p",
                                        'cluster="demo-cluster"',
                                        {"disk_capacity_bytes": 500e9, "kv_max_connections": 60000})}
    mcp = serve(mcp_app.build(clusters))
    aom = serve(aom_emulator.build())

    admin = AdminSession(aom, "admin", "test")
    logs: list[str] = []
    first = bootstrap(admin, mcp, bearer_token=TOKEN, log=logs.append)
    clients = {name: AOMClient(aom, api_key=first["keys"][env], agent_id=name)
               for name, (_r, _s, env) in policy.AGENTS.items()}
    return {"sim": sim, "mcp": mcp, "aom": aom, "admin": admin, "clients": clients,
            "bootstrap": first, "bootstrap_log": logs}


@pytest.fixture()
def incident(stack):
    import requests
    requests.post(f"{stack['sim']}/simulator/reset", timeout=5)
    return stack
