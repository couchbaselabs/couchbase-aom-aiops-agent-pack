"""Run the whole pack on one machine with no Docker and no Couchbase.

Starts the simulator, the pack's MCP servers and the AOM emulator (see
aom_emulator.py: AOM's decision code, fake storage), bootstraps, then drives
the real `aiops` CLI. Useful for a first look; it is not a test of a live
appliance. Needs the AOM repository checked out (AOM_REPO).

    python tests/run_local_demo.py
"""
import os
import sys
import tempfile

import conftest  # noqa: F401 - sets sys.path and the shared test secrets

if not conftest.HAVE_AOM:
    sys.exit(f"AOM repository not found at {conftest.AOM_REPO}; set AOM_REPO.")

import aom_emulator

from aiops_pack import cli
from aiops_pack.config import Cluster
from aiops_pack.mcp_servers import app as mcp_app
from aiops_pack.simulator import app as sim_app

sim = conftest.serve(sim_app.build())
clusters = {"demo-cluster": Cluster("demo-cluster", sim, sim, sim, sim, "u", "p", 'cluster="demo-cluster"',
                                    {"disk_capacity_bytes": 500e9, "kv_max_connections": 60000})}
mcp = conftest.serve(mcp_app.build(clusters))
aom = conftest.serve(aom_emulator.build())
keys = os.path.join(tempfile.mkdtemp(), "keys.env")
os.environ.update(AOM_URL=aom, AOM_ADMIN_URL=aom, AOM_ADMIN_PASSWORD="demo", AIOPS_MCP_BASE_URL=mcp,
                  AIOPS_KEYS_FILE=keys)

for argv in (["bootstrap", "--keys-file", keys], ["catalog"], ["verify", "--cluster", "demo-cluster"],
             ["run", "--cluster", "demo-cluster", "--remediate"]):
    print(f"\n$ aiops {' '.join(argv)}")
    code = cli.main(argv)
    if code:
        sys.exit(code)
