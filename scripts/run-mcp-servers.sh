#!/usr/bin/env bash
# Run the MCP servers and the simulator without Docker (two local ports).
# AOM must then be able to reach this host on port 8200.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m uvicorn aiops_pack.simulator.app:create_app --factory --host 0.0.0.0 --port 8300 &
trap 'kill %1' EXIT
python3 -m uvicorn aiops_pack.mcp_servers.app:create_app --factory --host 0.0.0.0 --port 8200
