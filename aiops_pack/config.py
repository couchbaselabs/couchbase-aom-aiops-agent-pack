"""Cluster configuration shared by the MCP servers.

Agents never see URLs or credentials: they name a cluster, and the MCP
server resolves it here. That keeps every address and secret on the tool
side of the AOM gateway.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

PACK_ROOT = Path(__file__).resolve().parent.parent
CATALOG_DIR = Path(os.getenv("AIOPS_CATALOG_DIR", PACK_ROOT / "catalog"))


@dataclass
class Cluster:
    name: str
    prometheus_url: str
    alertmanager_url: str
    couchbase_url: str
    query_url: str
    username: str = ""
    password: str = ""
    selector: str = ""
    limits: dict = field(default_factory=dict)


class UnknownCluster(ValueError):
    pass


def load_clusters(path: str | os.PathLike | None = None) -> dict[str, Cluster]:
    path = Path(path or os.getenv("AIOPS_CLUSTERS_FILE") or PACK_ROOT / "config" / "clusters.yaml")
    raw = yaml.safe_load(path.read_text()) or {}
    clusters: dict[str, Cluster] = {}
    for name, c in (raw.get("clusters") or {}).items():
        clusters[name] = Cluster(
            name=name,
            prometheus_url=str(c["prometheus_url"]).rstrip("/"),
            alertmanager_url=str(c.get("alertmanager_url") or c["prometheus_url"]).rstrip("/"),
            couchbase_url=str(c["couchbase_url"]).rstrip("/"),
            query_url=str(c.get("query_url") or c["couchbase_url"]).rstrip("/"),
            username=os.getenv(c.get("username_env", "CB_USERNAME"), ""),
            password=os.getenv(c.get("password_env", "CB_PASSWORD"), ""),
            selector=str(c.get("selector") or ""),
            limits=dict(c.get("limits") or {}),
        )
    return clusters


def get_cluster(name: str, clusters: dict[str, Cluster] | None = None) -> Cluster:
    clusters = clusters if clusters is not None else load_clusters()
    if name not in clusters:
        raise UnknownCluster(f"Unknown cluster '{name}'. Configured: {sorted(clusters)}")
    return clusters[name]
