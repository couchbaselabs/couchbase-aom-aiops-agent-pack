"""The pack's catalog: checks, diagnostic queries, prompts and runbooks.

Everything an agent may run or say is a file under catalog/, so changing a
threshold, a query or a prompt is a commit. Diagnostic queries use Agent
Catalog's .sqlpp layout (a YAML header in a C comment above the statement)
and prompts use its YAML prompt layout, so `agentc index catalog/tools
catalog/prompts` can pick them up unchanged. Checks and runbooks are this
pack's own YAML; Agent Catalog has no record kind for PromQL.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

import yaml

from .config import CATALOG_DIR

CHECK_KINDS = ("anomaly", "threshold", "forecast")
_HEADER = re.compile(r"/\*(.*?)\*/", re.S)
# A diagnostic is read-only by construction: one SELECT, no semicolons.
_READ_ONLY = re.compile(r"^\s*SELECT\b", re.I)
_FORBIDDEN = re.compile(r";|\b(INSERT|UPDATE|DELETE|UPSERT|MERGE|CREATE|DROP|ALTER|GRANT|REVOKE|EXECUTE|BUILD)\b", re.I)


class CatalogError(ValueError):
    pass


def _yaml_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.glob("*.yaml")) if folder.is_dir() else []


def load_checks(root: Path | None = None) -> dict[str, dict]:
    checks: dict[str, dict] = {}
    for path in _yaml_files((root or CATALOG_DIR) / "checks"):
        c = yaml.safe_load(path.read_text())
        if c.get("kind") not in CHECK_KINDS:
            raise CatalogError(f"{path.name}: kind must be one of {CHECK_KINDS}")
        for key in ("id", "title", "service", "promql"):
            if not c.get(key):
                raise CatalogError(f"{path.name}: '{key}' is required")
        if c["kind"] == "anomaly" and "baseline" not in c:
            raise CatalogError(f"{path.name}: an anomaly check needs a baseline block")
        if c["kind"] == "threshold" and "threshold" not in c:
            raise CatalogError(f"{path.name}: a threshold check needs a threshold block")
        if c["kind"] == "forecast" and "forecast" not in c:
            raise CatalogError(f"{path.name}: a forecast check needs a forecast block")
        checks[c["id"]] = c
    return checks


def render_promql(expr: str, selector: str) -> str:
    """Substitute the cluster's label selector for `$sel`."""
    return expr.replace("$sel", selector or "")


def load_diagnostics(root: Path | None = None) -> dict[str, dict]:
    tools: dict[str, dict] = {}
    folder = (root or CATALOG_DIR) / "tools"
    for path in sorted(folder.glob("*.sqlpp")) if folder.is_dir() else []:
        text = path.read_text()
        m = _HEADER.search(text)
        if not m:
            raise CatalogError(f"{path.name}: missing the /* YAML */ header")
        meta = yaml.safe_load(m.group(1)) or {}
        statement = text[m.end():].strip()
        if not _READ_ONLY.match(statement) or _FORBIDDEN.search(statement):
            raise CatalogError(f"{path.name}: diagnostics must be a single read-only SELECT")
        name = meta.get("name") or path.stem
        tools[name] = {
            "name": name,
            "description": " ".join(str(meta.get("description", "")).split()),
            "statement": statement,
        }
    return tools


def load_prompts(root: Path | None = None) -> dict[str, dict]:
    return {p["name"]: p for p in (yaml.safe_load(f.read_text()) for f in _yaml_files((root or CATALOG_DIR) / "prompts"))}


def load_runbooks(root: Path | None = None) -> dict[str, dict]:
    """Runbooks keyed by the failure signature they answer."""
    books: dict[str, dict] = {}
    for path in _yaml_files((root or CATALOG_DIR) / "runbooks"):
        rb = yaml.safe_load(path.read_text())
        for key in ("id", "signature", "action"):
            if not rb.get(key):
                raise CatalogError(f"{path.name}: '{key}' is required")
        books[rb["signature"]] = rb
    return books


def catalog_version(root: Path | None = None) -> str:
    """The Git commit of the catalog when it is in a repository, otherwise a
    content hash. Agents record it with every finding, so a conclusion can
    be tied to the exact checks and prompts that produced it."""
    root = root or CATALOG_DIR
    try:
        sha = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
        if sha.returncode == 0 and sha.stdout.strip():
            # Uncommitted catalog edits are not the commit they sit on top of.
            dirty = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--", "."],
                                   capture_output=True, text=True, timeout=5).stdout.strip()
            return f"git:{sha.stdout.strip()}{'+uncommitted' if dirty else ''}"
    except (OSError, subprocess.SubprocessError):
        pass
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.name.encode())
        digest.update(path.read_bytes())
    return f"sha256:{digest.hexdigest()[:12]}"
