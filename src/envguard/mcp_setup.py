"""Auto-configure envguard MCP server for Grok Build, Cursor, and Claude."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _client_paths(home: Path) -> dict[str, Path]:
    return {
        "grok": home / ".grok" / "mcp.json",
        "cursor": home / ".cursor" / "mcp.json",
        "claude": home / ".claude.json",
    }


def build_server_entry(use_uvx: bool = False) -> dict[str, Any]:
    """Return the MCP server entry for envguard."""
    if use_uvx:
        return {"command": "uvx", "args": ["envguard", "mcp"]}
    return {"command": "envguard", "args": ["mcp"]}


def setup_mcp_configs(
    client: str = "grok",
    use_uvx: bool = False,
    dry_run: bool = False,
    home: Path | None = None,
) -> list[tuple[Path, str]]:
    """Merge mcpServers.envguard into one or more MCP client config files."""
    base_home = (home or Path.home()).resolve()
    paths = _client_paths(base_home)

    if client == "all":
        targets = list(paths.items())
    elif client in paths:
        targets = [(client, paths[client])]
    else:
        raise ValueError(f"Unsupported client '{client}'. Choose from: {', '.join(paths)}, all")

    results: list[tuple[Path, str]] = []
    entry = build_server_entry(use_uvx=use_uvx)

    for _, cfg_path in targets:
        data: dict[str, Any] = {}
        if cfg_path.exists():
            raw = cfg_path.read_text(encoding="utf-8").strip()
            if raw:
                loaded = json.loads(raw)
                if not isinstance(loaded, dict):
                    raise ValueError(f"Expected JSON object in {cfg_path}")
                data = loaded

        servers = data.get("mcpServers")
        if servers is None:
            servers = {}
            data["mcpServers"] = servers
        elif not isinstance(servers, dict):
            raise ValueError(f"Expected 'mcpServers' object in {cfg_path}")

        action = "would update" if cfg_path.exists() else "would create"
        if not dry_run:
            action = "updated" if cfg_path.exists() else "created"
            servers["envguard"] = entry
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

        results.append((cfg_path, action))

    return results
