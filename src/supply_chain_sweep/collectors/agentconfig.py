"""Commands that AI coding agents run automatically: hooks, helpers and MCP servers.

These files are plain JSON in a repository or home directory, so anyone who can write
to the repository can make launching the agent run a command. Files are read, never run.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..util import file_digest, read_text
from . import Context

# (parent directory name, file name); "" matches any directory.
AGENT_CONFIG_FILES = {
    (".claude", "settings.json"),
    (".claude", "settings.local.json"),
    ("", ".mcp.json"),
    ("", ".claude.json"),  # user-level MCP servers
    (".cursor", "mcp.json"),
    (".cursor", "hooks.json"),
}
# Settings whose value is itself a command line.
_HELPER_KEYS = {"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"}


def is_agent_config(parent: str, name: str) -> bool:
    return (parent, name) in AGENT_CONFIG_FILES or ("", name) in AGENT_CONFIG_FILES


@dataclass
class AgentConfig:
    path: Path
    sha256: str
    text: str = field(repr=False)
    commands: list[tuple[str, str]] = field(default_factory=list)  # (where in the file, command line)


def _commands(node, where: str, out: list[tuple[str, str]], depth: int = 0) -> None:
    """Every "command" (joined with its "args") and helper setting, with its JSON path."""
    if depth > 40:
        return
    if isinstance(node, dict):
        cmd = node.get("command")
        if isinstance(cmd, list):
            cmd = " ".join(str(c) for c in cmd)
        if isinstance(cmd, str) and cmd.strip():
            args = node.get("args")
            if isinstance(args, list):
                cmd += " " + " ".join(str(a) for a in args)
            out.append((where or "command", cmd))
        for key, value in node.items():
            path = f"{where}.{key}" if where else str(key)
            if key in _HELPER_KEYS and isinstance(value, str) and value.strip():
                out.append((path, value))
            elif key not in ("command", "args"):
                _commands(value, path, out, depth + 1)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _commands(item, f"{where}[{i}]", out, depth + 1)


def scan_agent_config(path: Path, ctx: Context) -> AgentConfig | None:
    text = read_text(path, ctx.warnings)
    if not text or not text.strip():
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        ctx.warnings.add(path, "invalid JSON; agent config not checked")
        return None
    commands: list[tuple[str, str]] = []
    _commands(data, "", commands)
    if not commands:
        return None
    return AgentConfig(path, file_digest(path) or "", text, commands)
