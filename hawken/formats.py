"""Formats beyond Aeon skill packs.

Each loader turns a repository into the same `Pack` of `Skill` units the
verifier already understands, so every format gets the same capability check,
secret-egress scan, reports and attestations.

- Claude Code plugin: `.claude-plugin/plugin.json`. Its skills, commands,
  agents, hooks and bundled MCP config each become a unit.
- Claude skills: `SKILL.md` files under `.claude/skills/` or `skills/` whose
  frontmatter uses `allowed-tools` (Claude's way of declaring what a skill may
  touch). The tools are mapped onto the capability taxonomy.
- MCP server: a repository that depends on an MCP SDK. MCP servers declare no
  capabilities, so the unit is observational: every capability is listed, and
  only secret egress counts as a finding.
- Any other repository: one observational unit, so a web scan always answers.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .capabilities import CAPABILITIES

# Claude tool name -> capabilities that allowing it declares.
_TOOL_CAPS: dict[str, set[str]] = {
    "webfetch": {"external_api"},
    "websearch": {"external_api"},
}
_READ_TOOLS = {
    "read", "glob", "grep", "ls", "notebookread", "todowrite", "task",
    "write", "edit", "multiedit", "notebookedit", "todoread",
}
# Commands inside a restricted `Bash(cmd:*)` grant and what they reach.
_BASH_CMD_CAPS: list[tuple[re.Pattern[str], set[str]]] = [
    (re.compile(r"^(curl|wget|http|httpie|nc|ncat|ssh|scp|rsync)\b"), {"external_api", "writes_external_host"}),
    (re.compile(r"^(cast|forge|hardhat|anvil)\b"), {"onchain_writes", "external_api"}),
    (re.compile(r"^(git|gh|npm|npx|pnpm|yarn|pip|uv|cargo|go|docker)\b"), {"external_api"}),
]
ALL_RISK = {c for c in CAPABILITIES if c != "read_only"}

MCP_MARKERS_JS = ("@modelcontextprotocol/sdk", "fastmcp", "mcp-framework", "@mastra/mcp")
MCP_MARKERS_PY = re.compile(r"(?mi)^\s*[\"']?(mcp|fastmcp)\b")


def frontmatter(md: Path) -> dict[str, str | list[str]]:
    """A small YAML-frontmatter reader: `key: value`, `key: [a, b]` and block
    lists. Enough for skill, command and agent headers; no YAML dependency."""
    try:
        text = md.read_text(encoding="utf-8-sig", errors="replace").replace("\r\n", "\n")
    except OSError:
        return {}
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    out: dict[str, str | list[str]] = {}
    key = None
    for line in text[3:end].splitlines():
        if not line.strip():
            continue
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if m and not line.startswith((" ", "\t")):
            key, value = m.group(1).lower(), m.group(2).strip()
            if value.startswith("[") and value.endswith("]"):
                out[key] = [t.strip().strip("'\"") for t in value[1:-1].split(",") if t.strip()]
            else:
                out[key] = value.strip("'\"")
            continue
        s = line.strip()
        if key and s.startswith("- "):
            cur = out.get(key)
            lst = cur if isinstance(cur, list) else ([cur] if cur else [])
            lst.append(s[2:].strip().strip("'\""))
            out[key] = lst
    return out


def _split_tools(value: str | list[str]) -> list[str]:
    if isinstance(value, list):
        items = value
    else:
        # commas inside Bash(...) must not split the grant
        items, depth, cur = [], 0, ""
        for ch in value:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch in ", " and depth == 0:
                if cur.strip():
                    items.append(cur.strip())
                cur = ""
            else:
                cur += ch
        if cur.strip():
            items.append(cur.strip())
    return [i for i in (x.strip() for x in items) if i]


def tools_to_caps(value: str | list[str]) -> tuple[set[str], list[str]]:
    """Map Claude `allowed-tools` / `tools` to declared capabilities.

    Returns the declared set and notes for a human (an unrestricted shell is
    declared as every risk, and said out loud, because it can do anything).
    """
    caps: set[str] = set()
    notes: list[str] = []
    for tool in _split_tools(value):
        low = tool.lower()
        if low in ("*", "all"):
            caps |= ALL_RISK
            notes.append("all tools allowed")
            continue
        m = re.match(r"^bash(?:\((.*)\))?$", low)
        if m:
            inner = (m.group(1) or "").strip()
            if not inner or inner in ("*", ":*"):
                caps |= ALL_RISK
                notes.append("unrestricted Bash: any shell command is allowed")
                continue
            cmd = inner.split(":", 1)[0].strip()
            for rx, c in _BASH_CMD_CAPS:
                if rx.match(cmd):
                    caps |= c
            continue
        if low.startswith("mcp__"):
            caps.add("external_api")
            continue
        if low in _TOOL_CAPS:
            caps |= _TOOL_CAPS[low]
            continue
        if low in _READ_TOOLS:
            continue
    if not caps:
        caps.add("read_only")
    return caps, notes


def claude_declared(md: Path) -> tuple[set[str] | None, list[str]]:
    """Declared capabilities of a Claude skill, command or agent file, or None
    when it does not limit its tools (then it inherits everything)."""
    fm = frontmatter(md)
    value = fm.get("allowed-tools") or fm.get("tools")
    if not value:
        return None, []
    return tools_to_caps(value)


def is_mcp_server(root: Path) -> bool:
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            data = {}
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        if any(m in deps for m in MCP_MARKERS_JS) or any(d.startswith("@modelcontextprotocol/") for d in deps) \
                or "mcpName" in data:
            return True
    for name in ("pyproject.toml", "requirements.txt"):
        f = root / name
        if f.is_file():
            try:
                if MCP_MARKERS_PY.search(f.read_text(encoding="utf-8", errors="replace")):
                    return True
            except OSError:
                pass
    return False


def claude_skill_dirs(root: Path) -> list[Path]:
    """SKILL.md directories in the places Claude Code and plugins keep them."""
    found: list[Path] = []
    for base in (root / ".claude" / "skills", root / "skills"):
        if base.is_dir():
            for child in sorted(base.iterdir()):
                if child.is_dir() and (child / "SKILL.md").is_file():
                    found.append(child)
    return found


def has_claude_skills(root: Path) -> bool:
    """Claude-style skills: kept in .claude/skills, or using allowed-tools, or a
    skills/ folder whose SKILL.md files carry no Aeon `capabilities` at all
    (name/description only, as Claude skills are written)."""
    dirs = claude_skill_dirs(root)
    if not dirs:
        return False
    fms = [frontmatter(d / "SKILL.md") for d in dirs]
    if any("allowed-tools" in fm for fm in fms) or any(d.parent.parent.name == ".claude" for d in dirs):
        return True
    # Aeon markers keep a pack on the Aeon path, as upstream hawken reads it.
    if (root / "aeon").is_dir() or any(k in fm for fm in fms for k in ("capabilities", "category", "var", "schedule")):
        return False
    return any("name" in fm or "description" in fm for fm in fms)


def mcp_config_notes(path: Path) -> list[str]:
    """One line per server in an `.mcp.json`: what starts, and from where."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return ["the MCP config could not be read"]
    if not isinstance(data, dict):
        return ["the MCP config could not be read"]
    servers = data.get("mcpServers") or data.get("servers") or data
    return mcp_servers_notes(servers)


def mcp_servers_notes(servers) -> list[str]:
    """Notes for a `{name: server config}` mapping, wherever it was found."""
    if not isinstance(servers, dict):
        return []
    notes: list[str] = []
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        if cfg.get("url") or cfg.get("type") in ("http", "sse"):
            notes.append(f"server '{name}' connects to {cfg.get('url', 'a remote URL')}")
            continue
        cmd = str(cfg.get("command", ""))
        raw_args = cfg.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        pkg = next((a for a in args if not a.startswith("-")), "")
        if cmd in ("npx", "bunx", "pnpx") or (cmd in ("pnpm", "yarn") and "dlx" in args):
            notes.append(f"server '{name}' downloads and runs the npm package {pkg or '?'} when enabled")
        elif cmd in ("uvx", "pipx"):
            notes.append(f"server '{name}' downloads and runs the Python package {pkg or '?'} when enabled")
        elif cmd == "docker":
            img = next((a for a in reversed(args) if not a.startswith("-")), "?")
            notes.append(f"server '{name}' runs the Docker image {img} when enabled")
        else:
            notes.append(f"server '{name}' runs {' '.join([cmd, *args]).strip()}")
        if isinstance(cfg.get("env"), dict) and cfg["env"]:
            notes.append(f"server '{name}' is given env vars: {', '.join(sorted(cfg['env']))}")
    return notes
