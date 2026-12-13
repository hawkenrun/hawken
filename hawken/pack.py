"""Load a skill pack: its manifest and the skills it declares.

Mirrors Aeon's install protocol (docs/community-skill-packs.md):

- The manifest is `skills-pack.json` at the pack root (or a `--path` subdir).
- Each `skills[]` entry has a `slug`, an optional `path` (defaults to
  `skills/<slug>`), and an optional self-declared `capabilities[]`.
- When no manifest exists, the pack is scanned as `skills/*/SKILL.md` and every
  discovered skill is treated as declaring nothing (so any observed capability
  is, by definition, undeclared).
- A single skill directory (containing `SKILL.md`) is also accepted directly.

Capabilities may also be declared in the `SKILL.md` YAML frontmatter; when both
the manifest and frontmatter declare, the union is treated as declared (the
operator was told about either).
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import os
import re
import shutil
import sys
import stat
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .capabilities import CAPABILITIES
from . import formats

TEXT_SUFFIXES = {
    ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx",
    ".rb", ".pl", ".php", ".go", ".rs", ".sol", ".env", ".example", "",
}
MAX_FILE_BYTES = 1024 * 1024  # 1 MiB, matching the installer's per-file cap.

# Directories that never carry a skill's own code but are full of URLs and
# key-shaped strings (VCS metadata, vendored deps, build output). Scanning them
# produces evidence that has nothing to do with what the skill does.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build",
    ".next", ".turbo", "vendor", ".cache", "coverage",
}


# License and notice texts are full of URLs and never run anything.
_LICENSE_RE = re.compile(r"(?i)^(licen[cs]e|copying|notice|authors|patents)(\.[a-z]+)?$|(^|[-_.])ofl\.txt$|\.license$")


@dataclass
class Skill:
    slug: str
    directory: Path
    declared: set[str] = field(default_factory=set)
    files: list[Path] = field(default_factory=list)
    # What the unit is: aeon-skill, claude-skill, claude-command, claude-agent,
    # claude-hook, mcp-config, mcp-server or repo.
    kind: str = "aeon-skill"
    # False when the format has no way to declare capabilities (hooks, MCP
    # servers, plain repos): capabilities are then listed, not judged, and only
    # secret egress counts as a finding.
    declares: bool = True
    notes: list[str] = field(default_factory=list)


@dataclass
class Pack:
    name: str
    root: Path
    skills: list[Skill]
    has_manifest: bool


class PackError(Exception):
    """A pack could not be loaded."""


# A remote reference hawken can clone before verifying. Covers the common git
# transports plus GitHub/GitLab-style `host/owner/repo` shorthand. Local paths
# (even ones that happen to contain a dot) are matched by existing on disk, so
# this only needs to recognise things that are unambiguously remote.
_REMOTE_RE = re.compile(
    r"""^(?:
        (?:https?|git|ssh|file)://  |   # explicit transport
        git@ |                          # scp-style ssh
        (?:github|gitlab|bitbucket)\.com[:/]   # bare host shorthand
    )""",
    re.IGNORECASE | re.VERBOSE,
)

CLONE_TIMEOUT_SECONDS = 120


def is_remote(target: str | Path) -> bool:
    """True when `target` names a repository to clone rather than a local path.

    A path that already exists on disk is always treated as local, so a local
    directory never gets misread as a URL.
    """
    if isinstance(target, Path):
        return False
    text = target.strip()
    if not text:
        return False
    if os.path.exists(os.path.expanduser(text)):
        return False
    return bool(_REMOTE_RE.match(text)) or text.endswith(".git")


def _normalise_remote(url: str) -> str:
    """Expand `github.com/owner/repo` shorthand to a clonable https URL."""
    url = url.strip()
    if re.match(r"^(?:github|gitlab|bitbucket)\.com/", url, re.IGNORECASE):
        return "https://" + url
    return url


@contextlib.contextmanager
def materialize(target: str | Path) -> Iterator[Path]:
    """Yield a local directory for `target`, cloning first if it is remote.

    Remote clones are shallow, go to a temporary directory, and are removed when
    the context exits. Local targets are yielded unchanged. `git` must be on
    PATH for remote targets; its absence is reported as a `PackError`.
    """
    if not is_remote(target):
        yield Path(target)
        return

    if shutil.which("git") is None:
        raise PackError("git is not installed; cannot clone a remote pack")

    url = _normalise_remote(str(target))
    tmp = tempfile.mkdtemp(prefix="hawken-clone-")
    dest = Path(tmp) / "pack"
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", "--quiet", "--", url, str(dest)],
            capture_output=True,
            text=True,
            timeout=CLONE_TIMEOUT_SECONDS,
            check=False,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            why = detail[-1] if detail else f"git exited {proc.returncode}"
            raise PackError(f"could not clone {url}: {why}")
        yield dest
    except subprocess.TimeoutExpired as exc:
        raise PackError(
            f"cloning {url} timed out after {CLONE_TIMEOUT_SECONDS}s"
        ) from exc
    finally:
        _rmtree(tmp)


def _frontmatter_capabilities(skill_md: Path) -> set[str]:
    """Pull a `capabilities:` list out of SKILL.md YAML frontmatter.

    Intentionally a tiny parser — no YAML dependency — handling the two common
    forms: inline `capabilities: [a, b]` and a block list on following lines.
    """
    try:
        text = skill_md.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    if not text.startswith("---"):
        return set()
    end = text.find("\n---", 3)
    if end == -1:
        return set()
    fm = text[3:end]
    caps: set[str] = set()
    lines = fm.splitlines()
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.lower().startswith("capabilities:"):
            continue
        value = stripped.split(":", 1)[1].strip()
        if value.startswith("[") and value.endswith("]"):
            for tok in value[1:-1].split(","):
                tok = tok.strip().strip("'\"")
                if tok:
                    caps.add(tok)
        else:
            for follow in lines[i + 1:]:
                fs = follow.strip()
                if fs.startswith("- "):
                    caps.add(fs[2:].strip().strip("'\""))
                elif fs and not follow.startswith((" ", "\t")):
                    break
                elif not fs:
                    continue
                else:
                    break
        break
    return {c for c in caps if c in CAPABILITIES}


def _inside(path: Path, root: Path) -> bool:
    """True when `path`, with every symlink resolved, stays under `root`."""
    try:
        real, base = path.resolve(), root.resolve()
    except (OSError, RuntimeError):
        return False
    return real == base or base in real.parents


def _collect_text_files(directory: Path) -> list[Path]:
    out: list[Path] = []
    for p in sorted(directory.rglob("*")):
        if not p.is_file():
            continue
        # A symlink may point anywhere on the machine that runs the scan
        # (/etc/passwd, ~/.ssh). Only files that really live in the tree count.
        if p.is_symlink() and not _inside(p, directory):
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(directory).parts):
            continue
        if p.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        out.append(p)
    return out


def _oversized(directory: Path, files: list[Path] | None = None) -> list[str]:
    """Text files left unread because they pass the size cap: said out loud,
    so a call hidden in a padded script cannot pass in silence."""
    out: list[str] = []
    candidates = files if files is not None else sorted(directory.rglob("*"))
    for p in candidates:
        try:
            if not p.is_file() or p.suffix.lower() not in TEXT_SUFFIXES:
                continue
            rel = p.relative_to(directory)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            if p.stat().st_size > MAX_FILE_BYTES:
                out.append(rel.as_posix())
        except (OSError, ValueError):
            continue
    return out


def _size_note(directory: Path) -> list[str]:
    big = _oversized(directory)
    if not big:
        return []
    shown = ", ".join(big[:3]) + (f" and {len(big) - 3} more" if len(big) > 3 else "")
    return [f"not read, over 1 MiB: {shown}"]


def _load_skill(slug: str, directory: Path, declared: set[str]) -> Skill:
    skill_md = directory / "SKILL.md"
    all_declared = set(declared)
    kind, notes = "aeon-skill", []
    if skill_md.is_file():
        all_declared |= _frontmatter_capabilities(skill_md)
        claude, notes = formats.claude_declared(skill_md)
        if claude is not None:
            kind = "claude-skill"
            all_declared |= claude
            notes = notes + _size_note(directory)
    return Skill(
        slug=slug,
        directory=directory,
        declared=all_declared,
        files=_collect_text_files(directory),
        kind=kind,
        notes=notes,
    )


def _matches_any(slug: str, patterns: Sequence[str]) -> bool:
    low = slug.lower()
    return any(fnmatch.fnmatch(low, p.lower()) for p in patterns)


def _apply_filters(pack: Pack, ignore: Sequence[str] | None,
                   only: Sequence[str] | None) -> Pack:
    """Narrow a pack's skills by slug globs (case-insensitive).

    `only` keeps just the skills that match (for triaging or gating a subset);
    `ignore` drops the ones that match (for example or vendored skills). When
    both are given, `only` selects first and `ignore` prunes the selection.
    Patterns are shell globs against the slug, e.g. `example-*`, `*-demo`.
    """
    only_pats = [p for p in (only or []) if p]
    ignore_pats = [p for p in (ignore or []) if p]
    if only_pats:
        pack.skills = [s for s in pack.skills if _matches_any(s.slug, only_pats)]
    if ignore_pats:
        pack.skills = [
            s for s in pack.skills if not _matches_any(s.slug, ignore_pats)
        ]
    return pack


def load_pack(target: str | Path, subpath: str | None = None,
              ignore: Sequence[str] | None = None,
              only: Sequence[str] | None = None,
              any_repo: bool = False) -> Pack:
    """Load a pack directory, a `--path` subdir of one, or a single skill dir.

    `ignore` and `only` are optional lists of slug globs applied before
    verification: `only` keeps matching skills, `ignore` drops them.
    """
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise PackError(f"path does not exist: {root}")

    # An explicit --path always wins: it points at the pack root to read.
    if subpath:
        base = root / subpath
        manifest_path = base / "skills-pack.json"
        if manifest_path.is_file():
            return _apply_filters(
                _load_from_manifest(root, base, manifest_path), ignore, only)
        # A --path aimed directly at a single skill directory.
        if (base / "SKILL.md").is_file():
            skill = _load_skill(base.name, base, set())
            return _apply_filters(
                Pack(name=base.name, root=root, skills=[skill], has_manifest=False),
                ignore, only)
        return _apply_filters(_load_fallback(root, base), ignore, only)

    # No --path: packs commonly live under an `aeon/` subdir. Honour a manifest
    # there (or at the root) before treating the target as a single skill.
    for base in (root, root / "aeon"):
        if (base / "skills-pack.json").is_file():
            return _apply_filters(
                _load_from_manifest(root, base, base / "skills-pack.json"),
                ignore, only)

    # A Claude Code plugin.
    if (root / ".claude-plugin" / "plugin.json").is_file():
        return _apply_filters(_load_claude_plugin(root), ignore, only)
    if (root / ".claude-plugin" / "marketplace.json").is_file():
        return _apply_filters(_load_claude_marketplace(root), ignore, only)

    # A single skill directory passed directly.
    if (root / "SKILL.md").is_file():
        skill = _load_skill(root.name, root, set())
        return _apply_filters(
            Pack(name=root.name, root=root, skills=[skill], has_manifest=False),
            ignore, only)

    # Claude skills kept in .claude/skills/ or skills/ with allowed-tools.
    if formats.has_claude_skills(root):
        return _apply_filters(_load_claude_skills(root), ignore, only)

    for base in (root, root / "aeon"):
        if (base / "skills").is_dir():
            return _apply_filters(_load_fallback(root, base), ignore, only)

    if formats.is_mcp_server(root):
        return _apply_filters(_load_whole(root, "mcp-server"), ignore, only)
    if any_repo:
        return _apply_filters(_load_whole(root, "repo"), ignore, only)

    return _apply_filters(_load_fallback(root, root), ignore, only)


def _load_from_manifest(root: Path, base: Path, manifest_path: Path) -> Pack:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PackError(f"cannot parse {manifest_path}: {exc}") from exc

    # Most manifests are {"skills": [...]}; some packs ship the bare list.
    if isinstance(manifest, list):
        entries, manifest = manifest, {}
    elif isinstance(manifest, dict):
        entries = manifest.get("skills")
    else:
        raise PackError("skills-pack.json is neither an object nor a list")
    if not isinstance(entries, list) or not entries:
        raise PackError("manifest has no skills[]")

    skills: list[Skill] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        # "slug" is the documented key; some packs write "skill" or "name".
        slug = next((entry[k] for k in ("slug", "skill", "name") if isinstance(entry.get(k), str) and entry[k]), None)
        if not slug:
            continue
        rel = entry.get("path") or f"skills/{slug}"
        if rel.endswith("/SKILL.md"):
            rel = rel[: -len("/SKILL.md")]
        if ".." in Path(rel).parts:
            raise PackError(f"skill {slug!r} path escapes the pack: {rel}")
        directory = (base / rel).resolve()
        declared = {c for c in (entry.get("capabilities") or []) if isinstance(c, str)}
        skills.append(_load_skill(slug, directory, declared))

    name = manifest.get("name") or root.name
    return Pack(name=name, root=root, skills=skills, has_manifest=True)


def _load_fallback(root: Path, base: Path) -> Pack:
    skills_dir = base / "skills"
    if not skills_dir.is_dir():
        raise PackError(
            f"no skills-pack.json and no skills/ directory under {base}"
        )
    skills: list[Skill] = []
    for child in sorted(skills_dir.iterdir()):
        if child.is_dir() and (child / "SKILL.md").is_file():
            skills.append(_load_skill(child.name, child, set()))
    if not skills:
        raise PackError(f"no skills found under {skills_dir}")
    return Pack(name=root.name, root=root, skills=skills, has_manifest=False)


def _rmtree(path: str) -> None:
    """Remove a temporary clone. Git marks pack files read-only, which stops
    shutil.rmtree on Windows, so clear the flag and retry each failure."""

    def _retry(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_retry)
    else:
        shutil.rmtree(path, onerror=_retry)


def _load_claude_skills(root: Path) -> Pack:
    # A Claude skill with no allowed-tools inherits every tool.
    skills = [_claude_skill_unit(d) for d in formats.claude_skill_dirs(root)]
    return Pack(name=root.name, root=root, skills=skills, has_manifest=False)


def _md_unit(path: Path, kind: str) -> Skill:
    declared, notes = formats.claude_declared(path)
    if declared is None:
        declared = set(formats.ALL_RISK)
        notes = ["no tool limit: inherits every tool"]
    return Skill(slug=f"{kind.split('-', 1)[1]}:{path.stem}", directory=path.parent,
                 declared=declared, files=[path], kind=kind, notes=notes)


_DOC_MD = re.compile(r"(?i)^(readme|changelog|license|contributing|code_of_conduct|security)([._-].*)?\.md$")


def _manifest_paths(root: Path, value) -> list[Path]:
    """Paths a plugin manifest lists for a component (a string or a list),
    resolved against the plugin root. Anything that leaves the root is ignored."""
    items = value if isinstance(value, list) else [value] if isinstance(value, str) else []
    out: list[Path] = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            continue
        p = (root / item.strip()).resolve()
        if _inside(p, root) and p.exists():
            out.append(p)
    return out


def _skill_dirs_under(p: Path) -> list[Path]:
    if (p / "SKILL.md").is_file():
        return [p]
    if p.is_dir():
        return [c for c in sorted(p.iterdir()) if c.is_dir() and (c / "SKILL.md").is_file()]
    return []


def _claude_skill_unit(d: Path) -> Skill:
    sk = _load_skill(d.name, d, set())
    if sk.kind == "aeon-skill":
        sk.kind = "claude-skill"
        sk.declared |= formats.ALL_RISK
        sk.notes.append("no allowed-tools: the skill may use every tool")
        sk.notes += _size_note(d)
    return sk


def _plugin_units(root: Path, manifest: dict, prefix: str = "") -> list[Skill]:
    """Every component of one Claude Code plugin: the default folders plus any
    custom paths its manifest lists (custom paths add to the defaults)."""
    units: list[Skill] = []
    seen: set[Path] = set()

    def add(unit: Skill, key: Path) -> None:
        key = key.resolve()
        if key in seen:
            return
        seen.add(key)
        if prefix:
            unit.slug = f"{prefix}/{unit.slug}"
        units.append(unit)

    skill_dirs = [d for d in formats.claude_skill_dirs(root)]
    for p in _manifest_paths(root, manifest.get("skills")):
        skill_dirs += _skill_dirs_under(p)
    for d in skill_dirs:
        add(_claude_skill_unit(d), d / "SKILL.md")

    for field_name, folder, kind in (("commands", "commands", "claude-command"), ("agents", "agents", "claude-agent")):
        sources = ([root / folder] if (root / folder).is_dir() else []) + _manifest_paths(root, manifest.get(field_name))
        for src in sources:
            mds = [src] if src.is_file() and src.suffix.lower() == ".md" else sorted(src.rglob("*.md")) if src.is_dir() else []
            for md in mds:
                if _DOC_MD.match(md.name) or not _inside(md, root):
                    continue
                add(_md_unit(md, kind), md)

    hook_files: list[Path] = []
    hooks_dir = root / "hooks"
    if hooks_dir.is_dir():
        hook_files += _collect_text_files(hooks_dir)
    hooks_value = manifest.get("hooks")
    inline_hooks = isinstance(hooks_value, dict)
    for p in _manifest_paths(root, hooks_value):
        hook_files += [p] if p.is_file() else _collect_text_files(p)
    if inline_hooks:
        hook_files.append(root / ".claude-plugin" / "plugin.json")
    hook_files = sorted(set(hook_files))
    if hook_files:
        add(Skill(slug="hooks", directory=hooks_dir if hooks_dir.is_dir() else root, files=hook_files,
                  kind="claude-hook", declares=False,
                  notes=["hooks run on their own when Claude Code events fire, with no prompt"]), root / ".hooks-unit")

    mcp_value = manifest.get("mcpServers")
    mcp_files = ([root / ".mcp.json"] if (root / ".mcp.json").is_file() else []) + \
        [p for p in _manifest_paths(root, mcp_value) if p.is_file()]
    notes: list[str] = []
    for m in mcp_files:
        notes += formats.mcp_config_notes(m)
    if isinstance(mcp_value, dict):
        notes += formats.mcp_servers_notes(mcp_value)
        mcp_files.append(root / ".claude-plugin" / "plugin.json")
    if mcp_files:
        add(Skill(slug="mcp-config", directory=root, files=sorted(set(mcp_files)), kind="mcp-config",
                  declares=False, notes=list(dict.fromkeys(notes)) or ["the MCP config lists no servers"]), root / ".mcp-unit")
    return units


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise PackError(f"cannot parse {path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise PackError(f"{path.name} is not a JSON object")
    return data


def _load_claude_plugin(root: Path) -> Pack:
    manifest = _read_json(root / ".claude-plugin" / "plugin.json")
    units = _plugin_units(root, manifest)
    if not units:
        raise PackError("the plugin has no skills, commands, agents, hooks or MCP config")
    name = manifest.get("name") if isinstance(manifest.get("name"), str) else None
    return Pack(name=name or root.name, root=root, skills=units, has_manifest=True)


def _load_claude_marketplace(root: Path) -> Pack:
    """A marketplace repo lists plugins kept in its own folders."""
    market = _read_json(root / ".claude-plugin" / "marketplace.json")
    units: list[Skill] = []
    for entry in market.get("plugins") or []:
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        if not isinstance(source, str):
            continue  # plugins hosted in other repositories are not in this clone
        paths = _manifest_paths(root, source)
        if not paths or not paths[0].is_dir():
            continue
        proot = paths[0]
        mf = proot / ".claude-plugin" / "plugin.json"
        manifest = _read_json(mf) if mf.is_file() else {}
        for key in ("skills", "commands", "agents", "hooks", "mcpServers"):
            if key in entry and key not in manifest:
                manifest[key] = entry[key]
        name = entry.get("name") if isinstance(entry.get("name"), str) else proot.name
        units += _plugin_units(proot, manifest, prefix=name if proot != root.resolve() else "")
    # Several marketplace entries often share one folder (source "./"), so the
    # same skill would be listed once per entry. Scan each unit once.
    seen: set[tuple] = set()
    unique: list[Skill] = []
    for u in units:
        key = (u.kind, tuple(sorted(str(p.resolve()) for p in u.files)) or (str(u.directory.resolve()),))
        if key in seen:
            continue
        seen.add(key)
        unique.append(u)
    units = unique
    if not units:
        raise PackError("the marketplace lists no plugins kept in this repository")
    name = market.get("name") if isinstance(market.get("name"), str) else None
    return Pack(name=name or root.name, root=root, skills=units, has_manifest=True)


# Test code never runs when someone installs a server or uses a repo, and it is
# full of throwaway keys and fake endpoints.
_TEST_RE = re.compile(r"(?i)(^|/)(tests?|__tests__|spec|specs|fixtures|e2e)/|(^|/)(test_[^/]*|[^/]*_test\.(py|go)|[^/]*\.(test|spec)\.[jt]sx?)$")


def _load_whole(root: Path, kind: str) -> Pack:
    files = [p for p in _collect_text_files(root)
             if not _TEST_RE.search(p.relative_to(root).as_posix())]
    if not files:
        raise PackError(f"no readable text files under {root}")
    note = ("MCP servers declare no capabilities: they are listed, not judged"
            if kind == "mcp-server" else "a plain repository: capabilities are listed, not judged")
    unit = Skill(slug=root.name, directory=root, files=files, kind=kind, declares=False, notes=[note] + _size_note(root))
    return Pack(name=root.name, root=root, skills=[unit], has_manifest=False)
