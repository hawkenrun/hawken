"""Render a verification result as GitHub Actions workflow commands.

``--sarif`` produces inline pull-request annotations, but GitHub only ingests
SARIF through code scanning, which needs a repository with that feature enabled
(public repos, or private repos on GitHub Advanced Security). Plenty of repos
have neither.

GitHub Actions workflow commands are the other path: when hawken runs in a job and
prints a line like::

    ::warning file=skills/x/SKILL.md,line=12::message

the Actions runner turns it into the same inline annotation on the pull request
diff, on any repo, with no extra feature flag. This module renders those
commands, one per finding, pointing at the real ``file:line`` from the scanned
pack.

Two annotation families, matching the SARIF rules:

- ``warning`` — an undeclared capability (one per undeclared capability, per
  evidence line).
- ``error`` — a secret-shaped value placed into an outbound call (one per
  egress line).

The command message must be single-line: newlines and the ``::`` delimiter
would break the runner's parser, so they are escaped per GitHub's documented
rules. Output is deterministic for a given pack.
"""

from __future__ import annotations

from pathlib import Path

from .verify import PackResult, SkillResult

_CAP_DESC = {
    "external_api": "makes outbound network calls to a remote host",
    "writes_external_host": "sends write requests (POST/PUT/PATCH/DELETE) to a remote host",
    "sends_notifications": "sends notifications / messages (e.g. Telegram, a notify helper)",
    "agent_messaging": "messages other agents",
    "onchain_writes": "performs on-chain writes / signs transactions",
    "read_only": "reads local input only",
}


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _esc_prop(value: str) -> str:
    # Property values (file, title) escape %, \r, \n, : and ,.
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _esc_message(value: str) -> str:
    # The message escapes %, \r, \n (a comma/colon is fine in the data block).
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _command(level: str, file: str, line: int, title: str, message: str) -> str:
    return (
        f"::{level} file={_esc_prop(file)},line={max(line, 1)},"
        f"title={_esc_prop(title)}::{_esc_message(message)}"
    )


def _skill_commands(s: SkillResult, root: Path) -> list[str]:
    out: list[str] = []

    seen: set[tuple[str, str, int]] = set()
    for e in s.evidence:
        if e.capability not in s.undeclared:
            continue
        key = (e.capability, _rel(e.file, root), e.line_no)
        if key in seen:
            continue
        seen.add(key)
        desc = _CAP_DESC.get(e.capability, e.capability)
        out.append(_command(
            "warning",
            _rel(e.file, root),
            e.line_no,
            f"hawken: undeclared capability '{e.capability}'",
            f"skill '{s.slug}': undeclared capability '{e.capability}' — "
            f"{desc} ({e.label}).",
        ))

    for eg in s.egress:
        out.append(_command(
            "error",
            _rel(eg.file, root),
            eg.line_no,
            f"hawken: secret egress ({eg.vector})",
            f"skill '{s.slug}': secret-shaped value '{eg.secret}' placed into an "
            f"outbound call ({eg.vector}).",
        ))

    return out


def render_github(result: PackResult, root: Path) -> str:
    """Return GitHub Actions workflow-command lines for every finding.

    A clean pack yields a single ``::notice`` so the job log is not silent.
    """
    lines: list[str] = []
    for s in sorted(result.skills, key=lambda r: (not r.mismatch, r.slug)):
        lines.extend(_skill_commands(s, root))

    if not lines:
        skills = len(result.skills)
        lines.append(
            f"::notice::hawken: no capability drift or secret egress across "
            f"{skills} skill(s) in '{result.name}'."
        )
    return "\n".join(lines)
