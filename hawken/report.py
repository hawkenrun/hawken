"""Render a verification result as a Markdown report.

The text and JSON outputs are built for a terminal and for machines; this
renders the same verdict as a GitHub-ready Markdown document you can paste into
an issue, a PR comment, or a message to a pack maintainer. It names only what a
reviewer needs: the declared vs. observed diff, the undeclared drift, and the
file:line evidence straight from the scanned repo.

Scope: this reports findings, it does not editorialise. One mismatching skill
produces one section; a clean pack produces a short "no drift" note.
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
        return str(path)


def _caps(values: set[str], *, empty: str = "(none)") -> str:
    return ", ".join(f"`{c}`" for c in sorted(values)) or empty


def _render_skill(s: SkillResult, root: Path) -> list[str]:
    out: list[str] = [f"### `{s.slug}`" + ("" if s.kind == "aeon-skill" else f" ({s.kind})"), ""]

    if s.egress:
        badge = "**SECRET EGRESS**"
    elif s.undeclared:
        badge = "**MISMATCH**"
    elif s.over_declared:
        badge = "over-declared (harmless)"
    else:
        badge = "ok"
    if not s.declares and not s.egress:
        badge = "listed (this format declares no capabilities)"
    out.append(f"- verdict: {badge}")
    if s.declares:
        out.append(f"- declared: {_caps(s.declared, empty='(none → treated as read_only)')}")
    out.append(f"- observed: {_caps(s.observed)}")
    if s.undeclared:
        out.append(f"- **undeclared (drift): {_caps(s.undeclared)}**")
    if s.baselined:
        out.append(f"- baselined (accepted): {_caps(s.baselined)}")
    if s.over_declared:
        out.append(f"- over-declared (declared but not observed): {_caps(s.over_declared)}")
    for n in s.notes:
        out.append(f"- note: {n}")
    out.append("")

    ev = [e for e in s.evidence if e.capability in s.undeclared]
    if ev:
        out.append("Evidence for the undeclared capabilities:")
        out.append("")
        seen: set[tuple[str, str, int]] = set()
        for e in ev:
            key = (e.capability, _rel(e.file, root), e.line_no)
            if key in seen:
                continue
            seen.add(key)
            desc = _CAP_DESC.get(e.capability, e.capability)
            out.append(f"- `{e.capability}` — {desc}")
            out.append(f"  - `{_rel(e.file, root)}:{e.line_no}` ({e.label})")
            out.append("    ```")
            out.append(f"    {e.line.strip()}")
            out.append("    ```")
        out.append("")

    if s.egress:
        vectors = ", ".join(f"`{v}`" for v in sorted(s.egress_vectors))
        out.append(f"A secret-shaped value is placed into an outbound call ({vectors}):")
        out.append("")
        for e in s.egress:
            out.append(f"- `{e.vector}` — secret `{e.secret}`")
            out.append(f"  - `{_rel(e.file, root)}:{e.line_no}`")
            out.append("    ```")
            out.append(f"    {e.line.strip()}")
            out.append("    ```")
        out.append("")

    return out


def render_markdown(result: PackResult, root: Path, source: str) -> str:
    """Return a Markdown report for one pack's verification result."""
    mism = result.mismatch_count
    egress_skills = sum(1 for s in result.skills if s.egress)

    doc: list[str] = [f"# hawken report — {result.name}", ""]
    doc.append(f"- source: `{source}`")
    doc.append(f"- skills: {len(result.skills)}")
    doc.append(f"- mismatches: {mism}")
    if egress_skills:
        doc.append(f"- secret egress: {egress_skills}")
    doc.append("")
    doc.append(
        "*Declared* = capabilities in the manifest / SKILL.md frontmatter. "
        "*Observed* = what hawken inferred from the code. *Undeclared* = observed "
        "but not declared; evidence is `file:line` from the scanned repo."
    )
    doc.append("")

    flagged = [s for s in result.skills if s.mismatch]
    clean = [s for s in result.skills if not s.mismatch]

    if flagged:
        doc.append("## Findings")
        doc.append("")
        for s in sorted(flagged, key=lambda r: r.slug):
            doc.extend(_render_skill(s, root))
    else:
        doc.append("## Findings")
        doc.append("")
        doc.append("No drift: every skill's observed capabilities are covered by "
                   "its declaration.")
        doc.append("")

    if clean and flagged:
        names = ", ".join(f"`{s.slug}`" for s in sorted(clean, key=lambda r: r.slug))
        doc.append("## Clean skills")
        doc.append("")
        doc.append(names)
        doc.append("")

    return "\n".join(doc).rstrip() + "\n"
