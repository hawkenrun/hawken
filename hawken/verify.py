"""The verifier: observe each skill's real capabilities, compare to declared.

A skill *mismatches* when it is observed to do something riskier than it
declared — an **undeclared** capability. Declaring a capability that is never
observed is not a mismatch (declaring extra blast radius is the safe direction);
it is reported separately as an over-declaration note.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .capabilities import IMPLIES, RULES
from .egress import _FENCE, _PROSE_FENCE_TAGS, EgressFinding, scan_text
from .pack import _LICENSE_RE, Pack, Skill


@dataclass(frozen=True)
class Evidence:
    capability: str
    label: str
    file: Path
    line_no: int
    line: str


@dataclass
class SkillResult:
    slug: str
    declared: set[str]
    observed: set[str]
    undeclared: set[str]
    over_declared: set[str]
    evidence: list[Evidence] = field(default_factory=list)
    # Undeclared capabilities a reviewer has already accepted via a baseline
    # file. These are reported for transparency but no longer count as a
    # mismatch, so `--strict` only fails on findings that are new.
    baselined: set[str] = field(default_factory=set)
    # Lines where a secret-shaped value is placed into an outbound call. This is
    # orthogonal to the capability check: a skill can declare its network use
    # honestly and still ship a secret off-box. Any egress is a finding on its
    # own, regardless of whether the capabilities matched.
    egress: list[EgressFinding] = field(default_factory=list)
    kind: str = "aeon-skill"
    declares: bool = True
    notes: list[str] = field(default_factory=list)

    @property
    def mismatch(self) -> bool:
        return bool(self.undeclared) or bool(self.egress)

    @property
    def egress_vectors(self) -> set[str]:
        return {e.vector for e in self.egress}


@dataclass
class PackResult:
    name: str
    skills: list[SkillResult]

    @property
    def mismatch_count(self) -> int:
        return sum(1 for s in self.skills if s.mismatch)

    @property
    def ok(self) -> bool:
        return self.mismatch_count == 0


_META_FILES = {"package.json", "server.json", "pyproject.toml", "cargo.toml", "setup.cfg", "go.mod",
               "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "cargo.lock",
               "manifest.json", "plugin.json", "marketplace.json", "smithery.yaml"}


_COMMENT = re.compile(r"^\s*(//|#(?!!)|\*|/\*|<!--|--|;)")
# Identifiers written as URLs: schema dialects, XML namespaces, specs.
_INERT_HOSTS = re.compile(r"https?://(www\.)?(json-schema\.org|w3\.org|schema\.org|purl\.org|xmlns\.com|"
                          r"opensource\.org|spdx\.org|semver\.org|keepachangelog\.com)\b", re.I)
_ANY_URL = re.compile(r"https?://[^\s\"'`)>]+", re.I)


def _inert_url_line(line: str) -> bool:
    """A line whose only URLs are comments or identifiers, never fetched."""
    if _COMMENT.match(line):
        return True
    urls = _ANY_URL.findall(line)
    return bool(urls) and all(_INERT_HOSTS.match(u) for u in urls)


def _scan_skill(skill: Skill) -> tuple[list[Evidence], list[EgressFinding]]:
    aeon = skill.kind == "aeon-skill"
    found: list[Evidence] = []
    egress: list[EgressFinding] = []
    for path in skill.files:
        # Aeon packs are judged exactly as upstream hawken judges them. The noise
        # filters below only apply to the formats added on top.
        if not aeon and _LICENSE_RE.search(path.name):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        is_md = path.suffix.lower() == ".md" and not aeon
        # package metadata lists homepages and registries, not calls
        meta = not aeon and path.name.lower() in _META_FILES
        fences: list[bool] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            if is_md:
                # In Markdown prose a bare link is a reference for the reader,
                # not something the skill runs: only commands count there.
                m = _FENCE.match(line)
                if m:
                    tag = m.group(2).lower()
                    if fences and not tag:
                        fences.pop()
                    else:
                        fences.append(tag in _PROSE_FENCE_TAGS)
                    continue
                prose = not fences or any(fences)
            else:
                prose = False
            if not line.strip():
                continue
            for rule in RULES:
                if not aeon and rule.label.startswith("literal http") and (prose or meta or _inert_url_line(line)):
                    continue
                if not aeon and rule.label.lower().startswith("aeon"):
                    continue
                if rule.pattern.search(line):
                    found.append(
                        Evidence(
                            capability=rule.capability,
                            label=rule.label,
                            file=path,
                            line_no=line_no,
                            line=line.strip()[:200],
                        )
                    )
        egress.extend(scan_text(path, text, is_markdown=path.suffix.lower() == ".md"))
    return found, egress


def _covered(declared: set[str], capability: str) -> bool:
    """True when a declared capability covers (implies) the observed one."""
    if capability in declared:
        return True
    for d in declared:
        if capability in IMPLIES.get(d, frozenset()):
            return True
    return False


def verify_skill(skill: Skill) -> SkillResult:
    evidence, egress = _scan_skill(skill)
    observed = {e.capability for e in evidence}

    # read_only is the absence of any risk capability; a skill that declared it
    # but is observed to reach out has an undeclared risk (handled below). We do
    # not treat read_only itself as an observable capability.
    declared = {c for c in skill.declared if c != "read_only"}
    declared_read_only = "read_only" in skill.declared or not skill.declared

    undeclared = {c for c in observed if not _covered(declared, c)} if skill.declares else set()

    # A declared risk capability that is never observed (and not implied by an
    # observed one) is an over-declaration: safe, but worth surfacing. If the
    # skill claimed read_only, `declared` is empty so there is nothing here.
    over_declared = {
        c for c in declared
        if c not in observed and not _observed_implies(observed, c)
    } if skill.declares and skill.kind == "aeon-skill" else set()

    return SkillResult(
        slug=skill.slug,
        declared=set(skill.declared),
        observed=observed,
        undeclared=undeclared,
        over_declared=over_declared,
        evidence=evidence,
        egress=egress,
        kind=skill.kind,
        declares=skill.declares,
        notes=list(skill.notes),
    )


def _observed_implies(observed: set[str], declared_cap: str) -> bool:
    """A declared cap is 'used' if some observed cap implies it."""
    for o in observed:
        if declared_cap in IMPLIES.get(o, frozenset()):
            return True
    return False


def verify_pack(pack: Pack) -> PackResult:
    return PackResult(
        name=pack.name,
        skills=[verify_skill(s) for s in pack.skills],
    )
