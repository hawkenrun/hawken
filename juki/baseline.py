"""Baseline support: accept known findings so `--strict` only fails on new ones.

A baseline records the undeclared capabilities a reviewer has already looked at
and decided to accept, keyed by skill slug. On the next run those findings are
moved out of `undeclared` and into `baselined` — still shown, but no longer a
mismatch. Anything observed that is *not* in the baseline is a new mismatch and
fails `--strict`. This turns an all-or-nothing gate into a ratchet: a pack can
be adopted with its current findings pinned, and only regressions break CI.

The file is plain JSON so it can be reviewed in a diff:

    {
      "version": 1,
      "pack": "Example Pack",
      "skills": {
        "secret-poster": ["external_api", "writes_external_host"]
      }
    }

Only undeclared capabilities are recorded; over-declarations are already safe
and never gate anything.
"""

from __future__ import annotations

import json
from pathlib import Path

from .verify import PackResult

BASELINE_VERSION = 1


class BaselineError(Exception):
    """A baseline file could not be read or is malformed."""


def load_baseline(path: str | Path) -> dict[str, set[str]]:
    """Read a baseline file into a `{slug: {capability, ...}}` mapping.

    A missing file is an error (the caller asked to use a baseline that is not
    there); use `--update-baseline` to create one first.
    """
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {p}: {exc}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline {p} is not valid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise BaselineError(f"baseline {p} must be a JSON object")

    version = data.get("version")
    if version is not None and version != BASELINE_VERSION:
        raise BaselineError(
            f"baseline {p} has unsupported version {version!r} "
            f"(expected {BASELINE_VERSION})"
        )

    skills = data.get("skills", {})
    if not isinstance(skills, dict):
        raise BaselineError(f"baseline {p}: 'skills' must be an object")

    accepted: dict[str, set[str]] = {}
    for slug, caps in skills.items():
        if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
            raise BaselineError(
                f"baseline {p}: skill {slug!r} must map to a list of strings"
            )
        accepted[slug] = set(caps)
    return accepted


def build_baseline(result: PackResult) -> dict:
    """Produce a serialisable baseline capturing the current undeclared findings.

    Only skills that currently mismatch contribute entries; a clean pack yields
    an empty `skills` map.
    """
    skills = {
        s.slug: sorted(s.undeclared)
        for s in sorted(result.skills, key=lambda r: r.slug)
        if s.undeclared
    }
    return {
        "version": BASELINE_VERSION,
        "pack": result.name,
        "skills": skills,
    }


def save_baseline(path: str | Path, result: PackResult) -> dict:
    """Write a freshly built baseline for `result` to `path` and return it."""
    data = build_baseline(result)
    p = Path(path)
    p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def apply_baseline(result: PackResult, accepted: dict[str, set[str]]) -> None:
    """Move accepted undeclared capabilities into `baselined`, in place.

    For each skill, any undeclared capability also present in the baseline is
    removed from `undeclared` and recorded in `baselined`. A skill whose every
    undeclared finding is accepted therefore stops counting as a mismatch.
    Baseline entries for capabilities that are no longer observed are simply
    ignored (the risk went away — nothing to suppress).
    """
    for skill in result.skills:
        allowed = accepted.get(skill.slug)
        if not allowed:
            continue
        suppressed = skill.undeclared & allowed
        if suppressed:
            skill.undeclared = skill.undeclared - suppressed
            skill.baselined = skill.baselined | suppressed
