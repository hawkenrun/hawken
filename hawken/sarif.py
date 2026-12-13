"""Render a verification result as SARIF 2.1.0.

SARIF is the format GitHub code scanning ingests. Emitting it lets hawken run in a
CI workflow and surface every finding as an inline annotation on the exact
`file:line` in a pull request, instead of a log a reviewer has to read.

The mapping is deliberately literal: one SARIF *result* per finding, located at
the real `file:line` from the scanned repo, tagged with the rule it tripped.
Two rule families are reported:

- ``hawken/undeclared-capability`` — the skill is observed to do something riskier
  than it declared (one result per undeclared capability, per evidence line).
- ``hawken/secret-egress`` — a secret-shaped value is placed into an outbound call
  (one result per egress line), reported at ``error`` level.

Everything here is pure stdlib JSON; the output is deterministic for a given
pack so two runs produce byte-identical SARIF.
"""

from __future__ import annotations

import json
from pathlib import Path

from .verify import PackResult, SkillResult

SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
VERSION = "2.1.0"

_CAP_DESC = {
    "external_api": "makes outbound network calls to a remote host",
    "writes_external_host": "sends write requests (POST/PUT/PATCH/DELETE) to a remote host",
    "sends_notifications": "sends notifications / messages (e.g. Telegram, a notify helper)",
    "agent_messaging": "messages other agents",
    "onchain_writes": "performs on-chain writes / signs transactions",
    "read_only": "reads local input only",
}

# The two stable rules hawken reports. Keeping them declared up front means the
# SARIF `rules` array is fixed regardless of which findings a given pack trips,
# which is what GitHub expects for consistent rule metadata across runs.
_RULES = (
    {
        "id": "hawken/undeclared-capability",
        "name": "UndeclaredCapability",
        "shortDescription": {
            "text": "Skill is observed using a capability it did not declare"
        },
        "fullDescription": {
            "text": "The skill's manifest / SKILL.md frontmatter declares a set "
                    "of capabilities, but its code is observed to do something "
                    "riskier that is not covered by that declaration."
        },
        "defaultConfiguration": {"level": "warning"},
        "helpUri": "https://github.com/hawkenrun/hawken",
    },
    {
        "id": "hawken/secret-egress",
        "name": "SecretEgress",
        "shortDescription": {
            "text": "A secret-shaped value is placed into an outbound call"
        },
        "fullDescription": {
            "text": "A line is both an outbound network/DNS sink and carries a "
                    "secret-shaped value (private key, mnemonic, passphrase), so "
                    "a secret may leave the box."
        },
        "defaultConfiguration": {"level": "error"},
        "helpUri": "https://github.com/hawkenrun/hawken",
    },
)


def _uri(path: Path, root: Path) -> str:
    # SARIF artifact URIs are repo-relative with forward slashes; a path outside
    # the root (shouldn't happen) falls back to its own string form.
    try:
        rel = path.relative_to(root)
    except ValueError:
        return path.as_posix()
    return rel.as_posix()


def _location(path: Path, root: Path, line_no: int) -> dict:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _uri(path, root)},
            "region": {"startLine": max(line_no, 1)},
        }
    }


def _skill_results(s: SkillResult, root: Path) -> list[dict]:
    results: list[dict] = []

    # One result per undeclared capability per evidence line. De-dup on
    # (capability, file, line) so a line matched by several rules for the same
    # capability is reported once.
    seen: set[tuple[str, str, int]] = set()
    for e in s.evidence:
        if e.capability not in s.undeclared:
            continue
        key = (e.capability, _uri(e.file, root), e.line_no)
        if key in seen:
            continue
        seen.add(key)
        desc = _CAP_DESC.get(e.capability, e.capability)
        results.append({
            "ruleId": "hawken/undeclared-capability",
            "level": "warning",
            "message": {
                "text": f"skill '{s.slug}': undeclared capability "
                        f"'{e.capability}' — {desc} ({e.label})."
            },
            "locations": [_location(e.file, root, e.line_no)],
            "partialFingerprints": {
                "hawken/v1": f"{s.slug}:{e.capability}:{_uri(e.file, root)}:{e.line_no}"
            },
        })

    for e in s.egress:
        results.append({
            "ruleId": "hawken/secret-egress",
            "level": "error",
            "message": {
                "text": f"skill '{s.slug}': a secret-shaped value ({e.secret}) is "
                        f"placed into an outbound call ({e.vector})."
            },
            "locations": [_location(e.file, root, e.line_no)],
            "partialFingerprints": {
                "hawken/v1": f"{s.slug}:egress:{e.vector}:{_uri(e.file, root)}:{e.line_no}"
            },
        })

    return results


def build_sarif(result: PackResult, root: Path, version: str) -> dict:
    """Return the SARIF 2.1.0 log for one pack's verification result."""
    results: list[dict] = []
    for s in sorted(result.skills, key=lambda r: r.slug):
        results.extend(_skill_results(s, root))

    return {
        "$schema": SCHEMA,
        "version": VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "hawken",
                        "informationUri": "https://github.com/hawkenrun/hawken",
                        "version": version,
                        "rules": list(_RULES),
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(result: PackResult, root: Path, version: str) -> str:
    """Return the SARIF log as a deterministic JSON string."""
    return json.dumps(build_sarif(result, root, version), indent=2, sort_keys=False)
