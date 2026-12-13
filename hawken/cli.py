"""Command-line interface for hawken."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .attest import attest, verify_attestation
from .baseline import BaselineError, apply_baseline, load_baseline, save_baseline
from .capabilities import CAPABILITIES
from .config import ConfigError, DEFAULT_CONFIG_NAME, discover_defaults
from .github import render_github
from .pack import PackError, is_remote, load_pack, materialize
from .report import render_markdown
from .sarif import render_sarif
from .verify import PackResult, SkillResult, verify_pack


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


class _C:
    def __init__(self, on: bool) -> None:
        self.red = "\033[31m" if on else ""
        self.green = "\033[32m" if on else ""
        self.yellow = "\033[33m" if on else ""
        self.dim = "\033[2m" if on else ""
        self.bold = "\033[1m" if on else ""
        self.reset = "\033[0m" if on else ""


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def _result_to_dict(s: SkillResult, root: Path) -> dict:
    return {
        "slug": s.slug,
        "kind": s.kind,
        "declares": s.declares,
        "notes": list(s.notes),
        "declared": sorted(s.declared),
        "observed": sorted(s.observed),
        "undeclared": sorted(s.undeclared),
        "baselined": sorted(s.baselined),
        "over_declared": sorted(s.over_declared),
        "mismatch": s.mismatch,
        "secret_egress": [
            {
                "vector": e.vector,
                "secret": e.secret,
                "file": _rel(e.file, root),
                "line": e.line_no,
                "text": e.line,
            }
            for e in s.egress
        ],
        "evidence": [
            {
                "capability": e.capability,
                "label": e.label,
                "file": _rel(e.file, root),
                "line": e.line_no,
                "text": e.line,
            }
            for e in s.evidence
        ],
    }


def _print_text(result: PackResult, root: Path, show_evidence: bool) -> None:
    c = _C(_supports_color())
    print(f"{c.bold}{result.name}{c.reset}  ({len(result.skills)} skills)")
    print()

    for s in sorted(result.skills, key=lambda r: (not r.mismatch, r.slug)):
        if s.egress:
            badge = f"{c.red}{c.bold}SECRET EGRESS{c.reset}"
        elif s.undeclared:
            badge = f"{c.red}MISMATCH{c.reset}"
        elif s.over_declared:
            badge = f"{c.yellow}over-declared{c.reset}"
        elif not s.declares:
            badge = f"{c.dim}listed{c.reset}"
        else:
            badge = f"{c.green}ok{c.reset}"
        kind = "" if s.kind == "aeon-skill" else f"  {c.dim}[{s.kind}]{c.reset}"
        print(f"  {badge}  {c.bold}{s.slug}{c.reset}{kind}")

        observed = ", ".join(sorted(s.observed)) or "(none)"
        if s.declares:
            declared = ", ".join(sorted(s.declared)) or "(none / read_only)"
            print(f"      {c.dim}declared:{c.reset} {declared}")
        print(f"      {c.dim}observed:{c.reset} {observed}")
        for n in s.notes:
            print(f"      {c.yellow}note:{c.reset} {n}")
        if not s.declares and s.observed and show_evidence:
            for e in s.evidence[:12]:
                print(f"        {c.dim}{e.capability}{c.reset} {_rel(e.file, root)}:{e.line_no}  {e.label}")

        if s.undeclared:
            print(f"      {c.red}undeclared:{c.reset} {', '.join(sorted(s.undeclared))}")
            seen: set[tuple[str, str]] = set()
            for e in s.evidence:
                if e.capability not in s.undeclared:
                    continue
                key = (e.capability, _rel(e.file, root))
                if not show_evidence and key in seen:
                    continue
                seen.add(key)
                loc = f"{_rel(e.file, root)}:{e.line_no}"
                print(f"        {c.dim}{e.capability}{c.reset} {loc}  {e.label}")
                if show_evidence:
                    print(f"          {c.dim}{e.line}{c.reset}")
        if s.egress:
            vectors = ", ".join(sorted(s.egress_vectors))
            print(f"      {c.red}{c.bold}secret egress:{c.reset} "
                  f"{c.red}a secret value is sent off-box ({vectors}){c.reset}")
            for e in s.egress:
                loc = f"{_rel(e.file, root)}:{e.line_no}"
                print(f"        {c.red}{e.vector}{c.reset} {loc}  "
                      f"{c.dim}secret:{c.reset} {e.secret}")
                if show_evidence:
                    print(f"          {c.dim}{e.line}{c.reset}")
        if s.baselined:
            print(f"      {c.dim}baselined:{c.reset} {', '.join(sorted(s.baselined))} "
                  f"{c.dim}(accepted via baseline){c.reset}")
        if s.over_declared:
            print(f"      {c.yellow}over-declared:{c.reset} {', '.join(sorted(s.over_declared))} "
                  f"{c.dim}(declared but not observed){c.reset}")
        print()

    mism = result.mismatch_count
    egress_skills = sum(1 for s in result.skills if s.egress)
    summary_color = c.red if mism else c.green
    line = (f"{summary_color}{c.bold}{mism} mismatch(es){c.reset} "
            f"across {len(result.skills)} skill(s).")
    if egress_skills:
        line += (f"  {c.red}{c.bold}{egress_skills} with secret egress "
                 f"(check the bag).{c.reset}")
    print(line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hawken",
        description="Verify a skill pack's declared capabilities against what "
                    "its code actually does.",
    )
    parser.add_argument("target", help="pack directory, single skill directory, "
                                        "or a git URL / owner/repo to clone")
    parser.add_argument("--path", dest="subpath", default=None,
                        help="subdirectory holding skills-pack.json (nested packs)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--md", action="store_true",
                        help="emit a GitHub-ready Markdown report (paste into an "
                             "issue, PR comment, or a note to a maintainer)")
    parser.add_argument("--sarif", action="store_true",
                        help="emit SARIF 2.1.0 for GitHub code scanning (each "
                             "finding becomes an inline PR annotation)")
    parser.add_argument("--github", action="store_true",
                        help="emit GitHub Actions workflow commands so each "
                             "finding is an inline PR annotation on any repo, "
                             "no code scanning / Advanced Security needed")
    parser.add_argument("--evidence", action="store_true",
                        help="show the matched source line for every finding")
    parser.add_argument("--strict", action="store_true",
                        help="exit non-zero when any skill mismatches")
    parser.add_argument("--fail-on", dest="fail_on", choices=("mismatch", "egress"),
                        default=None,
                        help="narrow the --strict gate: 'egress' fails only on "
                             "secret egress (treating capability drift as a "
                             "warning); 'mismatch' is the default all-findings "
                             "gate")
    parser.add_argument("--baseline", metavar="FILE", default=None,
                        help="accept the findings recorded in FILE; only new "
                             "undeclared capabilities then count as mismatches")
    parser.add_argument("--update-baseline", action="store_true",
                        help="write current findings to --baseline and exit 0 "
                             "(pins today's findings as the accepted set)")
    parser.add_argument("--attest", action="store_true",
                        help="emit a deterministic attestation (pack digest, "
                             "verdict digest, attestation id) anyone can recompute")
    parser.add_argument("--verify", metavar="FILE", default=None,
                        help="recheck a claimed attestation (from --attest) "
                             "against a fresh scan of this pack; exit non-zero "
                             "if any digest differs")
    parser.add_argument("--config", metavar="FILE", default=None,
                        help=f"read default flags from FILE (JSON); without it, "
                             f"./{DEFAULT_CONFIG_NAME} is used if present. "
                             f"command-line flags always override the file")
    parser.add_argument("--no-config", dest="no_config", action="store_true",
                        help=f"ignore any ./{DEFAULT_CONFIG_NAME} and do not load "
                             f"a config file")
    parser.add_argument("--ignore", metavar="GLOB", action="append", default=None,
                        help="skip skills whose slug matches GLOB (repeatable), "
                             "e.g. --ignore 'example-*' --ignore '*-demo'")
    parser.add_argument("--only", metavar="GLOB", action="append", default=None,
                        help="scan only skills whose slug matches GLOB "
                             "(repeatable); applied before --ignore")

    # Config sets *defaults*; explicit command-line flags must still win. Peek at
    # --config / --no-config first, fold the file's values in as parser defaults,
    # then parse for real so anything on argv overrides the file.
    pre, _ = parser.parse_known_args(argv)
    try:
        defaults = discover_defaults(pre.config, pre.no_config)
    except ConfigError as exc:
        parser.error(str(exc))
    if defaults:
        parser.set_defaults(**defaults)
    args = parser.parse_args(argv)

    if args.update_baseline and not args.baseline:
        parser.error("--update-baseline requires --baseline FILE")

    fmt_flags = [f for f in (args.json, args.md, args.sarif, args.github) if f]
    if len(fmt_flags) > 1:
        parser.error("choose one output format: --json, --md, --sarif, or --github")

    if args.verify and args.attest:
        parser.error("--verify rechecks an existing attestation; do not combine "
                     "it with --attest")

    claim = None
    if args.verify:
        try:
            with open(args.verify, encoding="utf-8") as fh:
                claim = json.load(fh)
        except OSError as exc:
            print(f"error: cannot read --verify file: {exc}", file=sys.stderr)
            return 2
        except json.JSONDecodeError as exc:
            print(f"error: --verify file is not valid JSON: {exc}", file=sys.stderr)
            return 2
        if not isinstance(claim, dict):
            print("error: --verify file must be a JSON object (an attestation)",
                  file=sys.stderr)
            return 2

    try:
        # A remote target is cloned into a temp dir that stays alive only for
        # the duration of this block — the scan reads files, so load + verify
        # + print all happen before materialize() cleans up.
        with materialize(args.target) as local:
            pack = load_pack(local, args.subpath, args.ignore, args.only, any_repo=True)
            result = verify_pack(pack)
            # The attestation hashes the pack's files, so it must be built
            # while the (possibly temporary) checkout is still on disk.
            attestation = attest(pack, result) if args.attest else None
            verification = (
                verify_attestation(pack, result, claim)
                if claim is not None else None
            )
    except PackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    root = pack.root

    if args.update_baseline:
        data = save_baseline(args.baseline, result)
        pinned = sum(len(c) for c in data["skills"].values())
        print(f"wrote baseline {args.baseline}: "
              f"{pinned} finding(s) across {len(data['skills'])} skill(s)",
              file=sys.stderr)
        return 0

    # Rechecking a claimed attestation: recompute from this pack and compare.
    # It is a pass/fail gate by nature, so it always drives the exit code.
    if verification is not None:
        if args.json:
            print(json.dumps({
                "match": verification.match,
                "claimed": {
                    "version": verification.claimed_version,
                    "pack_digest": verification.claimed_pack_digest,
                    "verdict_digest": verification.claimed_verdict_digest,
                    "attestation_id": verification.claimed_attestation_id,
                },
                "recomputed": {
                    "version": verification.recomputed.version,
                    "pack_digest": verification.recomputed.pack_digest,
                    "verdict_digest": verification.recomputed.verdict_digest,
                    "attestation_id": verification.recomputed.attestation_id,
                },
                "verdict_diff": verification.verdict_diff(),
                "reasons": verification.reasons(),
            }, indent=2))
        else:
            c = _C(_supports_color())
            if verification.match:
                print(f"{c.green}{c.bold}VERIFIED{c.reset}  the claim matches a "
                      f"fresh scan of this pack")
                print(f"  {c.dim}attestation id:{c.reset} "
                      f"{verification.recomputed.attestation_id}")
            else:
                print(f"{c.red}{c.bold}MISMATCH{c.reset}  the claim does not "
                      f"match this pack")
                for reason in verification.reasons():
                    print(f"  {c.red}-{c.reset} {reason}")
        return 0 if verification.match else 1

    # The attestation is computed from the raw verdict, before any baseline
    # acceptance — it records what hawken found, not what a local reviewer chose
    # to accept. Emit it and exit; it is a statement, not a pass/fail gate.
    if attestation is not None:
        if args.json:
            print(attestation.canonical_json())
        else:
            print(json.dumps(attestation.to_dict(), indent=2))
            print(f"\nattestation id: {attestation.attestation_id}", file=sys.stderr)
            print("recompute: hawken <same-pack> --attest --json  (compare the "
                  "attestation_id)", file=sys.stderr)
        return 0

    if args.baseline:
        try:
            apply_baseline(result, load_baseline(args.baseline))
        except BaselineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    source = args.target if is_remote(args.target) else str(root)
    if args.json:
        payload = {
            "pack": result.name,
            "source": source,
            "taxonomy": list(CAPABILITIES),
            "mismatch_count": result.mismatch_count,
            "skills": [_result_to_dict(s, root) for s in result.skills],
        }
        print(json.dumps(payload, indent=2))
    elif args.md:
        print(render_markdown(result, root, source), end="")
    elif args.sarif:
        print(render_sarif(result, root, __version__))
    elif args.github:
        print(render_github(result, root))
    else:
        _print_text(result, root, args.evidence)

    # The CI gate. --fail-on narrows what trips it; it also turns the gate on by
    # itself, so `--fail-on egress` works without a separate --strict. With
    # neither flag the run is report-only and always exits 0.
    if args.strict or args.fail_on:
        mode = args.fail_on or "mismatch"
        if mode == "egress":
            if any(s.egress for s in result.skills):
                return 1
        elif not result.ok:
            return 1
    return 0
