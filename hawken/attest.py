"""Deterministic attestations: turn a verdict into something re-checkable.

A hawken verdict is only as trustworthy as the person who ran it. An *attestation*
removes that trust: it is a canonical document that anyone can recompute from
the same pack and compare byte-for-byte. Two people who scan the same pack with
the same hawken version produce the *same* attestation id — so a verdict published
by one party can be independently verified by another.

Three digests, each a plain SHA-256 so there are no non-stdlib dependencies:

- ``pack_digest``   — hashes the content of every scanned skill file (sorted by
  relative path). Identifies *exactly which bytes* were examined. Change one
  character in any skill and this changes.
- ``verdict_digest`` — hashes the canonical findings (declared / observed /
  undeclared / over-declared / secret-egress vectors per skill). Identifies
  *what hawken concluded*. Independent of file ordering or host paths.
- ``attestation_id`` — hashes ``hawken:<version>|<pack_digest>|<verdict_digest>``.
  The single identifier a registry records on-chain. It binds a specific tool
  version to a specific set of bytes and a specific conclusion.

The canonical form is deterministic JSON (sorted keys, no host-specific
absolute paths, no timestamps), so the digests depend only on the pack and the
verdict — never on who ran it, when, or from where.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .pack import Pack
from .verify import PackResult, SkillResult


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def pack_digest(pack: Pack) -> str:
    """SHA-256 over every scanned file's relative path and content.

    Files are processed in sorted path order so the digest is independent of
    directory-walk ordering. Each file contributes its relative path, its byte
    length, and its raw bytes, length-framed so no concatenation ambiguity can
    let two different file sets hash alike.
    """
    h = hashlib.sha256()
    entries: list[tuple[str, Path]] = []
    for skill in pack.skills:
        for f in skill.files:
            entries.append((_rel(f, pack.root), f))
    for rel, path in sorted(entries, key=lambda e: e[0]):
        try:
            content = path.read_bytes()
        except OSError:
            content = b""
        rel_bytes = rel.encode("utf-8")
        h.update(len(rel_bytes).to_bytes(4, "big"))
        h.update(rel_bytes)
        h.update(len(content).to_bytes(8, "big"))
        h.update(content)
    return h.hexdigest()


def _canonical_skill(s: SkillResult) -> dict:
    """The verdict for one skill, reduced to its decision-bearing fields.

    Evidence line numbers and host paths are deliberately excluded: they depend
    on formatting and location, not on the conclusion. What matters for the
    verdict is the capability sets and which secret-egress vectors fired.
    """
    return {
        "slug": s.slug,
        "declared": sorted(s.declared),
        "observed": sorted(s.observed),
        "undeclared": sorted(s.undeclared),
        "over_declared": sorted(s.over_declared),
        "egress_vectors": sorted(s.egress_vectors),
    }


def canonical_verdict(result: PackResult) -> dict:
    """Deterministic dict of the whole verdict, sorted by skill slug."""
    return {
        "mismatch_count": result.mismatch_count,
        "skills": [
            _canonical_skill(s)
            for s in sorted(result.skills, key=lambda r: r.slug)
        ],
    }


def _canonical_json(obj: object) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def verdict_digest(result: PackResult) -> str:
    """SHA-256 over the canonical verdict JSON."""
    return _sha256_hex(_canonical_json(canonical_verdict(result)))


def attestation_id(pack_dig: str, verdict_dig: str, version: str = __version__) -> str:
    """The identifier a registry records: binds tool version to bytes + verdict."""
    payload = f"hawken:{version}|{pack_dig}|{verdict_dig}".encode("utf-8")
    return _sha256_hex(payload)


@dataclass(frozen=True)
class Attestation:
    """A re-checkable statement that hawken <version> scanned these bytes and
    reached this verdict. Anyone can recompute it from the same pack."""

    version: str
    pack: str
    pack_digest: str
    verdict_digest: str
    attestation_id: str
    mismatch_count: int
    verdict: dict

    def call_args(self) -> dict:
        """The exact arguments for HawkenRegistry.attest(...).

        Digests become ``0x``-prefixed bytes32; the rest pass through. These are
        ready to paste into any wallet or script — no ABI encoding or keccak
        selector is computed here, so there is no non-stdlib dependency and
        nothing to get subtly wrong."""
        return {
            "function": "attest(bytes32,bytes32,bytes32,uint32,string)",
            "attestationId": "0x" + self.attestation_id,
            "packDigest": "0x" + self.pack_digest,
            "verdictDigest": "0x" + self.verdict_digest,
            "mismatchCount": self.mismatch_count,
            "toolVersion": self.version,
        }

    def verify_call(self) -> dict:
        """The read-only call that checks whether this exact attestation is
        already recorded on-chain: ``isAttested(attestationId) -> bool``.

        Completes the loop the token gates — ``call_args`` writes a verdict,
        this reads it back so a third party can confirm it is published without
        trusting whoever handed them the document."""
        return {
            "function": "isAttested(bytes32)",
            "attestationId": "0x" + self.attestation_id,
            "returns": "bool (true once this verdict is on-chain)",
        }

    @staticmethod
    def holding_check_call(account: str) -> dict:
        """The read-only call that checks whether ``account`` holds enough
        $HAWKEN to write an attestation: ``canAttest(address) -> bool``.

        A holder can call this before attempting to attest, so the hold-to-use
        gate is a thing you can check up front rather than discover on a revert.
        ``account`` is passed through unmodified; no address validation is done
        here (that is the chain's job)."""
        return {
            "function": "canAttest(address)",
            "account": account,
            "returns": "bool (true if the holder can write an attestation)",
        }

    def to_dict(self) -> dict:
        return {
            "schema": "hawken.attestation/1",
            "tool": {"name": "hawken", "version": self.version},
            "pack": self.pack,
            "pack_digest": self.pack_digest,
            "verdict_digest": self.verdict_digest,
            "attestation_id": self.attestation_id,
            "mismatch_count": self.mismatch_count,
            "verdict": self.verdict,
            "onchain_call": self.call_args(),
            "onchain_verify": self.verify_call(),
        }

    def canonical_json(self) -> str:
        """The exact string two parties compare. Sorted keys, no whitespace."""
        return _canonical_json(self.to_dict()).decode("utf-8")


def attest(pack: Pack, result: PackResult) -> Attestation:
    """Build the attestation for a pack and its verdict."""
    pd = pack_digest(pack)
    vd = verdict_digest(result)
    return Attestation(
        version=__version__,
        pack=result.name,
        pack_digest=pd,
        verdict_digest=vd,
        attestation_id=attestation_id(pd, vd),
        mismatch_count=result.mismatch_count,
        verdict=canonical_verdict(result),
    )


@dataclass(frozen=True)
class VerifyReport:
    """The result of rechecking a claimed attestation against a fresh scan.

    ``match`` is true only when every digest the claim carried equals the one
    recomputed locally. Each ``*_match`` field isolates which part diverged so
    a mismatch points at *why*: different bytes (pack), different conclusion
    (verdict), or a different tool version (which changes the id alone)."""

    match: bool
    recomputed: Attestation
    claimed_version: str | None
    claimed_pack_digest: str | None
    claimed_verdict_digest: str | None
    claimed_attestation_id: str | None
    claimed_verdict: dict | None
    version_match: bool
    pack_match: bool
    verdict_match: bool
    id_match: bool

    def verdict_diff(self) -> list[str]:
        """Per-skill lines describing how the claimed verdict differs from the
        recomputed one, empty when they agree or the claim carried no verdict.

        The verdict digest only says *that* a conclusion changed; this says
        *which skill and which capability set* moved, so a mismatch is
        actionable rather than a pair of opaque hashes."""
        if self.claimed_verdict is None or self.verdict_match:
            return []
        return _diff_verdicts(self.claimed_verdict, self.recomputed.verdict)

    def reasons(self) -> list[str]:
        """Human-readable lines explaining any divergence; empty when it
        matches. Each line names the field, the claimed value, and the value
        recomputed from the pack on disk."""
        out: list[str] = []
        if not self.version_match:
            out.append(
                f"tool version differs: claim {self.claimed_version!r} "
                f"vs local {self.recomputed.version!r} (ids will not match)"
            )
        if not self.pack_match:
            out.append(
                f"pack_digest differs: the scanned bytes are not the ones the "
                f"claim covered\n  claimed:    {self.claimed_pack_digest}\n"
                f"  recomputed: {self.recomputed.pack_digest}"
            )
        if not self.verdict_match:
            line = (
                f"verdict_digest differs: hawken reaches a different conclusion "
                f"on these bytes\n  claimed:    {self.claimed_verdict_digest}\n"
                f"  recomputed: {self.recomputed.verdict_digest}"
            )
            for d in self.verdict_diff():
                line += f"\n  {d}"
            out.append(line)
        if not self.id_match and self.pack_match and self.verdict_match:
            out.append(
                f"attestation_id differs despite matching digests (tool "
                f"version)\n  claimed:    {self.claimed_attestation_id}\n"
                f"  recomputed: {self.recomputed.attestation_id}"
            )
        return out


def _claimed_str(claim: dict, *keys: str) -> str | None:
    """Pull a nested string field from a claimed attestation dict, tolerating
    either the flat schema (``attestation_id``) or the ``tool`` block
    (``tool.version``). Returns None when absent, so a partial document still
    reports whatever it did carry rather than raising."""
    cur: object = claim
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur if isinstance(cur, str) else None


def _verdict_skills(verdict: dict) -> dict[str, dict]:
    """Index a verdict's skills by slug, tolerating a malformed claim: a
    missing or non-list ``skills`` yields an empty map, and entries without a
    string slug are skipped rather than raising."""
    out: dict[str, dict] = {}
    skills = verdict.get("skills") if isinstance(verdict, dict) else None
    if not isinstance(skills, list):
        return out
    for s in skills:
        if isinstance(s, dict) and isinstance(s.get("slug"), str):
            out[s["slug"]] = s
    return out


def _diff_verdicts(claimed: dict, recomputed: dict) -> list[str]:
    """Describe, per skill, how two verdicts differ.

    Reports skills the claim had but a fresh scan does not (and vice versa),
    and for shared skills the capability fields that changed. Each field is
    compared as a set so ordering never registers as a difference."""
    out: list[str] = []
    ca = _verdict_skills(claimed)
    re = _verdict_skills(recomputed)

    for slug in sorted(set(re) - set(ca)):
        out.append(f"skill '{slug}': present now, absent in the claim")
    for slug in sorted(set(ca) - set(re)):
        out.append(f"skill '{slug}': in the claim, absent now")

    fields = ("declared", "observed", "undeclared", "over_declared", "egress_vectors")
    for slug in sorted(set(ca) & set(re)):
        for field in fields:
            c_set = set(ca[slug].get(field, []) or [])
            r_set = set(re[slug].get(field, []) or [])
            if c_set != r_set:
                added = ", ".join(sorted(r_set - c_set)) or "-"
                removed = ", ".join(sorted(c_set - r_set)) or "-"
                out.append(
                    f"skill '{slug}' {field}: +[{added}] -[{removed}]"
                )
    return out


def verify_attestation(pack: Pack, result: PackResult, claim: dict) -> VerifyReport:
    """Recompute an attestation from ``pack``/``result`` and compare it to a
    ``claim`` someone handed over.

    The claim is read defensively: any missing field simply counts as a
    mismatch for that field rather than an error, so a truncated or hand-edited
    document fails closed instead of crashing. A field the claim omits entirely
    cannot match, because there is nothing to agree with."""
    fresh = attest(pack, result)
    c_version = _claimed_str(claim, "tool", "version") or _claimed_str(claim, "version")
    c_pack = _claimed_str(claim, "pack_digest")
    c_verdict = _claimed_str(claim, "verdict_digest")
    c_id = _claimed_str(claim, "attestation_id")
    c_verdict_body = claim.get("verdict") if isinstance(claim.get("verdict"), dict) else None

    version_match = c_version == fresh.version
    pack_match = c_pack == fresh.pack_digest
    verdict_match = c_verdict == fresh.verdict_digest
    id_match = c_id == fresh.attestation_id

    return VerifyReport(
        match=version_match and pack_match and verdict_match and id_match,
        recomputed=fresh,
        claimed_version=c_version,
        claimed_pack_digest=c_pack,
        claimed_verdict_digest=c_verdict,
        claimed_attestation_id=c_id,
        claimed_verdict=c_verdict_body,
        version_match=version_match,
        pack_match=pack_match,
        verdict_match=verdict_match,
        id_match=id_match,
    )
