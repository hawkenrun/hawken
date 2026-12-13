"""Tests for deterministic attestations."""

from __future__ import annotations

from pathlib import Path

from hawken.attest import (
    attest,
    attestation_id,
    canonical_verdict,
    pack_digest,
    verdict_digest,
)
from hawken.pack import load_pack
from hawken.verify import verify_pack

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = FIXTURES / "example-pack"
LEAKY = FIXTURES / "leaky-pack"


def _attest(path: Path):
    pack = load_pack(path)
    result = verify_pack(pack)
    return pack, result, attest(pack, result)


def test_attestation_is_deterministic():
    _, _, a1 = _attest(EXAMPLE)
    _, _, a2 = _attest(EXAMPLE)
    assert a1.attestation_id == a2.attestation_id
    assert a1.pack_digest == a2.pack_digest
    assert a1.verdict_digest == a2.verdict_digest
    assert a1.canonical_json() == a2.canonical_json()


def test_attestation_id_binds_version_pack_and_verdict():
    _, _, a = _attest(EXAMPLE)
    # Recomputing the id from its parts must match.
    assert attestation_id(a.pack_digest, a.verdict_digest, a.version) == a.attestation_id
    # A different version yields a different id.
    assert attestation_id(a.pack_digest, a.verdict_digest, "9.9.9") != a.attestation_id


def test_digests_are_sha256_hex():
    _, _, a = _attest(EXAMPLE)
    for digest in (a.pack_digest, a.verdict_digest, a.attestation_id):
        assert len(digest) == 64
        assert all(ch in "0123456789abcdef" for ch in digest)


def test_different_packs_differ_in_every_digest():
    _, _, ex = _attest(EXAMPLE)
    _, _, lk = _attest(LEAKY)
    assert ex.pack_digest != lk.pack_digest
    assert ex.verdict_digest != lk.verdict_digest
    assert ex.attestation_id != lk.attestation_id


def test_pack_digest_changes_when_a_file_changes(tmp_path: Path):
    # Copy the example pack, hash it, mutate one skill file, hash again.
    import shutil

    dst = tmp_path / "pack"
    shutil.copytree(EXAMPLE, dst)
    before = pack_digest(load_pack(dst))

    target = next(dst.rglob("SKILL.md"))
    target.write_text(target.read_text(encoding="utf-8") + "\n# tamper\n", encoding="utf-8")
    after = pack_digest(load_pack(dst))

    assert before != after


def test_verdict_digest_ignores_host_paths(tmp_path: Path):
    # The same pack copied to two different locations has the same verdict
    # digest: the conclusion does not depend on where the files live.
    import shutil

    a = tmp_path / "a" / "pack"
    b = tmp_path / "b" / "deeper" / "pack"
    a.parent.mkdir(parents=True)
    b.parent.mkdir(parents=True)
    shutil.copytree(EXAMPLE, a)
    shutil.copytree(EXAMPLE, b)

    va = verdict_digest(verify_pack(load_pack(a)))
    vb = verdict_digest(verify_pack(load_pack(b)))
    assert va == vb


def test_canonical_verdict_sorted_by_slug():
    pack = load_pack(EXAMPLE)
    result = verify_pack(pack)
    slugs = [s["slug"] for s in canonical_verdict(result)["skills"]]
    assert slugs == sorted(slugs)


def test_leaky_pack_attestation_records_egress():
    _, result, a = _attest(LEAKY)
    # The canonical verdict must carry the egress vectors so the attestation
    # id reflects that a secret left the box.
    vectors = {
        v
        for s in a.verdict["skills"]
        for v in s["egress_vectors"]
    }
    assert {"url", "header"} <= vectors


def test_call_args_are_bytes32_prefixed_and_match_digests():
    _, _, a = _attest(EXAMPLE)
    call = a.call_args()
    assert call["attestationId"] == "0x" + a.attestation_id
    assert call["packDigest"] == "0x" + a.pack_digest
    assert call["verdictDigest"] == "0x" + a.verdict_digest
    assert call["mismatchCount"] == a.mismatch_count
    assert call["toolVersion"] == a.version
    # Each bytes32 is 0x + 64 hex chars.
    for key in ("attestationId", "packDigest", "verdictDigest"):
        assert len(call[key]) == 66
    # to_dict() exposes the same call block for the on-chain registry.
    assert a.to_dict()["onchain_call"] == call


def test_verify_call_reads_back_the_same_attestation_id():
    _, _, a = _attest(EXAMPLE)
    vc = a.verify_call()
    assert vc["function"] == "isAttested(bytes32)"
    assert vc["attestationId"] == "0x" + a.attestation_id
    # The read-back call is exposed alongside the write call in to_dict().
    assert a.to_dict()["onchain_verify"] == vc


def test_holding_check_call_passes_account_through():
    _, _, a = _attest(EXAMPLE)
    addr = "0x1234567890abcdef1234567890abcdef12345678"
    hc = a.holding_check_call(addr)
    assert hc["function"] == "canAttest(address)"
    assert hc["account"] == addr
