"""Tests for rechecking a claimed attestation (`--verify` / verify_attestation)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from hawken.attest import attest, verify_attestation
from hawken.cli import main
from hawken.pack import load_pack
from hawken.verify import verify_pack

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = FIXTURES / "example-pack"
LEAKY = FIXTURES / "leaky-pack"


def _claim(path: Path) -> dict:
    pack = load_pack(path)
    return attest(pack, verify_pack(pack)).to_dict()


def test_verify_matches_a_fresh_scan():
    pack = load_pack(EXAMPLE)
    result = verify_pack(pack)
    report = verify_attestation(pack, result, _claim(EXAMPLE))
    assert report.match
    assert report.reasons() == []


def test_verify_detects_a_different_pack():
    # A claim made for the leaky pack must not match the example pack.
    pack = load_pack(EXAMPLE)
    result = verify_pack(pack)
    report = verify_attestation(pack, result, _claim(LEAKY))
    assert not report.match
    assert not report.pack_match
    assert any("pack_digest differs" in r for r in report.reasons())


def test_verify_detects_a_tampered_verdict():
    claim = _claim(EXAMPLE)
    # Flip a recorded conclusion without touching the bytes digest.
    claim = copy.deepcopy(claim)
    claim["verdict_digest"] = "0" * 64
    claim["attestation_id"] = "0" * 64
    pack = load_pack(EXAMPLE)
    report = verify_attestation(pack, verify_pack(pack), claim)
    assert not report.match
    assert not report.verdict_match


def test_verdict_diff_points_at_the_changed_skill():
    # Tamper with one skill's undeclared set in the claim; the diff must name
    # that skill and the field that moved.
    claim = copy.deepcopy(_claim(EXAMPLE))
    claim["verdict_digest"] = "0" * 64  # force a verdict mismatch
    target = next(s for s in claim["verdict"]["skills"] if s["undeclared"])
    slug = target["slug"]
    target["undeclared"] = []
    pack = load_pack(EXAMPLE)
    report = verify_attestation(pack, verify_pack(pack), claim)
    diff = report.verdict_diff()
    assert any(slug in line and "undeclared" in line for line in diff)


def test_verdict_diff_empty_when_verdict_matches():
    pack = load_pack(EXAMPLE)
    result = verify_pack(pack)
    report = verify_attestation(pack, result, _claim(EXAMPLE))
    assert report.verdict_diff() == []


def test_verdict_diff_reports_a_missing_skill():
    claim = copy.deepcopy(_claim(EXAMPLE))
    claim["verdict_digest"] = "0" * 64
    dropped = claim["verdict"]["skills"].pop()["slug"]
    pack = load_pack(EXAMPLE)
    report = verify_attestation(pack, verify_pack(pack), claim)
    assert any(dropped in line and "present now" in line
               for line in report.verdict_diff())


def test_verify_handles_missing_fields():
    # A truncated document fails closed rather than crashing.
    pack = load_pack(EXAMPLE)
    report = verify_attestation(pack, verify_pack(pack), {"schema": "hawken.attestation/1"})
    assert not report.match
    assert report.claimed_pack_digest is None


def test_cli_verify_matches(tmp_path, capsys):
    claim_file = tmp_path / "att.json"
    claim_file.write_text(json.dumps(_claim(EXAMPLE)), encoding="utf-8")
    rc = main([str(EXAMPLE), "--verify", str(claim_file)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "VERIFIED" in out


def test_cli_verify_mismatch_exits_nonzero(tmp_path, capsys):
    claim_file = tmp_path / "att.json"
    claim_file.write_text(json.dumps(_claim(LEAKY)), encoding="utf-8")
    rc = main([str(EXAMPLE), "--verify", str(claim_file)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "MISMATCH" in out


def test_cli_verify_json(tmp_path, capsys):
    claim_file = tmp_path / "att.json"
    claim_file.write_text(json.dumps(_claim(EXAMPLE)), encoding="utf-8")
    rc = main([str(EXAMPLE), "--verify", str(claim_file), "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["match"] is True
    assert payload["recomputed"]["attestation_id"] == payload["claimed"]["attestation_id"]


def test_cli_verify_rejects_bad_json(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("not json {", encoding="utf-8")
    rc = main([str(EXAMPLE), "--verify", str(bad)])
    err = capsys.readouterr().err
    assert rc == 2
    assert "not valid JSON" in err


def test_cli_verify_rejects_combined_with_attest(capsys):
    with pytest.raises(SystemExit):
        main([str(EXAMPLE), "--verify", "x.json", "--attest"])
