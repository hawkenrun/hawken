"""Tests for the SARIF 2.1.0 output (`--sarif` / hawken.sarif.render_sarif)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hawken import __version__
from hawken.cli import main
from hawken.pack import load_pack
from hawken.sarif import build_sarif, render_sarif
from hawken.verify import verify_pack

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = FIXTURES / "example-pack"
LEAKY = FIXTURES / "leaky-pack"


def _sarif(path: Path) -> dict:
    pack = load_pack(path)
    result = verify_pack(pack)
    return build_sarif(result, pack.root, __version__)


@pytest.fixture(scope="module")
def example() -> dict:
    return _sarif(EXAMPLE)


def test_sarif_envelope_is_well_formed(example):
    assert example["version"] == "2.1.0"
    assert example["$schema"].endswith("sarif-schema-2.1.0.json")
    assert len(example["runs"]) == 1
    driver = example["runs"][0]["tool"]["driver"]
    assert driver["name"] == "hawken"
    assert driver["version"] == __version__
    rule_ids = {r["id"] for r in driver["rules"]}
    assert rule_ids == {"hawken/undeclared-capability", "hawken/secret-egress"}


def test_sarif_reports_undeclared_capabilities(example):
    results = example["runs"][0]["results"]
    undeclared = [r for r in results if r["ruleId"] == "hawken/undeclared-capability"]
    # The example pack has two mismatching skills with undeclared drift.
    assert undeclared
    slugs = {r["message"]["text"].split("'")[1] for r in undeclared}
    assert "secret-poster" in slugs
    assert "quiet-signer" in slugs
    # Every result carries a real file:line location.
    for r in undeclared:
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"]
        assert loc["region"]["startLine"] >= 1


def test_sarif_locations_are_repo_relative(example):
    for r in example["runs"][0]["results"]:
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert not uri.startswith("/")
        assert "\\" not in uri
        assert uri.startswith("skills/")


def test_sarif_secret_egress_is_error_level():
    sarif = _sarif(LEAKY)
    egress = [r for r in sarif["runs"][0]["results"]
              if r["ruleId"] == "hawken/secret-egress"]
    assert egress
    for r in egress:
        assert r["level"] == "error"
        assert "secret" in r["message"]["text"].lower()


def test_sarif_is_deterministic():
    a = render_sarif(verify_pack(load_pack(EXAMPLE)), load_pack(EXAMPLE).root, __version__)
    b = render_sarif(verify_pack(load_pack(EXAMPLE)), load_pack(EXAMPLE).root, __version__)
    assert a == b


def test_sarif_results_carry_fingerprints(example):
    for r in example["runs"][0]["results"]:
        assert r["partialFingerprints"]["hawken/v1"]


def test_cli_sarif_flag_emits_valid_json(capsys):
    rc = main([str(EXAMPLE), "--sarif"])
    out = capsys.readouterr().out
    assert rc == 0
    doc = json.loads(out)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "hawken"


def test_cli_sarif_strict_exits_nonzero_on_mismatch(capsys):
    rc = main([str(EXAMPLE), "--sarif", "--strict"])
    out = capsys.readouterr().out
    assert rc == 1
    # Output is still valid SARIF even when the gate fails.
    json.loads(out)


def test_cli_rejects_sarif_with_another_format(capsys):
    with pytest.raises(SystemExit):
        main([str(EXAMPLE), "--sarif", "--json"])
    assert "format" in capsys.readouterr().err.lower()
