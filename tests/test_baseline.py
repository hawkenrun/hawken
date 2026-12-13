"""Tests for the baseline feature: accept known findings, fail only on new ones."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hawken.baseline import (
    BaselineError,
    apply_baseline,
    build_baseline,
    load_baseline,
    save_baseline,
)
from hawken.cli import main
from hawken.pack import load_pack
from hawken.verify import verify_pack

FIXTURE = Path(__file__).parent / "fixtures" / "example-pack"


@pytest.fixture
def result():
    return verify_pack(load_pack(FIXTURE))


def test_build_baseline_captures_only_mismatches(result):
    data = build_baseline(result)
    assert data["version"] == 1
    # secret-poster and quiet-signer mismatch; honest-reader / over-declarer do not.
    assert set(data["skills"]) == {"secret-poster", "quiet-signer"}
    poster = next(s for s in result.skills if s.slug == "secret-poster")
    assert data["skills"]["secret-poster"] == sorted(poster.undeclared)


def test_save_and_load_roundtrip(tmp_path, result):
    path = tmp_path / "baseline.json"
    save_baseline(path, result)
    on_disk = json.loads(path.read_text())
    assert on_disk["skills"]["quiet-signer"]
    loaded = load_baseline(path)
    assert loaded["secret-poster"] == set(on_disk["skills"]["secret-poster"])


def test_apply_baseline_suppresses_known_mismatch(result):
    accepted = {s.slug: set(s.undeclared) for s in result.skills}
    apply_baseline(result, accepted)
    # every undeclared finding was accepted, so nothing mismatches now.
    assert result.ok
    poster = {s.slug: s for s in result.skills}["secret-poster"]
    assert poster.undeclared == set()
    assert "writes_external_host" in poster.baselined


def test_apply_baseline_still_flags_new_finding(result):
    # Accept only part of secret-poster's findings; the rest stays a mismatch.
    apply_baseline(result, {"secret-poster": {"external_api"}})
    poster = {s.slug: s for s in result.skills}["secret-poster"]
    assert "external_api" in poster.baselined
    assert "writes_external_host" in poster.undeclared
    assert poster.mismatch


def test_apply_baseline_ignores_vanished_capability(result):
    # A baseline entry for a capability no longer observed is harmless.
    apply_baseline(result, {"honest-reader": {"onchain_writes"}})
    reader = {s.slug: s for s in result.skills}["honest-reader"]
    assert reader.baselined == set()
    assert not reader.mismatch


def test_load_baseline_missing_file_errors(tmp_path):
    with pytest.raises(BaselineError):
        load_baseline(tmp_path / "nope.json")


def test_load_baseline_bad_json_errors(tmp_path):
    p = tmp_path / "b.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(p)


def test_load_baseline_rejects_unknown_version(tmp_path):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"version": 99, "skills": {}}), encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(p)


def test_load_baseline_rejects_non_list_caps(tmp_path):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"skills": {"x": "external_api"}}), encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(p)


# ---- CLI integration -----------------------------------------------------


def test_cli_update_baseline_writes_file_and_exits_zero(tmp_path, capsys):
    path = tmp_path / "baseline.json"
    rc = main([str(FIXTURE), "--baseline", str(path), "--update-baseline"])
    assert rc == 0
    assert path.is_file()
    data = json.loads(path.read_text())
    assert set(data["skills"]) == {"secret-poster", "quiet-signer"}


def test_cli_update_baseline_requires_baseline(capsys):
    with pytest.raises(SystemExit):
        main([str(FIXTURE), "--update-baseline"])


def test_cli_strict_passes_with_matching_baseline(tmp_path):
    path = tmp_path / "baseline.json"
    # Pin today's findings, then a strict run against them must pass.
    assert main([str(FIXTURE), "--baseline", str(path), "--update-baseline"]) == 0
    assert main([str(FIXTURE), "--baseline", str(path), "--strict"]) == 0


def test_cli_strict_fails_on_new_finding(tmp_path):
    # An empty baseline accepts nothing, so strict still fails on the mismatches.
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": 1, "skills": {}}), encoding="utf-8")
    assert main([str(FIXTURE), "--baseline", str(path), "--strict"]) == 1


def test_cli_baseline_missing_file_errors(tmp_path, capsys):
    rc = main([str(FIXTURE), "--baseline", str(tmp_path / "absent.json")])
    assert rc == 2
    assert "baseline" in capsys.readouterr().err.lower()


def test_cli_json_includes_baselined(tmp_path, capsys):
    path = tmp_path / "baseline.json"
    main([str(FIXTURE), "--baseline", str(path), "--update-baseline"])
    rc = main([str(FIXTURE), "--baseline", str(path), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    by_slug = {s["slug"]: s for s in payload["skills"]}
    assert by_slug["secret-poster"]["baselined"]
    assert by_slug["secret-poster"]["undeclared"] == []
