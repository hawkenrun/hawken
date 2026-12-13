"""Tests for the ``.hawken.json`` project config."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from hawken.cli import main
from hawken.config import (
    ConfigError,
    config_defaults,
    discover_defaults,
    load_config_file,
)

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = FIXTURES / "example-pack"


# ---- validation -----------------------------------------------------------


def test_config_defaults_maps_keys_to_argparse_dests():
    out = config_defaults(
        {"path": "skills", "strict": True, "fail_on": "egress",
         "evidence": True, "baseline": "base.json"}
    )
    assert out == {
        "subpath": "skills",
        "strict": True,
        "fail_on": "egress",
        "evidence": True,
        "baseline": "base.json",
    }


def test_config_defaults_rejects_unknown_key():
    with pytest.raises(ConfigError) as exc:
        config_defaults({"json": True})
    assert "unknown config key" in str(exc.value)


@pytest.mark.parametrize(
    "data, needle",
    [
        ({"strict": "yes"}, "true or false"),
        ({"path": ""}, "non-empty string"),
        ({"path": 3}, "non-empty string"),
        ({"fail_on": "boom"}, "'mismatch' or 'egress'"),
    ],
)
def test_config_defaults_rejects_bad_values(data, needle):
    with pytest.raises(ConfigError) as exc:
        config_defaults(data)
    assert needle in str(exc.value)


def test_output_format_keys_are_not_configurable():
    for key in ("json", "md", "sarif"):
        with pytest.raises(ConfigError):
            config_defaults({key: True})


def test_ignore_must_be_a_list_of_strings():
    assert config_defaults({"ignore": ["a-*", "b"]}) == {"ignore": ["a-*", "b"]}
    for bad in ("x", ["ok", 3], ["ok", ""]):
        with pytest.raises(ConfigError) as exc:
            config_defaults({"ignore": bad})
        assert "list of non-empty strings" in str(exc.value)


def test_only_must_be_a_list_of_strings():
    assert config_defaults({"only": ["a-*"]}) == {"only": ["a-*"]}
    with pytest.raises(ConfigError) as exc:
        config_defaults({"only": "a-*"})
    assert "list of non-empty strings" in str(exc.value)


# ---- file loading ---------------------------------------------------------


def test_load_config_file_reads_json(tmp_path):
    cfg = tmp_path / ".hawken.json"
    cfg.write_text(json.dumps({"strict": True}), encoding="utf-8")
    assert load_config_file(cfg) == {"strict": True}


def test_load_config_file_rejects_non_object(tmp_path):
    cfg = tmp_path / ".hawken.json"
    cfg.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        load_config_file(cfg)
    assert "JSON object" in str(exc.value)


def test_load_config_file_rejects_malformed_json(tmp_path):
    cfg = tmp_path / ".hawken.json"
    cfg.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        load_config_file(cfg)
    assert "not valid JSON" in str(exc.value)


def test_load_config_file_missing_is_an_error(tmp_path):
    with pytest.raises(ConfigError) as exc:
        load_config_file(tmp_path / "nope.json")
    assert "cannot read config" in str(exc.value)


# ---- discovery ------------------------------------------------------------


def test_discover_auto_loads_cwd_config(tmp_path):
    (tmp_path / ".hawken.json").write_text('{"strict": true}', encoding="utf-8")
    assert discover_defaults(None, False, cwd=tmp_path) == {"strict": True}


def test_discover_auto_silent_when_absent(tmp_path):
    assert discover_defaults(None, False, cwd=tmp_path) == {}


def test_discover_disabled_skips_even_when_present(tmp_path):
    (tmp_path / ".hawken.json").write_text('{"strict": true}', encoding="utf-8")
    assert discover_defaults(None, True, cwd=tmp_path) == {}


def test_discover_explicit_path(tmp_path):
    cfg = tmp_path / "custom.json"
    cfg.write_text('{"fail_on": "egress"}', encoding="utf-8")
    assert discover_defaults(str(cfg), False) == {"fail_on": "egress"}


def test_discover_explicit_missing_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        discover_defaults(str(tmp_path / "nope.json"), False)


# ---- CLI integration ------------------------------------------------------


@pytest.fixture
def pack_dir(tmp_path):
    dest = tmp_path / "pack"
    shutil.copytree(EXAMPLE, dest)
    return dest


def test_cli_discovers_config_in_cwd(monkeypatch, pack_dir, capsys):
    # example-pack has capability drift, so a configured strict gate fails.
    (pack_dir.parent / ".hawken.json").write_text(
        '{"strict": true}', encoding="utf-8")
    monkeypatch.chdir(pack_dir.parent)
    code = main(["pack"])
    capsys.readouterr()
    assert code == 1


def test_cli_no_config_ignores_cwd_config(monkeypatch, pack_dir, capsys):
    (pack_dir.parent / ".hawken.json").write_text(
        '{"strict": true}', encoding="utf-8")
    monkeypatch.chdir(pack_dir.parent)
    code = main(["pack", "--no-config"])
    capsys.readouterr()
    assert code == 0


def test_cli_flags_override_config(monkeypatch, pack_dir, capsys):
    # config says fail on any mismatch; CLI narrows to egress-only, and the
    # example pack has drift but no egress, so the run passes.
    (pack_dir.parent / ".hawken.json").write_text(
        '{"fail_on": "mismatch"}', encoding="utf-8")
    monkeypatch.chdir(pack_dir.parent)
    code = main(["pack", "--fail-on", "egress"])
    capsys.readouterr()
    assert code == 0


def test_cli_explicit_config_applies(pack_dir, capsys):
    cfg = pack_dir.parent / "policy.json"
    cfg.write_text('{"strict": true}', encoding="utf-8")
    code = main([str(pack_dir), "--config", str(cfg)])
    capsys.readouterr()
    assert code == 1


def test_cli_bad_config_key_errors(monkeypatch, pack_dir, capsys):
    (pack_dir.parent / ".hawken.json").write_text(
        '{"nope": 1}', encoding="utf-8")
    monkeypatch.chdir(pack_dir.parent)
    with pytest.raises(SystemExit) as exc:
        main(["pack"])
    assert exc.value.code == 2
    assert "unknown config key" in capsys.readouterr().err


def test_cli_missing_explicit_config_errors(pack_dir, capsys):
    with pytest.raises(SystemExit) as exc:
        main([str(pack_dir), "--config", str(pack_dir / "nope.json")])
    assert exc.value.code == 2
    assert "cannot read config" in capsys.readouterr().err


def test_cli_ignore_flag_skips_mismatching_skills(pack_dir, capsys):
    # The two mismatching skills are ignored, so --strict passes.
    code = main([str(pack_dir), "--strict",
                 "--ignore", "secret-*", "--ignore", "quiet-*"])
    out = capsys.readouterr().out
    assert code == 0
    assert "2 skill(s)" in out


def test_cli_config_ignore_combines_with_cli_ignore(monkeypatch, pack_dir, capsys):
    (pack_dir.parent / ".hawken.json").write_text(
        '{"ignore": ["secret-*"], "strict": true}', encoding="utf-8")
    monkeypatch.chdir(pack_dir.parent)
    # config ignores secret-*, CLI adds quiet-*; both drop, strict then passes.
    code = main(["pack", "--ignore", "quiet-*"])
    out = capsys.readouterr().out
    assert code == 0
    assert "2 skill(s)" in out


def test_cli_only_flag_scans_a_subset(pack_dir, capsys):
    code = main([str(pack_dir), "--only", "honest-*", "--strict"])
    out = capsys.readouterr().out
    assert code == 0
    assert "1 skill(s)" in out
