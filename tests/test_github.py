"""Tests for the GitHub Actions output (`--github` / hawken.github.render_github)."""

from __future__ import annotations

from pathlib import Path

import pytest

from hawken.cli import main
from hawken.github import render_github
from hawken.pack import load_pack
from hawken.verify import verify_pack

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = FIXTURES / "example-pack"
LEAKY = FIXTURES / "leaky-pack"


def _render(path: Path) -> str:
    pack = load_pack(path)
    return render_github(verify_pack(pack), pack.root)


@pytest.fixture(scope="module")
def example() -> str:
    return _render(EXAMPLE)


def test_emits_warning_commands_for_undeclared_capabilities(example):
    lines = [ln for ln in example.splitlines() if ln.startswith("::warning ")]
    assert lines
    # Each command names a real repo-relative file and a line number.
    for ln in lines:
        assert "file=skills/" in ln
        assert ",line=" in ln
    joined = "\n".join(lines)
    assert "secret-poster" in joined
    assert "quiet-signer" in joined


def test_line_numbers_are_at_least_one(example):
    for ln in example.splitlines():
        if ln.startswith("::warning ") or ln.startswith("::error "):
            n = int(ln.split(",line=")[1].split(",")[0])
            assert n >= 1


def test_secret_egress_is_error_level():
    out = _render(LEAKY)
    errors = [ln for ln in out.splitlines() if ln.startswith("::error ")]
    assert errors
    for ln in errors:
        assert "file=skills/" in ln
        assert "secret" in ln.lower()


def test_clean_pack_emits_a_single_notice():
    pack = load_pack(EXAMPLE)
    result = verify_pack(pack)
    # Keep only the clean skill so there are no findings.
    result.skills = [s for s in result.skills if not s.mismatch]
    out = render_github(result, pack.root)
    lines = out.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("::notice::")
    assert "no capability drift" in lines[0]


def test_messages_are_single_line(example):
    # A workflow command must stay on one line; a raw newline would break the
    # runner's parser, so any newline in the data is escaped to %0A.
    for ln in example.splitlines():
        assert "\n" not in ln
        assert ln.startswith("::")


def test_output_is_deterministic():
    assert _render(EXAMPLE) == _render(EXAMPLE)


def test_cli_github_flag(capsys):
    code = main([str(EXAMPLE), "--github"])
    out = capsys.readouterr().out
    assert code == 0
    assert "::warning " in out


def test_cli_github_conflicts_with_other_formats(capsys):
    with pytest.raises(SystemExit) as exc:
        main([str(EXAMPLE), "--github", "--sarif"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "one output format" in err
