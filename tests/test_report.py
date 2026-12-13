"""Tests for the Markdown report output (`--md` / hawken.report.render_markdown)."""

from __future__ import annotations

from pathlib import Path

import pytest

from hawken.cli import main
from hawken.pack import load_pack
from hawken.report import render_markdown
from hawken.verify import verify_pack

FIXTURE = Path(__file__).parent / "fixtures" / "example-pack"


@pytest.fixture(scope="module")
def md() -> str:
    pack = load_pack(FIXTURE)
    result = verify_pack(pack)
    return render_markdown(result, pack.root, str(FIXTURE))


def test_report_has_title_and_summary(md):
    assert md.startswith("# hawken report — Tally Example Pack")
    assert "- skills: 4" in md
    assert "- mismatches: 2" in md


def test_report_lists_mismatching_skills_with_evidence(md):
    assert "### `secret-poster`" in md
    assert "### `quiet-signer`" in md
    # undeclared drift is called out in bold
    assert "**undeclared (drift): `external_api`, `writes_external_host`**" in md
    # evidence carries a file:line reference from the scanned repo
    assert "skills/secret-poster/SKILL.md:" in md


def test_report_groups_clean_skills(md):
    assert "## Clean skills" in md
    assert "`honest-reader`" in md
    assert "`over-declarer`" in md


def test_clean_pack_reports_no_drift(tmp_path):
    skill = tmp_path / "skills" / "reader"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\ncapabilities: [read_only]\n---\nreads a local file\n",
        encoding="utf-8",
    )
    pack = load_pack(tmp_path)
    md = render_markdown(verify_pack(pack), pack.root, str(tmp_path))
    assert "No drift" in md
    assert "## Clean skills" not in md  # nothing flagged, so no split-out section


def test_cli_md_flag_emits_markdown(capsys):
    rc = main([str(FIXTURE), "--md"])
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("# hawken report —")
    assert "### `secret-poster`" in out


def test_cli_md_strict_still_exits_nonzero_on_mismatch(capsys):
    rc = main([str(FIXTURE), "--md", "--strict"])
    assert rc == 1
    assert capsys.readouterr().out.startswith("# hawken report —")


def test_cli_rejects_json_and_md_together(capsys):
    with pytest.raises(SystemExit):
        main([str(FIXTURE), "--json", "--md"])
    assert "json" in capsys.readouterr().err.lower()
