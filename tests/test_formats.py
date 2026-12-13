"""Formats beyond Aeon packs: Claude plugins and skills, MCP servers, plain repos."""

from pathlib import Path

import pytest

from juki.formats import tools_to_caps
from juki.pack import PackError, load_pack
from juki.verify import verify_pack

FX = Path(__file__).parent / "fixtures"


def _by_slug(result):
    return {s.slug: s for s in result.skills}


def test_allowed_tools_mapping():
    assert tools_to_caps("Read, Grep, Glob")[0] == {"read_only"}
    assert tools_to_caps("Read, WebFetch")[0] == {"external_api"}
    caps, notes = tools_to_caps("Bash")
    assert "onchain_writes" in caps and notes
    assert tools_to_caps("Bash(git push:*), Read")[0] == {"external_api"}
    assert tools_to_caps(["Bash(curl:*)"])[0] == {"external_api", "writes_external_host"}
    assert tools_to_caps("Bash(cast send:*)")[0] >= {"onchain_writes"}
    assert tools_to_caps("mcp__github__create_issue")[0] == {"external_api"}


def test_claude_plugin_units_and_verdicts():
    pack = load_pack(FX / "claude-plugin")
    assert pack.name == "demo-plugin"
    res = _by_slug(verify_pack(pack))
    assert set(res) == {"notes-reader", "web-helper", "command:ship", "agent:helper", "hooks", "mcp-config"}

    reader = res["notes-reader"]
    assert reader.kind == "claude-skill"
    assert reader.mismatch and {"external_api", "writes_external_host"} <= reader.undeclared

    assert not res["web-helper"].mismatch
    assert not res["command:ship"].mismatch

    agent = res["agent:helper"]
    assert not agent.mismatch and any("every tool" in n for n in agent.notes)

    hooks = res["hooks"]
    assert hooks.kind == "claude-hook" and not hooks.declares
    assert hooks.egress and hooks.mismatch and not hooks.undeclared

    mcp = res["mcp-config"]
    assert any("@example/files-mcp" in n for n in mcp.notes)


def test_claude_skills_folder():
    res = _by_slug(verify_pack(load_pack(FX / "claude-skills")))
    assert res["tidy"].kind == "claude-skill" and not res["tidy"].mismatch


def test_mcp_server_is_listed_and_egress_counts():
    res = verify_pack(load_pack(FX / "mcp-server")).skills
    assert len(res) == 1
    s = res[0]
    assert s.kind == "mcp-server" and not s.declares
    assert not s.undeclared
    assert "writes_external_host" in s.observed
    assert {e.vector for e in s.egress} == {"body"}


def test_plain_repo_only_with_any_repo():
    with pytest.raises(PackError):
        load_pack(FX / "plain-repo")
    s = verify_pack(load_pack(FX / "plain-repo", any_repo=True)).skills[0]
    assert s.kind == "repo" and s.observed == {"external_api"} and not s.mismatch
