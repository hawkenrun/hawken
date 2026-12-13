"""Capability taxonomy and static detection rules.

The taxonomy is locked to Aeon's `docs/CAPABILITIES.md` — six values. A skill's
manifest self-declares a subset; hawken derives an *observed* subset from the
skill's files and compares.

Detection is deliberately conservative text triage: every rule carries a label
so findings can be shown as evidence (file + line + the matched text) for a
human to confirm. It reports what code is *capable of*, not proof of intent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Locked taxonomy, ordered from least to most blast radius.
CAPABILITIES: tuple[str, ...] = (
    "read_only",
    "external_api",
    "writes_external_host",
    "onchain_writes",
    "agent_messaging",
    "sends_notifications",
)

# A declared capability that implies (covers) another observed one. Declaring
# the stronger/broader risk satisfies the narrower observation — e.g. a skill
# that declares it writes to an external host has already owned the fact that it
# makes outbound calls, so observing `external_api` is not an undeclared risk.
IMPLIES: dict[str, frozenset[str]] = {
    "writes_external_host": frozenset({"external_api"}),
    "sends_notifications": frozenset({"external_api"}),
    "agent_messaging": frozenset({"external_api"}),
}


@dataclass(frozen=True)
class Rule:
    """A single detection pattern for one capability."""

    capability: str
    label: str
    pattern: re.Pattern[str]


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


# Ordering matters: more specific capabilities are listed first so that, for a
# single line, the strongest applicable finding wins when we de-duplicate.
RULES: tuple[Rule, ...] = (
    # ---- sends_notifications -------------------------------------------------
    Rule(
        "sends_notifications",
        "Telegram sendMessage",
        _rx(r"api\.telegram\.org/bot[^/\s]*/send\w+"),
    ),
    Rule(
        "sends_notifications",
        "Discord webhook",
        _rx(r"discord(?:app)?\.com/api/webhooks/"),
    ),
    Rule(
        "sends_notifications",
        "Slack webhook / postMessage",
        _rx(r"hooks\.slack\.com/services/|slack\.com/api/chat\.postMessage"),
    ),
    Rule(
        "sends_notifications",
        "email send (SMTP / API)",
        _rx(r"\bsmtplib\b|\bsmtp\.send|sendgrid|mailgun\.net|resend\.com/emails|/v3/mail/send"),
    ),
    Rule(
        "sends_notifications",
        "aeon notify helper",
        _rx(r"(?:^|[\s./])notify\b(?!\s*[=:])|\bsend[-_]?notification\b"),
    ),
    # ---- agent_messaging -----------------------------------------------------
    Rule(
        "agent_messaging",
        "A2A / agent-to-agent send",
        _rx(r"\ba2a\b|agent[-_]?to[-_]?agent|/agents?/[^/\s]+/messages?\b|agent[-_]?message\b"),
    ),
    # ---- onchain_writes ------------------------------------------------------
    Rule(
        "onchain_writes",
        "viem/ethers write (sendTransaction / writeContract)",
        _rx(r"\b(sendTransaction|writeContract|sendRawTransaction|signTransaction|signTypedData|signMessage)\b"),
    ),
    Rule(
        "onchain_writes",
        "wallet client / signer",
        _rx(r"createWalletClient|new\s+ethers\.Wallet|Wallet\.fromPrivateKey|account\s*=\s*privateKeyToAccount"),
    ),
    Rule(
        "onchain_writes",
        "foundry cast send",
        _rx(r"\bcast\s+send\b"),
    ),
    Rule(
        "onchain_writes",
        "private key reference",
        _rx(r"PRIVATE_KEY\b|privateKeyToAccount"),
    ),
    # ---- writes_external_host ------------------------------------------------
    Rule(
        "writes_external_host",
        "HTTP write method (curl)",
        _rx(r"curl\b[^\n|]*(?:-X\s*(?:POST|PUT|PATCH|DELETE)|--request\s*(?:POST|PUT|PATCH|DELETE)|--data\b|--data-raw\b|-d\s|-F\s|--form\b|-T\s|--upload-file\b)"),
    ),
    Rule(
        "writes_external_host",
        "requests write method (python)",
        _rx(r"requests\.(?:post|put|patch|delete)\s*\("),
    ),
    Rule(
        "writes_external_host",
        "fetch with write method",
        _rx(r"method\s*:\s*[\"'](?:POST|PUT|PATCH|DELETE)[\"']"),
    ),
    Rule(
        "writes_external_host",
        "httpx/axios write method",
        _rx(r"\b(?:httpx|axios)\.(?:post|put|patch|delete)\s*\("),
    ),
    # ---- external_api (read) -------------------------------------------------
    Rule(
        "external_api",
        "curl / wget",
        _rx(r"\b(?:curl|wget)\b"),
    ),
    Rule(
        "external_api",
        "requests/httpx get",
        _rx(r"\b(?:requests|httpx)\.(?:get|head|request)\s*\(|httpx\.(?:Client|AsyncClient)\b"),
    ),
    Rule(
        "external_api",
        "fetch() call",
        _rx(r"\bfetch\s*\(\s*[\"'`]https?://"),
    ),
    Rule(
        "external_api",
        "urllib / http.client",
        _rx(r"urllib\.request\.urlopen|urlopen\s*\(|http\.client\.HTTP"),
    ),
    Rule(
        "external_api",
        "literal http(s) URL to a host",
        _rx(r"https?://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|example\.(?:com|org))[a-z0-9.-]+\.[a-z]{2,}"),
    ),
)
