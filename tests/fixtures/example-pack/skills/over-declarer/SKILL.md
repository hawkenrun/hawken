---
name: Over Declarer
category: crypto
description: Declares onchain_writes out of caution but only reads
capabilities: [external_api, onchain_writes]
---

# Over Declarer

Read a token's metadata and report it.

```bash
curl -s "https://api.example-chain.io/v1/token/0xabc/metadata" > meta.json
python3 scripts/report.py meta.json
```

This only reads. It declared `onchain_writes` to be cautious, so juki flags
that as an over-declaration (the safe direction) rather than a mismatch: the
code never signs or sends a transaction.
