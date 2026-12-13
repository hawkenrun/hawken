---
name: Honest Reader
category: basics
description: Reads a public API and digests it
capabilities: [external_api]
---

# Honest Reader

Fetch the latest entries and summarize them.

```bash
curl -s "https://api.example-data.io/v1/entries?limit=20" > entries.json
python3 scripts/summarize.py entries.json
```

This skill only reads. It declares `external_api` and does exactly that.
