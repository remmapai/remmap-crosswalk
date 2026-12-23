# remmap-crosswalk

**The living, verified, machine-readable crosswalk and drift detector for AI & agent security frameworks.**

`remmap-crosswalk` does not invent another taxonomy. It continuously synchronizes upstream AI and agentic security frameworks—**MITRE ATLAS**, **OWASP GenAI Crosswalk** (LLM Top 10 2026, Agentic Top 10 2026, DSGAI 2026, Agentic Skills Top 10), **OWASP MCP Top 10** (by identifier reference), **CSA MAESTRO**, and **NIST AI RMF**—audits every cited identifier against live upstream releases to detect drift, binds frameworks to executable RemMap scanner rules and public threat-feed advisories, exports **JSON** and **STIX 2.1**, and exposes a read-only **stdio MCP server**.

- **Zero runtime dependencies** (pure Python 3.10+ standard library)
- **Strict provenance** on every row (`source`, `upstream_version`, `checked_at`, `verification_status`: `verified` | `stale_id` | `unverified`)
- **DNS-pinned SSRF protection** on all upstream HTTPS fetches
- **Clean licensing separation**: RemMap source code is **MIT** (`LICENSE`); derived mapping datasets under `data/derived/` are **CC BY-SA 4.0** (`data/derived/LICENSE-DATA`, `ATTRIBUTION.md`).

## Live Empirical Drift Audit (2026-12-23)

Running `remmap-crosswalk sync` against **MITRE ATLAS v2026.12** (17 tactics, 141 techniques, 99 sub-techniques, 44 mitigations) and **OWASP GenAI Crosswalk v4.0.0** (3,782 mapping rows) produced:

| Metric | Verified Value |
|---|---|
| Upstream MITRE ATLAS release | `v2026.12` |
| OWASP GenAI Crosswalk version | `4.0.0` (registry pins ATLAS `2026.10`) |
| Total mapping rows audited | `3,782` |
| Unique MITRE ATLAS IDs cited | `31` |
| Verified MITRE ATLAS IDs | `25` |
| **Stale / missing MITRE ATLAS IDs** | **`6` (19.4% of cited IDs; `16` mapping rows affected)** |
| Unreviewed upstream mapping rows | `3,454` (91.3%) |
| RemMap scanner bindings verified | `40 / 40` (`0` stale IDs) |
| RemMap public threat-feed advisories tagged | `214 / 214` snapshot advisories (`verified`) |
| STIX 2.1 bundle objects exported | `1,216` |

Stale ATLAS IDs detected in OWASP GenAI Crosswalk v4.0.0: `AML.T0024.000`, `AML.T0024.001`, `AML.T0024.002`, `AML.T0045`, `AML.T0056`, `AML.T0057`.

See the full empirical paper in [`papers/01-drift-in-ai-security-crosswalks.md`](papers/01-drift-in-ai-security-crosswalks.md) and the machine-generated report in [`data/derived/drift-report.md`](data/derived/drift-report.md).

## Quickstart

```bash
pip install -e .

# Sync live upstream releases and regenerate data/derived/*
remmap-crosswalk sync

# Inspect the drift report (JSON or Markdown)
remmap-crosswalk drift --format markdown

# Look up any framework ID or RemMap scanner rule
remmap-crosswalk lookup AML.T0110
remmap-crosswalk lookup MCP03

# Map between frameworks
remmap-crosswalk map LLM01 --to mitre-atlas --verified-only

# Query tagged threat-feed advisories for a technique
remmap-crosswalk advisories AML.T0050 --limit 10

# Export a deterministic STIX 2.1 bundle
remmap-crosswalk export-stix --output crosswalk.stix.json
```

## Read-Only MCP Server (stdio)

`remmap-crosswalk mcp-server` runs a local JSON-RPC 2.0 MCP server over stdio exposing four read-only tools:

- `lookup_id` — Look up any ATLAS, OWASP LLM/ASI/MCP, MAESTRO, NIST, or RemMap scanner rule ID with staleness status.
- `map_between` — Map an ID to controls in another framework plus executable RemMap scanner bridges.
- `drift_since` — Return the latest empirical drift audit report and version delta.
- `advisories_for_technique` — List RemMap threat-feed advisories deterministically tagged with a technique or risk ID.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "remmap-crosswalk": {
      "command": "remmap-crosswalk",
      "args": ["mcp-server", "--derived-dir", "/path/to/remmap-crosswalk/data/derived"]
    }
  }
}
```

## Licensing & Attribution

- **Code** (`src/`, `tests/`, `.github/`): [MIT License](LICENSE).
- **Derived crosswalk data** (`data/derived/`): [CC BY-SA 4.0](data/derived/LICENSE-DATA).
- **OWASP MCP Top 10**: Referenced by identifier (`MCP01`–`MCP10`) and short factual label only, linking to [owasp.org/projects/mcp-top-10](https://owasp.org/projects/mcp-top-10); no upstream prose is copied.

See [`ATTRIBUTION.md`](ATTRIBUTION.md) for complete upstream credits.

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
