> **Archived — Consolidated into Flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.14.0+`)**
>
> All rules, detection logic, and capabilities from `remmap-crosswalk` are now built directly into the unified modular [`remmap`](https://github.com/remmapai/remmap) CLI and MCP server via `remmap crosswalk (compliance module)`.
> Install once: `pip install remmap` or `brew install remmapai/tap/remmap`.

# remmap-crosswalk

[![CI](https://github.com/remmapai/remmap-crosswalk/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-crosswalk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**Check whether the AI security crosswalks you rely on still point at identifiers that exist.**

`remmap-crosswalk` audits cross-framework mappings between **MITRE ATLAS**, the **OWASP GenAI Crosswalk** (LLM Top 10 2026, Agentic Top 10 2026, DSGAI 2026, Agentic Skills Top 10), **OWASP MCP Top 10** (by identifier), **CSA MAESTRO** and **NIST AI RMF**, and flags every cited identifier that no longer exists in the current upstream release. It ships the verified result as JSON and **STIX 2.1**, and serves it from a read-only **stdio MCP server**.

> **Empirical finding:** **6 of 31 unique MITRE ATLAS IDs cited in OWASP GenAI Crosswalk v4.0.0 are stale.** They no longer exist in MITRE ATLAS v2026.12, and 16 mapping rows are affected.

**More from RemMap:** [RemMap tools](https://remmap.com/tools) · [Regulatory Citation Drift Report](https://remmap.com/reports/regulatory-citation-drift) · [Foundational Compliance SKILL.md](https://remmap.com/skills) · [Research: Drift in AI Security Crosswalks (Paper #1)](https://remmap.com/research/drift-in-ai-security-crosswalks) · [State of Agent & MCP Security, December 2026](https://remmap.com/reports/state-of-agent-security)

## Stale MITRE ATLAS IDs in OWASP GenAI Crosswalk v4.0.0

Checked against MITRE ATLAS v2026.12 (audit generated 2026-12-23). Source: [`data/derived/drift-report.json`](data/derived/drift-report.json) and [`data/derived/crosswalk.json`](data/derived/crosswalk.json).

| Stale ATLAS ID | Affected rows | OWASP entries citing it |
|---|---:|---|
| `AML.T0024.000` | 5 | `DSGAI-2026:DSGAI01`, `DSGAI-2026:DSGAI07`, `DSGAI-2026:DSGAI09`, `DSGAI-2026:DSGAI10`, `DSGAI-2026:DSGAI18` |
| `AML.T0045` | 3 | `Agentic-Top10-2026:ASI09`, `DSGAI-2026:DSGAI21`, `LLM-Top10-2026:LLM07` |
| `AML.T0056` | 3 | `Agentic-Top10-2026:ASI04`, `LLM-Top10-2026:LLM04`, `LLM-Top10-2026:LLM08` |
| `AML.T0024.001` | 2 | `DSGAI-2026:DSGAI18`, `LLM-Top10-2026:LLM05` |
| `AML.T0057` | 2 | `LLM-Top10-2026:LLM02` (cited twice) |
| `AML.T0024.002` | 1 | `DSGAI-2026:DSGAI20` |
| **Total** | **16** | **6 stale IDs across OWASP LLM Top 10 2026, Agentic Top 10 2026 and DSGAI 2026** |

| Audit metric | Value |
|---|---:|
| Mapping rows audited | 3,782 |
| Unique MITRE ATLAS IDs cited | 31 |
| Verified against ATLAS v2026.12 | 25 |
| **Stale / missing** | **6 (19.4%)** |
| Upstream rows marked `unreviewed` | 3,454 (91.3%) |
| RemMap scanner-rule bindings with stale ATLAS IDs | 0 |

The OWASP GenAI Crosswalk registry pins MITRE ATLAS at `2026.10`. Full report: [`data/derived/drift-report.md`](data/derived/drift-report.md) · Paper: [`papers/01-drift-in-ai-security-crosswalks.md`](papers/01-drift-in-ai-security-crosswalks.md).


## Regulatory Citation Checker & Framework Coverage (v0.2.0)

`remmap-crosswalk citations` (alias `check-citations`) deterministically verifies EU AI Act, DORA, NIST AI RMF 1.0, and NIST SP 800-53 / FedRAMP citations against bundled official catalogs derived from EU Publications Office Official Journal texts and NIST OSCAL catalogs.

> **Empirical finding (EU AI Act):** **4 mapping rows in OWASP GenAI Crosswalk v4.0.0 cite mislabelled EU AI Act articles** carried over from the 2021 draft numbering:
> - `Art. 29` is labelled *"Deployer obligations"* in **3 rows** (`LLM-Top10-2026:LLM03`, `DSGAI-2026:DSGAI03`, `DSGAI-2026:DSGAI16`) — in the adopted Regulation (EU) 2024/1689, deployer obligations are **`Art. 26`** (*Obligations of deployers of high-risk AI systems*), while `Art. 29` covers conformity assessment body notification applications.
> - `Art. 72` is labelled *"Fines"* in **1 row** (`DSGAI-2026:DSGAI08`) — in the adopted Regulation (EU) 2024/1689, penalties/fines are **`Art. 99`** (*Penalties*), while `Art. 72` covers post-market monitoring by providers.
> - **Timeline accuracy (Regulation (EU) 2026/1744):** Article 50 AI-interaction transparency obligations have been live since **2026-08-02**; high-risk Annex III obligations apply **2027-12-02** and Annex I product-safety obligations apply **2028-08-02**.

### Expanded Framework Freshness & Coverage

- All **27** OWASP registry frameworks audited (**0** unchecked).
- Added **EU Cyber Resilience Act** (Regulation (EU) 2024/2847; Article 14 reporting live 2026-09-11).
- Added **CRI Profile v2.2** (April 2026) and **FS AI RMF** strictly by official ID and canonical URL reference only (respecting CRI Profile's CC BY-NC-ND 4.0 license; no CRI text is copied or redistributed).
- Tracking **NIST Draft SI RMF 2.0** (public comment period opened 2026-12-09, closes 2027-02-08).

```bash
# Run deterministic regulatory citation audit (JSON or Markdown)
remmap-crosswalk citations --format markdown

# Fail CI when any regulatory citation mismatch or missing ID exists (exit code 2)
remmap-crosswalk check-citations --fail-on-mismatch

# Look up an official article or control ID (includes renumbering notes & timeline)
remmap-crosswalk citations --lookup eu-ai-act "Art. 29"
remmap-crosswalk citations --lookup nist-ai-rmf-1.0 GV-1.6
```

## 30-Second Quickstart

```bash
# 1. Install (zero runtime dependencies, Python 3.10+)
pip install remmap-crosswalk
# or from a clone: git clone https://github.com/remmapai/remmap-crosswalk && cd remmap-crosswalk && pip install .

# 2. Run the drift audit (uses the bundled verified snapshot outside a checkout)
remmap-crosswalk drift --format markdown

# 3. Export a deterministic STIX 2.1 bundle
remmap-crosswalk export-stix --output crosswalk.stix.json

# 4. Start the read-only MCP server over stdio
remmap-crosswalk mcp-server
```

On macOS/Linux you can also install with Homebrew, and on Windows with Scoop:

```bash
brew install remmapai/tap/remmap-crosswalk
```

```powershell
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-crosswalk
```

## More Commands

```bash
# Re-fetch live upstream releases and rebuild data/derived/* (writes to ./data)
remmap-crosswalk sync
remmap-crosswalk sync --atlas-tag v2026.12

# Fail CI when any cited ATLAS ID is stale (exit code 2)
remmap-crosswalk drift --fail-on-stale

# Look up any framework ID or RemMap scanner rule
remmap-crosswalk lookup AML.T0110
remmap-crosswalk lookup MCP03

# Map between frameworks
remmap-crosswalk map LLM01 --to mitre-atlas --verified-only

# Query tagged threat-feed advisories for a technique
remmap-crosswalk advisories AML.T0050 --limit 10
```

Query commands read `./data/derived` when you run them inside a checkout. Anywhere else they read the verified snapshot bundled with the package. Pass `--derived-dir` to point at a specific directory.

## Read-Only MCP Server (stdio)

`remmap-crosswalk mcp-server` runs a local JSON-RPC 2.0 MCP server over stdio with six read-only tools:

- `lookup_id`: Look up any ATLAS, OWASP LLM/ASI/MCP, MAESTRO, NIST, or RemMap scanner rule ID with staleness status.
- `map_between`: Map an ID to controls in another framework plus executable RemMap scanner bridges.
- `drift_since`: Return the latest empirical drift audit report and version delta.
- `advisories_for_technique`: List RemMap threat-feed advisories deterministically tagged with a technique or risk ID.
- `check_regulatory_citations`: Deterministically verify EU AI Act, DORA, NIST AI RMF 1.0, and NIST SP 800-53 / FedRAMP citations plus framework freshness.
- `lookup_regulatory_citation`: Look up an official article/control ID, title, known renumbering notes, and active timeline.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "remmap-crosswalk": {
      "command": "remmap-crosswalk",
      "args": ["mcp-server"]
    }
  }
}
```

## Design

- **Zero runtime dependencies** (pure Python 3.10+ standard library)
- **Strict provenance** on every row (`source`, `upstream_version`, `checked_at`, `verification_status`: `verified` | `stale_id` | `unverified`)
- **DNS-pinned SSRF protection** on all upstream HTTPS fetches
- **Clean licensing separation**: RemMap source code is **MIT** (`LICENSE`); derived mapping datasets under `data/derived/` (and the bundled snapshot) are **CC BY-SA 4.0** (`data/derived/LICENSE-DATA`, `ATTRIBUTION.md`).

`remmap-crosswalk` does not invent another taxonomy. It verifies the mappings that already exist and binds them to executable RemMap scanner rules and public threat-feed advisories.

## Licensing & Attribution

- **Code** (`src/`, `tests/`, `.github/`): [MIT License](LICENSE).
- **Derived crosswalk data** (`data/derived/`, `src/remmap_crosswalk/_data/`): [CC BY-SA 4.0](data/derived/LICENSE-DATA).
- **OWASP MCP Top 10**: Referenced by identifier (`MCP01`–`MCP10`) and short factual label only, linking to [owasp.org/projects/mcp-top-10](https://owasp.org/projects/mcp-top-10); no upstream prose is copied.

See [`ATTRIBUTION.md`](ATTRIBUTION.md) for complete upstream credits.

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

Built by [RemMap](https://remmap.com). Browse all open-source RemMap tools at [remmap.com/tools](https://remmap.com/tools).
