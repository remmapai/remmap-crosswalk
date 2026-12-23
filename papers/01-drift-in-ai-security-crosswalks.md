# Drift in AI Security Crosswalks: An Empirical Audit of Cross-Framework Mapping Freshness

**Author:** RemMap Research (`contact@remmap.com`)
**Date:** December 23, 2026
**Version:** 0.1.0
**Repository & Reproducible Data:** https://github.com/remmapai/remmap-crosswalk
**License:** CC BY-SA 4.0 (report & derived audit data); audit code under MIT

> **Tooling & Automation Disclosure:** All measurements, identifier checks, and tables in this paper were produced deterministically by `remmap-crosswalk` v0.1.0 (pure Python standard-library software) against live public upstream snapshots fetched on December 23, 2026 (UTC). Automated and local AI-assisted drafting tools were used to edit prose; every numeric figure and identifier was verified directly against the generated JSON artifacts (`data/derived/drift-report.json` and `data/derived/crosswalk.json`).

---

## Abstract

AI and agentic security frameworks are evolving on monthly release cycles. As organizations rely on cross-framework crosswalks to translate between MITRE ATLAS, OWASP Top 10 lists, CSA MAESTRO, and NIST guidance, identifier churn creates silent mapping drift. We present an automated, reproducible empirical audit of the **OWASP GenAI Security Project Crosswalk v4.0.0** (3,782 mapping rows across 51 OWASP entries and 27 framework registries) evaluated against **MITRE ATLAS v2026.12** (released December 23, 2026). We find that **6 of 31 unique MITRE ATLAS technique identifiers cited (19.4%) no longer exist in ATLAS v2026.12**, affecting **16 mapping rows** across OWASP LLM Top 10 2026, Agentic Top 10 2026, and DSGAI 2026. In addition, **3,454 of 3,782 upstream mapping rows (91.3%)** remain marked `unreviewed`, and **20 of 27 framework registries (74.1%)** are self-reported as `unchecked`. We release `remmap-crosswalk` v0.1.0 as an open-source, zero-dependency verification layer that continuously audits upstream drift, binds verified framework IDs to executable open-source scanner rules and public advisories, and serves the living index via JSON, STIX 2.1, and a read-only MCP server.

---

## 1. Motivation

Security teams building and auditing LLM and MCP/A2A agent systems face a rapidly expanding set of overlapping standards:

- **MITRE ATLAS** ships on a monthly cadence (`v2026.05` through `v2026.12`), with `v2026.12` (released December 23, 2026) containing **17 tactics, 141 techniques, 99 sub-techniques, and 44 mitigations**.
- **OWASP** maintains multiple distinct AI lists—LLM Top 10 (2026), Agentic Top 10 (2026), DSGAI (2026), Agentic Skills Top 10 (2026), and MCP Top 10 (beta).
- **CSA MAESTRO** (v1.0, 7-layer agentic threat model) and **NIST** (AI RMF 1.0, AI 600-1, AI Agent Standards Initiative) provide complementary governance and threat-modeling layers.

The **OWASP GenAI Crosswalk** (v4.0.0, CC BY-SA 4.0) is currently the broadest open effort to connect these standards, offering 3,782 mappings, a web explorer, an npm package, STIX/OSCAL exports, and a weekly source watcher. Rather than reinventing a new taxonomy, the practical engineering challenge is **freshness verification and execution binding**: ensuring cited identifiers actually resolve against current upstream releases and linking them directly to runnable detections and live vulnerability advisories.

---

## 2. Methodology

On December 23, 2026 (UTC), we executed `remmap-crosswalk sync` to fetch four public upstream snapshots over DNS-pinned HTTPS:

1. **MITRE ATLAS `v2026.12`** authoritative format-version 6.2.0 YAML via `mitre-atlas/atlas-data` (`dist/manifest.yaml` -> `dist/v6/ATLAS-2026.12.yaml`).
2. **OWASP GenAI Crosswalk `v4.0.0`** published `data.js` (51 entries, 3,782 mapping rows), `frameworks-registry.js` (27 framework registries), and `data/stats.json`.
3. **RemMap Public Threat Feed** (`https://remmap.com/threats.json`, 214 advisories in the active snapshot out of 1,269 total archived advisories).
4. **RemMap Open-Source Scanner Rules** (40 rules across `remmap-mcp-scan`, `remmap-guard`, and `remmap-security-packs`).

Every mapping row citing MITRE ATLAS was checked deterministically for exact identifier membership against the set of 301 valid identifiers in ATLAS `v2026.12` (17 tactics, 141 techniques, 99 sub-techniques, 44 mitigations). Any cited identifier absent from the live upstream set was classified as `stale_id`.

---

## 3. Empirical Findings

### 3.1 Summary Metrics

| Audit Dimension | Count | Share / Notes |
|---|---:|---|
| Upstream MITRE ATLAS `v2026.12` items | 301 | 17 tactics, 141 techniques, 99 sub-techniques, 44 mitigations |
| OWASP GenAI Crosswalk `v4.0.0` mapping rows | 3,782 | Across 51 OWASP entries (4 source lists) |
| Unique MITRE ATLAS IDs cited by OWASP Crosswalk | 31 | Registry pins ATLAS `2026.10` (2 releases behind `2026.12`) |
| Verified MITRE ATLAS IDs present in `v2026.12` | 25 | 80.6% of cited ATLAS IDs |
| **Stale / missing MITRE ATLAS IDs** | **6** | **19.4% of cited ATLAS IDs; 16 mapping rows affected** |
| Upstream mapping rows marked `unreviewed` | 3,454 | 91.3% of all 3,782 rows (`328` reviewed, 8.7%) |
| Upstream registries self-reported `unchecked` | 20 | 74.1% of 27 registries (`5` current, `2` diverged) |
| RemMap scanner rule bindings verified | 40 / 40 | `0` stale ATLAS IDs |
| RemMap threat-feed snapshot advisories tagged | 214 / 214 | 100% deterministically matched & verified against `v2026.12` |

### 3.2 Stale MITRE ATLAS Identifiers in OWASP GenAI Crosswalk v4.0.0

| Stale ATLAS ID | Affected Rows | OWASP Entries Citing the Stale ID |
|---|---:|---|
| `AML.T0024.000` | 5 | `DSGAI-2026:DSGAI01`, `DSGAI07`, `DSGAI09`, `DSGAI10`, `DSGAI18` |
| `AML.T0045` | 3 | `Agentic-Top10-2026:ASI09`, `DSGAI-2026:DSGAI21`, `LLM-Top10-2026:LLM07` |
| `AML.T0056` | 3 | `Agentic-Top10-2026:ASI04`, `LLM-Top10-2026:LLM04`, `LLM-Top10-2026:LLM08` |
| `AML.T0024.001` | 2 | `DSGAI-2026:DSGAI18`, `LLM-Top10-2026:LLM05` |
| `AML.T0057` | 2 | `LLM-Top10-2026:LLM02` (cited twice) |
| `AML.T0024.002` | 1 | `DSGAI-2026:DSGAI20` |
| **Total** | **16** | **Across 3 of 4 OWASP source lists** |

### 3.3 Upstream Self-Reported Freshness vs. Identifier-Level Drift

OWASP GenAI Crosswalk's own `data/stats.json` transparently reports that MITRE ATLAS is `diverged` (listing `mapped: "4.0"`, `current: "2026.10"`, `checked: "2026-11-24"`) alongside `AIUC-1`, with 5 frameworks `current` and 20 `unchecked`. Our identifier-level audit quantifies the concrete operational impact of that divergence: nearly one in five cited ATLAS technique IDs no longer resolves against the current ATLAS release.

---

## 4. Executable Bindings & Telemetry Integration

To close the gap between static crosswalks and security operations, `remmap-crosswalk` v0.1.0 adds:

1. **Scanner rule bindings (40 verified rules):** Maps all 15 rules in `remmap-mcp-scan`, all 8 rules in `remmap-guard`, and 17 Semgrep/Nuclei/OPA checks in `remmap-security-packs` to verified MITRE ATLAS `v2026.12`, OWASP ASI, OWASP LLM, and OWASP MCP Top 10 (by ID reference) identifiers.
2. **Deterministic advisory tagging (214 snapshot advisories):** Applies explicit category and regex rules to `https://remmap.com/threats.json` so every verified tag is traceable to named rules (`DET-AUTH-GENERAL`: 103, `DET-MCP-AUTH`: 62, `DET-SSRF`: 40, `DET-CRED-EXFIL`: 36, `DET-PROMPT-INJ`: 30, `DET-AGENT-RCE`: 28, `DET-MCP-GENERAL`: 24, `DET-DOS`: 6, `DET-AGENT-GENERAL`: 6). Any advisory without a deterministic match is downgraded to `unverified`.
3. **Machine-readable outputs:** Emits `crosswalk.json`, `drift-report.json`, `drift-report.md`, a deterministic **STIX 2.1 bundle** (1,216 objects: 1 identity, 291 attack-patterns, 44 courses-of-action, 214 vulnerabilities, and 666 relationships), and a **read-only stdio MCP server** exposing `lookup_id`, `map_between`, `drift_since`, and `advisories_for_technique`.

---

## 5. Reproducibility

Every figure in this paper can be reproduced locally in under 10 seconds with zero paid APIs or third-party Python dependencies:

```bash
git clone https://github.com/remmapai/remmap-crosswalk.git
cd remmap-crosswalk
PYTHONPATH=src python3 -m remmap_crosswalk sync --atlas-tag v2026.12
PYTHONPATH=src python3 -m remmap_crosswalk drift --format markdown
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## 6. Constructive Upstream Collaboration & Next Steps

We intend these findings as constructive input for the OWASP GenAI Security Project Crosswalk maintainers. Automated identifier-existence checks in CI (such as `remmap-crosswalk drift --fail-on-stale`) can catch retired or refactored upstream IDs on the day a new MITRE ATLAS, CSA MAESTRO v2, or MITRE ATT&CK AI-platform release ships.

---

## Citation (BibTeX)

```bibtex
@techreport{remmap2026drift,
  title       = {Drift in AI Security Crosswalks: An Empirical Audit of Cross-Framework Mapping Freshness},
  author      = {{RemMap Research}},
  institution = {RemMap},
  year        = {2026},
  month       = dec,
  version     = {0.1.0},
  url         = {https://github.com/remmapai/remmap-crosswalk},
  note        = {Reproducible empirical audit of OWASP GenAI Crosswalk v4.0.0 against MITRE ATLAS v2026.12}
}
```
