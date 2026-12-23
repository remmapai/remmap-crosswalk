# Attribution & Licensing Boundaries

`remmap-crosswalk` maintains a strict separation between RemMap software code
and derived cross-framework mapping datasets:

- **Code (`src/`, `tests/`, `.github/`)**: Licensed under the **MIT License** (`LICENSE`).
- **Derived mapping data (`data/derived/`)**: Licensed under **CC BY-SA 4.0** (`data/derived/LICENSE-DATA`).

## Upstream Frameworks & Sources

| Upstream Project | License | How `remmap-crosswalk` Uses It | Source URL |
|---|---|---|---|
| **MITRE ATLAS** | Apache-2.0 | Authoritative technique, sub-technique, tactic, and mitigation identifiers and metadata from `mitre-atlas/atlas-data` (v6 YAML). | https://github.com/mitre-atlas/atlas-data · https://atlas.mitre.org/ |
| **OWASP GenAI Security Project Crosswalk** | CC BY-SA 4.0 | Upstream multi-framework mapping rows, framework registry metadata, and freshness statistics. Derived mappings are kept strictly under `data/derived/` under CC BY-SA 4.0 with full provenance. | https://github.com/GenAI-Security-Project/crosswalk · https://genai-security-project.github.io/crosswalk/ |
| **OWASP Top 10 for LLM Applications & Agentic Applications (2026)** | CC BY-SA 4.0 | Referenced via OWASP GenAI Crosswalk entry identifiers (`LLM01`–`LLM10`, `ASI01`–`ASI10`). | https://genai.owasp.org/ |
| **OWASP MCP Top 10** | CC BY-NC-SA 4.0 (ambiguous upstream wording; treated conservatively) | **Identifiers and short factual references only (`MCP01`–`MCP10`)** with links to the upstream project page. No upstream prose is copied. | https://owasp.org/projects/mcp-top-10 |
| **CSA MAESTRO** | CC BY 4.0 | Referenced via framework registry identifiers (`L1`–`L7`). | https://cloudsecurityalliance.org/ |
| **NIST AI RMF 1.0 / AI 600-1** | Public Domain (U.S. Government work) | Referenced via framework identifiers. | https://www.nist.gov/itl/ai-risk-management-framework |
| **RemMap Public Threat Feed** | Public advisory links & metadata | Advisory metadata fetched from `https://remmap.com/threats.json` and enriched with deterministic framework ID tags. | https://remmap.com/threats |

## Provenance Guarantee

Every mapping row and advisory tag emitted by `remmap-crosswalk` carries explicit provenance:
`source`, `upstream_version`, `checked_at`, and `verification_status` (`verified`, `stale_id`, or `unverified`).
RemMap does not replace upstream frameworks; it provides an open, continuously verified index and execution layer on top of them.
