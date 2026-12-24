"""Read-only query engine over derived crosswalk.json and drift-report.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .citations import audit_regulatory_citations, load_regulatory_catalog, lookup_regulatory_citation


class CrosswalkStore:
    """In-memory read-only index loaded from derived JSON artifacts."""

    def __init__(
        self,
        crosswalk: dict[str, Any],
        drift_report: dict[str, Any],
        regulatory_catalog: dict[str, Any] | None = None,
    ) -> None:
        self.crosswalk = crosswalk
        self.drift_report = drift_report
        self.regulatory_catalog = regulatory_catalog if regulatory_catalog is not None else load_regulatory_catalog()
        self._items_by_id: dict[str, list[dict[str, Any]]] = {}
        for item in crosswalk.get("items") or []:
            key = str(item.get("item_id") or "").upper()
            self._items_by_id.setdefault(key, []).append(item)

    @classmethod
    def from_dir(cls, derived_dir: Path) -> "CrosswalkStore":
        cw_path = derived_dir / "crosswalk.json"
        dr_path = derived_dir / "drift-report.json"
        if not cw_path.exists():
            raise FileNotFoundError(
                f"Derived crosswalk not found at {cw_path}. Run 'remmap-crosswalk sync' first."
            )
        crosswalk = json.loads(cw_path.read_text(encoding="utf-8"))
        drift = json.loads(dr_path.read_text(encoding="utf-8")) if dr_path.exists() else {}
        reg_cat = load_regulatory_catalog(derived_dir)
        return cls(crosswalk, drift, regulatory_catalog=reg_cat)

    def lookup_id(self, identifier: str) -> dict[str, Any]:
        """Look up any framework ID (ATLAS, OWASP ASI/LLM/MCP, MAESTRO, NIST, or RemMap rule ID)."""
        q = identifier.strip().upper()
        items = list(self._items_by_id.get(q, []))

        mappings_out = [
            m
            for m in (self.crosswalk.get("mappings") or [])
            if str(m.get("source_id") or "").upper() == q
            or str(m.get("target_id") or "").upper() == q
        ]

        scanner_rules = [
            b
            for b in (self.crosswalk.get("scanner_bindings") or [])
            if str(b.get("rule_id") or "").upper() == q
            or q in {x.upper() for x in (b.get("atlas_ids") or [])}
            or q in {x.upper() for x in (b.get("owasp_asi_ids") or [])}
            or q in {x.upper() for x in (b.get("owasp_llm_ids") or [])}
            or q in {x.upper() for x in (b.get("owasp_mcp_ids") or [])}
        ]

        stale = q in {s.upper() for s in (self.drift_report.get("atlas_stale_ids") or [])}
        return {
            "query": identifier,
            "found": bool(items or mappings_out or scanner_rules),
            "is_stale_atlas_id": stale,
            "items": items,
            "mapping_count": len(mappings_out),
            "mappings": mappings_out[:50],
            "scanner_bindings": scanner_rules,
        }

    def map_between(
        self,
        source_id: str,
        target_framework: str | None = None,
        *,
        verified_only: bool = False,
    ) -> dict[str, Any]:
        """Map an identifier to related controls in a target framework (or all frameworks)."""
        q = source_id.strip().upper()
        tgt_norm = target_framework.strip().lower() if target_framework else None
        results: list[dict[str, Any]] = []

        for m in self.crosswalk.get("mappings") or []:
            src_match = str(m.get("source_id") or "").upper() == q
            tgt_match = str(m.get("target_id") or "").upper() == q
            if not (src_match or tgt_match):
                continue
            if verified_only and m.get("verification_status") != "verified":
                continue
            if tgt_norm:
                other_fw = (
                    str(m.get("target_framework") or "").lower()
                    if src_match
                    else str(m.get("source_framework") or "").lower()
                )
                if tgt_norm not in other_fw:
                    continue
            results.append(m)

        # Also include RemMap scanner bindings that bridge OWASP MCP / ASI / LLM <-> ATLAS
        binding_bridges: list[dict[str, Any]] = []
        for b in self.crosswalk.get("scanner_bindings") or []:
            all_ids = (
                {x.upper() for x in (b.get("atlas_ids") or [])}
                | {x.upper() for x in (b.get("owasp_asi_ids") or [])}
                | {x.upper() for x in (b.get("owasp_llm_ids") or [])}
                | {x.upper() for x in (b.get("owasp_mcp_ids") or [])}
            )
            if q in all_ids:
                if verified_only and b.get("verification_status") != "verified":
                    continue
                binding_bridges.append(b)

        return {
            "source_id": source_id,
            "target_framework": target_framework,
            "verified_only": verified_only,
            "mapping_count": len(results),
            "mappings": results[:100],
            "scanner_bridges": binding_bridges,
        }

    def drift_since(self, since_version: str | None = None) -> dict[str, Any]:
        """Return drift findings and version summary, optionally filtered by baseline version."""
        dr = dict(self.drift_report)
        if since_version:
            dr["requested_baseline"] = since_version
            dr["version_changed"] = since_version != dr.get("atlas_upstream_version")
        return dr

    def advisories_for_technique(
        self,
        technique_id: str,
        *,
        verified_only: bool = True,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Return RemMap threat-feed advisories tagged with a given ATLAS or OWASP ID."""
        q = technique_id.strip().upper()
        matched: list[dict[str, Any]] = []
        for adv in self.crosswalk.get("tagged_advisories") or []:
            if verified_only and adv.get("verification_status") != "verified":
                continue
            ids = (
                {x.upper() for x in (adv.get("atlas_ids") or [])}
                | {x.upper() for x in (adv.get("owasp_asi_ids") or [])}
                | {x.upper() for x in (adv.get("owasp_llm_ids") or [])}
                | {x.upper() for x in (adv.get("owasp_mcp_ids") or [])}
            )
            if q in ids:
                matched.append(adv)
        return {
            "technique_id": technique_id,
            "verified_only": verified_only,
            "total_matches": len(matched),
            "advisories": matched[: max(1, limit)],
        }

    def audit_citations(self, *, framework: str | None = None) -> dict[str, Any]:
        """Deterministically verify regulatory article and control citations."""
        return audit_regulatory_citations(
            self.crosswalk,
            self.regulatory_catalog,
            framework_filter=framework,
        )

    def lookup_citation(self, framework: str, citation_id: str) -> dict[str, Any]:
        """Look up an official EU AI Act, DORA, NIST AI RMF, or NIST 800-53 citation."""
        return lookup_regulatory_citation(self.regulatory_catalog, framework, citation_id)
