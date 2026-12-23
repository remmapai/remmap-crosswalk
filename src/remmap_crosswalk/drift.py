"""Cross-framework drift detection engine and report renderer."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .models import DriftFinding, DriftReport, MappingRow, ScannerRuleBinding


def normalize_framework_key(name: str) -> str:
    low = name.strip().lower()
    if "atlas" in low:
        return "mitre-atlas"
    if "maestro" in low:
        return "maestro"
    return low.replace(" ", "-")


def evaluate_drift(
    *,
    atlas_upstream_version: str,
    valid_atlas_ids: set[str],
    owasp_entries: list[dict[str, Any]],
    owasp_registry: list[dict[str, Any]],
    owasp_stats: dict[str, Any],
    scanner_bindings: list[ScannerRuleBinding],
    checked_at: str,
) -> tuple[list[MappingRow], DriftReport]:
    """Normalize OWASP crosswalk mappings and audit every cited ID for drift."""
    owasp_version = str(owasp_stats.get("version") or "unknown")
    atlas_registry_version = "unknown"
    registry_controls: dict[str, set[str]] = {}
    for fw in owasp_registry:
        fid = str(fw.get("id") or "")
        if fid == "mitre-atlas":
            atlas_registry_version = str(fw.get("version") or "unknown")
        controls = fw.get("controls") or []
        if isinstance(controls, list):
            registry_controls[fid] = {
                str(c.get("id")) for c in controls if isinstance(c, dict) and c.get("id")
            }

    mapping_rows: list[MappingRow] = []
    atlas_cited_in: dict[str, set[str]] = defaultdict(set)
    atlas_stale_rows = 0
    unreviewed_rows = 0
    reviewed_rows = 0

    for entry in owasp_entries:
        src_list = str(entry.get("source_list") or "owasp-genai")
        src_id = str(entry.get("id") or "")
        src_name = str(entry.get("name") or "")
        for m in entry.get("mappings") or []:
            if not isinstance(m, dict):
                continue
            fw_name = str(m.get("framework") or "")
            fw_key = normalize_framework_key(fw_name)
            ctrl_id = str(m.get("control_id") or "").strip()
            ctrl_name = str(m.get("control_name") or "")
            confidence = str(m.get("confidence") or "unreviewed").lower()
            tier = m.get("tier")
            url = m.get("url")

            if confidence == "unreviewed":
                unreviewed_rows += 1
            else:
                reviewed_rows += 1

            if fw_key == "mitre-atlas":
                atlas_cited_in[ctrl_id].add(f"{src_list}:{src_id}")
                if ctrl_id in valid_atlas_ids:
                    status = "verified"
                else:
                    status = "stale_id"
                    atlas_stale_rows += 1
            else:
                reg_ids = registry_controls.get(fw_key, set())
                if reg_ids and ctrl_id in reg_ids and confidence != "unreviewed":
                    status = "verified"
                elif reg_ids and ctrl_id not in reg_ids:
                    status = "unverified"
                else:
                    status = "verified" if confidence != "unreviewed" else "unverified"

            mapping_rows.append(
                MappingRow(
                    source_framework=src_list,
                    source_id=src_id,
                    source_name=src_name,
                    target_framework=fw_key,
                    target_id=ctrl_id,
                    target_name=ctrl_name,
                    source="owasp-genai-crosswalk",
                    upstream_version=owasp_version,
                    checked_at=checked_at,
                    verification_status=status,
                    upstream_confidence=confidence,
                    tier=str(tier) if tier is not None else None,
                    url=str(url) if url is not None else None,
                )
            )

    atlas_unique_ids = sorted(atlas_cited_in.keys())
    atlas_stale_ids = [aid for aid in atlas_unique_ids if aid not in valid_atlas_ids]
    atlas_verified_ids = len(atlas_unique_ids) - len(atlas_stale_ids)

    findings: list[DriftFinding] = []
    if atlas_registry_version != atlas_upstream_version:
        findings.append(
            DriftFinding(
                finding_type="version_mismatch",
                source_framework="owasp-genai-crosswalk",
                target_framework="mitre-atlas",
                cited_id="REGISTRY_VERSION",
                cited_in=("frameworks-registry.js",),
                upstream_version=atlas_upstream_version,
                cited_version=atlas_registry_version,
                detail=(
                    f"OWASP GenAI Crosswalk v{owasp_version} pins MITRE ATLAS at "
                    f"{atlas_registry_version}, behind live upstream release {atlas_upstream_version}."
                ),
                severity="medium",
            )
        )

    for stale_id in atlas_stale_ids:
        entries_citing = tuple(sorted(atlas_cited_in[stale_id]))
        findings.append(
            DriftFinding(
                finding_type="stale_id",
                source_framework="owasp-genai-crosswalk",
                target_framework="mitre-atlas",
                cited_id=stale_id,
                cited_in=entries_citing,
                upstream_version=atlas_upstream_version,
                cited_version=atlas_registry_version,
                detail=(
                    f"Cited MITRE ATLAS identifier {stale_id} does not exist in "
                    f"MITRE ATLAS v{atlas_upstream_version} (referenced by {', '.join(entries_citing)})."
                ),
                severity="high",
            )
        )

    scanner_stale_ids: list[str] = []
    for b in scanner_bindings:
        for aid in b.atlas_ids:
            if aid not in valid_atlas_ids and aid not in scanner_stale_ids:
                scanner_stale_ids.append(aid)
                findings.append(
                    DriftFinding(
                        finding_type="stale_id",
                        source_framework=b.scanner,
                        target_framework="mitre-atlas",
                        cited_id=aid,
                        cited_in=(f"{b.scanner}:{b.rule_id}",),
                        upstream_version=atlas_upstream_version,
                        cited_version=b.upstream_version,
                        detail=f"Scanner rule {b.scanner}:{b.rule_id} cites missing ATLAS ID {aid}.",
                        severity="high",
                    )
                )

    freshness = owasp_stats.get("freshness") or {}
    report = DriftReport(
        schema="remmap-crosswalk-drift/1",
        generated_at=checked_at,
        atlas_upstream_version=atlas_upstream_version,
        atlas_registry_version=atlas_registry_version,
        owasp_crosswalk_version=owasp_version,
        total_mappings_checked=len(mapping_rows),
        atlas_unique_cited_ids=len(atlas_unique_ids),
        atlas_verified_ids=atlas_verified_ids,
        atlas_stale_ids=atlas_stale_ids,
        atlas_stale_mapping_rows=atlas_stale_rows,
        scanner_stale_ids=sorted(scanner_stale_ids),
        unreviewed_mapping_rows=unreviewed_rows,
        reviewed_mapping_rows=reviewed_rows,
        framework_freshness=freshness if isinstance(freshness, dict) else {},
        findings=findings,
    )
    return mapping_rows, report


def render_drift_markdown(report: DriftReport) -> str:
    """Render a clean, reproducible Markdown drift report."""
    stale_pct = (
        (len(report.atlas_stale_ids) / report.atlas_unique_cited_ids * 100.0)
        if report.atlas_unique_cited_ids
        else 0.0
    )
    unrev_pct = (
        (report.unreviewed_mapping_rows / report.total_mappings_checked * 100.0)
        if report.total_mappings_checked
        else 0.0
    )
    lines = [
        "# RemMap Living Crosswalk — Empirical Drift Report",
        "",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **MITRE ATLAS live upstream version:** `{report.atlas_upstream_version}`",
        f"- **OWASP GenAI Crosswalk version:** `{report.owasp_crosswalk_version}` (registry pins ATLAS `{report.atlas_registry_version}`)",
        f"- **Total crosswalk mapping rows audited:** `{report.total_mappings_checked}`",
        f"- **Unique MITRE ATLAS IDs cited:** `{report.atlas_unique_cited_ids}`",
        f"- **Verified MITRE ATLAS IDs:** `{report.atlas_verified_ids}`",
        f"- **Stale / missing MITRE ATLAS IDs:** `{len(report.atlas_stale_ids)}` ({stale_pct:.1f}% of cited ATLAS IDs; `{report.atlas_stale_mapping_rows}` mapping rows affected)",
        f"- **Unreviewed upstream mapping rows:** `{report.unreviewed_mapping_rows}` ({unrev_pct:.1f}% of total rows; `{report.reviewed_mapping_rows}` reviewed)",
        f"- **RemMap scanner-binding stale ATLAS IDs:** `{len(report.scanner_stale_ids)}`",
        "",
        "## Stale MITRE ATLAS Identifiers Detected",
        "",
    ]
    stale_findings = [f for f in report.findings if f.finding_type == "stale_id"]
    if not stale_findings:
        lines.append("No stale MITRE ATLAS identifiers detected.")
    else:
        lines.append("| Source | Stale ATLAS ID | Cited In | Upstream ATLAS Version |")
        lines.append("|---|---|---|---|")
        for f in stale_findings:
            cited = ", ".join(f.cited_in)
            lines.append(f"| {f.source_framework} | `{f.cited_id}` | {cited} | `{f.upstream_version}` |")

    if report.framework_freshness:
        lines.extend(["", "## Upstream Crosswalk Self-Reported Freshness", ""])
        for k, v in sorted(report.framework_freshness.items()):
            lines.append(f"- **{k}:** `{v}`")

    lines.extend(
        [
            "",
            "---",
            "*Derived mapping data licensed under CC BY-SA 4.0; code licensed under MIT. See ATTRIBUTION.md.*",
            "",
        ]
    )
    return "\n".join(lines)
