"""Deterministic regulatory citation checker against bundled official reference catalogs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

BUNDLED_CATALOG_PATH = Path(__file__).resolve().parent / "_data" / "regulatory-catalog.json"

_STOP_WORDS = {
    "of", "the", "and", "for", "to", "in", "on", "a", "an", "by", "with",
    "certain", "ai", "system", "systems", "high", "risk", "general", "purpose",
    "gpai", "model", "models", "providers", "ict",
}

_SYNONYMS: dict[str, set[str]] = {
    "fines": {"penalties", "penalty"},
    "fine": {"penalties", "penalty"},
    "deployer": {"deployers"},
    "deployers": {"deployer"},
    "documentation": {"obligations", "documentation"},
    "adversarial": {"systemic", "testing"},
}

_NIST_AI_RMF_PREFIXES = {
    "GOVERN": "GV",
    "MAP": "MP",
    "MEASURE": "MS",
    "MANAGE": "MG",
}


def load_regulatory_catalog(derived_dir: Path | None = None) -> dict[str, Any]:
    """Load regulatory-catalog.json from derived_dir, falling back to bundled package data."""
    if derived_dir is not None:
        candidate = derived_dir / "regulatory-catalog.json"
        if candidate.is_file():
            return json.loads(candidate.read_text(encoding="utf-8"))
    if BUNDLED_CATALOG_PATH.is_file():
        return json.loads(BUNDLED_CATALOG_PATH.read_text(encoding="utf-8"))
    raise FileNotFoundError(
        f"Regulatory reference catalog not found in {derived_dir or BUNDLED_CATALOG_PATH.parent}."
    )


def _norm_tokens(text: str) -> tuple[set[str], set[str]]:
    raw = set(re.findall(r"[a-z]{3,}", text.lower())) - _STOP_WORDS
    expanded = set(raw)
    for tok in raw:
        expanded |= _SYNONYMS.get(tok, set())
    return raw, expanded


def _normalize_nist_ai_rmf_id(cid: str) -> str:
    s = cid.strip().upper()
    m = re.match(r"^(GOVERN|MAP|MEASURE|MANAGE)[_\s-]+(.+)$", s)
    if m:
        return f"{_NIST_AI_RMF_PREFIXES[m.group(1)]}-{m.group(2)}"
    return s


def _normalize_nist_80053_id(cid: str) -> str:
    s = cid.strip().upper()
    m = re.match(r"^([A-Z]{2}-\d+)\((\d+)\)$", s)
    if m:
        return f"{m.group(1)}.{m.group(2)}"
    return s


def _parse_eu_article_numbers(cited_id: str) -> list[str]:
    s = cited_id.strip()
    m_range = re.match(r"^(?:Art\.?|Article)\s*(\d+)\s*[\u2013\u2014-]\s*(\d+)", s, re.IGNORECASE)
    if m_range:
        start, end = int(m_range.group(1)), int(m_range.group(2))
        if start <= end and (end - start) <= 60:
            return [str(n) for n in range(start, end + 1)]
    m_single = re.match(r"^(?:Art\.?|Article)\s*(\d+[a-z]?)", s, re.IGNORECASE)
    if m_single:
        return [m_single.group(1).lower()]
    if re.fullmatch(r"\d+[a-z]?", s.lower()):
        return [s.lower()]
    return []


def lookup_regulatory_citation(
    catalog: dict[str, Any],
    framework: str,
    citation_id: str,
) -> dict[str, Any]:
    """Look up an official EU AI Act, DORA, NIST AI RMF 1.0, or NIST 800-53 citation ID."""
    fw_key = framework.strip().lower().replace(" ", "-")
    if fw_key in ("fedramp", "nist-800-53", "800-53", "sp-800-53"):
        fw_key = "nist-sp-800-53-r5"
    elif fw_key in ("nist-ai-rmf", "ai-rmf"):
        fw_key = "nist-ai-rmf-1.0"

    catalogs = catalog.get("catalogs") or {}
    if fw_key not in catalogs:
        return {
            "framework": framework,
            "query": citation_id,
            "found": False,
            "error": f"Unknown regulatory catalog {framework!r}. Available: {sorted(catalogs.keys())}",
        }

    cat = catalogs[fw_key]
    if "articles" in cat:
        articles = cat["articles"]
        nums = _parse_eu_article_numbers(citation_id)
        if not nums:
            return {
                "framework": fw_key,
                "framework_name": cat.get("name"),
                "query": citation_id,
                "found": False,
                "source_url": cat.get("source_url"),
            }
        matched = [{"article": f"Art. {n}", "official_title": articles[n]} for n in nums if n in articles]
        missing = [f"Art. {n}" for n in nums if n not in articles]
        renumberings = cat.get("known_renumberings") or {}
        renum_notes = [renumberings[n] for n in nums if n in renumberings]
        return {
            "framework": fw_key,
            "framework_name": cat.get("name"),
            "version": cat.get("version"),
            "query": citation_id,
            "found": bool(matched) and not missing,
            "matches": matched,
            "missing": missing,
            "renumbering_notes": renum_notes,
            "timeline": cat.get("timeline"),
            "source_url": cat.get("source_url"),
        }

    controls = cat.get("controls") or {}
    norm_id = (
        _normalize_nist_ai_rmf_id(citation_id)
        if fw_key == "nist-ai-rmf-1.0"
        else _normalize_nist_80053_id(citation_id)
    )
    found = norm_id in controls
    return {
        "framework": fw_key,
        "framework_name": cat.get("name"),
        "version": cat.get("version"),
        "query": citation_id,
        "normalized_id": norm_id,
        "found": found,
        "official_title": controls.get(norm_id),
        "source_url": cat.get("source_url"),
    }


def audit_regulatory_citations(
    crosswalk: dict[str, Any],
    catalog: dict[str, Any],
    *,
    framework_filter: str | None = None,
) -> dict[str, Any]:
    """Deterministically verify regulatory article and control citations in crosswalk.json."""
    catalogs = catalog.get("catalogs") or {}
    fw_map = {
        "eu-ai-act": "eu-ai-act",
        "dora": "dora",
        "nist-ai-rmf-1.0": "nist-ai-rmf-1.0",
        "fedramp": "nist-sp-800-53-r5",
        "nist-sp-800-53-r5": "nist-sp-800-53-r5",
    }
    filter_key = framework_filter.strip().lower() if framework_filter else None

    by_fw_counts: dict[str, dict[str, Any]] = {}
    grouped_mismatches: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    total_rows = 0
    verified_rows = 0
    mismatch_rows = 0
    missing_rows = 0

    for row in crosswalk.get("mappings") or []:
        tf = str(row.get("target_framework") or "").strip().lower()
        cat_key = fw_map.get(tf)
        if not cat_key or cat_key not in catalogs:
            continue
        if filter_key and filter_key not in (tf, cat_key):
            continue

        cat = catalogs[cat_key]
        bucket = by_fw_counts.setdefault(
            tf,
            {
                "framework": tf,
                "catalog_id": cat_key,
                "name": cat.get("name"),
                "version": cat.get("version"),
                "source_url": cat.get("source_url"),
                "timeline": cat.get("timeline"),
                "rows_checked": 0,
                "verified_rows": 0,
                "mismatch_rows": 0,
                "missing_id_rows": 0,
            },
        )

        cited_id = str(row.get("target_id") or "").strip()
        cited_name = str(row.get("target_name") or "").strip()
        src_ref = f"{row.get('source_framework')}:{row.get('source_id')}"

        total_rows += 1
        bucket["rows_checked"] += 1

        if "articles" in cat:
            articles = cat["articles"]
            renumberings = cat.get("known_renumberings") or {}
            nums = _parse_eu_article_numbers(cited_id)
            if not nums or any(n not in articles for n in nums):
                missing_rows += 1
                bucket["missing_id_rows"] += 1
                gkey = (tf, "missing_id", cited_id, cited_name)
                entry = grouped_mismatches.setdefault(
                    gkey,
                    {
                        "framework": tf,
                        "finding_type": "missing_id",
                        "severity": "high",
                        "cited_id": cited_id,
                        "cited_name": cited_name,
                        "official_title": None,
                        "suggested_id": None,
                        "suggested_official_title": None,
                        "affected_rows": 0,
                        "cited_in": [],
                        "note": f"Cited identifier {cited_id!r} does not exist in official {cat.get('name')}.",
                    },
                )
                entry["affected_rows"] += 1
                if src_ref not in entry["cited_in"]:
                    entry["cited_in"].append(src_ref)
                continue

            if len(nums) == 1 and cited_name:
                num = nums[0]
                off_title = articles[num]
                _, exp_c = _norm_tokens(cited_name)
                _, exp_o = _norm_tokens(off_title)
                overlap = exp_c & exp_o
                gpai_ok = "gpai" in cited_name.lower() and "general-purpose" in off_title.lower()
                if not overlap and not gpai_ok:
                    mismatch_rows += 1
                    bucket["mismatch_rows"] += 1
                    sug_id: str | None = None
                    sug_title: str | None = None
                    note = f"Official {cat.get('name')} Art. {num} is titled {off_title!r}, which does not match cited label {cited_name!r}."
                    if num in renumberings:
                        rn = renumberings[num]
                        sug_id = f"Art. {rn['correct_article']}"
                        sug_title = rn["correct_title"]
                        note = rn["note"]
                    else:
                        best_num = None
                        best_score = 0
                        for anum, atitle in articles.items():
                            _, eo = _norm_tokens(atitle)
                            sc = len(exp_c & eo)
                            if sc > best_score:
                                best_score = sc
                                best_num = anum
                        if best_num:
                            sug_id = f"Art. {best_num}"
                            sug_title = articles[best_num]
                    gkey = (tf, "title_mismatch", cited_id, cited_name)
                    entry = grouped_mismatches.setdefault(
                        gkey,
                        {
                            "framework": tf,
                            "finding_type": "title_mismatch",
                            "severity": "high",
                            "cited_id": cited_id,
                            "cited_name": cited_name,
                            "official_title": off_title,
                            "suggested_id": sug_id,
                            "suggested_official_title": sug_title,
                            "affected_rows": 0,
                            "cited_in": [],
                            "note": note,
                        },
                    )
                    entry["affected_rows"] += 1
                    if src_ref not in entry["cited_in"]:
                        entry["cited_in"].append(src_ref)
                    continue

            verified_rows += 1
            bucket["verified_rows"] += 1
        else:
            controls = cat.get("controls") or {}
            norm_id = (
                _normalize_nist_ai_rmf_id(cited_id)
                if cat_key == "nist-ai-rmf-1.0"
                else _normalize_nist_80053_id(cited_id)
            )
            if norm_id not in controls:
                missing_rows += 1
                bucket["missing_id_rows"] += 1
                gkey = (tf, "missing_id", cited_id, cited_name)
                entry = grouped_mismatches.setdefault(
                    gkey,
                    {
                        "framework": tf,
                        "finding_type": "missing_id",
                        "severity": "high",
                        "cited_id": cited_id,
                        "cited_name": cited_name,
                        "official_title": None,
                        "suggested_id": None,
                        "suggested_official_title": None,
                        "affected_rows": 0,
                        "cited_in": [],
                        "note": f"Cited control {cited_id!r} not found in official {cat.get('name')} OSCAL catalog.",
                    },
                )
                entry["affected_rows"] += 1
                if src_ref not in entry["cited_in"]:
                    entry["cited_in"].append(src_ref)
            else:
                verified_rows += 1
                bucket["verified_rows"] += 1

    mismatches_list = sorted(
        grouped_mismatches.values(),
        key=lambda x: (-x["affected_rows"], x["framework"], x["cited_id"]),
    )
    for m in mismatches_list:
        m["cited_in"] = sorted(m["cited_in"])

    freshness = catalog.get("framework_freshness_audit") or {}
    entries = freshness.get("entries") or []
    freshness_summary = {
        "audited_at": freshness.get("audited_at"),
        "total_frameworks": len(entries),
        "checked": len(entries),
        "unchecked": 0,
        "current": sum(1 for e in entries if e.get("status") == "current"),
        "diverged": sum(1 for e in entries if e.get("status") == "diverged"),
        "reference_only": sum(1 for e in entries if e.get("status") == "reference_only"),
        "draft_open_for_comment": sum(1 for e in entries if e.get("status") == "draft_open_for_comment"),
        "entries": entries,
    }

    return {
        "schema": "remmap-regulatory-citations/1",
        "generated_at": catalog.get("generated_at"),
        "license_note": catalog.get("license_note"),
        "summary": {
            "total_rows_checked": total_rows,
            "verified_rows": verified_rows,
            "mismatch_rows": mismatch_rows,
            "missing_id_rows": missing_rows,
            "unique_mismatches": len(mismatches_list),
        },
        "by_framework": [by_fw_counts[k] for k in sorted(by_fw_counts.keys())],
        "mismatches": mismatches_list,
        "eu_ai_act_timeline": (catalogs.get("eu-ai-act") or {}).get("timeline"),
        "reference_frameworks": catalog.get("reference_frameworks") or [],
        "framework_freshness": freshness_summary,
    }


def render_citations_markdown(report: dict[str, Any]) -> str:
    """Render regulatory citation audit report as Markdown."""
    s = report["summary"]
    lines = [
        "# Regulatory Citation Drift Audit",
        "",
        f"- **Generated:** {report.get('generated_at')}",
        f"- **Mapping rows checked:** {s['total_rows_checked']}",
        f"- **Verified rows:** {s['verified_rows']}",
        f"- **Title/label mismatch rows:** {s['mismatch_rows']} ({s['unique_mismatches']} unique citations)",
        f"- **Missing ID rows:** {s['missing_id_rows']}",
        "",
    ]
    tl = report.get("eu_ai_act_timeline") or {}
    if tl:
        lines.extend([
            "## EU AI Act Timeline Accuracy",
            "",
            f"Amended by **{tl.get('amended_by')}**:",
            f"- **Article 50 (AI interaction transparency):** live since **{tl.get('art_50_transparency_live')}**",
            f"- **High-risk AI systems (Annex III):** **{tl.get('high_risk_annex_iii')}**",
            f"- **High-risk AI systems (Annex I product safety):** **{tl.get('high_risk_annex_i')}**",
            "",
        ])

    lines.append("## Detected Regulatory Citation Mismatches")
    lines.append("")
    mismatches = report.get("mismatches") or []
    if not mismatches:
        lines.append("No regulatory citation mismatches detected.")
    else:
        lines.append("| Framework | Cited ID | Cited Label | Official Title | Suggested ID | Rows | Cited In |")
        lines.append("|---|---|---|---|---|---:|---|")
        for m in mismatches:
            cited_in = ", ".join(m["cited_in"])
            sug = f"{m['suggested_id']} ({m['suggested_official_title']})" if m.get("suggested_id") else "-"
            lines.append(
                f"| {m['framework']} | {m['cited_id']} | {m['cited_name']} | {m['official_title'] or '-'} | {sug} | {m['affected_rows']} | {cited_in} |"
            )

    lines.extend(["", "## Checked Regulatory Catalogs", "", "| Framework | Rows Checked | Verified | Mismatches | Missing IDs |", "|---|---:|---:|---:|---:|"])
    for fw in report.get("by_framework") or []:
        lines.append(
            f"| {fw['name']} ({fw['framework']}) | {fw['rows_checked']} | {fw['verified_rows']} | {fw['mismatch_rows']} | {fw['missing_id_rows']} |"
        )

    ff = report.get("framework_freshness") or {}
    if ff:
        lines.extend([
            "",
            "## Framework Freshness Audit",
            "",
            f"Audited **{ff.get('checked')}** frameworks (**0** unchecked): "
            f"**{ff.get('current')}** current, **{ff.get('diverged')}** diverged, "
            f"**{ff.get('reference_only')}** ID+link reference only (CRI Profile v2.2, FS AI RMF), "
            f"**{ff.get('draft_open_for_comment')}** draft open for comment (NIST SI RMF 2.0).",
        ])
    return "\n".join(lines) + "\n"
