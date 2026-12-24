"""Upstream sync, offline snapshot loading, and derived dataset generation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .advisory_tagger import tag_advisories
from .citations import audit_regulatory_citations, load_regulatory_catalog
from .drift import evaluate_drift, render_drift_markdown
from .models import FrameworkInfo
from .net import fetch_text
from .owasp_mcp import get_owasp_mcp_framework
from .parsers import (
    parse_atlas_manifest,
    parse_atlas_v6_yaml,
    parse_owasp_crosswalk_data,
    parse_owasp_frameworks_registry,
    parse_owasp_stats,
    parse_remmap_threats,
)
from .scanner_bindings import build_scanner_bindings
from .stix_export import build_stix_bundle

ATLAS_LATEST_API = "https://api.github.com/repos/mitre-atlas/atlas-data/releases/latest"
ATLAS_RAW_BASE = "https://raw.githubusercontent.com/mitre-atlas/atlas-data"
OWASP_DATA_JS = "https://genai-security-project.github.io/crosswalk/data.js"
OWASP_REGISTRY_JS = "https://genai-security-project.github.io/crosswalk/frameworks-registry.js"
OWASP_STATS_JSON = "https://raw.githubusercontent.com/GenAI-Security-Project/crosswalk/main/data/stats.json"
REMMAP_THREATS_JSON = "https://remmap.com/threats.json"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_upstream_snapshots(raw_dir: Path, *, atlas_tag: str | None = None) -> dict[str, str]:
    """Fetch live upstream snapshots and cache them into raw_dir."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    if not atlas_tag:
        rel_json = json.loads(fetch_text(ATLAS_LATEST_API))
        atlas_tag = str(rel_json["tag_name"])

    manifest_url = f"{ATLAS_RAW_BASE}/{atlas_tag}/dist/manifest.yaml"
    manifest_text = fetch_text(manifest_url)
    releases = parse_atlas_manifest(manifest_text)
    if not releases or "path" not in releases[0]:
        raise RuntimeError(f"Could not resolve v6 ATLAS YAML path from {manifest_url}")
    atlas_rel_path = releases[0]["path"]
    atlas_yaml_url = f"{ATLAS_RAW_BASE}/{atlas_tag}/dist/{atlas_rel_path}"
    atlas_yaml_text = fetch_text(atlas_yaml_url)

    owasp_data_text = fetch_text(OWASP_DATA_JS)
    owasp_registry_text = fetch_text(OWASP_REGISTRY_JS)
    owasp_stats_text = fetch_text(OWASP_STATS_JSON)
    threats_text = fetch_text(REMMAP_THREATS_JSON)

    meta = {
        "atlas_tag": atlas_tag,
        "atlas_yaml_url": atlas_yaml_url,
        "owasp_data_url": OWASP_DATA_JS,
        "owasp_registry_url": OWASP_REGISTRY_JS,
        "owasp_stats_url": OWASP_STATS_JSON,
        "remmap_threats_url": REMMAP_THREATS_JSON,
        "fetched_at": _utc_now_iso(),
    }

    (raw_dir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    (raw_dir / "atlas-manifest.yaml").write_text(manifest_text, encoding="utf-8")
    (raw_dir / "atlas-v6.yaml").write_text(atlas_yaml_text, encoding="utf-8")
    (raw_dir / "owasp-data.js").write_text(owasp_data_text, encoding="utf-8")
    (raw_dir / "owasp-frameworks-registry.js").write_text(owasp_registry_text, encoding="utf-8")
    (raw_dir / "owasp-stats.json").write_text(owasp_stats_text, encoding="utf-8")
    (raw_dir / "remmap-threats.json").write_text(threats_text, encoding="utf-8")
    return meta


def build_from_snapshots(
    raw_dir: Path,
    derived_dir: Path,
    *,
    checked_at: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build derived crosswalk.json, drift-report.json/.md, and crosswalk.stix.json from raw snapshots."""
    ts = checked_at or _utc_now_iso()
    derived_dir.mkdir(parents=True, exist_ok=True)

    meta_path = raw_dir / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    atlas_source_url = str(meta.get("atlas_yaml_url") or "offline:atlas-v6.yaml")

    atlas_yaml_text = (raw_dir / "atlas-v6.yaml").read_text(encoding="utf-8")
    owasp_data_text = (raw_dir / "owasp-data.js").read_text(encoding="utf-8")
    owasp_registry_text = (raw_dir / "owasp-frameworks-registry.js").read_text(encoding="utf-8")
    owasp_stats_text = (raw_dir / "owasp-stats.json").read_text(encoding="utf-8")
    threats_text = (raw_dir / "remmap-threats.json").read_text(encoding="utf-8")

    atlas_version, atlas_items = parse_atlas_v6_yaml(
        atlas_yaml_text,
        source_url=atlas_source_url,
        checked_at=ts,
    )
    valid_atlas_ids = {it.item_id for it in atlas_items}

    owasp_entries = parse_owasp_crosswalk_data(owasp_data_text)
    owasp_registry = parse_owasp_frameworks_registry(owasp_registry_text)
    owasp_stats = parse_owasp_stats(owasp_stats_text)
    threats_payload = parse_remmap_threats(threats_text)

    mcp_fw_info, mcp_items = get_owasp_mcp_framework(ts)

    scanner_bindings = build_scanner_bindings(
        valid_atlas_ids=valid_atlas_ids,
        atlas_version=atlas_version,
        checked_at=ts,
    )

    mapping_rows, drift_report = evaluate_drift(
        atlas_upstream_version=atlas_version,
        valid_atlas_ids=valid_atlas_ids,
        owasp_entries=owasp_entries,
        owasp_registry=owasp_registry,
        owasp_stats=owasp_stats,
        scanner_bindings=scanner_bindings,
        checked_at=ts,
    )

    advisories = threats_payload.get("advisories") or []
    tagged_advisories = tag_advisories(
        advisories,
        valid_atlas_ids=valid_atlas_ids,
        atlas_version=atlas_version,
        checked_at=ts,
    )

    frameworks: list[dict[str, Any]] = [
        FrameworkInfo(
            id="mitre-atlas",
            name="MITRE ATLAS",
            version=atlas_version,
            url="https://atlas.mitre.org/",
            license="Apache-2.0",
            source=atlas_source_url,
            checked_at=ts,
            item_count=len(atlas_items),
        ).to_dict(),
        mcp_fw_info.to_dict(),
    ]
    for fw in owasp_registry:
        fid = str(fw.get("id") or "")
        if fid == "mitre-atlas":
            continue
        frameworks.append(
            FrameworkInfo(
                id=fid,
                name=str(fw.get("name") or fid),
                version=str(fw.get("version") or "unknown"),
                url=str(fw.get("url") or ""),
                license=str(fw.get("license") or "See upstream"),
                source="owasp-genai-crosswalk:frameworks-registry",
                checked_at=ts,
                item_count=len(fw.get("controls") or []),
            ).to_dict()
        )

    reg_catalog = load_regulatory_catalog(derived_dir)
    for ref_fw in reg_catalog.get("reference_frameworks") or []:
        frameworks.append(
            FrameworkInfo(
                id=str(ref_fw["id"]),
                name=str(ref_fw["name"]),
                version=str(ref_fw["version"]),
                url=str(ref_fw["url"]),
                license=str(ref_fw["license"]),
                source="remmap-regulatory-catalog",
                checked_at=ts,
                item_count=0,
            ).to_dict()
        )

    all_items = [it.to_dict() for it in atlas_items] + [it.to_dict() for it in mcp_items]

    verified_adv = sum(1 for a in tagged_advisories if a.verification_status == "verified")
    unverified_adv = sum(1 for a in tagged_advisories if a.verification_status == "unverified")

    crosswalk_doc: dict[str, Any] = {
        "schema": "remmap-crosswalk/1",
        "license": "CC-BY-SA-4.0 (derived mapping data; RemMap code is MIT)",
        "generated_at": ts,
        "atlas_version": atlas_version,
        "owasp_crosswalk_version": drift_report.owasp_crosswalk_version,
        "remmap_threat_feed_total": threats_payload.get("total_advisories", len(advisories)),
        "remmap_threat_feed_snapshot": len(advisories),
        "summary": {
            "frameworks": len(frameworks),
            "items": len(all_items),
            "mappings": len(mapping_rows),
            "scanner_bindings": len(scanner_bindings),
            "tagged_advisories": len(tagged_advisories),
            "tagged_advisories_verified": verified_adv,
            "tagged_advisories_unverified": unverified_adv,
            "atlas_stale_ids": len(drift_report.atlas_stale_ids),
        },
        "frameworks": frameworks,
        "items": all_items,
        "mappings": [r.to_dict() for r in mapping_rows],
        "scanner_bindings": [b.to_dict() for b in scanner_bindings],
        "tagged_advisories": [a.to_dict() for a in tagged_advisories],
    }

    cit_audit = audit_regulatory_citations(crosswalk_doc, reg_catalog)
    drift_dict = drift_report.to_dict()
    drift_dict["regulatory_citation_summary"] = cit_audit["summary"]
    drift_dict["audited_framework_freshness"] = cit_audit["framework_freshness"]
    reg_out = derived_dir / "regulatory-catalog.json"
    if not reg_out.exists():
        reg_out.write_text(json.dumps(reg_catalog, indent=2) + "\n", encoding="utf-8")
    drift_md = render_drift_markdown(drift_report)
    stix_bundle = build_stix_bundle(crosswalk_doc)

    (derived_dir / "crosswalk.json").write_text(
        json.dumps(crosswalk_doc, indent=2) + "\n", encoding="utf-8"
    )
    (derived_dir / "drift-report.json").write_text(
        json.dumps(drift_dict, indent=2) + "\n", encoding="utf-8"
    )
    (derived_dir / "drift-report.md").write_text(drift_md, encoding="utf-8")
    (derived_dir / "crosswalk.stix.json").write_text(
        json.dumps(stix_bundle, indent=2) + "\n", encoding="utf-8"
    )
    return crosswalk_doc, drift_dict
