"""Deterministic STIX 2.1 bundle exporter for remmap-crosswalk."""

from __future__ import annotations

import uuid
from typing import Any

_REMMAP_STIX_NS = uuid.UUID("6f4e5d3a-9c1b-4d7e-8a2b-1e4c9f0a7b3d")


def _stix_id(stix_type: str, key: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_REMMAP_STIX_NS, f'{stix_type}:{key}')}"


def build_stix_bundle(crosswalk: dict[str, Any]) -> dict[str, Any]:
    """Export normalized crosswalk items, mappings, and tagged advisories to STIX 2.1."""
    generated_at = str(crosswalk.get("generated_at") or "2026-01-01T00:00:00Z")
    objects: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def add_obj(obj: dict[str, Any]) -> None:
        oid = obj["id"]
        if oid not in seen_ids:
            seen_ids.add(oid)
            objects.append(obj)

    identity_id = _stix_id("identity", "remmap-crosswalk")
    add_obj(
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": generated_at,
            "modified": generated_at,
            "name": "RemMap Living Crosswalk",
            "identity_class": "organization",
            "contact_information": "contact@remmap.com",
        }
    )

    item_stix_ids: dict[tuple[str, str], str] = {}
    for item in crosswalk.get("items") or []:
        fw_id = str(item.get("framework_id") or "")
        item_id = str(item.get("item_id") or "")
        kind = str(item.get("kind") or "")
        name = str(item.get("name") or item_id)
        url = str(item.get("url") or "")
        if kind == "mitigation":
            sid = _stix_id("course-of-action", f"{fw_id}:{item_id}")
            obj = {
                "type": "course-of-action",
                "spec_version": "2.1",
                "id": sid,
                "created": generated_at,
                "modified": generated_at,
                "created_by_ref": identity_id,
                "name": name,
                "external_references": [
                    {"source_name": fw_id, "external_id": item_id, "url": url}
                ],
            }
        elif kind in ("technique", "subtechnique", "risk"):
            sid = _stix_id("attack-pattern", f"{fw_id}:{item_id}")
            obj = {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": sid,
                "created": generated_at,
                "modified": generated_at,
                "created_by_ref": identity_id,
                "name": name,
                "external_references": [
                    {"source_name": fw_id, "external_id": item_id, "url": url}
                ],
            }
        else:
            continue
        item_stix_ids[(fw_id, item_id)] = sid
        add_obj(obj)

    for row in crosswalk.get("mappings") or []:
        if row.get("target_framework") != "mitre-atlas":
            continue
        if row.get("verification_status") != "verified":
            continue
        src_key = (str(row.get("source_framework")), str(row.get("source_id")))
        tgt_key = ("mitre-atlas", str(row.get("target_id")))
        if src_key not in item_stix_ids:
            src_sid = _stix_id("attack-pattern", f"{src_key[0]}:{src_key[1]}")
            item_stix_ids[src_key] = src_sid
            add_obj(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": src_sid,
                    "created": generated_at,
                    "modified": generated_at,
                    "created_by_ref": identity_id,
                    "name": str(row.get("source_name") or src_key[1]),
                    "external_references": [
                        {"source_name": src_key[0], "external_id": src_key[1]}
                    ],
                }
            )
        tgt_sid = item_stix_ids.get(tgt_key)
        if not tgt_sid:
            continue
        rel_id = _stix_id("relationship", f"related-to:{item_stix_ids[src_key]}:{tgt_sid}")
        add_obj(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel_id,
                "created": generated_at,
                "modified": generated_at,
                "created_by_ref": identity_id,
                "relationship_type": "related-to",
                "source_ref": item_stix_ids[src_key],
                "target_ref": tgt_sid,
                "description": (
                    f"Verified crosswalk mapping ({row.get('source')} v{row.get('upstream_version')})."
                ),
            }
        )

    for adv in crosswalk.get("tagged_advisories") or []:
        if adv.get("verification_status") != "verified":
            continue
        adv_id = str(adv.get("advisory_id") or "")
        vuln_sid = _stix_id("vulnerability", adv_id)
        ext_refs = [{"source_name": "remmap-threat-feed", "external_id": adv_id}]
        if adv.get("source_url"):
            ext_refs[0]["url"] = str(adv["source_url"])
        add_obj(
            {
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": vuln_sid,
                "created": generated_at,
                "modified": generated_at,
                "created_by_ref": identity_id,
                "name": str(adv.get("title") or adv_id)[:240],
                "external_references": ext_refs,
            }
        )
        for aid in adv.get("atlas_ids") or []:
            tgt_sid = item_stix_ids.get(("mitre-atlas", str(aid)))
            if not tgt_sid:
                continue
            rel_id = _stix_id("relationship", f"targets:{tgt_sid}:{vuln_sid}")
            add_obj(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": rel_id,
                    "created": generated_at,
                    "modified": generated_at,
                    "created_by_ref": identity_id,
                    "relationship_type": "targets",
                    "source_ref": tgt_sid,
                    "target_ref": vuln_sid,
                    "description": (
                        f"Deterministic tag ({', '.join(adv.get('matched_rules') or [])})."
                    ),
                }
            )

    bundle_id = _stix_id("bundle", f"remmap-crosswalk:{crosswalk.get('atlas_version', 'unknown')}")
    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }
