"""Unit tests for deterministic STIX 2.1 bundle export."""

from __future__ import annotations

import unittest

from remmap_crosswalk.stix_export import build_stix_bundle


class TestStixExport(unittest.TestCase):
    def test_stix_bundle_structure_and_determinism(self) -> None:
        cw = {
            "generated_at": "2026-12-23T00:00:00Z",
            "atlas_version": "2026.12",
            "items": [
                {
                    "framework_id": "mitre-atlas",
                    "item_id": "AML.T0051",
                    "name": "LLM Prompt Injection",
                    "kind": "technique",
                    "url": "https://atlas.mitre.org/techniques/AML.T0051",
                },
                {
                    "framework_id": "mitre-atlas",
                    "item_id": "AML.M0015",
                    "name": "Adversarial Input Detection",
                    "kind": "mitigation",
                    "url": "https://atlas.mitre.org/mitigations/AML.M0015",
                },
            ],
            "mappings": [
                {
                    "source_framework": "LLM-Top10-2026",
                    "source_id": "LLM01",
                    "source_name": "Prompt Injection",
                    "target_framework": "mitre-atlas",
                    "target_id": "AML.T0051",
                    "source": "owasp-genai-crosswalk",
                    "upstream_version": "4.0.0",
                    "verification_status": "verified",
                },
                {
                    "source_framework": "LLM-Top10-2026",
                    "source_id": "LLM02",
                    "source_name": "Sensitive Info",
                    "target_framework": "mitre-atlas",
                    "target_id": "AML.T0057",
                    "source": "owasp-genai-crosswalk",
                    "upstream_version": "4.0.0",
                    "verification_status": "stale_id",
                },
            ],
            "tagged_advisories": [
                {
                    "advisory_id": "CVE-2026-12345",
                    "title": "Prompt injection in agent runner",
                    "source_url": "https://example.invalid/cve",
                    "atlas_ids": ["AML.T0051"],
                    "matched_rules": ["DET-PROMPT-INJ"],
                    "verification_status": "verified",
                }
            ],
        }
        b1 = build_stix_bundle(cw)
        b2 = build_stix_bundle(cw)
        self.assertEqual(b1, b2)
        self.assertEqual(b1["type"], "bundle")
        types = {o["type"] for o in b1["objects"]}
        self.assertTrue({"identity", "attack-pattern", "course-of-action", "vulnerability", "relationship"}.issubset(types))
        # Stale mapping must NOT be emitted as a verified relationship
        rels = [o for o in b1["objects"] if o["type"] == "relationship"]
        self.assertEqual(len(rels), 2)  # 1 OWASP->ATLAS related-to + 1 ATLAS->CVE targets


if __name__ == "__main__":
    unittest.main()
