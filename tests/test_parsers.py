"""Unit tests for stdlib-only upstream parsers."""

from __future__ import annotations

import unittest

from remmap_crosswalk.parsers import (
    parse_atlas_manifest,
    parse_atlas_v6_yaml,
    parse_owasp_crosswalk_data,
    parse_owasp_frameworks_registry,
    parse_owasp_stats,
    parse_remmap_threats,
)

SAMPLE_MANIFEST = """
- release: '2026.12'
  release-date: '2026-12-23'
  versions:
  - format-version: 6.2.0
    path: v6/ATLAS-2026.12.yaml
- release: '2026.11'
  release-date: '2026-11-27'
  versions:
  - format-version: 6.2.0
    path: v6/ATLAS-2026.11.yaml
"""

SAMPLE_ATLAS_V6 = """
format-version: 6.2.0
collection:
  name: ATLAS
  version: '2026.12'
tactics:
  AML.TA0000:
    name: AI Model Access
techniques:
  AML.T0051:
    name: LLM Prompt Injection
    tactics:
      - AML.TA0000
  AML.T0051.000:
    name: Direct
    tactics:
      - AML.TA0000
  AML.T0110:
    name: AI Agent Tool Poisoning
    tactics: [AML.TA0000]
mitigations:
  AML.M0015:
    name: Adversarial Input Detection
"""


class TestParsers(unittest.TestCase):
    def test_parse_atlas_manifest(self) -> None:
        rels = parse_atlas_manifest(SAMPLE_MANIFEST)
        self.assertEqual(len(rels), 2)
        self.assertEqual(rels[0]["release"], "2026.12")
        self.assertEqual(rels[0]["path"], "v6/ATLAS-2026.12.yaml")

    def test_parse_atlas_v6_yaml(self) -> None:
        ver, items = parse_atlas_v6_yaml(
            SAMPLE_ATLAS_V6,
            source_url="https://example.invalid/ATLAS.yaml",
            checked_at="2026-12-23T00:00:00Z",
        )
        self.assertEqual(ver, "2026.12")
        by_id = {it.item_id: it for it in items}
        self.assertEqual(by_id["AML.TA0000"].kind, "tactic")
        self.assertEqual(by_id["AML.T0051"].kind, "technique")
        self.assertEqual(by_id["AML.T0051.000"].kind, "subtechnique")
        self.assertEqual(by_id["AML.T0051.000"].parent_id, "AML.T0051")
        self.assertEqual(by_id["AML.T0110"].tactics, ("AML.TA0000",))
        self.assertEqual(by_id["AML.M0015"].kind, "mitigation")

    def test_parse_owasp_js_and_json(self) -> None:
        data_js = '// header\nwindow.CROSSWALK_DATA = [{"id": "LLM01", "mappings": []}];\n'
        reg_js = 'window.CROSSWALK_FRAMEWORKS = [{"id": "mitre-atlas", "version": "2026.10"}];'
        self.assertEqual(parse_owasp_crosswalk_data(data_js)[0]["id"], "LLM01")
        self.assertEqual(parse_owasp_frameworks_registry(reg_js)[0]["version"], "2026.10")
        self.assertEqual(parse_owasp_stats('{"version": "4.0.0"}')["version"], "4.0.0")
        self.assertEqual(parse_remmap_threats('{"advisories": []}')["advisories"], [])


if __name__ == "__main__":
    unittest.main()
