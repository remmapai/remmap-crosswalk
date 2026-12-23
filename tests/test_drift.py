"""Unit tests for drift detection (stale IDs, clean IDs, version delta, Markdown rendering)."""

from __future__ import annotations

import unittest

from remmap_crosswalk.drift import evaluate_drift, render_drift_markdown
from remmap_crosswalk.scanner_bindings import build_scanner_bindings


class TestDriftEngine(unittest.TestCase):
    def test_detects_stale_and_verified_atlas_ids(self) -> None:
        valid_ids = {"AML.T0051", "AML.T0110", "AML.T0053"}
        owasp_entries = [
            {
                "id": "LLM01",
                "name": "Prompt Injection",
                "source_list": "LLM-Top10-2026",
                "mappings": [
                    {
                        "framework": "MITRE ATLAS",
                        "control_id": "AML.T0051",
                        "control_name": "LLM Prompt Injection",
                        "confidence": "reviewed",
                    },
                    {
                        "framework": "MITRE ATLAS",
                        "control_id": "AML.T0045",
                        "control_name": "Retired ID",
                        "confidence": "unreviewed",
                    },
                ],
            }
        ]
        owasp_registry = [{"id": "mitre-atlas", "version": "2026.10", "controls": []}]
        owasp_stats = {"version": "4.0.0", "freshness": {"diverged": 2, "unchecked": 20}}

        rows, report = evaluate_drift(
            atlas_upstream_version="2026.12",
            valid_atlas_ids=valid_ids,
            owasp_entries=owasp_entries,
            owasp_registry=owasp_registry,
            owasp_stats=owasp_stats,
            scanner_bindings=[],
            checked_at="2026-12-23T00:00:00Z",
        )
        self.assertEqual(len(rows), 2)
        status_by_target = {r.target_id: r.verification_status for r in rows}
        self.assertEqual(status_by_target["AML.T0051"], "verified")
        self.assertEqual(status_by_target["AML.T0045"], "stale_id")
        self.assertEqual(report.atlas_unique_cited_ids, 2)
        self.assertEqual(report.atlas_verified_ids, 1)
        self.assertEqual(report.atlas_stale_ids, ["AML.T0045"])
        self.assertEqual(report.atlas_stale_mapping_rows, 1)
        self.assertEqual(report.unreviewed_mapping_rows, 1)
        self.assertEqual(report.reviewed_mapping_rows, 1)

        md = render_drift_markdown(report)
        self.assertIn("AML.T0045", md)
        self.assertIn("2026.12", md)
        self.assertIn("CC BY-SA 4.0", md)

    def test_clean_run_has_zero_stale_ids(self) -> None:
        valid_ids = {"AML.T0051"}
        owasp_entries = [
            {
                "id": "LLM01",
                "name": "Prompt Injection",
                "source_list": "LLM-Top10-2026",
                "mappings": [
                    {
                        "framework": "MITRE ATLAS",
                        "control_id": "AML.T0051",
                        "control_name": "LLM Prompt Injection",
                        "confidence": "reviewed",
                    }
                ],
            }
        ]
        _, report = evaluate_drift(
            atlas_upstream_version="2026.12",
            valid_atlas_ids=valid_ids,
            owasp_entries=owasp_entries,
            owasp_registry=[{"id": "mitre-atlas", "version": "2026.12", "controls": []}],
            owasp_stats={"version": "4.0.0"},
            scanner_bindings=[],
            checked_at="2026-12-23T00:00:00Z",
        )
        self.assertEqual(report.atlas_stale_ids, [])
        self.assertEqual(report.findings, [])

    def test_scanner_bindings_flag_missing_atlas_id_as_stale(self) -> None:
        bindings = build_scanner_bindings(
            valid_atlas_ids={"AML.T0051"},
            atlas_version="2026.12",
            checked_at="2026-12-23T00:00:00Z",
        )
        statuses = {b.rule_id: b.verification_status for b in bindings}
        self.assertEqual(statuses["RG-INJ-001"], "verified")
        self.assertEqual(statuses["MCP001"], "stale_id")


if __name__ == "__main__":
    unittest.main()
