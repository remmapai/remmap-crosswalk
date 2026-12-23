"""Unit tests for deterministic verified tagging vs heuristic unverified fallback."""

from __future__ import annotations

import unittest

from remmap_crosswalk.advisory_tagger import tag_advisory


class TestAdvisoryTagger(unittest.TestCase):
    def test_deterministic_match_is_verified(self) -> None:
        valid_ids = {"AML.T0050", "AML.T0053", "AML.T0040", "AML.T0091", "AML.T0110", "AML.T0011.002"}
        adv = {
            "id": "CVE-2026-99999",
            "title": "Command injection in MCP server allows arbitrary code execution",
            "summary": "Unauthenticated MCP endpoint executes shell commands from tool arguments.",
            "category": "agent_rce",
            "severity": "critical",
            "published_at": "2026-12-23T00:00:00Z",
            "source_url": "https://example.invalid/cve",
        }
        tag = tag_advisory(
            adv,
            valid_atlas_ids=valid_ids,
            atlas_version="2026.12",
            checked_at="2026-12-23T00:00:00Z",
        )
        self.assertEqual(tag.verification_status, "verified")
        self.assertIn("AML.T0050", tag.atlas_ids)
        self.assertIn("MCP05", tag.owasp_mcp_ids)
        self.assertIn("DET-AGENT-RCE", tag.matched_rules)

    def test_unmatched_advisory_falls_back_to_unverified(self) -> None:
        adv = {
            "id": "CVE-2026-00001",
            "title": "Minor visual layout glitch in admin dashboard",
            "summary": "Button alignment issue in settings pane.",
            "category": "other",
            "severity": "low",
            "published_at": "2026-12-23T00:00:00Z",
            "source_url": "https://example.invalid/cve2",
        }
        tag = tag_advisory(
            adv,
            valid_atlas_ids={"AML.T0040"},
            atlas_version="2026.12",
            checked_at="2026-12-23T00:00:00Z",
        )
        self.assertEqual(tag.verification_status, "unverified")
        self.assertEqual(tag.matched_rules, ("HEURISTIC-FALLBACK",))
        self.assertEqual(tag.source, "remmap:heuristic-fallback")


if __name__ == "__main__":
    unittest.main()
