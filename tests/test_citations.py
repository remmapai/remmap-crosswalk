"""Unit tests for deterministic regulatory citation verification and framework freshness audit."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_crosswalk import cli
from remmap_crosswalk.mcp_server import handle_request
from remmap_crosswalk.store import CrosswalkStore

DERIVED_DIR = Path(__file__).resolve().parents[1] / "data" / "derived"


class TestRegulatoryCitations(unittest.TestCase):
    def setUp(self) -> None:
        self.store = CrosswalkStore.from_dir(DERIVED_DIR)

    def test_detects_four_eu_ai_act_mismatches_and_zero_false_positives(self) -> None:
        report = self.store.audit_citations()
        summary = report["summary"]
        self.assertGreater(summary["total_rows_checked"], 500)
        self.assertEqual(summary["mismatch_rows"], 4)
        self.assertEqual(summary["missing_id_rows"], 0)
        self.assertEqual(summary["unique_mismatches"], 2)

        by_id = {m["cited_id"]: m for m in report["mismatches"]}
        self.assertIn("Art. 29", by_id)
        self.assertEqual(by_id["Art. 29"]["affected_rows"], 3)
        self.assertEqual(by_id["Art. 29"]["suggested_id"], "Art. 26")
        self.assertIn("Deployer", by_id["Art. 29"]["cited_name"])

        self.assertIn("Art. 72", by_id)
        self.assertEqual(by_id["Art. 72"]["affected_rows"], 1)
        self.assertEqual(by_id["Art. 72"]["suggested_id"], "Art. 99")
        self.assertEqual(by_id["Art. 72"]["suggested_official_title"], "Penalties")

        # Verify zero false positives on DORA, NIST AI RMF, and FedRAMP/800-53
        by_fw = {f["framework"]: f for f in report["by_framework"]}
        self.assertEqual(by_fw["dora"]["mismatch_rows"], 0)
        self.assertEqual(by_fw["dora"]["missing_id_rows"], 0)
        self.assertEqual(by_fw["nist-ai-rmf-1.0"]["missing_id_rows"], 0)
        self.assertEqual(by_fw["fedramp"]["missing_id_rows"], 0)

    def test_eu_ai_act_timeline_and_reference_frameworks(self) -> None:
        report = self.store.audit_citations()
        tl = report["eu_ai_act_timeline"]
        self.assertEqual(tl["amended_by"], "Regulation (EU) 2026/1744")
        self.assertEqual(tl["art_50_transparency_live"], "2026-08-02")
        self.assertEqual(tl["high_risk_annex_iii"], "2027-12-02")
        self.assertEqual(tl["high_risk_annex_i"], "2028-08-02")

        refs = {r["id"]: r for r in report["reference_frameworks"]}
        self.assertIn("cri-profile-v2.2", refs)
        self.assertIn("CC BY-NC-ND 4.0", refs["cri-profile-v2.2"]["license"])
        self.assertEqual(refs["cri-profile-v2.2"]["status"], "reference_only")
        self.assertIn("fs-ai-rmf", refs)
        self.assertIn("eu-cra", refs)
        self.assertIn("nist-si-rmf-2.0-draft", refs)

        ff = report["framework_freshness"]
        self.assertEqual(ff["unchecked"], 0)
        self.assertEqual(ff["total_frameworks"], 31)

    def test_cli_citations_and_lookup(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["check-citations", "--fail-on-mismatch"])
        self.assertEqual(rc, 2)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["summary"]["mismatch_rows"], 4)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli.main(["citations", "--lookup", "eu-ai-act", "Art. 29"])
        self.assertEqual(rc2, 0)
        res = json.loads(buf2.getvalue())
        self.assertTrue(res["found"])
        self.assertEqual(res["renumbering_notes"][0]["correct_article"], "26")

    def test_mcp_regulatory_tools(self) -> None:
        tools_resp = handle_request(self.store, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertIn("check_regulatory_citations", names)
        self.assertIn("lookup_regulatory_citation", names)

        call_resp = handle_request(
            self.store,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "lookup_regulatory_citation",
                    "arguments": {"framework": "eu-ai-act", "citation_id": "Art. 72"},
                },
            },
        )
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertTrue(payload["found"])
        self.assertEqual(payload["renumbering_notes"][0]["correct_article"], "99")


if __name__ == "__main__":
    unittest.main()
