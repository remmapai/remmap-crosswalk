"""Subprocess stdio JSON-RPC 2.0 protocol tests for remmap-crosswalk mcp-server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from remmap_crosswalk.sync import build_from_snapshots
from tests.test_cli import _write_synthetic_raw


class TestMCPServerSubprocess(unittest.TestCase):
    def test_stdio_mcp_all_four_tools(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw_dir = Path(td) / "raw"
            derived_dir = Path(td) / "derived"
            _write_synthetic_raw(raw_dir)
            build_from_snapshots(raw_dir, derived_dir, checked_at="2026-12-23T00:00:00Z")

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "lookup_id", "arguments": {"id": "AML.T0051"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "map_between",
                        "arguments": {"source_id": "LLM01", "target_framework": "mitre-atlas"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "drift_since", "arguments": {"since_version": "2026.10"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "advisories_for_technique", "arguments": {"technique_id": "AML.T0051"}},
                },
            ]
            stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
            env = dict(os.environ)
            src_dir = str(Path(__file__).resolve().parents[1] / "src")
            env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

            proc = subprocess.run(
                [sys.executable, "-m", "remmap_crosswalk", "mcp-server", "--derived-dir", str(derived_dir)],
                input=stdin_payload,
                text=True,
                capture_output=True,
                env=env,
                timeout=15,
                check=True,
            )
            responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(len(responses), 6)  # notification produces no response

            # 1. initialize
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "remmap-crosswalk")
            # 2. tools/list
            tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
            self.assertEqual(
                tool_names,
                ["lookup_id", "map_between", "drift_since", "advisories_for_technique", "check_regulatory_citations", "lookup_regulatory_citation"],
            )
            # 3. lookup_id
            r3 = json.loads(responses[2]["result"]["content"][0]["text"])
            self.assertTrue(r3["found"])
            self.assertFalse(r3["is_stale_atlas_id"])
            # 4. map_between
            r4 = json.loads(responses[3]["result"]["content"][0]["text"])
            self.assertEqual(r4["mapping_count"], 2)
            # 5. drift_since
            r5 = json.loads(responses[4]["result"]["content"][0]["text"])
            self.assertTrue(r5["version_changed"])
            self.assertEqual(r5["atlas_stale_ids"], ["AML.T0045"])
            # 6. advisories_for_technique
            r6 = json.loads(responses[5]["result"]["content"][0]["text"])
            self.assertEqual(r6["total_matches"], 1)
            self.assertEqual(r6["advisories"][0]["advisory_id"], "CVE-2026-55555")


if __name__ == "__main__":
    unittest.main()
