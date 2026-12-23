"""End-to-end CLI tests using offline synthetic fixtures."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_crosswalk.cli import main


def _write_synthetic_raw(raw_dir: Path) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / "meta.json").write_text(
        json.dumps({"atlas_yaml_url": "offline:fixture"}), encoding="utf-8"
    )
    (raw_dir / "atlas-v6.yaml").write_text(
        """format-version: 6.2.0
collection:
  version: '2026.12'
tactics:
  AML.TA0000:
    name: AI Model Access
techniques:
  AML.T0051:
    name: LLM Prompt Injection
    tactics: [AML.TA0000]
  AML.T0110:
    name: AI Agent Tool Poisoning
    tactics: [AML.TA0000]
mitigations:
  AML.M0015:
    name: Adversarial Input Detection
""",
        encoding="utf-8",
    )
    (raw_dir / "owasp-data.js").write_text(
        'window.CROSSWALK_DATA = ['
        '{"id":"LLM01","name":"Prompt Injection","source_list":"LLM-Top10-2026","mappings":['
        '{"framework":"MITRE ATLAS","control_id":"AML.T0051","control_name":"LLM Prompt Injection","confidence":"reviewed"},'
        '{"framework":"MITRE ATLAS","control_id":"AML.T0045","control_name":"Stale Technique","confidence":"unreviewed"}'
        ']}];',
        encoding="utf-8",
    )
    (raw_dir / "owasp-frameworks-registry.js").write_text(
        'window.CROSSWALK_FRAMEWORKS = [{"id":"mitre-atlas","name":"MITRE ATLAS","version":"2026.10","controls":[]}];',
        encoding="utf-8",
    )
    (raw_dir / "owasp-stats.json").write_text(
        json.dumps({"version": "4.0.0", "freshness": {"diverged": 1, "unchecked": 2}}),
        encoding="utf-8",
    )
    (raw_dir / "remmap-threats.json").write_text(
        json.dumps(
            {
                "total_advisories": 1,
                "advisories": [
                    {
                        "id": "CVE-2026-55555",
                        "title": "Prompt injection in AI agent tool",
                        "summary": "Indirect prompt injection via tool output.",
                        "category": "prompt_injection",
                        "severity": "high",
                        "published_at": "2026-12-23T00:00:00Z",
                        "source_url": "https://example.invalid/55555",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


class TestCLI(unittest.TestCase):
    def test_offline_sync_drift_lookup_map_advisories_stix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw_dir = Path(td) / "raw"
            derived_dir = Path(td) / "derived"
            _write_synthetic_raw(raw_dir)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["sync", "--offline", "--raw-dir", str(raw_dir), "--derived-dir", str(derived_dir)])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["atlas_stale_ids"], ["AML.T0045"])

            # drift --fail-on-stale returns exit code 2
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["drift", "--derived-dir", str(derived_dir), "--fail-on-stale"])
            self.assertEqual(rc2, 2)

            # lookup
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = main(["lookup", "AML.T0045", "--derived-dir", str(derived_dir)])
            self.assertEqual(rc3, 0)
            self.assertTrue(json.loads(buf3.getvalue())["is_stale_atlas_id"])

            # map
            buf4 = io.StringIO()
            with redirect_stdout(buf4):
                rc4 = main(["map", "LLM01", "--to", "mitre-atlas", "--verified-only", "--derived-dir", str(derived_dir)])
            self.assertEqual(rc4, 0)
            mapped = json.loads(buf4.getvalue())
            self.assertEqual(mapped["mapping_count"], 1)

            # advisories
            buf5 = io.StringIO()
            with redirect_stdout(buf5):
                rc5 = main(["advisories", "AML.T0051", "--derived-dir", str(derived_dir)])
            self.assertEqual(rc5, 0)
            self.assertEqual(json.loads(buf5.getvalue())["total_matches"], 1)

            # export-stix
            buf6 = io.StringIO()
            with redirect_stdout(buf6):
                rc6 = main(["export-stix", "--derived-dir", str(derived_dir)])
            self.assertEqual(rc6, 0)
            self.assertEqual(json.loads(buf6.getvalue())["type"], "bundle")


if __name__ == "__main__":
    unittest.main()
