"""Installed-package behavior: bundled derived snapshot fallback and clean error messages."""

from __future__ import annotations

import hashlib
import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from remmap_crosswalk import cli

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestBundledData(unittest.TestCase):
    def test_bundled_snapshot_matches_repo_derived_data(self) -> None:
        for name in ("crosswalk.json", "drift-report.json", "drift-report.md", "crosswalk.stix.json", "regulatory-catalog.json"):
            repo = REPO_ROOT / "data" / "derived" / name
            bundled = cli.BUNDLED_DERIVED_DIR / name
            self.assertTrue(bundled.is_file(), f"bundled {name} missing")
            self.assertEqual(
                hashlib.sha256(repo.read_bytes()).hexdigest(),
                hashlib.sha256(bundled.read_bytes()).hexdigest(),
                f"bundled {name} is out of sync with data/derived/{name}",
            )

    def test_falls_back_to_bundled_snapshot_outside_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prev = os.getcwd()
            os.chdir(td)
            try:
                self.assertEqual(cli.resolve_derived_dir(None), cli.BUNDLED_DERIVED_DIR)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main(["drift", "--format", "markdown"])
                self.assertEqual(rc, 0)
                self.assertIn("Stale MITRE ATLAS Identifiers Detected", buf.getvalue())
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = cli.main(["citations", "--fail-on-mismatch"])
                self.assertEqual(rc2, 2)
                self.assertIn("Art. 29", buf2.getvalue())
            finally:
                os.chdir(prev)

    def test_prefers_checkout_derived_dir(self) -> None:
        checkout_derived = Path.cwd() / "data" / "derived"
        self.assertTrue((checkout_derived / "crosswalk.json").is_file(), "run tests from the repo root")
        self.assertEqual(cli.resolve_derived_dir(None), checkout_derived)

    def test_explicit_derived_dir_wins(self) -> None:
        self.assertEqual(cli.resolve_derived_dir(Path("/x/y")), Path("/x/y"))

    def test_missing_explicit_dir_is_clean_error(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            rc = cli.main(["drift", "--derived-dir", "/nonexistent/remmap-crosswalk-test"])
        self.assertEqual(rc, 1)
        self.assertIn("remmap-crosswalk:", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())


if __name__ == "__main__":
    unittest.main()
