"""Rebuild submitted tables from raw evidence without modifying the originals."""
import csv
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"


class SavedResultsTests(unittest.TestCase):
    def test_saved_evidence_reproduces_all_submitted_tables(self):
        manifest = json.loads((RESULTS / "manifest.json").read_text())
        expected_samples = {
            f"{model}_task{task}"
            for model in ("ChatGPT", "Claude", "DeepSeek", "Gemini")
            for task in range(1, 5)
        }
        self.assertEqual({sample["sample"] for sample in manifest["samples"]}, expected_samples)
        self.assertEqual(len(manifest["samples"]), 16)
        self.assertEqual(sum(len(sample["files"]) for sample in manifest["samples"]), 34)
        with tempfile.TemporaryDirectory(prefix="469-artifact-check-") as temporary:
            output = Path(temporary)
            for name in ("manifest.json", "run-metadata.json"):
                shutil.copy2(RESULTS / name, output / name)
            for name in ("sources", "raw"):
                shutil.copytree(RESULTS / name, output / name)
            result = subprocess.run(
                [sys.executable, str(RESULTS / "summarize.py"), "--output", str(output)],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in (
                "summary.csv", "condition_summary.csv", "findings.csv",
                "rule_counts.csv", "coverage.csv", "tables.md",
            ):
                with self.subTest(table=name):
                    self.assertEqual((output / name).read_bytes(), (RESULTS / name).read_bytes())
            with (output / "coverage.csv").open(newline="") as stream:
                coverage = list(csv.DictReader(stream))
            self.assertEqual(len(coverage), 48)
            self.assertTrue(all(row["complete"] == "True" for row in coverage))


if __name__ == "__main__":
    unittest.main()
