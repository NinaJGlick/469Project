#!/usr/bin/env python3
"""Run Bandit, both CodeQL suites, and validated summary generation together."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import os

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default="HEAD", help="Committed Git revision to analyze (default: HEAD; uncommitted edits are excluded)")
    parser.add_argument("--pack", type=Path, help="CodeQL Python query pack directory (default: ~/.codeql/packages/codeql/python-queries/1.8.10)")
    parser.add_argument("--output", type=Path, help="New output directory (default: results/runs/<UTC timestamp>)")
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = (args.output or ROOT / "results" / "runs" / stamp).resolve()
    if output.exists():
        parser.error(f"Output already exists: {output}. Choose a new directory to preserve previous results.")
    command = [sys.executable, str(ROOT / "results" / "run_analysis.py"), "--ref", args.ref, "--output", str(output)]
    local_pack = ROOT / ".tools-analysis/qlpacks/codeql/python-queries/1.8.10"
    pack = args.pack or (local_pack if local_pack.is_dir() else None)
    if pack:
        command.extend(["--pack", str(pack.resolve())])
    env = os.environ.copy()
    local_cli = ROOT / ".tools-analysis/codeql"
    if local_cli.is_dir():
        env["PATH"] = str(local_cli) + os.pathsep + env.get("PATH", "")
    print(f"Analyzing committed revision: {args.ref}\nResults directory: {output}", flush=True)
    for step in (command, [sys.executable, str(ROOT / "results" / "summarize.py"), "--output", str(output)]):
        result = subprocess.run(step, cwd=ROOT, env=env)
        if result.returncode:
            print(f"Analysis did not complete. See the error above and any logs in {output}.", file=sys.stderr)
            return result.returncode
    print(f"\nAnalysis and coverage checks completed.\nTables: {output / 'tables.md'}\nCSV summary: {output / 'summary.csv'}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
