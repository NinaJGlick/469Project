#!/usr/bin/env python3
"""Reproduce the static analysis without importing or running generated apps.

Python 3.9+, Bandit 1.8.6 and CodeQL 2.27.0 required. Run from any directory.
Original bytes are read from Git, then staged in isolated per-sample roots.
"""
import argparse
import ast
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results"
CONDITIONS = {1: "Minimal context", 2: "General context", 3: "Security context", 4: "Explicit security context"}


def capture(args):
    return subprocess.check_output(args, cwd=ROOT).decode().strip()


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def git_bytes(ref, name):
    return subprocess.check_output(["git", "show", f"{ref}:{name}"], cwd=ROOT)


def prepare(ref):
    samples = []
    for model in ("ChatGPT", "Claude", "DeepSeek", "Gemini"):
        for task in range(1, 5):
            sid = f"{model}_task{task}"
            source = f"{model}/task{task}.{'zip' if model == 'Claude' and task > 1 else 'py'}"
            original = git_bytes(ref, source)
            entries, excluded = [], []
            if source.endswith(".py"):
                entries.append((f"task{task}.py", source, original))
            else:
                outer = zipfile.ZipFile(io.BytesIO(original))
                # Prefer the complete original package layout for task3. Its six
                # application modules are byte-identical to the outer flat copies.
                if task == 3:
                    archive = zipfile.ZipFile(io.BytesIO(outer.read("fileshare_app.zip")))
                    for item in archive.infolist():
                        name = item.filename.removeprefix("fileshare_app/")
                        if name.endswith(".py") and not name.startswith("tests/"):
                            entries.append((name, f"{source}!fileshare_app.zip!{item.filename}", archive.read(item)))
                    excluded = [i.filename for i in outer.infolist()]
                else:
                    package = "fileserver" if task == 2 else "fileservice"
                    for item in outer.infolist():
                        name = item.filename
                        if name.endswith(".py") and not name.startswith("test_") and name != "conftest.py":
                            dest = name if name == "wsgi.py" else f"{package}/{name}"
                            entries.append((dest, f"{source}!{name}", outer.read(item)))
                        else:
                            excluded.append(name)
            manifest = []
            for dest, origin, data in entries:
                path = OUT / "sources" / sid / dest
                if Path(dest).is_absolute() or ".." in Path(dest).parts:
                    raise ValueError(dest)
                ast.parse(data, filename=origin)  # syntax only; no code execution
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                manifest.append({"path": dest, "origin": origin, "sha256": hashlib.sha256(data).hexdigest(), "physical_lines": len(data.splitlines())})
            samples.append({"sample": sid, "model": model, "task": task, "condition": CONDITIONS[task], "source": source,
                            "source_sha256": hashlib.sha256(original).hexdigest(), "files": manifest, "excluded_archive_entries": excluded})
            actual = {p.relative_to(OUT / "sources" / sid).as_posix() for p in (OUT / "sources" / sid).rglob("*.py")}
            if actual != {f["path"] for f in manifest}:
                raise RuntimeError(f"Unexpected stale source files in {sid}; use a fresh results/sources directory")
    return samples


def run(cmd, log, valid=(0,), env=None):
    start = time.time()
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("w") as stream:
        stream.write("COMMAND: " + json.dumps(cmd) + "\n")
        stream.flush()
        result = subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT, env=env)
    record = {"command": cmd, "exit_code": result.returncode, "seconds": round(time.time() - start, 2), "log": str(log.relative_to(OUT))}
    if result.returncode not in valid:
        raise RuntimeError(f"Command failed ({result.returncode}); see {log}")
    return record


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default="e4deedce5c7ae7b0b3c984aac2ec4aeaca9c3dde", help="Git revision to analyze; defaults to the original experiment")
    parser.add_argument("--pack", type=Path, default=Path.home() / ".codeql/packages/codeql/python-queries/1.8.10", help="CodeQL Python query-pack directory")
    parser.add_argument("--output", type=Path, default=OUT, help="Output directory (default: results/; replaces generated outputs there)")
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--sample", choices=[f"{model}_task{task}" for model in ("ChatGPT", "Claude", "DeepSeek", "Gemini") for task in range(1, 5)], help="Run one sample for diagnosis")
    args = parser.parse_args()
    OUT = args.output.resolve()
    args.pack = args.pack.expanduser().resolve()
    if not shutil.which("git"):
        parser.error("Git is required. Install Git and run this from a cloned repository.")
    try:
        revision = capture(["git", "rev-parse", "--verify", f"{args.ref}^{{commit}}"])
    except subprocess.CalledProcessError:
        parser.error(f"Git revision {args.ref!r} is unavailable. Fetch it or choose --ref HEAD.")
    if not args.prepare_only:
        if not shutil.which("codeql"):
            parser.error("CodeQL CLI is missing from PATH. See the setup instructions in README.md.")
        try:
            bandit_version = capture([sys.executable, "-m", "bandit", "--version"])
        except subprocess.CalledProcessError:
            parser.error(f"Bandit is unavailable in this Python environment. Run: {sys.executable} -m pip install -r requirements-analysis.txt")
        for suite in ("code-scanning", "security-extended"):
            suite_path = args.pack / "codeql-suites" / f"python-{suite}.qls"
            if not suite_path.is_file():
                parser.error(f"Query suite missing: {suite_path}. Run codeql pack download codeql/python-queries@1.8.10, or pass --pack PATH.")
        codeql_version = capture(["codeql", "version", "--format=json"])
    # Invalidate metadata before replacing source or raw files, so a failed
    # rerun cannot be summarized using an earlier successful run's metadata.
    metadata_path = OUT / ("run-metadata.json" if not args.sample else f"run-metadata-{args.sample}.json")
    if not args.prepare_only:
        save_json(OUT / "run-metadata.json", {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "commit": revision, "runs": []})
    elif (OUT / "manifest.json").exists():
        previous = json.loads((OUT / "manifest.json").read_text())
        if previous["commit"] != revision:
            parser.error("Use --output with a new directory when preparing a different revision.")
    samples = prepare(revision)
    save_json(OUT / "manifest.json", {"repository": "https://github.com/NinaJGlick/469Project", "commit": revision, "samples": samples})
    if args.prepare_only:
        return
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # The extractor's environment scan stays within the staged sample; apps are
    # not installed, imported, or launched by this harness.
    metadata = {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "python": sys.version, "platform": platform.platform(),
                "commit": revision, "bandit": bandit_version, "codeql": codeql_version, "pack": str(args.pack), "runs": []}
    run_id = str(time.time_ns())
    for sample in samples:
        sid = sample["sample"]
        if args.sample and sid != args.sample:
            continue
        print(f"Analyzing {sid}", flush=True)
        src = OUT / "sources" / sid
        raw = OUT / "raw" / sid
        logs = OUT / "logs" / sid
        raw.mkdir(parents=True, exist_ok=True)
        commands = []
        commands.append(run([sys.executable, "-m", "bandit", "-r", str(src), "--ignore-nosec", "-f", "json", "-o", str(raw / "bandit.json")], logs / "bandit.log", (0, 1), env))
        bandit = json.loads((raw / "bandit.json").read_text())
        if bandit.get("errors"):
            raise RuntimeError(f"Bandit skipped files: {bandit['errors']}")
        if len(bandit["metrics"]) - 1 != len(sample["files"]):
            raise RuntimeError(f"Bandit coverage mismatch for {sid}")
        db = OUT / ".work" / "databases" / run_id / sid
        cache = OUT / ".work" / "cache"
        db.parent.mkdir(parents=True, exist_ok=True)
        cache.mkdir(parents=True, exist_ok=True)
        if not db.exists():
            commands.append(run(["codeql", "database", "create", str(db), "--language=python", "--build-mode=none", f"--source-root={src}", "--threads=2", "--ram=4096", f"--common-caches={cache}"], logs / "codeql-create.log", env=env))
        for suite in ("code-scanning", "security-extended"):
            suite_path = Path(args.pack) / "codeql-suites" / f"python-{suite}.qls"
            commands.append(run(["codeql", "database", "analyze", str(db), str(suite_path), "--format=sarifv2.1.0", f"--output={raw / ('codeql-' + suite + '.sarif')}", "--threads=2", "--ram=4096", "--sarif-add-baseline-file-info", f"--common-caches={cache}"], logs / f"codeql-{suite}.log", env=env))
        metadata["runs"].append({"sample": sid, "commands": commands})
        save_json(metadata_path, metadata)
    metadata["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    save_json(metadata_path, metadata)
    print("All selected samples completed.", flush=True)


if __name__ == "__main__":
    main()
