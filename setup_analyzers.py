#!/usr/bin/env python3
"""Install pinned analysis tools locally, or inspect setup with --check.

Requires Python 3.9+ and Git. Downloads Bandit from PyPI and CodeQL from
GitHub's official release; verifies CodeQL's published SHA-256 checksum.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import venv
import zipfile

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / ".tools-analysis"
VENV_PYTHON = ROOT / ".venv-analysis" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
LOCAL_CODEQL = TOOLS / "codeql" / ("codeql.cmd" if os.name == "nt" else "codeql")
LOCAL_PACK = TOOLS / "qlpacks" / "codeql/python-queries/1.8.10"
HOME_PACK = Path.home() / ".codeql/packages/codeql/python-queries/1.8.10"
CODEQL_VERSION = "2.27.0"


def cli_version(command):
    try:
        result = subprocess.run([str(command), "version", "--format=json"], capture_output=True, text=True, check=True)
        return json.loads(result.stdout)["version"]
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError):
        return None


def find_codeql():
    for command in (LOCAL_CODEQL, shutil.which("codeql")):
        if command and cli_version(command) == CODEQL_VERSION:
            return str(command)
    return None


def find_pack():
    for path in (LOCAL_PACK, HOME_PACK):
        if all((path / "codeql-suites" / f"python-{suite}.qls").is_file() for suite in ("code-scanning", "security-extended")):
            return path
    return None


def archive_name(system=None, machine=None):
    system = system or platform.system()
    machine = (machine or platform.machine()).lower()
    if system == "Darwin" and machine in ("x86_64", "amd64", "arm64", "aarch64"):
        return "codeql-osx64.zip"
    if system == "Linux" and machine in ("aarch64", "arm64"):
        return "codeql-linux-arm64.zip"
    if system == "Linux" and machine in ("x86_64", "amd64"):
        return "codeql-linux64.zip"
    if system == "Windows" and machine in ("amd64", "x86_64"):
        return "codeql-win64.zip"
    raise RuntimeError(f"No automatic CodeQL package configured for {system}/{machine}; use the manual setup in README.md.")


def download(url, path):
    print(f"Downloading {url}", flush=True)
    request = urllib.request.Request(url, headers={"User-Agent": "469Project-analyzer-setup"})
    with urllib.request.urlopen(request, timeout=120) as response, path.open("wb") as output:
        shutil.copyfileobj(response, output)


def extract_cli(archive, destination):
    """Preserve executable permissions and internal symlinks in the CLI ZIP."""
    root = destination.resolve()
    with zipfile.ZipFile(archive) as bundle:
        for entry in bundle.infolist():
            target = (root / entry.filename).resolve()
            if not target.is_relative_to(root) or not entry.filename.startswith("codeql/"):
                raise RuntimeError(f"Unexpected archive path: {entry.filename}")
            mode = entry.external_attr >> 16
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if stat.S_ISLNK(mode):
                link = bundle.read(entry).decode("utf-8")
                if not (target.parent / link).resolve().is_relative_to(root):
                    raise RuntimeError(f"Archive symlink escapes installation: {entry.filename}")
                target.symlink_to(link)
            else:
                with bundle.open(entry) as source, target.open("wb") as output:
                    shutil.copyfileobj(source, output)
                if os.name != "nt" and mode & 0o777:
                    target.chmod(mode & 0o777)


def install_codeql():
    if LOCAL_CODEQL.parent.exists():
        raise RuntimeError(f"An incomplete or different CLI exists at {LOCAL_CODEQL.parent}; move it aside before rerunning setup.")
    name = archive_name()
    base = f"https://github.com/github/codeql-cli-binaries/releases/download/v{CODEQL_VERSION}"
    print("Installing CodeQL locally. The download is about 0.4 GB on Linux/Windows or 1.1 GB on macOS; extraction needs additional disk space.", flush=True)
    TOOLS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="install-", dir=TOOLS) as temporary:
        temp = Path(temporary)
        archive, checksum = temp / name, temp / "checksum.txt"
        download(f"{base}/{name}.checksum.txt", checksum)
        expected = re.search(r"\b[0-9a-fA-F]{64}\b", checksum.read_text())
        if not expected:
            raise RuntimeError("Could not read the official CodeQL SHA-256 checksum.")
        download(f"{base}/{name}", archive)
        digest = hashlib.sha256()
        with archive.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected.group().lower():
            raise RuntimeError("CodeQL checksum mismatch; installation stopped.")
        extract_cli(archive, temp / "unpacked")
        shutil.move(str(temp / "unpacked/codeql"), str(LOCAL_CODEQL.parent))
    if cli_version(LOCAL_CODEQL) != CODEQL_VERSION:
        raise RuntimeError("CodeQL was extracted but could not run. See the platform prerequisites in README.md.")
    return str(LOCAL_CODEQL)


def check_setup():
    python = VENV_PYTHON if VENV_PYTHON.is_file() else Path(sys.executable)
    try:
        bandit = subprocess.run([str(python), "-c", "from importlib.metadata import version; print(version('bandit'))"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        bandit = "missing"
    codeql, pack = find_codeql(), find_pack()
    git = shutil.which("git")
    print(f"Python: {python}\nGit: {git or 'missing'}\nBandit: {bandit} (expected 1.8.6)\nCodeQL {CODEQL_VERSION}: {codeql or 'missing'}\nPython query pack 1.8.10: {pack or 'missing'}")
    return 0 if git and bandit == "1.8.6" and codeql and pack else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Only check tools; do not install or download anything")
    args = parser.parse_args()
    if sys.version_info < (3, 9):
        parser.error("Python 3.9 or newer is required.")
    if args.check:
        return check_setup()
    if not shutil.which("git"):
        parser.error("Install Git first: https://git-scm.com/downloads")
    print("Setting up .venv-analysis, Bandit 1.8.6, CodeQL 2.27.0 and Python query pack 1.8.10.", flush=True)
    venv.EnvBuilder(with_pip=True).create(VENV_PYTHON.parent.parent)
    subprocess.run([str(VENV_PYTHON), "-m", "pip", "install", "-r", str(ROOT / "requirements-analysis.txt")], check=True)
    codeql = find_codeql() or install_codeql()
    pack = find_pack()
    if not pack:
        subprocess.run([codeql, "pack", "download", f"--dir={TOOLS / 'qlpacks'}", "codeql/python-queries@1.8.10"], check=True)
        pack = find_pack()
    if not pack:
        raise RuntimeError("Query pack was not found after download; see manual setup instructions.")
    print(f"\nSetup complete. Run the analyzers with:\n  {VENV_PYTHON.relative_to(ROOT)} run_analyzers.py", flush=True)
    return check_setup()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        print(f"Setup failed: {error}\nFix the reported issue and rerun, or use manual setup in README.md.", file=sys.stderr)
        sys.exit(1)
