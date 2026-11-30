"""Offline checks for installer extraction and analysis orchestration."""
import contextlib
import importlib.util
import io
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


setup = load("setup_analyzers", ROOT / "setup_analyzers.py")
runner = load("run_analyzers", ROOT / "run_analyzers.py")
summary = load("summarize", ROOT / "results/summarize.py")


class InstallerTests(unittest.TestCase):
    def test_supported_platform_assets(self):
        self.assertEqual(setup.archive_name("Darwin", "arm64"), "codeql-osx64.zip")
        self.assertEqual(setup.archive_name("Linux", "aarch64"), "codeql-linux-arm64.zip")
        self.assertEqual(setup.archive_name("Linux", "x86_64"), "codeql-linux64.zip")
        self.assertEqual(setup.archive_name("Windows", "AMD64"), "codeql-win64.zip")
        with self.assertRaises(RuntimeError):
            setup.archive_name("Linux", "riscv64")

    def test_extraction_preserves_executable_and_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "good.zip"
            info = zipfile.ZipInfo("codeql/codeql")
            info.external_attr = (stat.S_IFREG | 0o755) << 16
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr(info, "example executable")
            setup.extract_cli(archive, root / "good")
            extracted = root / "good/codeql/codeql"
            self.assertEqual(extracted.read_text(), "example executable")
            if sys.platform != "win32":
                self.assertTrue(extracted.stat().st_mode & stat.S_IXUSR)
            with zipfile.ZipFile(root / "bad.zip", "w") as bundle:
                bundle.writestr("codeql/../../escape", "invalid")
            with self.assertRaises(RuntimeError):
                setup.extract_cli(root / "bad.zip", root / "bad")
            self.assertFalse((root / "escape").exists())

    @unittest.skipIf(sys.platform == "win32", "Windows symlink creation may require privileges")
    def test_archive_symlink_cannot_escape_installation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            info = zipfile.ZipInfo("codeql/link")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(root / "bad.zip", "w") as bundle:
                bundle.writestr(info, "../../escape")
            with self.assertRaises(RuntimeError):
                setup.extract_cli(root / "bad.zip", root / "install")

    def test_checksum_mismatch_stops_before_extraction(self):
        with tempfile.TemporaryDirectory() as folder:
            tools = Path(folder) / "tools"
            def fake_download(url, path):
                path.write_bytes(b"0" * 64 if url.endswith("checksum.txt") else b"not a matching archive")
            with patch.object(setup, "TOOLS", tools), patch.object(setup, "LOCAL_CODEQL", tools / "codeql/codeql"), patch.object(setup, "download", side_effect=fake_download), patch.object(setup, "extract_cli") as extract, contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                    setup.install_codeql()
                extract.assert_not_called()

    def test_check_mode_does_not_install(self):
        with patch.object(sys, "argv", ["setup_analyzers.py", "--check"]), patch.object(setup, "check_setup", return_value=0), patch.object(setup.venv, "EnvBuilder") as build, patch.object(setup, "download") as download:
            self.assertEqual(setup.main(), 0)
            build.assert_not_called()
            download.assert_not_called()


class RunnerTests(unittest.TestCase):
    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(sys, "argv", ["run_analyzers.py", "--output", folder]), patch.object(runner.subprocess, "run") as run, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as failure:
                    runner.main()
                self.assertEqual(failure.exception.code, 2)
                run.assert_not_called()

    def test_failed_scan_does_not_run_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(sys, "argv", ["run_analyzers.py", "--output", str(Path(folder) / "new")]), patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 2)) as run, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(runner.main(), 2)
                self.assertEqual(run.call_count, 1)

    def test_local_install_is_used_and_summary_follows_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cli = root / ".tools-analysis/codeql"
            pack = root / ".tools-analysis/qlpacks/codeql/python-queries/1.8.10"
            cli.mkdir(parents=True)
            pack.mkdir(parents=True)
            with patch.object(runner, "ROOT", root), patch.object(sys, "argv", ["run_analyzers.py"]), patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(runner.main(), 0)
                self.assertEqual(run.call_count, 2)
                first, second = run.call_args_list
                self.assertIn(str(pack.resolve()), first.args[0])
                self.assertTrue(first.kwargs["env"]["PATH"].startswith(str(cli)))
                self.assertEqual(Path(second.args[0][1]).name, "summarize.py")
                self.assertEqual(first.args[0][first.args[0].index("--output") + 1], second.args[0][-1])

    def test_reports_from_other_checkouts_are_portable(self):
        self.assertEqual(summary.source_relative("/someone/else/results/sources/Gemini_task4/task4.py", "Gemini_task4"), "task4.py")
        self.assertEqual(summary.source_relative("C:\\repo\\results\\sources\\Claude_task4\\fileservice\\auth.py", "Claude_task4"), "fileservice/auth.py")


if __name__ == "__main__":
    unittest.main()
