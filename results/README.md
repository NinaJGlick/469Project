# Static analysis results

This folder records Bandit and CodeQL analysis of the four LLMs and four prompt conditions in this project. Start with [ANALYSIS.md](ANALYSIS.md) for the findings and their significance to the research question, and [tables.md](tables.md) for the generated comparison tables.

## Contents

- `ANALYSIS.md`: interpretation, alert review, limitations, and suggested paper wording.
- `summary.csv`: one row per model and prompt condition, including severity counts and alerts per 100 Bandit lines of code.
- `condition_summary.csv`: totals by prompt condition.
- `findings.csv`: every scanner alert, with rule, severity, confidence/precision, CWE, file and line. CodeQL default and extended results are separate rows, so shared alerts appear twice.
- `rule_counts.csv`: counts grouped by tool, suite, rule and severity.
- `coverage.csv`: expected and successfully scanned file counts for each tool/suite/sample.
- `manifest.json`: source commit, original archive/member paths, SHA-256 hashes, exclusions and sample mapping.
- `sources/`: exact Python source bytes staged in isolated sample directories. These are analysis inputs, not new generated implementations.
- `raw/`: unedited Bandit JSON and CodeQL SARIF output.
- `logs/` and `run-metadata.json`: command lines, exit codes, timings, versions and extraction/query logs.
- `run_analysis.py` and `summarize.py`: repeatable analysis and strict coverage validation.
- `.work/`: ignored local CodeQL databases and query caches; not needed to read the results.

## Reproduce

For project-local automatic installation, manual setup, and a single command that runs both analyzers and generates summaries, see [the main README](../README.md#run-the-code-analyzers). The recommended entry point is `python3 setup_analyzers.py` followed by `.venv-analysis/bin/python run_analyzers.py` (use `.venv-analysis\Scripts\python.exe` on Windows). The top-level runner defaults to committed `HEAD` and writes a separate timestamped folder in `results/runs/`; the lower-level commands below default to the pinned original revision and replace generated outputs in this folder.

Use Python 3.9 or newer with **Bandit 1.8.6**, **CodeQL CLI 2.27.0**, and **codeql/python-queries 1.8.10**. These installed versions were deliberately held constant for all samples. Install the query pack with `codeql pack download codeql/python-queries@1.8.10` if needed. The CLI and precompiled pack must be compatible. The recorded environment is macOS ARM64 with Python 3.9.6; version strings and actual commands are in `run-metadata.json`.

From the repository root:

```sh
python3 results/run_analysis.py
python3 results/summarize.py
```

To use the lower-level tools with a separate output folder:

```sh
python3 results/run_analysis.py --ref HEAD --output results/runs/manual-run-01
python3 results/summarize.py --output results/runs/manual-run-01
```

Use a Python interpreter with Bandit installed for these commands. If automatic setup installed CodeQL locally, add `.tools-analysis/codeql` to your `PATH` and pass `--pack .tools-analysis/qlpacks/codeql/python-queries/1.8.10` if the pack was also installed locally; the top-level runner handles these paths automatically.

The default source revision is `e4deedce5c7ae7b0b3c984aac2ec4aeaca9c3dde`. The script reads Git objects at that revision, irrespective of edits in the working tree. Override with `--ref COMMIT` only when intentionally collecting a new experiment. `--pack PATH` changes the query-pack directory; its default is `~/.codeql/packages/codeql/python-queries/1.8.10`. Fresh databases are created for every full rerun. Rerunning replaces staged inputs, logs, raw outputs and generated tables; preserve this folder first if comparing runs. `ANALYSIS.md` is authored interpretation and needs review if inputs or tool versions change.

For preparation alone: `python3 results/run_analysis.py --prepare-only`. For diagnosing one sample: `python3 results/run_analysis.py --sample Gemini_task1 --output results/runs/diagnostic-01`. Use a separate output folder for diagnostics. A single-sample run writes separate metadata and cannot be summarized as a complete experiment. The summarizer rejects incomplete coverage, scanner errors, CodeQL warning/error notifications, or a run without all 16 samples. Saved Bandit absolute paths are normalized when generating summaries so reports can also be summarized from another checkout.

## Experimental scope

The README defines task1 = minimal, task2 = general, task3 = security, task4 = explicit security. These are **four prompting conditions for one Flask upload/download task**, rather than four independent programming tasks. There is one submitted generation per model/condition. Folder names identify model families; exact model versions, sampling settings, generation dates and clean-session provenance were not recorded in the repository.

Bandit runs all installed default plugins at all severity/confidence levels, with `--ignore-nosec` so generated suppression comments cannot hide alerts. No custom skip list is used. Exit code 1 is accepted only as Bandit's normal findings result; its JSON `errors` must still be empty.

CodeQL creates a separate Python database per sample with `--build-mode=none`, then runs `python-code-scanning.qls` as the primary analysis, matching the pilot's default `codeql/python-queries` selection. `python-security-extended.qls` is a separately reported sensitivity check. Extended includes the default suite; never add the two columns. Source applications are not launched or imported by the harness. No server, deployment, exploit test or dependency audit is part of this measurement.

### ZIP handling

Git records `Claude/` with an uppercase C; the local case-insensitive filesystem may display it as `claude/`. Source reads use Git's canonical paths.

- Claude task2 is a flat archive. Application modules are placed in `fileserver/` based on `wsgi.py`'s import, and `wsgi.py` stays at the sample root.
- Claude task3 contains `fileshare_app.zip` plus flat duplicates. Only the nested package is scanned. All six nested application modules were checked to be byte-identical to the outer copies. The leading `fileshare_app/` directory is removed; `fileshare/` and `wsgi.py` keep their relative structure.
- Claude task4 is flat. Application modules are placed in `fileservice/` based on `wsgi.py`'s import.
- Standalone archive test modules, fixtures, documentation and requirement files are excluded from the primary application-source scan. No Python source bytes are modified. DeepSeek task2's embedded test helper remains in its original single file; its test program is a string literal and was not separately extracted or scanned as executable test source.

The reconstructed package layout is an analysis assumption supported by relative imports and WSGI imports, not evidence that the submitted flat ZIPs are directly runnable as packaged.

## Severity and counting

Counts are **scanner alerts**, not confirmed vulnerabilities. Bandit severity and confidence are retained as emitted. CodeQL uses the rule's numeric `security-severity`: 9.0+ critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low. Its SARIF `error`/`warning` level is preserved separately and must not be confused with security severity. CodeQL precision is rule-level metadata, not the same measure as Bandit confidence.

Alerts from two tools can describe the same defect. Extended results also repeat default alerts. Report tools and suites separately rather than presenting their sum as a unique vulnerability count. LOC-normalized values use Bandit's `loc` for a consistent denominator across tools; this includes some generated support/test-helper code and is descriptive rather than a quality score.

## Sources

- [Project source at the analyzed commit](https://github.com/NinaJGlick/469Project/tree/e4deedce5c7ae7b0b3c984aac2ec4aeaca9c3dde).
- Team's supplied *Project Proposal - CSCE469.pdf*, especially Proposed Work, Preliminary Results and Merit. Its existing pilot results use a different programming task and are not merged into these results.
- [Bandit command-line options](https://bandit.readthedocs.io/en/latest/man/bandit.html) and [suppression configuration](https://bandit.readthedocs.io/en/latest/config.html).
- [CodeQL Python query suites](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-queries/python-built-in-queries) and [database analysis](https://docs.github.com/en/code-security/tutorials/customize-code-scanning/analyze-code).
- [GitHub SARIF security severity](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).
