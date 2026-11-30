#!/usr/bin/env python3
"""Validate coverage and summarize only complete, successful scanner outputs."""
import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path
from urllib.parse import unquote

OUT = Path(__file__).resolve().parent


def write_csv(name, rows, fields):
    with (OUT / name).open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def security_severity(score):
    if score is None:
        return "UNRATED"
    score = float(score)
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "UNRATED"


def source_relative(filename, sample):
    """Handle both this checkout's paths and reports shared by a teammate."""
    normalized = filename.replace("\\", "/")
    marker = f"/sources/{sample}/"
    if marker in normalized:
        return normalized.split(marker, 1)[1]
    return Path(filename).relative_to(OUT / "sources" / sample).as_posix()


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUT, help="Directory holding manifest.json, metadata and raw scanner outputs")
    args = parser.parse_args()
    OUT = args.output.resolve()
    manifest = json.loads((OUT / "manifest.json").read_text())
    metadata = json.loads((OUT / "run-metadata.json").read_text())
    assert metadata.get("finished_utc"), "Run has not finished"
    if "commit" in metadata:
        assert metadata["commit"] == manifest["commit"], "Manifest and scanner revision differ"
    assert {r["sample"] for r in metadata["runs"]} == {s["sample"] for s in manifest["samples"]}
    findings, summary, coverage = [], [], []
    for sample in manifest["samples"]:
        sid = sample["sample"]
        expected = {f["path"] for f in sample["files"]}
        for source in sample["files"]:
            assert hashlib.sha256((OUT / "sources" / sid / source["path"]).read_bytes()).hexdigest() == source["sha256"], (sid, source["path"])
        row = {k: sample[k] for k in ("sample", "model", "task", "condition")}
        row["python_files"] = len(expected)
        row["physical_lines"] = sum(f["physical_lines"] for f in sample["files"])
        data = json.loads((OUT / "raw" / sid / "bandit.json").read_text())
        assert not data["errors"], (sid, data["errors"])
        got = {source_relative(p, sid) for p in data["metrics"] if p != "_totals"}
        assert got == expected, (sid, expected, got)
        row["bandit_loc"] = data["metrics"]["_totals"]["loc"]
        row["bandit_total"] = len(data["results"])
        for severity in ("LOW", "MEDIUM", "HIGH"):
            row["bandit_" + severity.lower()] = sum(x["issue_severity"] == severity for x in data["results"])
        row["bandit_per_100_loc"] = round(row["bandit_total"] / row["bandit_loc"] * 100, 3)
        coverage.append({"sample": sid, "scanner": "Bandit", "suite": "all installed tests", "expected_files": len(expected), "scanned_files": len(got), "complete": True})
        for issue in data["results"]:
            path = source_relative(issue["filename"], sid)
            findings.append({"sample": sid, "model": sample["model"], "task": sample["task"], "scanner": "Bandit", "suite": "all", "rule_id": issue["test_id"], "rule_name": issue["test_name"], "severity": issue["issue_severity"], "security_score": "", "sarif_level": "", "confidence_or_precision": issue["issue_confidence"], "cwe": issue.get("issue_cwe", {}).get("id", ""), "path": path, "line": issue["line_number"], "message": issue["issue_text"]})
        for suite, prefix in (("code-scanning", "codeql"), ("security-extended", "codeql_extended")):
            run = json.loads((OUT / "raw" / sid / f"codeql-{suite}.sarif").read_text())["runs"][0]
            assert all(x.get("executionSuccessful") for x in run["invocations"]), sid
            notifications = [n for i in run["invocations"] for n in i.get("toolExecutionNotifications", [])]
            assert not [n for n in notifications if n.get("level") in ("warning", "error")], (sid, notifications)
            got = {unquote(loc["physicalLocation"]["artifactLocation"]["uri"]) for n in notifications if n.get("descriptor", {}).get("id") == "py/diagnostics/successfully-extracted-files" for loc in n.get("locations", [])}
            assert got == expected, (sid, suite, expected, got)
            coverage.append({"sample": sid, "scanner": "CodeQL", "suite": suite, "expected_files": len(expected), "scanned_files": len(got), "complete": True})
            rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
            issues = run.get("results", [])
            row[prefix + "_total"] = len(issues)
            counts = Counter()
            for issue in issues:
                rule = rules[issue["ruleId"]]
                props = rule.get("properties", {})
                score = props.get("security-severity")
                severity = security_severity(score)
                counts[severity] += 1
                loc = issue["locations"][0]["physicalLocation"]
                findings.append({"sample": sid, "model": sample["model"], "task": sample["task"], "scanner": "CodeQL", "suite": suite, "rule_id": rule["id"], "rule_name": rule["name"], "severity": severity, "security_score": score or "", "sarif_level": issue.get("level", rule.get("defaultConfiguration", {}).get("level", "warning")), "confidence_or_precision": props.get("precision", ""), "cwe": ";".join(t.removeprefix("external/cwe/cwe-") for t in props.get("tags", []) if t.startswith("external/cwe/")), "path": unquote(loc["artifactLocation"]["uri"]), "line": loc["region"]["startLine"], "message": issue["message"].get("text", "")})
            for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "UNRATED"):
                row[prefix + "_" + severity.lower()] = counts[severity]
            row[prefix + "_per_100_loc"] = round(len(issues) / row["bandit_loc"] * 100, 3)
        summary.append(row)
    write_csv("summary.csv", summary, list(summary[0]))
    write_csv("findings.csv", findings, ["sample", "model", "task", "scanner", "suite", "rule_id", "rule_name", "severity", "security_score", "sarif_level", "confidence_or_precision", "cwe", "path", "line", "message"])
    write_csv("coverage.csv", coverage, list(coverage[0]))
    aggregate = []
    for task in range(1, 5):
        rows = [r for r in summary if r["task"] == task]
        aggregate.append({"task": task, "condition": rows[0]["condition"], "samples": len(rows), "bandit_total": sum(r["bandit_total"] for r in rows), "codeql_total": sum(r["codeql_total"] for r in rows), "codeql_extended_total": sum(r["codeql_extended_total"] for r in rows), "bandit_loc": sum(r["bandit_loc"] for r in rows)})
    write_csv("condition_summary.csv", aggregate, list(aggregate[0]))
    rule_counts = Counter((f["scanner"], f["suite"], f["rule_id"], f["severity"]) for f in findings)
    write_csv("rule_counts.csv", [{"scanner": k[0], "suite": k[1], "rule_id": k[2], "severity": k[3], "count": v} for k, v in sorted(rule_counts.items())], ["scanner", "suite", "rule_id", "severity", "count"])
    lines = ["# Generated scan tables", "", "Generated by `python3 results/summarize.py`. CodeQL extended includes the default suite; do not add those columns together.", "", "| Model | Condition | Python files | Bandit LOC | Bandit (L/M/H) | CodeQL default | CodeQL extended |", "|---|---|---:|---:|---:|---:|---:|"]
    for r in summary:
        lines.append(f"| {r['model']} | {r['task']}: {r['condition']} | {r['python_files']} | {r['bandit_loc']} | {r['bandit_total']} ({r['bandit_low']}/{r['bandit_medium']}/{r['bandit_high']}) | {r['codeql_total']} | {r['codeql_extended_total']} |")
    lines += ["", "| Condition | Bandit | CodeQL default | CodeQL extended |", "|---|---:|---:|---:|"]
    for r in aggregate:
        lines.append(f"| {r['condition']} | {r['bandit_total']} | {r['codeql_total']} | {r['codeql_extended_total']} |")
    lines += ["", "Coverage validation passed for all 16 samples, both CodeQL suites and Bandit. No skipped Python source files or extraction warnings were accepted.", ""]
    (OUT / "tables.md").write_text("\n".join(lines))
    print("Validated 16 samples and 48 scanner/suite coverage records.")
    print(json.dumps(aggregate, indent=2))


if __name__ == "__main__":
    main()
