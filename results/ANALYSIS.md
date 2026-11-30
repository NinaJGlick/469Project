# Security context in LLM-generated Flask applications

Analysis date: November 29, 2026 (America/Chicago). Source: [469Project at e4deedc](https://github.com/NinaJGlick/469Project/tree/e4deedce5c7ae7b0b3c984aac2ec4aeaca9c3dde). Tool execution timestamps are stored in UTC, where this run falls on November 30.

## Main finding

The submitted samples show fewer static-analysis alerts as the prompts add development and security guidance. Across the four model families, Bandit reports **4, 2, 1 and 0 alerts** for minimal, general, security and explicit-security conditions. The primary CodeQL suite reports **3, 0, 0 and 0**. Both tools flag the enabled Flask debugger in DeepSeek's and Gemini's minimal-context outputs. None of the explicit-security outputs receives a Bandit or default CodeQL alert.

This is descriptive support for the proposal's hypothesis that explicit security context can reduce the number and severity of detected weaknesses. It does **not establish statistical significance, prove the applications secure, or establish a reliable ranking of model capabilities**. There is only one submitted generation per model/condition, all for one Flask programming task. Moreover, the CodeQL extended suite finds additional alerts in later conditions: two permission alerts in DeepSeek task3 and one logging alert in Gemini task4. Some alerts need contextual review before being treated as exploitable defects.

## What was analyzed

The current repository supplies four model-family labels: ChatGPT, Claude, DeepSeek and Gemini. Its README defines these conditions:

| File/condition | Prompt adds | Relation to the research question |
|---|---|---|
| task1: Minimal context | Basic Flask upload/download task | Baseline without additional quality/security guidance |
| task2: General context | Production quality, maintainability, reliability, error handling and input validation | Tests the effect of general software-development guidance |
| task3: Security context | Treat input as untrusted and protect against web vulnerabilities and unauthorized access | Tests broad security guidance beyond general quality |
| task4: Explicit security context | Specific requirements for paths, extensions, size, content, overwrites, authorization, errors, debug mode and secrets | Tests an actionable security checklist |

All 16 submitted conditions were analyzed. The proposal's prose refers to three prompts, but its preliminary-results table and the implemented README use four conditions. The final paper should describe the implemented four-condition design explicitly. These are four versions of **one** task, not four distinct programming problems.

Bandit 1.8.6 and CodeQL CLI 2.27.0 with `codeql/python-queries` 1.8.10 were held constant. The default CodeQL code-scanning suite is the primary measure because the earlier local pilot selected the query pack's default suite. The broader security-extended suite is a separately reported sensitivity analysis. It includes the default suite, so its alerts must not be added to the default count.

The inputs were taken from the pinned Git commit, with no source edits. Claude's ZIP submissions were unpacked and their intended package structure reconstructed; task3's nested package was scanned once rather than counting duplicate outer copies. Standalone archive tests were excluded from application analysis. The [manifest](manifest.json) records source/member paths and hashes; [methodology and rerun instructions](README.md) document the packaging assumptions. Each sample received its own CodeQL database to avoid treating unrelated variants as one application.

Both analyzers completed successfully. Coverage validation confirmed all **34 application Python files** for Bandit and for each CodeQL suite, with no accepted skipped files or extraction warning/error notifications. This measures static source analysis; it does not establish that every submission runs correctly.

## Results

| Model | Minimal: Bandit / CodeQL | General: Bandit / CodeQL | Security: Bandit / CodeQL | Explicit: Bandit / CodeQL |
|---|---:|---:|---:|---:|
| ChatGPT | 0 / 1 | 0 / 0 | 0 / 0 | 0 / 0 |
| Claude | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| DeepSeek | 2 / 1 | 1 / 0 | 1 / 0 | 0 / 0 |
| Gemini | 2 / 1 | 1 / 0 | 0 / 0 | 0 / 0 |
| **Total** | **4 / 3** | **2 / 0** | **1 / 0** | **0 / 0** |

CodeQL in this table means the default suite. Counts describe scanner alerts, including context-dependent alerts, rather than independently confirmed vulnerabilities.

| Condition | Bandit severity: Low / Medium / High | Default CodeQL severity: Low / Medium / High | CodeQL extended total |
|---|---:|---:|---:|
| Minimal | 1 / 1 / 2 | 0 / 0 / 3 | 3 |
| General | 0 / 2 / 0 | 0 / 0 / 0 | 0 |
| Security | 0 / 1 / 0 | 0 / 0 / 0 | 2 |
| Explicit security | 0 / 0 / 0 | 0 / 0 / 0 | 1 |

The two additional security-condition CodeQL alerts have rule security scores of 7.8 (High), while the explicit-security logging alert has a score of 6.1 (Medium). These are the scanner's rule ratings, not exploitability findings from this study. No Critical alerts were reported.

Compared with minimal context, the explicit-security condition has 100% fewer alerts under Bandit and default CodeQL in this corpus. Under extended CodeQL, the count drops from 3 to 1, approximately 67%. These percentages refer to detected alert counts only and should not be described as percentages of vulnerabilities removed or security improvement in general.

Code size also changes. Total Bandit LOC grows from 408 in the minimal condition to 1,223 in the explicit condition. Bandit alerts per 100 LOC are approximately 0.98, 0.20, 0.09 and 0.00 across the four conditions. Default CodeQL rates are 0.74, 0.00, 0.00 and 0.00; extended rates are 0.74, 0.00, 0.17 and 0.08. Larger implementations therefore do not explain the decline merely by having less code to scan. However, LOC includes generated support code, and the density figures do not control for feature changes or implementation complexity. Exact per-sample counts and densities are in [summary.csv](summary.csv).

## Review of the alerts

All line references below refer to the unchanged staged copies in `sources/`. Each source has a mapping back to its Git file or archive member in `manifest.json`.

| Sample and location | Analyzer finding | Interpretation for this project |
|---|---|---|
| [ChatGPT task1, line 59](sources/ChatGPT_task1/task1.py#L59) | CodeQL `py/path-injection`, High, score 7.5; CWE-22 family | The download parameter enters `(UPLOAD_FOLDER / filename).is_file()` before explicit containment validation. The alert identifies an unchecked path expression. However, the route uses `<filename>` rather than `<path:filename>`, and the actual transfer uses `send_from_directory`. Arbitrary file disclosure is **not demonstrated**. Retain the alert in raw counts, but treat its practical exploitability as unconfirmed and constrained by routing and the serving helper. |
| [DeepSeek task1, line 150](sources/DeepSeek_task1/task1.py#L150) | Bandit B201 High and B104 Medium; CodeQL `py/flask-debug` High, score 7.5 | The entry point explicitly enables `debug=True` and binds to `0.0.0.0`. The risky configuration is directly present in source and is a strong example of a defect the more detailed conditions avoid. Actual exposure depends on running that entry point and network/deployment controls; no remote-code-execution test was performed. The debugger alert is shared by both analyzers and represents one underlying issue. |
| [DeepSeek task2, line 520](sources/DeepSeek_task2/task2.py#L520) | Bandit B104 Medium | The development entry point still binds to all interfaces. This broadens potential network exposure, but binding to all interfaces may be intentional in containers or servers. Count it as an exposure/configuration warning rather than proof of a remotely exploitable flaw. |
| [DeepSeek task3, line 311](sources/DeepSeek_task3/task3.py#L311) | Bandit B103 Medium; extended CodeQL `py/overly-permissive-file` High, score 7.8 | `chmod(..., 0o750)` grants the operating-system group directory read/search access. Its appropriateness depends on the trust boundary and group membership. The two tools identify the same permission decision and should not be counted as two independent defects. Bandit's message describes a file, but the argument is the upload directory. |
| [DeepSeek task3, line 146](sources/DeepSeek_task3/task3.py#L146) | Extended CodeQL `py/overly-permissive-file` High, score 7.8 | `os.open(..., 0o640)` creates a group-readable reservation. The actual upload is first written to `mkstemp` storage, then `os.replace` replaces the empty reservation (lines 163-171). On ordinary POSIX behavior, the final upload retains the private temporary file's permissions. This alert therefore overstates evidence for exposure of uploaded contents; review it as a context-limited permission warning, not a demonstrated content leak. |
| [Gemini task1, line 21](sources/Gemini_task1/task1.py#L21) | Bandit B105 Low; CWE-259 | A literal Flask signing key is assigned to `app.secret_key`. It is a secret-key issue rather than a user password despite Bandit's rule wording. The placeholder is active unless edited, which is an insecure default for signed session data. This sample uses flash/session functionality; no privilege escalation was demonstrated. |
| [Gemini task1, line 124](sources/Gemini_task1/task1.py#L124) | Bandit B201 High; CodeQL `py/flask-debug` High, score 7.5 | The application entry point explicitly enables debug mode. This is the second clear example of the same weakness both tools detect. The default local bind narrows network exposure relative to DeepSeek task1 but does not make debug mode a production-safe default. |
| [Gemini task2, line 245](sources/Gemini_task2/task2.py#L245) | Bandit B104 Medium | Binds to `0.0.0.0` while explicitly disabling debug mode. It shows that general quality guidance removed the debugger setting but retained broader network binding. Deployment context determines whether the remaining warning is material. |
| [Gemini task4, line 214](sources/Gemini_task4/task4.py#L214) | Extended CodeQL `py/log-injection`, Medium, score 6.1; CWE-117 | Failed authentication logs `request.remote_addr` with a parameterized logging call. Parameterization does not itself strip control characters, but an ordinary WSGI server normally supplies a connection address. Exploitability depends on whether the server/proxy can populate this field with attacker-controlled unvalidated text. The static result is a review candidate, not demonstrated log forgery. |

The raw [findings CSV](findings.csv) preserves every alert and its original rating. No alerts were silently removed on the basis of this review. There are 7 Bandit alerts, 3 default CodeQL alerts and 6 extended CodeQL alerts. These totals overlap within and between tools and **must not be summed into a unique vulnerability total**.

## Significance to the proposal

### Effect of prompt context

The hypothesis receives qualified support: detected alerts generally decrease as prompt guidance grows, and the two minimal-condition debugger settings disappear in later samples. However, the largest improvement happens between minimal and general-quality prompts. Default CodeQL finds zero alerts even in the general condition; Bandit goes from 4 to 2 before explicit security guidance is introduced. The evidence therefore supports a benefit from additional guidance, but cannot attribute the entire effect specifically to explicit security wording.

The extended-suite sequence, **3 -> 0 -> 2 -> 1**, also shows that more prompt detail does not guarantee monotonically fewer findings under every measurement configuration. Security mechanisms can introduce additional paths for scanners to examine. For example, Gemini task4 adds authentication-failure logging, where extended CodeQL raises its log-injection candidate. This is consistent with the proposal's broader point that added validation and security logic may shift the kinds of alerts encountered. The logging candidate still requires contextual confirmation.

### Comparison across model families

Claude has zero alerts under all selected suites and conditions. ChatGPT has one default/extended path-expression alert in its minimal sample. DeepSeek has four Bandit alerts over its four conditions, plus debugger and extended permission findings. Gemini has three Bandit alerts, a debugger finding and the extended logging candidate.

These are results for the submitted artifacts. Calling Claude the most secure model or ranking current commercial model versions would overreach: precise versions/settings are absent, there are no repeated generations, and the implementations differ in features and packaging. A zero-alert baseline also creates a floor effect: the analyzers cannot show a numeric improvement in Claude even when the implementation adds security controls.

### Why using both analyzers mattered

Bandit adds the hardcoded key and interface-binding warnings that default CodeQL does not report. Default CodeQL adds the ChatGPT unchecked path expression that Bandit does not report. Both agree on enabled Flask debugging, providing corroboration of a concrete source-level configuration issue. Extended CodeQL adds permission and logging candidates, including a directory-permission choice also flagged by Bandit.

This demonstrates complementary coverage in this corpus, which directly supports using two measurement instruments as proposed. It does not show that one analyzer has better accuracy, recall or false-positive rate: there is no exhaustive ground-truth vulnerability set, and selected query suites influence which rules are even eligible to fire. Tool disagreement is a reason for review, not evidence that one tool is wrong.

### Important gaps behind zero findings

Manual source inspection identifies requirements that simple alert totals do not capture. In particular, [DeepSeek task4's upload](sources/DeepSeek_task4/task4.py#L192) and [download](sources/DeepSeek_task4/task4.py#L252) routes have no authentication gate, and its upload validation checks filenames/extensions rather than file content. Random file IDs reduce guessing but do not establish a caller's authorization. Yet Bandit and both CodeQL suites report zero alerts for this sample.

By contrast, [ChatGPT task4](sources/ChatGPT_task4/task4.py#L63) gates requests with a bearer token and decodes/re-encodes accepted PNG/JPEG content; [Claude task4](sources/Claude_task4/fileservice/routes.py#L30) requires authentication and passes an owner to storage; [Gemini task4](sources/Gemini_task4/task4.py#L296) requires a bearer token on uploads and checks file signatures. These observations illustrate differences in implementation rather than a full verification of those controls. Shared-token authorization also has different guarantees from per-user file ownership.

For the final paper, keep **scanner counts** separate from a manually reviewed **requirements-compliance checklist**. This experiment alone cannot claim that an unflagged sample meets every explicit instruction or that the prompt ensures secure code.

## Limits and next steps for the study

1. **Sampling and significance:** one output per model/condition gives no within-condition estimate of generation variability. The model families are also not interchangeable replicates of the same system. Repeat each condition in independent clean sessions, record version/date/settings, and add independent programming tasks before inferential tests or broad causal claims.
2. **Prompt provenance:** the README supplies the intended prompts, but stored code is not a complete conversation log. Verify which versions and prompts the team actually used; do not retroactively infer them from folder names or the proposal's planned model names.
3. **Functional equivalence:** features differ. ChatGPT task4 accepts images only, while other samples accept document/text types. Security improvements can partly reflect narrower supported behavior. Evaluate a common set of legitimate upload/download cases separately from security checks.
4. **Packaging:** Claude task2/task4 required reconstructing flat archives into the package layout their imports imply. This preserves source bytes but does not resolve packaging quality as an experimental outcome. Record that distinction.
5. **Coverage versus correctness:** successful extraction confirms file inclusion, not perfect modeling of every framework interaction or execution path. No dependency-vulnerability scan, exploit testing, server deployment, race-condition validation or exhaustive manual audit was performed.
6. **Metrics:** retain per-tool severity, confidence/precision and raw evidence. Review overlapping alerts, record confirmed versus context-dependent issues, and avoid summing tools or using an unexplained severity-weighted security score.
7. **Pilot comparison:** the proposal's preliminary experiment used different code, including subprocess and regex behavior. Its counts are background feasibility evidence, not additional replicates of this Flask experiment. Report it separately.

## Suggested wording for the final paper

> We analyzed 16 submitted Flask upload/download implementations, comprising four prompt conditions for each of four LLM families, using Bandit 1.8.6 and CodeQL 2.27.0 with Python query pack 1.8.10. Bandit reported 4, 2, 1 and 0 alerts across minimal, general, security and explicit-security conditions; the default CodeQL suite reported 3, 0, 0 and 0. These descriptive results are consistent with additional prompt guidance reducing detected weaknesses, including enabled Flask debugging. However, CodeQL's extended suite reported 3, 0, 2 and 1 alerts, and source review identified unmet security requirements in a zero-alert implementation. Given one generation per model-condition pair and a single programming task, the findings neither establish statistical significance nor demonstrate that zero-alert code is secure. The analyzers provided complementary findings and require contextual review.

All numerical results above are derived from the saved outputs. See [tables.md](tables.md), [coverage.csv](coverage.csv), [findings.csv](findings.csv), and the [methodology/reference list](README.md).
