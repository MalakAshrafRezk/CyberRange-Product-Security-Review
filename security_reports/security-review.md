# CyberRange Product Security Review

> Automated findings are advisory and require human review. No source files were modified.

## Summary

- Findings: **32**
- Actionable: **0** | Likely false positive: **29** | Needs manual validation: **3**
- Pending human review: **32**
- Human-approved false positives: **0**

## Scanner coverage

- **bandit**: available; scanned 12 file(s).
- **semgrep**: available; scanned 12 file(s).
- **pip-audit**: available; scanned 1 file(s).

## Not scanned
- `.github/workflows/security-review.yml` - not a Python/requirements file, so no scanner covers it
- `.gitignore` - not a Python/requirements file, so no scanner covers it
- `AGENT_CHALLENGE.md` - not a Python/requirements file, so no scanner covers it
- `README.md` - not a Python/requirements file, so no scanner covers it
- `security_agent/false_positives.json` - not a Python/requirements file, so no scanner covers it
- `security_reports/README.md` - not a Python/requirements file, so no scanner covers it
- `tests/README_SECURITY_AGENT.md` - not a Python/requirements file, so no scanner covers it

## Findings

### CR-B2D3A18459 — Consider possible security implications associated with the subprocess module.

- **Location:** `security_agent/diff_parser.py:4`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B404`
- **STRIDE:** Elevation of Privilege — Importing a risky module is only a notice; it matters only if the module is later used with untrusted input.
- **Validation:** Likely false positive — Import-only notice; not a vulnerability unless the module is used with untrusted input.
- **Severity rationale:** Scanner severity 'low' kept (category: dangerous-import). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `import subprocess`

**Explanation:** Consider possible security implications associated with the subprocess module.

**Potential impact:** None by itself; informational.

**Suggested remediation:** Review where the module is used; no change needed for the import alone.

```text
1: """Git diff parser: tracks only lines added in the PR's new-file version."""
2: from __future__ import annotations
3: import re
4: import subprocess
5: from pathlib import Path
6: from .models import ChangedFile
7: 
8: _HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
9: 
```

### CR-328143C8F2 — Starting a process with a partial executable path

- **Location:** `security_agent/diff_parser.py:78`
- **Severity / confidence:** low / high
- **Scanner(s):** bandit
- **Rule:** `B607`
- **STRIDE:** Tampering, Elevation of Privilege — Running OS commands with untrusted input lets an attacker execute commands with the application's privileges.
- **Validation:** Needs manual validation — Heuristics cannot decide; trace the data flow, validation and framework protections.
- **Severity rationale:** Scanner severity 'low' kept (category: command-injection). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `proc = subprocess.run(`

**Explanation:** Starting a process with a partial executable path

**Potential impact:** Remote command execution on the server.

**Suggested remediation:** Avoid shell=True; pass an argument list and validate input against an allow-list.

```text
73: 
74: def get_changed_files(base: str, head: str = "HEAD", repo_path: str | Path = ".") -> dict[str, ChangedFile]:
75:     if not base.strip() or not head.strip():
76:         raise ValueError("Both base and head revisions are required.")
77:     try:
78:         proc = subprocess.run(
79:             ["git", "diff", "--no-ext-diff", "--unified=0", f"{base}...{head}", "--"],
80:             cwd=Path(repo_path), capture_output=True, text=True, timeout=90, check=False
81:         )
82:     except FileNotFoundError as exc:
83:         raise RuntimeError("Git is not installed or not available on PATH.") from exc
```

### CR-84E7488F90 — subprocess call - check for execution of untrusted input.

- **Location:** `security_agent/diff_parser.py:78`
- **Severity / confidence:** low / high
- **Scanner(s):** bandit
- **Rule:** `B603`
- **STRIDE:** Tampering, Elevation of Privilege — Running OS commands with untrusted input lets an attacker execute commands with the application's privileges.
- **Validation:** Needs manual validation — Heuristics cannot decide; trace the data flow, validation and framework protections.
- **Severity rationale:** Scanner severity 'low' kept (category: command-injection). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `proc = subprocess.run(`

**Explanation:** subprocess call - check for execution of untrusted input.

**Potential impact:** Remote command execution on the server.

**Suggested remediation:** Avoid shell=True; pass an argument list and validate input against an allow-list.

```text
73: 
74: def get_changed_files(base: str, head: str = "HEAD", repo_path: str | Path = ".") -> dict[str, ChangedFile]:
75:     if not base.strip() or not head.strip():
76:         raise ValueError("Both base and head revisions are required.")
77:     try:
78:         proc = subprocess.run(
79:             ["git", "diff", "--no-ext-diff", "--unified=0", f"{base}...{head}", "--"],
80:             cwd=Path(repo_path), capture_output=True, text=True, timeout=90, check=False
81:         )
82:     except FileNotFoundError as exc:
83:         raise RuntimeError("Git is not installed or not available on PATH.") from exc
```

### CR-D802F24534 — Consider possible security implications associated with the subprocess module.

- **Location:** `security_agent/scanners.py:6`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B404`
- **STRIDE:** Elevation of Privilege — Importing a risky module is only a notice; it matters only if the module is later used with untrusted input.
- **Validation:** Likely false positive — Import-only notice; not a vulnerability unless the module is used with untrusted input.
- **Severity rationale:** Scanner severity 'low' kept (category: dangerous-import). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `import subprocess`

**Explanation:** Consider possible security implications associated with the subprocess module.

**Potential impact:** None by itself; informational.

**Suggested remediation:** Review where the module is used; no change needed for the import alone.

```text
1: """Safe Bandit/Semgrep wrappers. Findings are advisory and scanners never execute app code."""
2: from __future__ import annotations
3: import importlib.util
4: import json
5: import shutil
6: import subprocess
7: import sys
8: from pathlib import Path, PurePosixPath
9: from .models import ChangedFile, Finding, ScannerResult
10: 
11: PYTHON_SUFFIXES = {".py"}
```

### CR-AB086B4635 — subprocess call - check for execution of untrusted input.

- **Location:** `security_agent/scanners.py:15`
- **Severity / confidence:** low / high
- **Scanner(s):** bandit
- **Rule:** `B603`
- **STRIDE:** Tampering, Elevation of Privilege — Running OS commands with untrusted input lets an attacker execute commands with the application's privileges.
- **Validation:** Needs manual validation — Heuristics cannot decide; trace the data flow, validation and framework protections.
- **Severity rationale:** Scanner severity 'low' kept (category: command-injection). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True,`

**Explanation:** subprocess call - check for execution of untrusted input.

**Potential impact:** Remote command execution on the server.

**Suggested remediation:** Avoid shell=True; pass an argument list and validate input against an allow-list.

```text
10: 
11: PYTHON_SUFFIXES = {".py"}
12: SEMGREP_SEVERITY = {"error": "high", "warning": "medium", "info": "low"}
13: 
14: def _run(command: list[str], cwd: str, timeout: int = 180) -> tuple[int, str, str]:
15:     proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
16:                           timeout=timeout, check=False)
17:     return proc.returncode, proc.stdout, proc.stderr
18: 
19: def _relative_path(raw: str, repo: Path) -> str:
20:     """Normalize scanner paths (including Bandit's .\\.\\ prefix on Windows)."""
```

### CR-2F0F66E0D6 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:26`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert len(got) == 1 and got[0].line == 5`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
21: def test_only_added_lines_are_kept():
22:     changed = parse_unified_diff(sample_diff())
23:     alert_new = Finding("", "Hardcoded password", "app.py", 5, "high", "high", rule_id="B105")
24:     alert_old = Finding("", "Old alert", "app.py", 4, "medium", "high", rule_id="B105")
25:     got = normalize_results([ScannerResult("bandit", True, [alert_new, alert_old], ["app.py"])], changed)
26:     assert len(got) == 1 and got[0].line == 5
27:     assert got[0].finding_id.startswith("CR-")
28: 
29: def test_correlates_same_scanner_rule_and_line():
30:     a = Finding("1", "A", "app.py", 8, "high", "medium", rule_id="B105", scanners=["bandit"])
31:     b = Finding("2", "B", "app.py", 8, "high", "medium", rule_id="B105", scanners=["semgrep"])
```

### CR-2552D4FB0F — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:27`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert got[0].finding_id.startswith("CR-")`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
22:     changed = parse_unified_diff(sample_diff())
23:     alert_new = Finding("", "Hardcoded password", "app.py", 5, "high", "high", rule_id="B105")
24:     alert_old = Finding("", "Old alert", "app.py", 4, "medium", "high", rule_id="B105")
25:     got = normalize_results([ScannerResult("bandit", True, [alert_new, alert_old], ["app.py"])], changed)
26:     assert len(got) == 1 and got[0].line == 5
27:     assert got[0].finding_id.startswith("CR-")
28: 
29: def test_correlates_same_scanner_rule_and_line():
30:     a = Finding("1", "A", "app.py", 8, "high", "medium", rule_id="B105", scanners=["bandit"])
31:     b = Finding("2", "B", "app.py", 8, "high", "medium", rule_id="B105", scanners=["semgrep"])
32:     got = correlate_findings([a, b])
```

### CR-C523623DA3 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:33`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert len(got) == 1 and set(got[0].scanners) == {"bandit", "semgrep"}`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
28: 
29: def test_correlates_same_scanner_rule_and_line():
30:     a = Finding("1", "A", "app.py", 8, "high", "medium", rule_id="B105", scanners=["bandit"])
31:     b = Finding("2", "B", "app.py", 8, "high", "medium", rule_id="B105", scanners=["semgrep"])
32:     got = correlate_findings([a, b])
33:     assert len(got) == 1 and set(got[0].scanners) == {"bandit", "semgrep"}
34: 
35: def test_correlates_bandit_and_semgrep_command_injection():
36:     a = Finding("1", "subprocess call with shell=True", "probe.py", 4, "high", "high", rule_id="B602", scanners=["bandit"])
37:     b = Finding("2", "Found subprocess run with shell=True", "probe.py", 4, "medium", "medium", rule_id="python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", scanners=["semgrep"])
38:     got = correlate_findings([a, b])
```

### CR-F6F914AE11 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:39`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert len(got) == 1`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
34: 
35: def test_correlates_bandit_and_semgrep_command_injection():
36:     a = Finding("1", "subprocess call with shell=True", "probe.py", 4, "high", "high", rule_id="B602", scanners=["bandit"])
37:     b = Finding("2", "Found subprocess run with shell=True", "probe.py", 4, "medium", "medium", rule_id="python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", scanners=["semgrep"])
38:     got = correlate_findings([a, b])
39:     assert len(got) == 1
40:     assert set(got[0].scanners) == {"bandit", "semgrep"}
41:     assert got[0].severity == "high" and got[0].confidence == "high"
42: 
43: def test_command_injection_stride_uses_rule_metadata():
44:     f = Finding("1", "subprocess call", "app.py", 5, "high", "high", rule_id="B602", evidence="subprocess.run(user_input, shell=True)")
```

### CR-DFB28F550B — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:40`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert set(got[0].scanners) == {"bandit", "semgrep"}`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
35: def test_correlates_bandit_and_semgrep_command_injection():
36:     a = Finding("1", "subprocess call with shell=True", "probe.py", 4, "high", "high", rule_id="B602", scanners=["bandit"])
37:     b = Finding("2", "Found subprocess run with shell=True", "probe.py", 4, "medium", "medium", rule_id="python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", scanners=["semgrep"])
38:     got = correlate_findings([a, b])
39:     assert len(got) == 1
40:     assert set(got[0].scanners) == {"bandit", "semgrep"}
41:     assert got[0].severity == "high" and got[0].confidence == "high"
42: 
43: def test_command_injection_stride_uses_rule_metadata():
44:     f = Finding("1", "subprocess call", "app.py", 5, "high", "high", rule_id="B602", evidence="subprocess.run(user_input, shell=True)")
45:     classify_finding(f)
```

### CR-37066362D1 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:41`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert got[0].severity == "high" and got[0].confidence == "high"`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
36:     a = Finding("1", "subprocess call with shell=True", "probe.py", 4, "high", "high", rule_id="B602", scanners=["bandit"])
37:     b = Finding("2", "Found subprocess run with shell=True", "probe.py", 4, "medium", "medium", rule_id="python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", scanners=["semgrep"])
38:     got = correlate_findings([a, b])
39:     assert len(got) == 1
40:     assert set(got[0].scanners) == {"bandit", "semgrep"}
41:     assert got[0].severity == "high" and got[0].confidence == "high"
42: 
43: def test_command_injection_stride_uses_rule_metadata():
44:     f = Finding("1", "subprocess call", "app.py", 5, "high", "high", rule_id="B602", evidence="subprocess.run(user_input, shell=True)")
45:     classify_finding(f)
46:     assert "Tampering" in f.stride
```

### CR-9634E8E3CE — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:46`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "Tampering" in f.stride`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
41:     assert got[0].severity == "high" and got[0].confidence == "high"
42: 
43: def test_command_injection_stride_uses_rule_metadata():
44:     f = Finding("1", "subprocess call", "app.py", 5, "high", "high", rule_id="B602", evidence="subprocess.run(user_input, shell=True)")
45:     classify_finding(f)
46:     assert "Tampering" in f.stride
47:     assert "command" in f.stride_reason.lower()
48: 
49: def test_semgrep_metadata_cwe_maps_to_tampering():
50:     f = Finding("1", "Unsafe call", "app.py", 5, "medium", "medium", metadata={"metadata":{"cwe":["CWE-78: OS Command Injection"]}})
51:     classify_finding(f)
```

### CR-CEF9DFD169 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:47`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "command" in f.stride_reason.lower()`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
42: 
43: def test_command_injection_stride_uses_rule_metadata():
44:     f = Finding("1", "subprocess call", "app.py", 5, "high", "high", rule_id="B602", evidence="subprocess.run(user_input, shell=True)")
45:     classify_finding(f)
46:     assert "Tampering" in f.stride
47:     assert "command" in f.stride_reason.lower()
48: 
49: def test_semgrep_metadata_cwe_maps_to_tampering():
50:     f = Finding("1", "Unsafe call", "app.py", 5, "medium", "medium", metadata={"metadata":{"cwe":["CWE-78: OS Command Injection"]}})
51:     classify_finding(f)
52:     assert "Tampering" in f.stride
```

### CR-9634E8E3CE — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:52`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "Tampering" in f.stride`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
47:     assert "command" in f.stride_reason.lower()
48: 
49: def test_semgrep_metadata_cwe_maps_to_tampering():
50:     f = Finding("1", "Unsafe call", "app.py", 5, "medium", "medium", metadata={"metadata":{"cwe":["CWE-78: OS Command Injection"]}})
51:     classify_finding(f)
52:     assert "Tampering" in f.stride
53: 
54: def test_false_positive_requires_exact_scope_and_approval():
55:     f = Finding("1", "Alert", "app.py", 3, "low", "medium", rule_id="R1")
56:     f.metadata["evidence_fingerprint"] = "abc"
57:     record = {"approved": True, "rule_id": "R1", "file_path": "app.py", "evidence_fingerprint": "abc", "reviewer": "human", "reason": "verified"}
```

### CR-6D2D258BAC — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:58`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert is_approved_false_positive(f, [record])`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
53: 
54: def test_false_positive_requires_exact_scope_and_approval():
55:     f = Finding("1", "Alert", "app.py", 3, "low", "medium", rule_id="R1")
56:     f.metadata["evidence_fingerprint"] = "abc"
57:     record = {"approved": True, "rule_id": "R1", "file_path": "app.py", "evidence_fingerprint": "abc", "reviewer": "human", "reason": "verified"}
58:     assert is_approved_false_positive(f, [record])
59:     record["file_path"] = "other.py"
60:     assert not is_approved_false_positive(f, [record])
61: 
62: def test_reports_include_scanner_failures_and_real_newlines(tmp_path):
63:     md, js = write_reports([], [ScannerResult("bandit", False, error="not installed")], tmp_path)
```

### CR-D41DAAA96D — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:60`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert not is_approved_false_positive(f, [record])`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
55:     f = Finding("1", "Alert", "app.py", 3, "low", "medium", rule_id="R1")
56:     f.metadata["evidence_fingerprint"] = "abc"
57:     record = {"approved": True, "rule_id": "R1", "file_path": "app.py", "evidence_fingerprint": "abc", "reviewer": "human", "reason": "verified"}
58:     assert is_approved_false_positive(f, [record])
59:     record["file_path"] = "other.py"
60:     assert not is_approved_false_positive(f, [record])
61: 
62: def test_reports_include_scanner_failures_and_real_newlines(tmp_path):
63:     md, js = write_reports([], [ScannerResult("bandit", False, error="not installed")], tmp_path)
64:     assert md.exists() and js.exists()
65:     payload = json.loads(js.read_text())
```

### CR-1D36EB3203 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:64`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert md.exists() and js.exists()`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
59:     record["file_path"] = "other.py"
60:     assert not is_approved_false_positive(f, [record])
61: 
62: def test_reports_include_scanner_failures_and_real_newlines(tmp_path):
63:     md, js = write_reports([], [ScannerResult("bandit", False, error="not installed")], tmp_path)
64:     assert md.exists() and js.exists()
65:     payload = json.loads(js.read_text())
66:     assert payload["scanners"][0]["available"] is False
67:     content = md.read_text()
68:     assert "\n## Summary\n" in content and "\\n" not in content
69:     assert "not installed" in content
```

### CR-B4D1A957A6 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:66`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert payload["scanners"][0]["available"] is False`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
61: 
62: def test_reports_include_scanner_failures_and_real_newlines(tmp_path):
63:     md, js = write_reports([], [ScannerResult("bandit", False, error="not installed")], tmp_path)
64:     assert md.exists() and js.exists()
65:     payload = json.loads(js.read_text())
66:     assert payload["scanners"][0]["available"] is False
67:     content = md.read_text()
68:     assert "\n## Summary\n" in content and "\\n" not in content
69:     assert "not installed" in content
70: 
71: def test_windows_scanner_path_normalization(tmp_path):
```

### CR-3053763712 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:68`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "\n## Summary\n" in content and "\\n" not in content`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
63:     md, js = write_reports([], [ScannerResult("bandit", False, error="not installed")], tmp_path)
64:     assert md.exists() and js.exists()
65:     payload = json.loads(js.read_text())
66:     assert payload["scanners"][0]["available"] is False
67:     content = md.read_text()
68:     assert "\n## Summary\n" in content and "\\n" not in content
69:     assert "not installed" in content
70: 
71: def test_windows_scanner_path_normalization(tmp_path):
72:     assert _relative_path(r".\\.\\agent_security_probe.py", tmp_path) == "agent_security_probe.py"
73: 
```

### CR-30E277B1EC — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:69`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "not installed" in content`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
64:     assert md.exists() and js.exists()
65:     payload = json.loads(js.read_text())
66:     assert payload["scanners"][0]["available"] is False
67:     content = md.read_text()
68:     assert "\n## Summary\n" in content and "\\n" not in content
69:     assert "not installed" in content
70: 
71: def test_windows_scanner_path_normalization(tmp_path):
72:     assert _relative_path(r".\\.\\agent_security_probe.py", tmp_path) == "agent_security_probe.py"
73: 
74: def test_source_evidence_reads_actual_line(tmp_path):
```

### CR-2F378516B6 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:72`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert _relative_path(r".\\.\\agent_security_probe.py", tmp_path) == "agent_security_probe.py"`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
67:     content = md.read_text()
68:     assert "\n## Summary\n" in content and "\\n" not in content
69:     assert "not installed" in content
70: 
71: def test_windows_scanner_path_normalization(tmp_path):
72:     assert _relative_path(r".\\.\\agent_security_probe.py", tmp_path) == "agent_security_probe.py"
73: 
74: def test_source_evidence_reads_actual_line(tmp_path):
75:     (tmp_path / "probe.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
76:     assert _source_line(tmp_path, "probe.py", 2) == "subprocess.run(cmd, shell=True)"
```

### CR-6DCA53D514 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:22`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert f.validation_status == "Actionable" and f.confidence == "high"`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
17: 
18: def test_sql_injection_is_actionable_with_multiple_stride(tmp_path):
19:     (tmp_path / "app.py").write_text('q = request.args.get("q")\ncon.execute("SELECT * FROM t WHERE n=\'%s\'" % q)\n')
20:     f = classify_finding(F(title="Possible SQL injection vector", rule_id="B608", line=2,
21:                            evidence='con.execute("SELECT * FROM t WHERE n=\'%s\'" % q)'), tmp_path)
22:     assert f.validation_status == "Actionable" and f.confidence == "high"
23:     assert "Tampering" in f.stride and "Information Disclosure" in f.stride
24:     assert "parameterised" in f.remediation
25: 
26: 
27: def test_parameterised_query_is_likely_false_positive(tmp_path):
```

### CR-103AAB77D5 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:23`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "Tampering" in f.stride and "Information Disclosure" in f.stride`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
18: def test_sql_injection_is_actionable_with_multiple_stride(tmp_path):
19:     (tmp_path / "app.py").write_text('q = request.args.get("q")\ncon.execute("SELECT * FROM t WHERE n=\'%s\'" % q)\n')
20:     f = classify_finding(F(title="Possible SQL injection vector", rule_id="B608", line=2,
21:                            evidence='con.execute("SELECT * FROM t WHERE n=\'%s\'" % q)'), tmp_path)
22:     assert f.validation_status == "Actionable" and f.confidence == "high"
23:     assert "Tampering" in f.stride and "Information Disclosure" in f.stride
24:     assert "parameterised" in f.remediation
25: 
26: 
27: def test_parameterised_query_is_likely_false_positive(tmp_path):
28:     (tmp_path / "app.py").write_text('x=1\ncon.execute("SELECT * FROM t WHERE n=?", (q,))\n')
```

### CR-0C0641AAFD — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:24`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "parameterised" in f.remediation`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
19:     (tmp_path / "app.py").write_text('q = request.args.get("q")\ncon.execute("SELECT * FROM t WHERE n=\'%s\'" % q)\n')
20:     f = classify_finding(F(title="Possible SQL injection vector", rule_id="B608", line=2,
21:                            evidence='con.execute("SELECT * FROM t WHERE n=\'%s\'" % q)'), tmp_path)
22:     assert f.validation_status == "Actionable" and f.confidence == "high"
23:     assert "Tampering" in f.stride and "Information Disclosure" in f.stride
24:     assert "parameterised" in f.remediation
25: 
26: 
27: def test_parameterised_query_is_likely_false_positive(tmp_path):
28:     (tmp_path / "app.py").write_text('x=1\ncon.execute("SELECT * FROM t WHERE n=?", (q,))\n')
29:     f = classify_finding(F(title="Possible SQL injection vector", rule_id="B608", line=2,
```

### CR-171964E4BB — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:31`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert f.validation_status == "Likely false positive"`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
26: 
27: def test_parameterised_query_is_likely_false_positive(tmp_path):
28:     (tmp_path / "app.py").write_text('x=1\ncon.execute("SELECT * FROM t WHERE n=?", (q,))\n')
29:     f = classify_finding(F(title="Possible SQL injection vector", rule_id="B608", line=2,
30:                            evidence='con.execute("SELECT * FROM t WHERE n=?", (q,))'), tmp_path)
31:     assert f.validation_status == "Likely false positive"
32: 
33: 
34: def test_secret_remediation_is_not_shell_text():  # regression: old default said "avoid shell"
35:     f = classify_finding(F(title="Possible hardcoded password: 'x'", rule_id="B105", evidence='API_TOKEN = "x"'))
36:     assert f.category == "hardcoded-secret" and "shell" not in f.remediation.lower()
```

### CR-F4635451B0 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:36`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Information Disclosure, Spoofing — A secret kept in source leaks through the repository; whoever holds it can forge sessions or impersonate users.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: hardcoded-secret). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert f.category == "hardcoded-secret" and "shell" not in f.remediation.lower()`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Session forgery, account takeover, credential leakage.

**Suggested remediation:** Load secrets from environment variables or a secret manager and rotate the exposed value.

```text
31:     assert f.validation_status == "Likely false positive"
32: 
33: 
34: def test_secret_remediation_is_not_shell_text():  # regression: old default said "avoid shell"
35:     f = classify_finding(F(title="Possible hardcoded password: 'x'", rule_id="B105", evidence='API_TOKEN = "x"'))
36:     assert f.category == "hardcoded-secret" and "shell" not in f.remediation.lower()
37: 
38: 
39: def test_sqlite_import_is_not_sql_injection():  # regression: substring 'sql' matched sqlite3
40:     f = classify_finding(F(title="Consider security implications of the subprocess module", rule_id="B404",
41:                            evidence="import sqlite3, subprocess"))
```

### CR-F2F5874D63 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:42`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert f.category == "dangerous-import" and f.validation_status == "Likely false positive"`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
37: 
38: 
39: def test_sqlite_import_is_not_sql_injection():  # regression: substring 'sql' matched sqlite3
40:     f = classify_finding(F(title="Consider security implications of the subprocess module", rule_id="B404",
41:                            evidence="import sqlite3, subprocess"))
42:     assert f.category == "dangerous-import" and f.validation_status == "Likely false positive"
43: 
44: 
45: def test_semgrep_severity_mapping():
46:     assert SEMGREP_SEVERITY["error"] == "high" and SEMGREP_SEVERITY["warning"] == "medium"
47: 
```

### CR-244008DB90 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:46`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert SEMGREP_SEVERITY["error"] == "high" and SEMGREP_SEVERITY["warning"] == "medium"`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
41:                            evidence="import sqlite3, subprocess"))
42:     assert f.category == "dangerous-import" and f.validation_status == "Likely false positive"
43: 
44: 
45: def test_semgrep_severity_mapping():
46:     assert SEMGREP_SEVERITY["error"] == "high" and SEMGREP_SEVERITY["warning"] == "medium"
47: 
48: 
49: def test_finding_id_stable_when_line_moves():
50:     a = F(line=3, evidence="x = 1"); b = F(line=40, evidence="x = 1")
51:     ch = {"app.py": ChangedFile("app.py", added_lines={3, 40})}
```

### CR-B0C5AFC42E — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:54`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert ida == idb`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
49: def test_finding_id_stable_when_line_moves():
50:     a = F(line=3, evidence="x = 1"); b = F(line=40, evidence="x = 1")
51:     ch = {"app.py": ChangedFile("app.py", added_lines={3, 40})}
52:     ida = normalize_results([ScannerResult("bandit", True, [a])], ch)[0].finding_id
53:     idb = normalize_results([ScannerResult("bandit", True, [b])], ch)[0].finding_id
54:     assert ida == idb
55: 
56: 
57: def test_report_lists_not_scanned_files(tmp_path):
58:     ch = {"app.py": ChangedFile("app.py", added_lines={1}), "README.md": ChangedFile("README.md", added_lines={1})}
59:     md, js = write_reports([], [ScannerResult("bandit", True, scanned_files=["app.py"])], tmp_path, ch)
```

### CR-1412B86136 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:60`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert "README.md" in md.read_text() and json.loads(js.read_text())["not_scanned"].get("README.md")`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
55: 
56: 
57: def test_report_lists_not_scanned_files(tmp_path):
58:     ch = {"app.py": ChangedFile("app.py", added_lines={1}), "README.md": ChangedFile("README.md", added_lines={1})}
59:     md, js = write_reports([], [ScannerResult("bandit", True, scanned_files=["app.py"])], tmp_path, ch)
60:     assert "README.md" in md.read_text() and json.loads(js.read_text())["not_scanned"].get("README.md")
61: 
62: 
63: def test_approve_fp_requires_human_name_and_reason_and_is_exact(tmp_path):
64:     f = classify_finding(F(rule_id="B105", title="hardcoded", evidence='K = "x"', metadata={"evidence_fingerprint": "abc"}))
65:     report = tmp_path / "r.json"; reg = tmp_path / "reg.json"
```

### CR-D90500C062 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:68`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert is_approved_false_positive(f, load_registry(reg))`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
63: def test_approve_fp_requires_human_name_and_reason_and_is_exact(tmp_path):
64:     f = classify_finding(F(rule_id="B105", title="hardcoded", evidence='K = "x"', metadata={"evidence_fingerprint": "abc"}))
65:     report = tmp_path / "r.json"; reg = tmp_path / "reg.json"
66:     report.write_text(json.dumps({"findings": [f.to_dict()]}))
67:     rec = approve_false_positive(report, reg, "CR-1", "Alice", "test fixture value")
68:     assert is_approved_false_positive(f, load_registry(reg))
69:     other = F(rule_id="B105", file_path="other.py", metadata={"evidence_fingerprint": "abc"})
70:     assert not is_approved_false_positive(other, load_registry(reg)) and rec["reviewer"] == "Alice"
```

### CR-5127322815 — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent_analysis.py:70`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert not is_approved_false_positive(other, load_registry(reg)) and rec["reviewer"] == "Alice"`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
65:     report = tmp_path / "r.json"; reg = tmp_path / "reg.json"
66:     report.write_text(json.dumps({"findings": [f.to_dict()]}))
67:     rec = approve_false_positive(report, reg, "CR-1", "Alice", "test fixture value")
68:     assert is_approved_false_positive(f, load_registry(reg))
69:     other = F(rule_id="B105", file_path="other.py", metadata={"evidence_fingerprint": "abc"})
70:     assert not is_approved_false_positive(other, load_registry(reg)) and rec["reviewer"] == "Alice"
```

