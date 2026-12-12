import json
from pathlib import Path
from security_agent.diff_parser import parse_unified_diff
from security_agent.models import Finding, ScannerResult
from security_agent.normalizer import normalize_results
from security_agent.correlator import correlate_findings
from security_agent.analysis import classify_finding
from security_agent.false_positives import is_approved_false_positive
from security_agent.reporter import write_reports
from security_agent.scanners import _relative_path, _source_line

def sample_diff():
    return """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -4,1 +4,2 @@
 old = 1
+password = "hardcoded"
"""

def test_only_added_lines_are_kept():
    changed = parse_unified_diff(sample_diff())
    alert_new = Finding("", "Hardcoded password", "app.py", 5, "high", "high", rule_id="B105")
    alert_old = Finding("", "Old alert", "app.py", 4, "medium", "high", rule_id="B105")
    got = normalize_results([ScannerResult("bandit", True, [alert_new, alert_old], ["app.py"])], changed)
    assert len(got) == 1 and got[0].line == 5
    assert got[0].finding_id.startswith("CR-")

def test_correlates_same_scanner_rule_and_line():
    a = Finding("1", "A", "app.py", 8, "high", "medium", rule_id="B105", scanners=["bandit"])
    b = Finding("2", "B", "app.py", 8, "high", "medium", rule_id="B105", scanners=["semgrep"])
    got = correlate_findings([a, b])
    assert len(got) == 1 and set(got[0].scanners) == {"bandit", "semgrep"}

def test_correlates_bandit_and_semgrep_command_injection():
    a = Finding("1", "subprocess call with shell=True", "probe.py", 4, "high", "high", rule_id="B602", scanners=["bandit"])
    b = Finding("2", "Found subprocess run with shell=True", "probe.py", 4, "medium", "medium", rule_id="python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", scanners=["semgrep"])
    got = correlate_findings([a, b])
    assert len(got) == 1
    assert set(got[0].scanners) == {"bandit", "semgrep"}
    assert got[0].severity == "high" and got[0].confidence == "high"

def test_command_injection_stride_uses_rule_metadata():
    f = Finding("1", "subprocess call", "app.py", 5, "high", "high", rule_id="B602", evidence="subprocess.run(user_input, shell=True)")
    classify_finding(f)
    assert "Tampering" in f.stride
    assert "command" in f.stride_reason.lower()

def test_semgrep_metadata_cwe_maps_to_tampering():
    f = Finding("1", "Unsafe call", "app.py", 5, "medium", "medium", metadata={"metadata":{"cwe":["CWE-78: OS Command Injection"]}})
    classify_finding(f)
    assert "Tampering" in f.stride

def test_false_positive_requires_exact_scope_and_approval():
    f = Finding("1", "Alert", "app.py", 3, "low", "medium", rule_id="R1")
    f.metadata["evidence_fingerprint"] = "abc"
    record = {"approved": True, "rule_id": "R1", "file_path": "app.py", "evidence_fingerprint": "abc", "reviewer": "human", "reason": "verified"}
    assert is_approved_false_positive(f, [record])
    record["file_path"] = "other.py"
    assert not is_approved_false_positive(f, [record])

def test_reports_include_scanner_failures_and_real_newlines(tmp_path):
    md, js = write_reports([], [ScannerResult("bandit", False, error="not installed")], tmp_path)
    assert md.exists() and js.exists()
    payload = json.loads(js.read_text())
    assert payload["scanners"][0]["available"] is False
    content = md.read_text()
    assert "\n## Summary\n" in content and "\\n" not in content
    assert "not installed" in content

def test_windows_scanner_path_normalization(tmp_path):
    assert _relative_path(r".\\.\\agent_security_probe.py", tmp_path) == "agent_security_probe.py"

def test_source_evidence_reads_actual_line(tmp_path):
    (tmp_path / "probe.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
    assert _source_line(tmp_path, "probe.py", 2) == "subprocess.run(cmd, shell=True)"

def test_correlator_merges_debug_and_adjacent_sql_reports():
    from security_agent.correlator import correlate_findings
    from security_agent.models import Finding

    def mk(rule, title, line, scanner):
        return Finding(
            finding_id="x",
            title=title,
            file_path="app.py",
            line=line,
            severity="medium",
            confidence="high",
            category="c",
            scanners=[scanner],
            rule_id=rule,
            evidence="e",
            explanation=title,
        )

    out = correlate_findings([
        mk("B201", "Flask app run with debug=True", 320, "bandit"),
        mk(
            "python.flask.security.audit.debug-enabled",
            "Detected Flask app with debug=True",
            320,
            "semgrep",
        ),
        mk("B608", "Possible SQL injection vector", 258, "bandit"),
        mk(
            "sql-injection-db-cursor-execute",
            "User-controlled data passed to execute(): SQL injection",
            257,
            "semgrep",
        ),
    ])

    assert len(out) == 2
    assert all(len(f.scanners) == 2 for f in out)