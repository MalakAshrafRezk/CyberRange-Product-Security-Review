import json
from pathlib import Path
from security_agent.analysis import classify_finding
from security_agent.models import Finding, ChangedFile, ScannerResult
from security_agent.normalizer import normalize_results
from security_agent.reporter import write_reports
from security_agent.false_positives import approve_false_positive, load_registry, is_approved_false_positive
from security_agent.scanners import SEMGREP_SEVERITY


def F(**kw):
    base = dict(finding_id="CR-1", title="t", file_path="app.py", line=3, severity="medium",
                confidence="medium", rule_id="X", evidence="")
    base.update(kw)
    return Finding(**base)


def test_sql_injection_is_actionable_with_multiple_stride(tmp_path):
    (tmp_path / "app.py").write_text('q = request.args.get("q")\ncon.execute("SELECT * FROM t WHERE n=\'%s\'" % q)\n')
    f = classify_finding(F(title="Possible SQL injection vector", rule_id="B608", line=2,
                           evidence='con.execute("SELECT * FROM t WHERE n=\'%s\'" % q)'), tmp_path)
    assert f.validation_status == "Actionable" and f.confidence == "high"
    assert "Tampering" in f.stride and "Information Disclosure" in f.stride
    assert "parameterised" in f.remediation


def test_parameterised_query_is_likely_false_positive(tmp_path):
    (tmp_path / "app.py").write_text('x=1\ncon.execute("SELECT * FROM t WHERE n=?", (q,))\n')
    f = classify_finding(F(title="Possible SQL injection vector", rule_id="B608", line=2,
                           evidence='con.execute("SELECT * FROM t WHERE n=?", (q,))'), tmp_path)
    assert f.validation_status == "Likely false positive"


def test_secret_remediation_is_not_shell_text():  # regression: old default said "avoid shell"
    f = classify_finding(F(title="Possible hardcoded password: 'x'", rule_id="B105", evidence='API_TOKEN = "x"'))
    assert f.category == "hardcoded-secret" and "shell" not in f.remediation.lower()


def test_sqlite_import_is_not_sql_injection():  # regression: substring 'sql' matched sqlite3
    f = classify_finding(F(title="Consider security implications of the subprocess module", rule_id="B404",
                           evidence="import sqlite3, subprocess"))
    assert f.category == "dangerous-import" and f.validation_status == "Likely false positive"


def test_semgrep_severity_mapping():
    assert SEMGREP_SEVERITY["error"] == "high" and SEMGREP_SEVERITY["warning"] == "medium"


def test_finding_id_stable_when_line_moves():
    a = F(line=3, evidence="x = 1"); b = F(line=40, evidence="x = 1")
    ch = {"app.py": ChangedFile("app.py", added_lines={3, 40})}
    ida = normalize_results([ScannerResult("bandit", True, [a])], ch)[0].finding_id
    idb = normalize_results([ScannerResult("bandit", True, [b])], ch)[0].finding_id
    assert ida == idb


def test_report_lists_not_scanned_files(tmp_path):
    ch = {"app.py": ChangedFile("app.py", added_lines={1}), "README.md": ChangedFile("README.md", added_lines={1})}
    md, js = write_reports([], [ScannerResult("bandit", True, scanned_files=["app.py"])], tmp_path, ch)
    assert "README.md" in md.read_text() and json.loads(js.read_text())["not_scanned"].get("README.md")


def test_approve_fp_requires_human_name_and_reason_and_is_exact(tmp_path):
    f = classify_finding(F(rule_id="B105", title="hardcoded", evidence='K = "x"', metadata={"evidence_fingerprint": "abc"}))
    report = tmp_path / "r.json"; reg = tmp_path / "reg.json"
    report.write_text(json.dumps({"findings": [f.to_dict()]}))
    rec = approve_false_positive(report, reg, "CR-1", "Alice", "test fixture value")
    assert is_approved_false_positive(f, load_registry(reg))
    other = F(rule_id="B105", file_path="other.py", metadata={"evidence_fingerprint": "abc"})
    assert not is_approved_false_positive(other, load_registry(reg)) and rec["reviewer"] == "Alice"
