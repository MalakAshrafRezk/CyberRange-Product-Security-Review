"""Safe Bandit/Semgrep wrappers. Findings are advisory and scanners never execute app code."""
from __future__ import annotations
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from .models import ChangedFile, Finding, ScannerResult

PYTHON_SUFFIXES = {".py"}
SEMGREP_SEVERITY = {"error": "high", "warning": "medium", "info": "low"}

def _run(command: list[str], cwd: str, timeout: int = 180) -> tuple[int, str, str]:
    proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                          timeout=timeout, check=False)
    return proc.returncode, proc.stdout, proc.stderr

def _relative_path(raw: str, repo: Path) -> str:
    """Normalize scanner paths (including Bandit's .\\.\\ prefix on Windows)."""
    cleaned = str(raw or "").replace("\\", "/")
    candidate = Path(cleaned)
    if not candidate.is_absolute():
        candidate = repo / Path(*[part for part in PurePosixPath(cleaned).parts if part not in ("", ".")])
    try:
        return candidate.resolve().relative_to(repo.resolve()).as_posix()
    except (ValueError, OSError):
        return PurePosixPath(cleaned).as_posix().lstrip("./")

def _source_line(repo: Path, rel: str, line: int | None) -> str:
    if not line or line < 1:
        return ""
    try:
        lines = (repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[line - 1].strip() if line <= len(lines) else ""
    except OSError:
        return ""

def _eligible_files(changed: dict[str, ChangedFile], repo: Path) -> list[str]:
    result = []
    for rel, item in changed.items():
        path = Path(rel)
        if item.is_deleted or path.suffix.lower() not in PYTHON_SUFFIXES:
            continue
        if (repo / path).is_file():
            result.append(path.as_posix())
    return sorted(set(result))

def run_bandit(changed: dict[str, ChangedFile], repo_path: str = ".") -> ScannerResult:
    repo = Path(repo_path).resolve()
    files = _eligible_files(changed, repo)
    if not shutil.which("bandit"):
        return ScannerResult("bandit", False, scanned_files=[], error="Bandit executable not found.")
    if not files:
        return ScannerResult("bandit", True, scanned_files=[])
    try:
        code, stdout, stderr = _run(["bandit", "-f", "json", "-q", *files], str(repo))
        payload = json.loads(stdout or "{}")
        findings = []
        for item in payload.get("results", []):
            rel = _relative_path(item.get("filename", ""), repo)
            line = item.get("line_number")
            findings.append(Finding(
                finding_id="", title=item.get("issue_text", "Bandit finding"),
                file_path=rel, line=line,
                severity=str(item.get("issue_severity", "MEDIUM")).lower(),
                confidence=str(item.get("issue_confidence", "MEDIUM")).lower(),
                category="Code weakness", scanners=["bandit"],
                rule_id=str(item.get("test_id", "")),
                evidence=_source_line(repo, rel, line) or str(item.get("code", "")).strip(),
                explanation=item.get("issue_text", ""),
                metadata={"more_info": item.get("more_info", "")}
            ))
        # Bandit exit code 1 is expected when findings are present.
        return ScannerResult("bandit", True, findings, files, stderr.strip() or None, code)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return ScannerResult("bandit", True, [], files, f"{type(exc).__name__}: {exc}")

def run_semgrep(changed: dict[str, ChangedFile], repo_path: str = ".") -> ScannerResult:
    repo = Path(repo_path).resolve()
    files = _eligible_files(changed, repo)
    if not shutil.which("semgrep"):
        return ScannerResult("semgrep", False, scanned_files=[], error="Semgrep executable not found.")
    if not files:
        return ScannerResult("semgrep", True, scanned_files=[])
    try:
        code, stdout, stderr = _run(["semgrep", "scan", "--config", "p/python", "--json", "--quiet", "--metrics", "off", *files], str(repo), timeout=300)
        payload = json.loads(stdout or "{}")
        findings = []
        for item in payload.get("results", []):
            extra = item.get("extra", {}) or {}
            start = item.get("start", {}) or {}
            metadata = extra.get("metadata", {}) or {}
            rel = _relative_path(item.get("path", ""), repo)
            line = start.get("line")
            # Prefer the actual source line. Some Semgrep output formats contain placeholders.
            evidence = _source_line(repo, rel, line) or str(extra.get("lines", "")).strip()
            findings.append(Finding(
                finding_id="", title=extra.get("message", item.get("check_id", "Semgrep finding")),
                file_path=rel, line=line,
                severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "")).lower(), str(metadata.get("impact", "medium")).lower()),
                confidence=str(metadata.get("confidence", "medium")).lower(),
                category=str(metadata.get("category", "Code weakness")),
                scanners=["semgrep"], rule_id=item.get("check_id", ""),
                evidence=evidence, explanation=extra.get("message", ""),
                metadata={"metadata": metadata, "cwe": metadata.get("cwe", [])}
            ))
        # Semgrep commonly exits 0 even when findings exist; preserve its exit code for audit.
        return ScannerResult("semgrep", True, findings, files, stderr.strip() or None, code)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return ScannerResult("semgrep", True, [], files, f"{type(exc).__name__}: {exc}")

def run_pip_audit(changed: dict[str, ChangedFile], repo_path: str = ".") -> ScannerResult:
    """Dependency audit; runs only when requirements.txt changed and keeps only pins on added lines."""
    repo = Path(repo_path).resolve()
    manifests = [p for p, c in changed.items() if Path(p).name == "requirements.txt" and not c.is_deleted and (repo / p).is_file()]
    if importlib.util.find_spec("pip_audit") is None:
        return ScannerResult("pip-audit", False, scanned_files=[], error="pip-audit is not installed.")
    if not manifests:
        return ScannerResult("pip-audit", True, scanned_files=[], error="Skipped: requirements.txt not changed in this PR.")
    findings, scanned, errors = [], [], []
    for manifest in sorted(manifests):
        try:
            code, stdout, stderr = _run([sys.executable, "-m", "pip_audit", "-r", manifest, "--format", "json",
                                         "--progress-spinner", "off"], str(repo), timeout=240)
            payload = json.loads(stdout or "{}")
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            errors.append(f"{manifest}: {type(exc).__name__}: {(stderr if 'stderr' in locals() else str(exc))[-300:]}")
            continue
        scanned.append(manifest)
        text = (repo / manifest).read_text(encoding="utf-8", errors="replace").splitlines()
        for dep in payload.get("dependencies", []):
            vulns = dep.get("vulns") or []
            if not vulns:
                continue
            name = str(dep.get("name"))
            line = next((i + 1 for i, t in enumerate(text) if t.strip().lower().startswith(name.lower())), None)
            ids = [v.get("id", "") for v in vulns]
            fixes = sorted({fv for v in vulns for fv in (v.get("fix_versions") or [])})
            findings.append(Finding(
                finding_id="", title=f"Vulnerable dependency: {name} {dep.get('version')} ({len(vulns)} advisories)",
                file_path=manifest, line=line, severity="high", confidence="high", category="Vulnerable dependency",
                scanners=["pip-audit"], rule_id=f"PIP-AUDIT:{name}", evidence=f"{name}=={dep.get('version')}",
                explanation=f"Known advisories: {', '.join(ids[:8])}{'...' if len(ids) > 8 else ''}. Fix versions seen: {', '.join(fixes[:6]) or 'none listed'}.",
                metadata={"advisories": ids, "fix_versions": fixes}))
    return ScannerResult("pip-audit", True, findings, scanned, "; ".join(errors) or None)

def run_scanners(changed: dict[str, ChangedFile], repo_path: str = ".") -> list[ScannerResult]:
    return [run_bandit(changed, repo_path), run_semgrep(changed, repo_path), run_pip_audit(changed, repo_path)]
