"""JSON and Markdown reporting, including scanner coverage and errors."""
from __future__ import annotations
import json
from pathlib import Path
from .models import Finding, ScannerResult

def _not_scanned(scanner_results, changed):
    covered = {p for r in scanner_results for p in r.scanned_files}
    out = {}
    for path, ch in (changed or {}).items():
        if getattr(ch, "is_deleted", False) or path in covered:
            continue
        out[path] = "not a Python/requirements file, so no scanner covers it" if not path.endswith(".py") else "no scanner scanned it (see scanner coverage)"
    return out

def write_reports(findings: list[Finding], scanner_results: list[ScannerResult],
                  output_dir: str | Path, changed: dict | None = None) -> tuple[Path, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path, md_path = out / "security-review.json", out / "security-review.md"
    not_scanned = _not_scanned(scanner_results, changed)
    payload = {
        "summary": {
            "findings": len(findings),
            "actionable": sum(f.validation_status == "Actionable" for f in findings),
            "likely_false_positive": sum(f.validation_status == "Likely false positive" for f in findings),
            "needs_manual_validation": sum(f.validation_status == "Needs manual validation" for f in findings),
            "pending_human_review": sum(f.human_review_status == "pending" for f in findings),
            "approved_false_positives": sum(f.human_review_status == "human-approved-false-positive" for f in findings),
        },
        "scanners": [{
            "name": r.scanner, "available": r.available, "scanned_files": r.scanned_files,
            "error": r.error, "exit_code": r.exit_code
        } for r in scanner_results],
        "changed_files": {p: sorted(c.added_lines) for p, c in (changed or {}).items()},
        "not_scanned": not_scanned,
        "findings": [f.to_dict() for f in findings],
        "notice": "Automated triage is advisory. A human reviewer must validate findings."
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        "# CyberRange Product Security Review", "",
        "> Automated findings are advisory and require human review. No source files were modified.", "",
        "## Summary", "",
        f"- Findings: **{len(findings)}**",
        f"- Actionable: **{payload['summary']['actionable']}** | Likely false positive: **{payload['summary']['likely_false_positive']}** | Needs manual validation: **{payload['summary']['needs_manual_validation']}**",
        f"- Pending human review: **{payload['summary']['pending_human_review']}**",
        f"- Human-approved false positives: **{payload['summary']['approved_false_positives']}**", "",
        "## Scanner coverage", ""
    ]
    for r in scanner_results:
        state = "available" if r.available else "unavailable"
        lines.append(f"- **{r.scanner}**: {state}; scanned {len(r.scanned_files)} file(s).")
        if r.error:
            lines.append(f"  - Note: `{r.error}`")
    lines += ["", "## Not scanned"] + ([f"- `{p}` - {why}" for p, why in not_scanned.items()] or ["- Every changed file was covered by at least one scanner."])
    if not findings:
        lines += ["", "## Findings", "", "No findings were reported on added PR lines by the available scanners."]
    else:
        lines += ["", "## Findings", ""]
        for f in findings:
            lines += [
                f"### {f.finding_id} — {f.title}", "",
                f"- **Location:** `{f.file_path}:{f.line or 'unknown'}`",
                f"- **Severity / confidence:** {f.severity} / {f.confidence}",
                f"- **Scanner(s):** {', '.join(f.scanners) or 'unknown'}",
                f"- **Rule:** `{f.rule_id or 'n/a'}`",
                f"- **STRIDE:** {f.stride} — {f.stride_reason}",
                f"- **Validation:** {f.validation_status} — {f.validation_reason}",
                f"- **Severity rationale:** {f.severity_rationale}",
                f"- **Human review:** {f.human_review_status}", "",
                f"**Evidence:** `{f.evidence or 'Not supplied by scanner'}`", "",
                f"**Explanation:** {f.explanation}", "",
                f"**Potential impact:** {f.impact}", "",
                f"**Suggested remediation:** {f.remediation}", "",
                "```text", f.code_context or "Source context unavailable.", "```", ""
            ]
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return md_path, json_path
