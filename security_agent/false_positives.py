"""Read-only, human-approved false-positive suppression registry."""
from __future__ import annotations
import json
from pathlib import Path
from .models import Finding

def load_registry(path: str | Path) -> list[dict]:
    registry = Path(path)
    if not registry.exists():
        return []
    try:
        data = json.loads(registry.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []

def is_approved_false_positive(finding: Finding, records: list[dict]) -> bool:
    """Require exact rule and path plus an evidence fingerprint; no broad wildcarding."""
    for record in records:
        if (record.get("approved") is True
            and record.get("rule_id") == finding.rule_id
            and record.get("file_path") == finding.file_path
            and record.get("evidence_fingerprint") == finding.metadata.get("evidence_fingerprint")
            and record.get("reviewer")
            and record.get("reason")):
            return True
    return False

def apply_registry(findings: list[Finding], records: list[dict]) -> list[Finding]:
    for finding in findings:
        if is_approved_false_positive(finding, records):
            finding.human_review_status = "human-approved-false-positive"
    return findings

def approve_false_positive(report_path: str | Path, registry_path: str | Path, finding_id: str,
                           reviewer: str, reason: str) -> dict:
    """Run by a HUMAN reviewer: records an exactly scoped false-positive decision."""
    import datetime as dt
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    finding = next((x for x in report["findings"] if x["finding_id"] == finding_id), None)
    if finding is None:
        raise SystemExit(f"{finding_id} not found in {report_path}")
    if not reviewer.strip() or not reason.strip():
        raise SystemExit("--reviewer and --reason are required")
    record = {"approved": True, "rule_id": finding["rule_id"], "file_path": finding["file_path"],
              "evidence_fingerprint": finding["metadata"].get("evidence_fingerprint"),
              "reviewer": reviewer, "reason": reason,
              "approved_at": dt.date.today().isoformat()}
    records = [r for r in load_registry(registry_path) if not str(r.get("rule_id")) == "RULE-ID"]
    records.append(record)
    Path(registry_path).write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    return record
