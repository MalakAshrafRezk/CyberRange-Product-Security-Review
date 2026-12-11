"""Filter scanner results to changed added lines and assign stable IDs."""
from __future__ import annotations
import hashlib
import re
from .models import ChangedFile, Finding, ScannerResult

_WS = re.compile(r"\s+")

def _stable_id(f: Finding) -> str:
    evidence = _WS.sub(" ", f.evidence).strip()
    raw = f"{f.file_path}:{f.rule_id}:{evidence}"
    return "CR-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10].upper()

def normalize_results(results: list[ScannerResult], changed: dict[str, ChangedFile]) -> list[Finding]:
    normalized: list[Finding] = []
    for result in results:
        for finding in result.findings:
            path = finding.file_path
            change = changed.get(path)
            if change is None or change.is_deleted or finding.line is None:
                continue
            if finding.line not in change.added_lines:
                continue
            finding.finding_id = _stable_id(finding)
            if result.scanner not in finding.scanners:
                finding.scanners.append(result.scanner)
            normalized.append(finding)
    return normalized
