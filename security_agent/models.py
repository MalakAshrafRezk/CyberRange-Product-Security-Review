"""Data models shared by scanners, analysis and report generation."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from typing import Any

@dataclass
class ChangedFile:
    path: str
    status: str = "modified"
    added_lines: set[int] = field(default_factory=set)
    deleted_lines: set[int] = field(default_factory=set)
    old_path: str | None = None

    @property
    def is_deleted(self) -> bool:
        return self.status == "deleted"

@dataclass
class Finding:
    finding_id: str
    title: str
    file_path: str
    line: int | None
    severity: str
    confidence: str
    category: str = "Uncategorized"
    stride: str = "Needs classification"
    stride_reason: str = ""
    scanners: list[str] = field(default_factory=list)
    rule_id: str = ""
    evidence: str = ""
    explanation: str = ""
    impact: str = ""
    remediation: str = ""
    validation_status: str = "Needs manual validation"
    validation_reason: str = ""
    severity_rationale: str = ""
    code_context: str = ""
    human_review_status: str = "pending"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        return result

@dataclass
class ScannerResult:
    scanner: str
    available: bool
    findings: list[Finding] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)
    error: str | None = None
    exit_code: int | None = None
