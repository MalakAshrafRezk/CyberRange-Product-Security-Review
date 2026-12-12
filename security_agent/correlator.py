"""Correlate duplicate alerts while preserving provenance and conservative priority."""
from __future__ import annotations

from .models import Finding

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONF = {"low": 0, "medium": 1, "high": 2}


def _family(f: Finding) -> str | None:
    text = " ".join(
        [f.title, f.explanation, f.rule_id, f.evidence]
    ).lower()

    if any(x in text for x in (
        "command injection", "subprocess-shell-true",
        "shell=true", "cwe-78", "b602"
    )):
        return "command-injection"

    if any(x in text for x in (
        "sql injection", "sql-injection", "cwe-89"
    )):
        return "sql-injection"

    if any(x in text for x in (
        "cross-site scripting", "xss", "cwe-79"
    )):
        return "xss"

    if any(x in text for x in (
        "debug=true", "debug-enabled", "b201",
        "werkzeug debugger"
    )):
        return "debug-enabled"

    if any(x in text for x in (
        "hardcoded", "hard-coded", "b105",
        "b106", "cwe-798"
    )):
        return "hardcoded-secret"

    return None


def correlate_findings(findings: list[Finding]) -> list[Finding]:
    merged: list[Finding] = []

    for finding in findings:
        match = None

        for existing in merged:
            same_file = existing.file_path == finding.file_path
            same_location = (
                same_file and existing.line == finding.line
            )
            exact_rule = (
                existing.rule_id
                and existing.rule_id == finding.rule_id
            )

            same_family = (
                _family(existing) is not None
                and _family(existing) == _family(finding)
            )

            adjacent = (
                same_file
                and None not in (existing.line, finding.line)
                and abs(existing.line - finding.line) <= 1
            )

            if (
                (same_location and (exact_rule or same_family))
                or (same_family and adjacent)
            ):
                match = existing
                break

        if match is None:
            merged.append(finding)
            continue

        match.scanners = sorted(
            set(match.scanners + finding.scanners)
        )

        if SEV.get(finding.severity.lower(), 2) > SEV.get(
            match.severity.lower(), 2
        ):
            match.severity = finding.severity.lower()

        if CONF.get(finding.confidence.lower(), 1) > CONF.get(
            match.confidence.lower(), 1
        ):
            match.confidence = finding.confidence.lower()

        if len(finding.evidence) > len(match.evidence):
            match.evidence = finding.evidence

        if (
            finding.explanation
            and finding.explanation not in match.explanation
        ):
            match.explanation = (
                match.explanation + " | " + finding.explanation
            ).strip(" |")

        match.metadata.setdefault("correlated_rule_ids", [])

        if (
            finding.rule_id
            and finding.rule_id != match.rule_id
            and finding.rule_id not in match.metadata["correlated_rule_ids"]
        ):
            match.metadata["correlated_rule_ids"].append(
                finding.rule_id
            )

        match.metadata.setdefault("correlated_titles", []).append(
            finding.title
        )

    return merged