"""CLI entry point for the CyberRange PR security review agent."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
from .analysis import analyze_findings
from .correlator import correlate_findings
from .diff_parser import get_changed_files
from .false_positives import apply_registry, approve_false_positive, load_registry
from .normalizer import normalize_results
from .reporter import write_reports
from .scanners import run_scanners

def main() -> int:
    parser = argparse.ArgumentParser(description="Review security scanner findings on changed PR lines.")
    parser.add_argument("--base", help="PR base branch or commit (required for a review run)")
    parser.add_argument("--head", default="HEAD", help="PR head branch or commit")
    parser.add_argument("--repo", default=".", help="Repository working directory")
    parser.add_argument("--output-dir", default="security_reports")
    parser.add_argument("--false-positive-registry", default="security_agent/false_positives.json")
    parser.add_argument("--approve-fp", metavar="FINDING_ID", help="HUMAN action: record a finding as a false positive")
    parser.add_argument("--reviewer", default="", help="name of the human approving the false positive")
    parser.add_argument("--reason", default="", help="why it is a false positive")
    args = parser.parse_args()
    if args.approve_fp:
        rec = approve_false_positive(Path(args.repo) / args.output_dir / "security-review.json",
                                     Path(args.repo) / args.false_positive_registry,
                                     args.approve_fp, args.reviewer, args.reason)
        print(f"Recorded false positive for {rec['rule_id']} in {rec['file_path']} (approved by {rec['reviewer']}). Commit the registry through a PR.")
        return 0
    if not args.base:
        parser.error("--base is required")

    repo = Path(args.repo).resolve()
    changed = get_changed_files(args.base, args.head, repo)
    results = run_scanners(changed, str(repo))
    findings = correlate_findings(normalize_results(results, changed))
    for f in findings:
        f.metadata["evidence_fingerprint"] = hashlib.sha256(
            f"{f.rule_id}:{f.evidence.strip()}".encode("utf-8")
        ).hexdigest()
    findings = analyze_findings(findings, repo)
    findings = apply_registry(findings, load_registry(repo / args.false_positive_registry))
    write_reports(findings, results, repo / args.output_dir, changed)
    summary_file = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_file:  # show the report on the GitHub run page
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write((repo / args.output_dir / "security-review.md").read_text(encoding="utf-8"))

    print(f"Reviewed {len(changed)} changed file(s); retained {len(findings)} finding(s) on added lines.")
    for result in results:
        print(f"{result.scanner}: {'available' if result.available else 'unavailable'}; "
              f"{len(result.scanned_files)} file(s) scanned"
              + (f"; note: {result.error}" if result.error else ""))
    print(f"Reports written to {repo / args.output_dir}")
    # Scanner outages are represented in the report, not treated as agent crashes.
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
