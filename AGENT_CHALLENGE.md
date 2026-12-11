# CyberRange — Security Review Agent

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.  
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.  
- Normalize scanner results into a common finding format and correlate duplicate or related findings.  
- Validate findings using code context; distinguish actionable issues from likely false positives.  
- Map validated findings to STRIDE categories and explain the reasoning.  
- Assign severity and confidence, with supporting evidence.  
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.  
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.  
- Generate both Markdown and JSON reports.  
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.  
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title  
- File and line number(s)  
- Severity and confidence  
- Security category / STRIDE mapping  
- Evidence and explanation  
- Potential impact  
- Recommended remediation  
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`  
- GitHub Actions workflow under `.github/workflows/security-review.yml`  
- Generated reports under `security_reports/`  
- Completed `AGENT_CHALLENGE.md`  
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.

---

## Implementation (completed)

The agent is a read-only, explainable static-analysis orchestrator with heuristic triage. It does not call an external LLM.

### Requirement-to-implementation mapping

| Requirement | Implementation |
|---|---|
| Review only changed files/lines | `diff_parser.py` parses `git diff base...head` (handles added/renamed/deleted files); `normalizer.py` keeps only findings on **added** lines |
| At least two scanners | Bandit + Semgrep (`p/python`) + pip-audit (runs when `requirements.txt` changes and keeps only changed pins) - `scanners.py` |
| Normalize + correlate | Common `Finding` model (`models.py`); `correlator.py` merges same file+line findings with the same rule or vulnerability family, keeps highest severity/confidence and the provenance of every scanner |
| Validate with code context | `analysis.assess_context()` reads +/-5 lines around the finding and labels it **Actionable / Likely false positive / Needs manual validation** (string-built SQL, parameterised queries, env-var secrets, test files, import-only notices, nosec markers, request data nearby) |
| STRIDE mapping + explanation | `analysis.CATEGORIES`: one or more STRIDE categories, the reasoning, impact and remediation for each vulnerability category |
| Severity + confidence + evidence | Semgrep ERROR/WARNING/INFO mapped to high/medium/low; confidence adjusted by context and raised when two scanners agree; one-line evidence + code window |
| False-positive record | `false_positives.json`, only a human can add records via `--approve-fp ID --reviewer NAME --reason TEXT`; scope = exact rule + file + evidence fingerprint |
| Scanner errors handled | Each scanner isolated; unavailable/failed tools and files **not scanned** are listed in the report; the run never crashes because of a scanner |
| Markdown + JSON reports | `reporter.py` -> `security_reports/security-review.{md,json}` |
| GitHub Actions | `.github/workflows/security-review.yml`: runs on PR events, runs the agent tests, writes the report to the run summary and uploads it as an artifact (read-only permissions, no `pull_request_target`) |
| Human review required | Every finding is `pending`; the agent never edits, commits, pushes or merges source |

### Local execution
```bash
pip install -r requirements.txt -r security_agent/requirements.txt
python -m security_agent.main --base origin/main --head HEAD --repo . --output-dir security_reports
python -m pytest -q tests
```

### Reviewer process
1. Open the report (run summary or artifact). Start with Actionable + High findings.
2. Check the code, reproduce where possible, confirm severity, confidence and STRIDE.
3. False positive? `python -m security_agent.main --approve-fp CR-XXXXXXXXXX --reviewer "Name" --reason "why"`, then commit `security_agent/false_positives.json` via a PR.
4. Real issue: fix in a branch with a regression test and normal PR review.

### Limitations and safety
- Validation and STRIDE mapping are heuristics, not proof of exploitability; humans decide.
- Semgrep downloads the `p/python` rules, so it needs internet access (available on GitHub Actions).
- pip-audit only checks `requirements.txt` and only when it changes in the PR.
- Non-Python files are listed as "not scanned".
- The agent has read-only permissions and never modifies source code.

### Report contents (per finding)
Each finding in `security-review.md` / `.json` includes: finding ID and title, file and line, severity and confidence, category and STRIDE mapping with reasoning, evidence and explanation, validation status, potential impact, recommended remediation, and human-review status.