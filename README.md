# CyberRange — CTF Competition Platform (Vulnerable Starter)

A deliberately vulnerable Flask application for a Secure Software Development final project.
**Run locally only. Do not deploy this version to the public internet.**

## Setup
Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. SQLite database is created automatically.

## Demo accounts
| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player |
| omar | OmarPass!2026 | player |
| sara | SaraPass!2026 | author |

## Student brief
You are the product security team reviewing CyberRange before production release.
Read `PROJECT_BRIEF.md`. Do not assume the visible interface represents all server-side controls.
Review the routes, database schema, session behavior, templates, API responses, and business logic.

## Safety
Use only localhost or an isolated teaching VM. Do not test against systems you do not own.
Never commit real credentials, tokens, or personal data.

---

## Pull Request Security Review Agent

An AI-assisted helper that reviews **only the lines changed in a PR**. It supports the human reviewer; it never edits, commits or merges code.

### Setup
```bash
pip install -r requirements.txt -r security_agent/requirements.txt
```

### Run locally (inside a git checkout)
```bash
python -m security_agent.main --base origin/main --head HEAD --repo . --output-dir security_reports
```
Outputs `security_reports/security-review.md` and `security-review.json`.

### Run tests
```bash
python -m pytest -q
```

### GitHub Actions and reviewer workflow
`.github/workflows/security-review.yml` runs on every pull request: agent tests, then the review. The report appears in the run summary and is uploaded as the `cyberrange-security-review` artifact.

Reviewers: start with *Actionable* / High findings, validate each one manually, and approve a false positive only with
`python -m security_agent.main --approve-fp CR-XXXXXXXXXX --reviewer "Name" --reason "why"` (then commit the registry in a PR).

### Limitations
Heuristic triage only; Semgrep needs internet to download rules; pip-audit runs only when `requirements.txt` changes; non-Python files are listed as not scanned.
