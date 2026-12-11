# Security review reports

CI writes `security-review.md` and `security-review.json` here (uploaded as a workflow artifact).
The files in this folder are a **sample** generated from a demo PR with intentionally vulnerable code
(SQL injection, `shell=True`, hardcoded token, old Flask pin). Semgrep was unavailable in the environment that
generated the sample, so it is reported as unavailable (graceful failure). Real reports come from the GitHub Actions run.
