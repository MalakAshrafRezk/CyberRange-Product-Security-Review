"""Explainable heuristic validation, STRIDE mapping and conservative triage.

Nothing here proves exploitability: every result stays `pending` human review.
"""
from __future__ import annotations
import re
from pathlib import Path
from .models import Finding

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# (category, regex over rule+title+evidence+CWE, STRIDE list, reasoning, impact, remediation)
CATEGORIES = [
    ("dangerous-import", r"\bb40[1-9]\b|security implications associated with",
     ["Elevation of Privilege"],
     "Importing a risky module is only a notice; it matters only if the module is later used with untrusted input.",
     "None by itself; informational.",
     "Review where the module is used; no change needed for the import alone."),
    ("dependency", r"vulnerable dependency|pip-audit",
     ["Tampering", "Denial of Service", "Information Disclosure"],
     "A known advisory affects a pinned third-party package; the STRIDE effect depends on the advisory.",
     "Attackers may exploit the publicly known flaw in the library.",
     "Upgrade to a fixed version, re-run pip-audit and the test suite."),
    ("sql-injection", r"\bb608\b|sql[ _-]?injection|cwe-89|string-based query",
     ["Tampering", "Information Disclosure"],
     "Attacker-controlled input changes the SQL query: data can be modified (Tampering) or other rows read (Information Disclosure).",
     "Read, modify or delete database content; bypass authentication.",
     "Use parameterised queries (? placeholders); never build SQL with f-strings, % or +."),
    ("command-injection", r"\bb60[2-7]\b|shell=true|subprocess-shell|os\.system|command injection|cwe-78",
     ["Tampering", "Elevation of Privilege"],
     "Running OS commands with untrusted input lets an attacker execute commands with the application's privileges.",
     "Remote command execution on the server.",
     "Avoid shell=True; pass an argument list and validate input against an allow-list."),
    ("code-execution", r"\bb307\b|\bb102\b|\beval\(|\bexec\(|eval-detected|exec-detected",
     ["Elevation of Privilege", "Tampering"],
     "eval/exec on untrusted data is arbitrary code execution inside the application process.",
     "Full application compromise.",
     "Remove eval/exec; use ast.literal_eval or explicit parsing."),
    ("deserialization", r"\bb30[1-2]\b|\bb506\b|pickle|marshal|yaml\.load|cwe-502",
     ["Tampering", "Elevation of Privilege"],
     "Deserialising untrusted data can run attacker-supplied code.",
     "Remote code execution.",
     "Use JSON or yaml.safe_load; never unpickle untrusted data."),
    ("hardcoded-secret", r"\bb10[5-7]\b|hardcoded|hard-coded|cwe-798|secret_key",
     ["Information Disclosure", "Spoofing"],
     "A secret kept in source leaks through the repository; whoever holds it can forge sessions or impersonate users.",
     "Session forgery, account takeover, credential leakage.",
     "Load secrets from environment variables or a secret manager and rotate the exposed value."),
    ("debug-enabled", r"\bb201\b|debug=true|debug mode|werkzeug debugger|active debug",
     ["Information Disclosure", "Elevation of Privilege"],
     "The Flask debugger exposes stack traces and an interactive console.",
     "Source/config disclosure and possible remote code execution.",
     "Disable debug outside local development (read it from an environment variable)."),
    ("xss-template", r"\bb70[0-9]\b|\bxss\b|cross-site scripting|cwe-79|render_template_string|markup\(|autoescape|\|safe",
     ["Tampering", "Information Disclosure"],
     "Unescaped user content runs script in other users' browsers (page tampering, session or data theft).",
     "Stored or reflected XSS, session theft.",
     "Use auto-escaped templates; avoid |safe, Markup and render_template_string with user data."),
    ("path-traversal", r"path.traversal|directory traversal|cwe-22\b|send_file|send_from_directory|\.\./",
     ["Information Disclosure", "Tampering"],
     "User-controlled paths can escape the intended directory to read or overwrite files.",
     "Arbitrary file read or write on the server.",
     "Use secure_filename, resolve the path and verify it stays inside the base directory."),
    ("weak-crypto", r"\bb30[3-4]\b|\bb324\b|\bb50[1-2]\b|\bmd5\b|\bsha1\b|verify=false|weak hash",
     ["Information Disclosure", "Spoofing"],
     "Weak hashing or disabled TLS verification lets attackers recover secrets or impersonate peers.",
     "Password cracking, man-in-the-middle.",
     "Use werkzeug/bcrypt/argon2 password hashing and keep TLS verification on."),
    ("insecure-random", r"\bb311\b|standard pseudo-random",
     ["Spoofing"],
     "Predictable random values used for tokens or identifiers can be guessed.",
     "Token, flag or session prediction.",
     "Use the secrets module for security-sensitive values."),
    ("missing-timeout", r"\bb113\b|without timeout",
     ["Denial of Service"],
     "A network call without a timeout can hang workers indefinitely.",
     "Resource exhaustion and loss of availability.",
     "Set explicit timeouts on outbound requests."),
    ("insecure-temp-file", r"\bb108\b|/tmp",
     ["Tampering", "Information Disclosure"],
     "Predictable temp paths can be pre-created or read by other local users.",
     "File tampering or leakage.",
     "Use tempfile.NamedTemporaryFile or mkdtemp."),
    ("session-csrf", r"httponly|samesite|session.cookie|\bcsrf\b|cross-site request forgery",
     ["Spoofing", "Tampering"],
     "Weak cookie flags or missing CSRF protection let an attacker ride or steal a victim's session.",
     "Session hijacking, forged state-changing requests.",
     "Set HttpOnly/Secure/SameSite and add CSRF tokens."),
    ("authorization", r"authoriz|\bidor\b|\bbola\b|access control",
     ["Elevation of Privilege", "Information Disclosure"],
     "Missing ownership or role checks let a user act on or read another user's objects.",
     "Horizontal or vertical privilege escalation.",
     "Enforce server-side ownership and role checks on every object access."),
    ("dos", r"denial of service|resource exhaustion|redos",
     ["Denial of Service"],
     "The behaviour can consume disproportionate resources and disrupt availability.",
     "Service unavailability.",
     "Bound input sizes, add timeouts and rate limits."),
]

UNTRUSTED = re.compile(r"request\.(args|form|values|json|files|cookies|headers|data)|get_json\(|input\(")


def _text(f: Finding) -> str:
    md = f.metadata.get("metadata", {}) if isinstance(f.metadata, dict) else {}
    extra = ""
    if isinstance(md, dict):
        extra = " ".join(map(str, md.get("cwe", []))) + " " + " ".join(map(str, md.get("vulnerability_class", [])))
    return " ".join([f.title, f.explanation, f.rule_id, f.evidence, extra]).lower()


def _window(f: Finding, repo: Path | None) -> str:
    if repo is None or not f.line:
        return ""
    try:
        src = (repo / f.file_path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    lo, hi = max(1, f.line - 5), min(len(src), f.line + 5)
    return "\n".join(f"{n}: {src[n - 1]}" for n in range(lo, hi + 1))


def assess_context(f: Finding, category: str, window: str) -> tuple[str, str, str]:
    """Return (verdict, reason, confidence) from the code around the finding."""
    low = (window or f.evidence).lower()
    ev = f.evidence.lower()
    path = f.file_path.replace("\\", "/")
    tainted = bool(UNTRUSTED.search(window))
    near = " Untrusted request data appears nearby." if tainted else ""
    if "nosec" in low or "nosemgrep" in low:
        return "Likely false positive", "A scanner-suppression marker sits next to the code; verify its justification.", "low"
    if path.startswith("tests/") or "/tests/" in path or Path(path).name.startswith("test_"):
        return "Likely false positive", "The finding is in test code, not shipped application code.", "low"
    if category == "dangerous-import":
        return "Likely false positive", "Import-only notice; not a vulnerability unless the module is used with untrusted input.", "low"
    if category == "sql-injection":
        if re.search(r"f[\"']|\.format\(|%\s*[\(\w]|\"\s*\+|'\s*\+|\+\s*\w", ev):
            return "Actionable", "SQL text is built by formatting or concatenation." + near, "high" if tainted else "medium"
        if "?" in low and "execute(" in low:
            return "Likely false positive", "The query uses ? placeholders (parameterised).", "low"
    if category in ("command-injection", "code-execution", "deserialization"):
        if re.search(r"shell\s*=\s*true|os\.system|eval\(|exec\(|pickle\.loads", low):
            return "Actionable", "A dangerous call is present." + (near or " Confirm where its input comes from."), "high" if tainted else "medium"
    if category == "hardcoded-secret":
        if "os.environ" in ev or "getenv" in ev:
            return "Likely false positive", "The value is read from the environment, not hardcoded.", "low"
        return "Actionable", "A literal secret value appears in the changed source line.", "high"
    if category == "xss-template" and tainted:
        return "Actionable", "User-controlled data reaches a template/markup sink.", "high"
    if category == "dependency":
        return "Actionable", "A pinned dependency on a changed line has known advisories.", "high"
    return "Needs manual validation", "Heuristics cannot decide; trace the data flow, validation and framework protections." + near, f.confidence


def classify_finding(f: Finding, repo: Path | None = None) -> Finding:
    text = _text(f)
    match = next((c for c in CATEGORIES if re.search(c[1], text)), None)
    if match:
        category, _, stride, reason, impact, fix = match
        f.category = category
        f.stride, f.stride_reason = ", ".join(stride), reason
        f.impact = f.impact or impact
        f.remediation = f.remediation or fix
    else:
        category = "unclassified"
        f.stride = "Needs classification"
        f.stride_reason = "Scanner evidence does not map confidently to a STRIDE category; human classification is required."
        f.impact = f.impact or "Unknown; validate reachability and trust boundaries."
        f.remediation = f.remediation or "Inspect the flagged code and apply the framework's secure pattern, then add a regression test."
    sev = f.severity.lower()
    f.severity = sev if sev in SEVERITY_ORDER else "medium"
    conf = f.confidence.lower()
    f.confidence = conf if conf in {"high", "medium", "low"} else "medium"
    f.code_context = _window(f, repo)
    verdict, why, conf2 = assess_context(f, category, f.code_context)
    f.validation_status, f.validation_reason, f.confidence = verdict, why, conf2 if conf2 in {"high", "medium", "low"} else f.confidence
    if len(f.scanners) > 1 and f.confidence == "medium":
        f.confidence = "high"  # two independent scanners agree
    f.severity_rationale = (f"Scanner severity '{f.severity}' kept (category: {category}). "
                            "A human must confirm exploitability and business impact.")
    f.explanation = f.explanation or "A scanner rule matched this changed line; confirm control flow and reachability."
    f.human_review_status = "pending"
    return f


def analyze_findings(findings: list[Finding], repo: Path | str | None = None) -> list[Finding]:
    repo_path = Path(repo) if repo else None
    return [classify_finding(f, repo_path) for f in findings]
