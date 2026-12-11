"""Git diff parser: tracks only lines added in the PR's new-file version."""
from __future__ import annotations
import re
import subprocess
from pathlib import Path
from .models import ChangedFile

_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

def parse_unified_diff(diff_text: str) -> dict[str, ChangedFile]:
    changed: dict[str, ChangedFile] = {}
    current: ChangedFile | None = None
    old_line = new_line = 0
    in_hunk = False

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current, in_hunk = None, False
        elif line.startswith("rename from "):
            if current is None:
                current = ChangedFile(path="")
            current.old_path = line[len("rename from "):]
        elif line.startswith("rename to "):
            new_path = line[len("rename to "):]
            if current is None:
                current = ChangedFile(path=new_path, status="renamed")
            current.path, current.status = new_path, "renamed"
            changed[new_path] = current
        elif line.startswith("--- "):
            old = line[4:]
            if old.startswith("a/"):
                old = old[2:]
            if old == "/dev/null":
                old = None
            if current is None:
                current = ChangedFile(path="")
            if old:
                current.old_path = old
        elif line.startswith("+++ "):
            new = line[4:]
            if new.startswith("b/"):
                new = new[2:]
            if current is None:
                current = ChangedFile(path="")
            if new == "/dev/null":
                current.path = current.old_path or ""
                current.status = "deleted"
            else:
                current.path = new
                if current.status != "renamed":
                    current.status = "added" if current.old_path is None else "modified"
            if current.path:
                changed[current.path] = current
            in_hunk = False
        elif line.startswith("@@ "):
            match = _HUNK.match(line)
            if match and current:
                old_line, new_line = int(match.group(1)), int(match.group(3))
                in_hunk = True
            else:
                in_hunk = False
        elif in_hunk and current:
            if line.startswith("+") and not line.startswith("+++"):
                current.added_lines.add(new_line)
                new_line += 1
            elif line.startswith("-") and not line.startswith("---"):
                current.deleted_lines.add(old_line)
                old_line += 1
            elif line.startswith(" "):
                old_line += 1
                new_line += 1
    return changed

def get_changed_files(base: str, head: str = "HEAD", repo_path: str | Path = ".") -> dict[str, ChangedFile]:
    if not base.strip() or not head.strip():
        raise ValueError("Both base and head revisions are required.")
    try:
        proc = subprocess.run(
            ["git", "diff", "--no-ext-diff", "--unified=0", f"{base}...{head}", "--"],
            cwd=Path(repo_path), capture_output=True, text=True, timeout=90, check=False
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Git is not installed or not available on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("git diff timed out after 90 seconds.") from exc
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or "git diff failed.")
    return parse_unified_diff(proc.stdout)
