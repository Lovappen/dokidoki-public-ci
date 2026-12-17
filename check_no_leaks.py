#!/usr/bin/env python3
"""Zero-leak static scanner for the public isolated CI repository."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import subprocess
import sys

SALT = "public-ci-v1:"
BLOCKED_HASHES = {
    "01ef9fb8b223b5e4",
    "05b0bafd9bf7673a",
    "1fb0cd1fb7197763",
    "22abe8181c990270",
    "23a078333706ff72",
    "292172947bedb95b",
    "37f2ecdfb6bd7aaf",
    "41b401f4cf742887",
    "549f02142cf29f0d",
    "5d47145c51b41561",
    "67897e8b33cd4337",
    "79b7c73dae554974",
    "79fbc74c90d3b3ac",
    "7f9f56cafa6fb315",
    "84b0110a9dc34b16",
    "a7db1ca2a0087338",
    "b16894b022163244",
    "b6cb27b5edabbeb1",
    "beed97fb649d6506",
    "dbbd1324161f3165",
    "e0b2a3549dec5e99",
    "e37ac05d7cd9cc89",
    "e9d91b9facef313b",
    "ffaf1bec4090afe1",
}

FORBIDDEN_EXTS = {
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".mts",
    ".tsx",
    ".jsx",
    ".html",
    ".css",
    ".webp",
    ".png",
    ".jpg",
    ".jsonc",
    ".key",
    ".pem",
    ".sqlite",
}

SECRET_PATTERNS = [
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bCIENV1\.[A-Za-z0-9_-]{20,}"),
]

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._/-]{3,}")
PART_RE = re.compile(r"[a-z0-9][a-z0-9.-]{2,}|[0-9]{6,}")


def _digest(token: str) -> str:
    return hashlib.sha256((SALT + token).encode("utf-8")).hexdigest()[:16]


def _scan_text(label: str, text: str, errors: list[str]) -> None:
    for idx, ch in enumerate(text):
        if ord(ch) > 127:
            errors.append(f"{label}: non-ASCII byte sequence detected at offset {idx}")
            break

    for pat in SECRET_PATTERNS:
        if pat.search(text):
            errors.append(f"{label}: matches high-risk secret pattern ({pat.pattern})")

    lowered = text.lower()
    seen: set[str] = set()
    for m in TOKEN_RE.finditer(lowered):
        seen.add(m.group(0))
    for m in PART_RE.finditer(lowered):
        seen.add(m.group(0))
    for tok in seen:
        if _digest(tok) in BLOCKED_HASHES:
            errors.append(f"{label}: blocked identifier hash {_digest(tok)}")


def _check_workflows(root: Path, errors: list[str]) -> None:
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        errors.append("missing .github/workflows directory")
        return
    ymls = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
    if not ymls:
        errors.append("no workflow files found")
        return
    for wf in ymls:
        content = wf.read_text(encoding="utf-8")
        rel = wf.relative_to(root).as_posix()
        if "workflow_dispatch" not in content:
            errors.append(f"{rel}: must use workflow_dispatch")
        for forbidden_trigger in ("pull_request:", "pull_request_target:", "\n  push:", "\n  schedule:"):
            if forbidden_trigger in content:
                errors.append(f"{rel}: forbidden trigger {forbidden_trigger.strip()}")
        for required_guard in ("!github.event.repository.fork", "runner.debug == ''"):
            if required_guard not in content:
                errors.append(f"{rel}: missing guard {required_guard}")
        for forbidden_action in ("actions/upload-artifact", "actions/cache"):
            if forbidden_action in content:
                errors.append(f"{rel}: forbidden action {forbidden_action}")


def _collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if ".git" in rel.parts or "__pycache__" in rel.parts:
            continue
        ignored = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "-q", str(rel)],
            check=False,
        ).returncode == 0
        if ignored:
            continue
        files.append(path)
    return files


def _check_git_history(root: Path, errors: list[str]) -> None:
    has_commits = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0
    if not has_commits:
        return
    log_out = subprocess.check_output(
        ["git", "-C", str(root), "log", "--all", "-p", "--no-color"],
        text=True,
        errors="replace",
    )
    _scan_text("git-history", log_out, errors)


def main() -> int:
    root = Path(__file__).resolve().parent
    errors: list[str] = []

    for path in _collect_files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() in FORBIDDEN_EXTS:
            errors.append(f"{rel}: forbidden file extension {path.suffix}")
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"{rel}: binary or non-UTF-8 file forbidden")
            continue
        _scan_text(rel, text, errors)

    _check_workflows(root, errors)
    _check_git_history(root, errors)

    if errors:
        for err in errors:
            sys.stderr.write(f"LEAK/POLICY CHECK FAILED: {err}\n")
        return 1

    sys.stdout.write("check_no_leaks: clean (0 issues)\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
