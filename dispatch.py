#!/usr/bin/env python3
"""Encrypt source metadata + pre-signed tarball redirect URL and trigger CI."""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent / "scripts"))
from crypto_envelope import seal_json  # noqa: E402

SLUG_RE = re.compile(r"[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _run(cmd: list[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        msg = proc.stderr.strip() or proc.stdout.strip() or "command failed"
        safe_cmd = [
            "payload_enc=<redacted>" if arg.startswith("payload_enc=") else arg
            for arg in cmd
        ]
        raise RuntimeError(f"{' '.join(safe_cmd)}: {msg}")
    return proc.stdout.strip()


def _resolve_repo_slug(repo_dir: Path) -> str:
    remote_url = _run(["git", "-C", str(repo_dir), "remote", "get-url", "origin"])
    match = SLUG_RE.search(remote_url)
    if not match:
        raise RuntimeError(f"Could not parse origin remote in {repo_dir}")
    return match.group(1)


class _NoRedirectHandler(http.client.HTTPSConnection):
    pass


def _mint_tarball_url(source_repo: str, sha: str) -> str:
    token = _run(["gh", "auth", "token"])
    conn = http.client.HTTPSConnection("api.github.com", timeout=30)
    try:
        conn.request(
            "GET",
            f"/repos/{source_repo}/tarball/{sha}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "isolated-ci-dispatcher",
            },
        )
        resp = conn.getresponse()
        resp.read()
        location = resp.getheader("Location")
        if resp.status not in (301, 302, 303, 307, 308) or not location:
            raise RuntimeError(f"Tarball URL request returned HTTP {resp.status}")
        parsed = urllib.parse.urlparse(location)
        if parsed.scheme != "https" or not parsed.netloc:
            raise RuntimeError("Invalid redirect Location returned by GitHub API")
        return location
    finally:
        conn.close()


def _list_run_ids(ci_repo: str) -> set[int]:
    raw = _run(
        [
            "gh",
            "run",
            "list",
            "--repo",
            ci_repo,
            "--workflow",
            "ci.yml",
            "--limit",
            "10",
            "--json",
            "databaseId",
        ]
    )
    items = json.loads(raw or "[]")
    return {int(item["databaseId"]) for item in items}


def main() -> int:
    parser = argparse.ArgumentParser(description="Dispatch an isolated CI run.")
    parser.add_argument("--source-dir", required=True, help="Local checkout of the source repository")
    parser.add_argument("--ref", help="Target branch name (defaults to current branch)")
    parser.add_argument("--sha", help="Target 40-char commit SHA (defaults to HEAD)")
    parser.add_argument("--lane", choices=("verify", "staging", "pocket-audit"), default="verify")
    parser.add_argument("--key-file", help="Path to file containing DISPATCH_PAYLOAD_KEY")
    parser.add_argument("--ci-repo", help="Public CI repo slug (defaults to this repository origin)")
    parser.add_argument("--watch", action="store_true", help="Watch workflow run until completion")
    args = parser.parse_args()

    source_dir = Path(args.source_dir).resolve()
    if not (source_dir / ".git").exists():
        raise RuntimeError(f"Not a git repository: {source_dir}")

    ci_root = Path(__file__).resolve().parent
    ci_repo = args.ci_repo or _resolve_repo_slug(ci_root)
    source_repo = _resolve_repo_slug(source_dir)

    branch = args.ref or _run(["git", "-C", str(source_dir), "branch", "--show-current"])
    if branch.startswith("refs/heads/"):
        ref = branch
    else:
        ref = f"refs/heads/{branch}"

    target_rev = args.sha or "HEAD"
    sha = _run(["git", "-C", str(source_dir), "rev-parse", target_rev])
    if not SHA_RE.fullmatch(sha):
        raise RuntimeError(f"Invalid commit SHA: {sha}")

    # Confirm commit exists remotely before generating tarball URL.
    remote_sha = _run(["gh", "api", f"repos/{source_repo}/commits/{sha}", "--jq", ".sha"])
    if remote_sha != sha:
        raise RuntimeError(f"Commit {sha} not available on remote repository")

    key = os.environ.get("DISPATCH_PAYLOAD_KEY", "").strip()
    if not key:
        key_path = Path(args.key_file) if args.key_file else (source_dir / ".local" / "dev" / "public-ci.key")
        if not key_path.exists():
            raise RuntimeError(f"Missing dispatch key file: {key_path}")
        key = key_path.read_text(encoding="utf-8").strip()

    tarball_url = _mint_tarball_url(source_repo, sha)
    payload = {
        "repo": source_repo,
        "sha": sha,
        "ref": ref,
        "event": "push" if args.lane == "staging" else "workflow_dispatch",
        "tarball_url": tarball_url,
        "ts": int(time.time()),
    }
    payload_enc = seal_json(payload, key)

    before_ids = _list_run_ids(ci_repo)
    _run(
        [
            "gh",
            "workflow",
            "run",
            "ci.yml",
            "--repo",
            ci_repo,
            "--ref",
            "main",
            "-f",
            f"payload_enc={payload_enc}",
            "-f",
            f"lane={args.lane}",
        ]
    )

    run_id = None
    for _ in range(15):
        after_ids = _list_run_ids(ci_repo)
        created = sorted(after_ids - before_ids, reverse=True)
        if created:
            run_id = created[0]
            break
        time.sleep(2)

    if run_id is None:
        print(f"Dispatched {args.lane} run on {ci_repo} (run ID pending).")
        return 0

    print(f"https://github.com/{ci_repo}/actions/runs/{run_id}")
    if args.watch:
        proc = subprocess.run(
            ["gh", "run", "watch", str(run_id), "--repo", ci_repo, "--exit-status"],
            check=False,
        )
        return proc.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
