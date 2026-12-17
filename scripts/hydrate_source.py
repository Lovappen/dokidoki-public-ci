#!/usr/bin/env python3
"""Hydrate private source archive into RUNNER_TEMP with minimal public output."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

from crypto_envelope import open_json

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REF_RE = re.compile(r"^refs/heads/[A-Za-z0-9._/-]+$")
EVENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ALLOWED_HOSTS = {"codeload.github.com", "api.github.com"}
MAX_AGE_SECONDS = 7200


def _fail(reason: str) -> None:
    sys.stderr.write(f"hydrate failed: {reason}\n")
    raise SystemExit(1)


def _validate_url(url: str) -> str:
    if not isinstance(url, str) or any(ch.isspace() for ch in url):
        _fail("invalid archive url")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.netloc.lower() not in ALLOWED_HOSTS:
        _fail("disallowed archive host")
    return url


def _download_file(url: str, dest: Path, headers: dict[str, str] | None = None) -> None:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=120) as resp:
        if resp.status != 200:
            raise urllib.error.HTTPError(url, resp.status, "unexpected status", resp.headers, None)
        with dest.open("wb") as fh:
            shutil.copyfileobj(resp, fh, length=1024 * 256)


def _download_archive(payload: dict, dest: Path) -> None:
    primary = _validate_url(payload.get("tarball_url", ""))
    try:
        _download_file(primary, dest, {"User-Agent": "isolated-ci-hydrator"})
        return
    except urllib.error.HTTPError as exc:
        token = os.environ.get("SOURCE_READ_TOKEN", "").strip()
        repo = payload.get("repo", "")
        sha = payload["sha"]
        if exc.code in (401, 403, 404, 410) and token and REPO_RE.fullmatch(repo):
            fallback = f"https://api.github.com/repos/{repo}/tarball/{sha}"
            _download_file(
                fallback,
                dest,
                {
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "isolated-ci-hydrator",
                },
            )
            return
        _fail(f"archive download HTTP {exc.code}")
    except Exception:
        _fail("archive download failed")


def _ensure_dir_mode(dir_path: Path, root_resolved: Path) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    current = dir_path
    while True:
        os.chmod(current, 0o755)
        if current == root_resolved or current.parent == current:
            break
        current = current.parent


def _safe_extract(archive_path: Path, target_dir: Path) -> None:
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    root_resolved = target_dir.resolve()
    os.chmod(root_resolved, 0o755)

    with tarfile.open(archive_path, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            parts = Path(member.name).parts
            if not parts or parts[0].startswith("/") or ".." in parts:
                _fail("unsafe archive path")
            rel_parts = parts[1:] if len(parts) > 1 else ()
            if not rel_parts:
                continue
            out_path = (root_resolved.joinpath(*rel_parts)).resolve()
            if not out_path.is_relative_to(root_resolved):
                _fail("archive traversal blocked")
            if member.islnk() or member.isdev() or member.isfifo():
                _fail("disallowed special entry in archive")
            if member.issym():
                link_target = Path(member.linkname)
                if link_target.is_absolute():
                    _fail("absolute symlink blocked")
                resolved_target = (out_path.parent / link_target).resolve()
                if not resolved_target.is_relative_to(root_resolved):
                    _fail("escaping symlink blocked")
                _ensure_dir_mode(out_path.parent, root_resolved)
                os.symlink(member.linkname, out_path)
            elif member.isdir():
                _ensure_dir_mode(out_path, root_resolved)
            elif member.isreg():
                _ensure_dir_mode(out_path.parent, root_resolved)
                src_fh = tf.extractfile(member)
                if src_fh is None:
                    _fail("missing regular file payload")
                with src_fh, out_path.open("wb") as dst_fh:
                    shutil.copyfileobj(src_fh, dst_fh)
                mode = stat.S_IMODE(member.mode)
                os.chmod(out_path, 0o755 if (mode & 0o111) else 0o644)


def _write_private_file(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def main() -> int:
    key = os.environ.get("DISPATCH_PAYLOAD_KEY", "").strip()
    token = os.environ.get("CI_PAYLOAD_ENC", "").strip()
    if not key or not token:
        _fail("missing payload credentials")

    try:
        payload = open_json(token, key)
    except Exception:
        _fail("envelope decryption failed")

    sha = payload.get("sha", "")
    ref = payload.get("ref", "")
    event = payload.get("event", "workflow_dispatch")
    ts = payload.get("ts")

    if not SHA_RE.fullmatch(sha):
        _fail("invalid commit identifier")
    if not REF_RE.fullmatch(ref):
        _fail("invalid ref format")
    if not EVENT_RE.fullmatch(event):
        _fail("invalid event format")
    if ts is not None:
        if not isinstance(ts, int) or abs(int(time.time()) - ts) > MAX_AGE_SECONDS:
            _fail("expired payload envelope")

    temp_dir = Path(os.environ.get("RUNNER_TEMP", "/tmp")).resolve()
    archive_path = temp_dir / "source.tar.gz"
    source_dir = temp_dir / "src"

    try:
        _download_archive(payload, archive_path)
        _safe_extract(archive_path, source_dir)
    finally:
        if archive_path.exists():
            archive_path.unlink()

    _write_private_file(temp_dir / "source_dir_path", str(source_dir))
    env_lines = [
        f"CI_SOURCE_SHA={shlex.quote(sha)}",
        f"CI_TARGET_REF={shlex.quote(ref)}",
        f"CI_TARGET_EVENT={shlex.quote(event)}",
    ]
    _write_private_file(temp_dir / "source.env", "\n".join(env_lines) + "\n")
    sys.stdout.write("[HYDRATE] ok\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
