#!/usr/bin/env python3
"""Sync caller workflow SHA pins, kit_ref inputs, and Go patch versions across bonjoski repos.

Security invariants:
  1. Zero external dependencies (Python 3 stdlib only).
  2. Strict HTTPS + exact host allowlists on api.github.com (<= 4 MiB) and go.dev (<= 2 MiB)
     with per-hop redirect validation and no embedded credentials.
  3. Fail-closed target verification: resolves bonjoski/.github main HEAD SHA and requires
     GitHub commit.verification.verified == true before proposing any caller pin updates.
  4. Reuses validate_bom_artifacts / install_bonjoski_tool full-ancestor dir_fd + O_NOFOLLOW
     confinement for local workflow reads and atomic writes.
  5. Never auto-pushes to protected default branches or auto-merges; opens reviewable PRs
     on branch `chore/sync-caller-pins` with git auth passed strictly via GIT_CONFIG_* env vars.
  6. Public-only default discovery (`GET /users/bonjoski/repos?type=public`) with zero hardcoded
     private repository references.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import install_bonjoski_tool as installer  # noqa: E402
import sync_pinned_tools as tool_syncer  # noqa: E402
import validate_bom_artifacts as bom_validator  # noqa: E402

_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,99}$")
_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_GO_DL_VERSION_RE = re.compile(r"^go([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$")
_GO_VALUE_RE = re.compile(
    r"^(\s*(?:go_version|go-version)\s*:\s*['\"]?)([0-9]+\.[0-9]+(?:\.[0-9]+)?)(['\"]?(?:\s*#.*)?)$"
)
_USES_DOTGITHUB_RE = re.compile(
    r"^(\s*(?:-\s*)?uses\s*:\s*['\"]?bonjoski/\.github/\.github/workflows/([A-Za-z0-9_.-]+)\.ya?ml@)"
    r"([0-9a-f]{40})(['\"]?(?:\s*#.*)?)$"
)
_GO_OVERRIDE_RE = re.compile(r"^(?:go)?([0-9]+)\.([0-9]+)\.([0-9]+)$")
_KIT_REF_ANY_RE = re.compile(r"^\s*kit_ref\s*:")
_KIT_REF_SCALAR_RE = re.compile(
    r"""^(\s*kit_ref\s*:\s*)(?:"([0-9a-f]{40}|main|)"|'([0-9a-f]{40}|main|)'|([0-9a-f]{40}|main))(\s*(?:#.*)?)$"""
)
_BLOCK_SCALAR_START_RE = re.compile(r"^[^#]*:\s*[|>][+-]?\d*(?:\s+#.*)?$")
_REPO_DOTGITHUB_RE = re.compile(r"^\s*repository\s*:\s*['\"]?bonjoski/\.github['\"]?\s*(?:#.*)?$")
_REF_SHA40_RE = re.compile(r"^(\s*ref\s*:\s*['\"]?)([0-9a-f]{40})(['\"]?(?:\s*#.*)?)$")
_WITH_KEY_RE = re.compile(r"^(\s*)with\s*:\s*(?:#.*)?$")
_JOBS_HEADER_RE = re.compile(r"^jobs\s*:\s*(?:#.*)?$")

_KIT_REF_WORKFLOWS = frozenset(
    {
        "bom-artifact",
        "bom-release",
        "paved-road-pr",
        "paved-road-release",
    }
)
_MAX_WORKFLOW_BYTES = 1024 * 1024  # 1 MiB cap per workflow YAML
_MAX_GO_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB cap on go.dev JSON
_DEFAULT_PR_BRANCH = "chore/sync-caller-pins"


class PinSyncError(ValueError):
    """Raised when pin verification, API validation, or YAML safety checks fail closed."""


class _GoDevRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Restrict go.dev redirects strictly to HTTPS on go.dev (default port)."""

    max_redirections = 3

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or (parsed.netloc or "").lower() != "go.dev":
            raise PinSyncError(f"Refusing untrusted go.dev redirect: {newurl!r}")
        if parsed.username is not None or parsed.password is not None:
            raise PinSyncError(f"Refusing go.dev redirect with credentials: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def validate_repo_name(name: str) -> str:
    """Validate a single-segment GitHub repository name."""
    cleaned = name.strip()
    if cleaned in (".", "..") or not _SAFE_REPO_RE.match(cleaned) or ".." in cleaned:
        raise PinSyncError(f"Invalid repository name: {name!r}")
    return cleaned


def validate_branch_name(branch: str) -> str:
    """Validate a safe git branch name without traversal or option injection."""
    cleaned = branch.strip()
    if (
        not _SAFE_BRANCH_RE.match(cleaned)
        or cleaned.startswith("-")
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or ".." in cleaned
        or "//" in cleaned
    ):
        raise PinSyncError(f"Invalid branch name: {branch!r}")
    return cleaned


def _github_api_request(
    method: str,
    path: str,
    token: str | None = None,
    body: dict[str, Any] | None = None,
) -> Any:
    """Execute a bounded HTTPS request against api.github.com and decode JSON."""
    if not path.startswith("/"):
        raise PinSyncError(f"Invalid GitHub API relative path: {path!r}")
    url = f"https://api.github.com{path}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "bonjoski-caller-pins-sync/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(tool_syncer._GitHubAPIRedirectHandler())
    with opener.open(req, timeout=30) as resp:
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        parsed = urllib.parse.urlparse(final_url)
        if parsed.scheme != "https" or (parsed.netloc or "").lower() != "api.github.com":
            raise PinSyncError(f"Refusing untrusted API final URL: {final_url!r}")
        raw = resp.read(tool_syncer._MAX_API_BYTES + 1)
        if len(raw) > tool_syncer._MAX_API_BYTES:
            raise PinSyncError(f"GitHub API payload exceeds {tool_syncer._MAX_API_BYTES} bytes for {path}")

    return json.loads(raw.decode("utf-8"))


def resolve_verified_kit_head(
    token: str | None = None,
    *,
    kit_sha: str | None = None,
) -> str:
    """Resolve bonjoski/.github main HEAD SHA and verify its GitHub cryptographic signature."""
    if kit_sha is not None:
        sha = kit_sha.strip().lower()
        if not _SHA40_RE.match(sha):
            raise PinSyncError(f"Invalid --kit-sha {kit_sha!r}; expected 40-char lowercase hex SHA")
    else:
        ref_obj = _github_api_request("GET", "/repos/bonjoski/.github/git/ref/heads/main", token=token)
        if not isinstance(ref_obj, dict):
            raise PinSyncError("Unexpected non-object response for bonjoski/.github main ref")
        obj = ref_obj.get("object")
        if not isinstance(obj, dict) or obj.get("type") != "commit":
            raise PinSyncError(f"bonjoski/.github main ref does not target a commit: {obj!r}")
        sha = str(obj.get("sha", "")).strip().lower()
        if not _SHA40_RE.match(sha):
            raise PinSyncError(f"Invalid commit SHA from bonjoski/.github main ref: {sha!r}")

    commit_obj = _github_api_request("GET", f"/repos/bonjoski/.github/commits/{sha}", token=token)
    if not isinstance(commit_obj, dict):
        raise PinSyncError(f"Unexpected commit payload for bonjoski/.github@{sha}")
    ver = (
        commit_obj.get("commit", {}).get("verification")
        if isinstance(commit_obj.get("commit"), dict)
        else None
    )
    if not isinstance(ver, dict) or ver.get("verified") is not True:
        reason = ver.get("reason") if isinstance(ver, dict) else "missing"
        raise PinSyncError(
            f"Refusing unverified bonjoski/.github commit {sha} (verification.verified!=true, reason={reason!r})"
        )
    return sha


def fetch_latest_go_patches() -> dict[tuple[int, int], tuple[int, int, int]]:
    """Fetch stable Go release versions from go.dev and return latest patch per (major, minor)."""
    url = "https://go.dev/dl/?mode=json"
    req = urllib.request.Request(url, headers={"User-Agent": "bonjoski-caller-pins-sync/1.0"})
    opener = urllib.request.build_opener(_GoDevRedirectHandler())
    with opener.open(req, timeout=30) as resp:
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        parsed = urllib.parse.urlparse(final_url)
        if parsed.scheme != "https" or (parsed.netloc or "").lower() != "go.dev":
            raise PinSyncError(f"Refusing untrusted go.dev final URL: {final_url!r}")
        raw = resp.read(_MAX_GO_JSON_BYTES + 1)
        if len(raw) > _MAX_GO_JSON_BYTES:
            raise PinSyncError(f"go.dev JSON payload exceeds {_MAX_GO_JSON_BYTES} bytes")

    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, list):
        raise PinSyncError("Unexpected non-list response from go.dev/dl/?mode=json")

    by_minor: dict[tuple[int, int], tuple[int, int, int]] = {}
    for entry in payload:
        if not isinstance(entry, dict) or entry.get("stable") is not True:
            continue
        ver_str = str(entry.get("version", "")).strip()
        m = _GO_DL_VERSION_RE.match(ver_str)
        if not m:
            continue
        maj, min_v, patch_v = int(m.group(1)), int(m.group(2)), int(m.group(3) or "0")
        key = (maj, min_v)
        ver_tuple = (maj, min_v, patch_v)
        if key not in by_minor or ver_tuple > by_minor[key]:
            by_minor[key] = ver_tuple

    if not by_minor:
        raise PinSyncError("No stable Go releases found in go.dev/dl/?mode=json")
    return by_minor


def parse_go_version_override(version_str: str) -> dict[tuple[int, int], tuple[int, int, int]]:
    """Parse an explicit ASCII X.Y.Z Go version string into a single-minor lookup map."""
    m = _GO_OVERRIDE_RE.match(version_str.strip())
    if not m:
        raise PinSyncError(f"Invalid --go-version {version_str!r}; expected X.Y.Z (e.g. 1.27.5)")
    maj, min_v, patch_v = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return {(maj, min_v): (maj, min_v, patch_v)}


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _is_code_line(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def sync_workflow_text(
    text: str,
    kit_sha: str,
    go_patches: dict[tuple[int, int], tuple[int, int, int]] | None = None,
    *,
    inject_kit_ref: bool = True,
) -> tuple[str, list[str]]:
    """Update bonjoski/.github SHA pins, kit_ref inputs, checkout refs, and Go patch versions."""
    if not _SHA40_RE.match(kit_sha):
        raise PinSyncError(f"Invalid kit SHA {kit_sha!r}")

    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    changes: list[str] = []

    in_jobs = False
    block_scalar_indent: int | None = None
    pending_kit_ref_indent: int | None = None
    with_active = False
    with_indent = -1
    with_line_out_idx = -1
    with_first_child_indent: int | None = None
    with_saw_kit_ref = False

    checkout_dotgithub_indent: int | None = None

    def _finalize_with_block() -> None:
        nonlocal with_active, with_indent, with_line_out_idx, with_first_child_indent, with_saw_kit_ref
        if (
            with_active
            and inject_kit_ref
            and not with_saw_kit_ref
            and with_line_out_idx >= 0
            and with_first_child_indent is not None
        ):
            newline = "\r\n" if out_lines[with_line_out_idx].endswith("\r\n") else "\n"
            injected = f"{' ' * with_first_child_indent}kit_ref: \"{kit_sha}\"{newline}"
            out_lines.insert(with_line_out_idx + 1, injected)
            changes.append(f"kit_ref: (missing) -> {kit_sha[:7]}")
        with_active = False
        with_indent = -1
        with_line_out_idx = -1
        with_first_child_indent = None
        with_saw_kit_ref = False

    for raw_line in lines:
        line_ending = "\r\n" if raw_line.endswith("\r\n") else ("\n" if raw_line.endswith("\n") else "")
        body = raw_line[: len(raw_line) - len(line_ending)] if line_ending else raw_line

        if not in_jobs:
            if _JOBS_HEADER_RE.match(body):
                in_jobs = True
            out_lines.append(raw_line)
            continue

        code = _is_code_line(body)
        indent = _line_indent(body) if code else 0

        if block_scalar_indent is not None:
            if code and indent <= block_scalar_indent:
                block_scalar_indent = None
            else:
                out_lines.append(body + line_ending)
                continue

        if code:
            if with_active:
                if indent <= with_indent:
                    _finalize_with_block()
                elif with_first_child_indent is None:
                    with_first_child_indent = indent

            if pending_kit_ref_indent is not None and indent < pending_kit_ref_indent:
                pending_kit_ref_indent = None

            if checkout_dotgithub_indent is not None:
                stripped = body.lstrip(" ")
                if indent < checkout_dotgithub_indent or (
                    stripped.startswith("- ") and indent <= checkout_dotgithub_indent
                ):
                    checkout_dotgithub_indent = None

        # 1. `uses: bonjoski/.github/.github/workflows/<wf>.yml@<40-hex>`
        uses_m = _USES_DOTGITHUB_RE.match(body)
        if uses_m:
            prefix, wf_name, old_sha, suffix = uses_m.groups()
            if wf_name in _KIT_REF_WORKFLOWS:
                pending_kit_ref_indent = indent
            else:
                pending_kit_ref_indent = None
            if old_sha != kit_sha:
                body = f"{prefix}{kit_sha}{suffix}"
                changes.append(f"{wf_name}.yml: {old_sha[:7]} -> {kit_sha[:7]}")
            out_lines.append(body + line_ending)
            continue

        # 2. `with:` immediately inside a `bonjoski/.github` reusable workflow job
        if pending_kit_ref_indent is not None and code:
            with_m = _WITH_KEY_RE.match(body)
            if with_m and indent == pending_kit_ref_indent:
                with_active = True
                with_indent = indent
                with_line_out_idx = len(out_lines)
                with_first_child_indent = None
                with_saw_kit_ref = False
                pending_kit_ref_indent = None
                out_lines.append(body + line_ending)
                continue

        # 3. `kit_ref:` inside `with:` (40-hex SHA, "main", or empty `""` / `''`)
        if code and _KIT_REF_ANY_RE.match(body):
            if with_active:
                with_saw_kit_ref = True
            kit_m = _KIT_REF_SCALAR_RE.match(body)
            if kit_m:
                prefix, dq_val, sq_val, uq_val, suffix = kit_m.groups()
                if dq_val is not None:
                    old_val, quote = dq_val, '"'
                elif sq_val is not None:
                    old_val, quote = sq_val, "'"
                else:
                    old_val, quote = uq_val or "", '"'
                if old_val != kit_sha:
                    body = f"{prefix}{quote}{kit_sha}{quote}{suffix}"
                    label = old_val[:7] if old_val else "(empty)"
                    changes.append(f"kit_ref: {label} -> {kit_sha[:7]}")
            out_lines.append(body + line_ending)
            continue

        # 4. `actions/checkout` block with `repository: bonjoski/.github` + `ref: <40-hex>`
        if code and _REPO_DOTGITHUB_RE.match(body):
            checkout_dotgithub_indent = indent
            out_lines.append(body + line_ending)
            continue

        if checkout_dotgithub_indent is not None and code:
            ref_m = _REF_SHA40_RE.match(body)
            if ref_m:
                prefix, old_sha, suffix = ref_m.groups()
                if old_sha != kit_sha:
                    body = f"{prefix}{kit_sha}{suffix}"
                    changes.append(f"checkout ref: {old_sha[:7]} -> {kit_sha[:7]}")
                out_lines.append(body + line_ending)
                continue

        # 5. `go_version:` / `go-version:` patch alignment within same minor series
        if go_patches and code:
            go_m = _GO_VALUE_RE.match(body)
            if go_m:
                prefix, cur_ver, suffix = go_m.groups()
                parts = cur_ver.split(".")
                maj, min_v = int(parts[0]), int(parts[1])
                cur_patch = int(parts[2]) if len(parts) == 3 else -1
                cur_tuple = (maj, min_v, cur_patch)
                target_tuple = go_patches.get((maj, min_v))
                if target_tuple is not None and target_tuple > cur_tuple:
                    new_ver = f"{target_tuple[0]}.{target_tuple[1]}.{target_tuple[2]}"
                    body = f"{prefix}{new_ver}{suffix}"
                    changes.append(f"go_version: {cur_ver} -> {new_ver}")
                out_lines.append(body + line_ending)
                continue

        if code and _BLOCK_SCALAR_START_RE.match(body):
            block_scalar_indent = indent

        out_lines.append(body + line_ending)

    _finalize_with_block()
    return "".join(out_lines), changes


def _validate_workflow_content(text: str, rel_name: str) -> None:
    """Validate modified workflow YAML syntax and Paved-Road security invariants."""
    try:
        import test_paved_road_kit as kit_tests  # noqa: PLC0415

        errs = kit_tests.audit_workflow_yaml_text(text, filename=rel_name)
        if errs:
            raise PinSyncError(f"Workflow security audit failed for {rel_name}: {'; '.join(errs)}")
    except ImportError:
        pass

    ruby_bin = shutil.which("ruby")
    if ruby_bin:
        ruby_check = (
            "require 'yaml'; src = $stdin.read; doc = Psych.parse(src); "
            "abort('Empty YAML') unless doc; "
            "check = lambda { |n| "
            "  if n.is_a?(Psych::Nodes::Mapping); "
            "    keys = []; "
            "    n.children.each_slice(2) { |k, v| "
            "      ks = k.respond_to?(:value) ? k.value.to_s : ''; "
            "      abort('Duplicate kit_ref key') if ks == 'kit_ref' && keys.include?('kit_ref'); "
            "      keys << ks; check.call(v); "
            "    }; "
            "  elsif n.respond_to?(:children) && n.children; "
            "    n.children.each { |c| check.call(c) }; "
            "  end "
            "}; "
            "check.call(doc); YAML.safe_load(src)"
        )
        proc = subprocess.run(
            [ruby_bin, "-ryaml", "-e", ruby_check],
            input=text,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise PinSyncError(f"Invalid YAML syntax in {rel_name}: {proc.stderr.strip()}")


def sync_local_repo(
    repo_dir: Path,
    kit_sha: str,
    go_patches: dict[tuple[int, int], tuple[int, int, int]] | None,
    *,
    write: bool = False,
    inject_kit_ref: bool = True,
) -> dict[str, list[str]]:
    """Scan and optionally update .github/workflows/*.y*ml in a local repository checkout."""
    dotgithub_dir = repo_dir / ".github"
    workflows_dir = dotgithub_dir / "workflows"
    if not dotgithub_dir.is_symlink() and not workflows_dir.is_symlink() and not workflows_dir.exists():
        return {}
    wf_dir_fd = bom_validator._open_dir_chain_nofollow(workflows_dir, create=False)
    try:
        wf_files = sorted(
            p for p in workflows_dir.iterdir() if p.suffix.lower() in (".yml", ".yaml")
        )
    finally:
        os.close(wf_dir_fd)
    file_changes: dict[str, list[str]] = {}
    for wf_path in wf_files:
        raw_bytes = bom_validator.read_regular_file_nofollow(wf_path, max_bytes=_MAX_WORKFLOW_BYTES)
        original = raw_bytes.decode("utf-8")
        updated, changes = sync_workflow_text(
            original,
            kit_sha,
            go_patches,
            inject_kit_ref=inject_kit_ref,
        )
        if not changes:
            continue
        rel = wf_path.relative_to(repo_dir).as_posix()
        _validate_workflow_content(updated, rel)
        file_changes[rel] = changes
        if write:
            parent_fd = bom_validator._open_dir_chain_nofollow(wf_path.parent, create=False)
            try:
                installer._write_file_atomic_dirfd(parent_fd, wf_path.name, updated.encode("utf-8"), 0o644)
            finally:
                os.close(parent_fd)

    return file_changes


def list_public_bonjoski_repos(
    token: str | None = None,
    *,
    include_self: bool = False,
) -> list[dict[str, str]]:
    """Discover non-archived, non-fork public repositories under bonjoski via GitHub API."""
    repos: list[dict[str, str]] = []
    for page in range(1, 11):
        batch = _github_api_request(
            "GET",
            f"/users/bonjoski/repos?type=public&per_page=100&page={page}",
            token=token,
        )
        if not isinstance(batch, list):
            raise PinSyncError("Unexpected non-list response from /users/bonjoski/repos")
        if not batch:
            break
        for item in batch:
            if not isinstance(item, dict):
                continue
            if item.get("archived") or item.get("disabled") or item.get("fork"):
                continue
            name = validate_repo_name(str(item.get("name", "")))
            if name == ".github" and not include_self:
                continue
            default_branch = validate_branch_name(str(item.get("default_branch", "main")))
            repos.append({"name": name, "default_branch": default_branch})
        if len(batch) < 100:
            break
    repos.sort(key=lambda r: r["name"])
    return repos


def fetch_remote_repo_workflows(
    repo: str,
    branch: str,
    token: str | None = None,
) -> dict[str, str]:
    """Fetch .github/workflows/*.y*ml contents for bonjoski/<repo> via api.github.com."""
    repo = validate_repo_name(repo)
    branch = validate_branch_name(branch)
    encoded_branch = urllib.parse.quote(branch, safe="")
    try:
        entries = _github_api_request(
            "GET",
            f"/repos/bonjoski/{repo}/contents/.github/workflows?ref={encoded_branch}",
            token=token,
        )
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {}
        raise

    if not isinstance(entries, list):
        return {}

    workflows: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("type") != "file":
            continue
        name = str(entry.get("name", ""))
        if not (name.endswith(".yml") or name.endswith(".yaml")) or "/" in name or ".." in name:
            continue
        encoded_name = urllib.parse.quote(name, safe="")
        file_obj = _github_api_request(
            "GET",
            f"/repos/bonjoski/{repo}/contents/.github/workflows/{encoded_name}?ref={encoded_branch}",
            token=token,
        )
        if not isinstance(file_obj, dict) or file_obj.get("encoding") != "base64":
            raise PinSyncError(f"Unexpected workflow content payload for {repo}/.github/workflows/{name}")
        raw_b64 = str(file_obj.get("content", "")).replace("\n", "")
        decoded = base64.b64decode(raw_b64.encode("ascii"))
        if len(decoded) > _MAX_WORKFLOW_BYTES:
            raise PinSyncError(f"Remote workflow {repo}/.github/workflows/{name} exceeds {_MAX_WORKFLOW_BYTES} bytes")
        workflows[f".github/workflows/{name}"] = decoded.decode("utf-8")
    return workflows


def _run_git(
    args: list[str],
    *,
    cwd: Path | None = None,
    token: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    if token:
        auth_b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {auth_b64}"
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=check,
    )


def _build_pr_body(
    repo: str,
    kit_sha: str,
    file_changes: dict[str, list[str]],
    go_patches: dict[tuple[int, int], tuple[int, int, int]] | None,
) -> str:
    lines = [
        f"Automated lockstep pin synchronization for `bonjoski/{repo}` via `bonjoski/.github` (`scripts/sync_caller_pins.py`).",
        "",
        f"- **Verified `bonjoski/.github` `main` SHA:** `{kit_sha}` (GitHub commit signature verified)",
    ]
    if go_patches:
        summary_go = ", ".join(f"{v[0]}.{v[1]}.{v[2]}" for _, v in sorted(go_patches.items(), reverse=True))
        lines.append(f"- **Latest stable Go patch alignment:** `{summary_go}`")
    lines.extend(["", "### Updated Workflow Pins", ""])
    for rel_path, changes in sorted(file_changes.items()):
        lines.append(f"- `{rel_path}`: " + "; ".join(changes))
    lines.extend(
        [
            "",
            "---",
            "_Reviewable PR opened automatically by `sync-caller-pins` (never pushes directly to protected default branch)._",
        ]
    )
    return "\n".join(lines)


def open_or_update_repo_pr(
    repo: str,
    default_branch: str,
    kit_sha: str,
    go_patches: dict[tuple[int, int], tuple[int, int, int]] | None,
    *,
    token: str,
    pr_branch: str = _DEFAULT_PR_BRANCH,
    inject_kit_ref: bool = True,
) -> tuple[str, dict[str, list[str]]]:
    """Clone drifting repo, commit updated pins, push with lease, and open/update a PR."""
    repo = validate_repo_name(repo)
    default_branch = validate_branch_name(default_branch)
    pr_branch = validate_branch_name(pr_branch)
    remote_url = f"https://github.com/bonjoski/{repo}.git"

    with tempfile.TemporaryDirectory(prefix=f"sync-pins-{repo}-") as tmp:
        workdir = Path(tmp) / repo
        _run_git(
            ["clone", "--depth", "1", "--branch", default_branch, "--single-branch", remote_url, str(workdir)],
            token=token,
        )
        _run_git(["checkout", "-B", pr_branch], cwd=workdir)
        file_changes = sync_local_repo(
            workdir,
            kit_sha,
            go_patches,
            write=True,
            inject_kit_ref=inject_kit_ref,
        )
        if not file_changes:
            return "clean", {}

        _run_git(["config", "user.name", "github-actions[bot]"], cwd=workdir)
        _run_git(
            ["config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"],
            cwd=workdir,
        )
        _run_git(["add", "--", ".github/workflows"], cwd=workdir)
        short_sha = kit_sha[:7]
        _run_git(
            ["commit", "-m", f"chore(ci): sync bonjoski/.github pins ({short_sha})"],
            cwd=workdir,
        )

        open_prs = _github_api_request(
            "GET",
            f"/repos/bonjoski/{repo}/pulls?state=open&head=bonjoski:{urllib.parse.quote(pr_branch, safe='')}",
            token=token,
        )
        existing_pr = open_prs[0] if isinstance(open_prs, list) and open_prs else None

        ls_proc = _run_git(["ls-remote", "origin", f"refs/heads/{pr_branch}"], cwd=workdir, token=token)
        remote_oid = ls_proc.stdout.strip().split()[0] if ls_proc.stdout.strip() else ""
        if remote_oid:
            if not _SHA40_RE.match(remote_oid):
                raise PinSyncError(f"Unexpected remote OID for {repo}:{pr_branch}: {remote_oid!r}")
            _run_git(["fetch", "--depth", "1", "origin", pr_branch], cwd=workdir, token=token)
            diff_proc = _run_git(
                ["diff", "--quiet", "HEAD", "FETCH_HEAD", "--", ".github/workflows"],
                cwd=workdir,
                check=False,
            )
            if diff_proc.returncode == 0 and existing_pr:
                return f"unchanged (#{existing_pr['number']})", file_changes
            lease_arg = f"--force-with-lease={pr_branch}:{remote_oid}"
        else:
            lease_arg = f"--force-with-lease={pr_branch}:"

        _run_git(["push", lease_arg, "origin", f"HEAD:{pr_branch}"], cwd=workdir, token=token)

        title = f"chore(ci): sync bonjoski/.github pins to {short_sha}"
        body = _build_pr_body(repo, kit_sha, file_changes, go_patches)
        if existing_pr:
            pr_num = int(existing_pr["number"])
            _github_api_request(
                "PATCH",
                f"/repos/bonjoski/{repo}/pulls/{pr_num}",
                token=token,
                body={"title": title, "body": body},
            )
            return f"updated (#{pr_num})", file_changes

        created = _github_api_request(
            "POST",
            f"/repos/bonjoski/{repo}/pulls",
            token=token,
            body={"title": title, "head": pr_branch, "base": default_branch, "body": body},
        )
        return f"created (#{created['number']})", file_changes


def sync_portfolio(
    *,
    kit_sha: str,
    go_patches: dict[tuple[int, int], tuple[int, int, int]] | None,
    token: str | None,
    repos_filter: list[str] | None = None,
    include_self: bool = False,
    write: bool = False,
    inject_kit_ref: bool = True,
) -> tuple[dict[str, dict[str, list[str]]], dict[str, str]]:
    """Scan public bonjoski repos for pin drift and optionally open/update reviewable PRs."""
    if repos_filter:
        target_repos: list[dict[str, str]] = []
        for raw_name in repos_filter:
            name = validate_repo_name(raw_name)
            meta = _github_api_request("GET", f"/repos/bonjoski/{name}", token=token)
            if not isinstance(meta, dict):
                raise PinSyncError(f"Unexpected repo metadata payload for {name}")
            if meta.get("private") is not False:
                raise PinSyncError(f"Refusing non-public repository in public caller pin sync: {name!r}")
            full_name = str(meta.get("full_name", "")).strip().lower()
            if full_name != f"bonjoski/{name}".lower():
                raise PinSyncError(f"Repository full_name mismatch for {name!r}: got {meta.get('full_name')!r}")
            if meta.get("archived") or meta.get("disabled") or meta.get("fork"):
                raise PinSyncError(f"Refusing archived, disabled, or forked repository: {name!r}")
            branch = validate_branch_name(str(meta.get("default_branch", "main")))
            target_repos.append({"name": name, "default_branch": branch})
    else:
        target_repos = list_public_bonjoski_repos(token=token, include_self=include_self)

    if write and not token:
        raise PinSyncError("PORTFOLIO_SYNC_TOKEN or GH_TOKEN is required in --portfolio --write mode")

    drifting: dict[str, dict[str, list[str]]] = {}
    outcomes: dict[str, str] = {}

    for entry in target_repos:
        repo = entry["name"]
        branch = entry["default_branch"]
        workflows = fetch_remote_repo_workflows(repo, branch, token=token)
        repo_changes: dict[str, list[str]] = {}
        for rel_path, content in sorted(workflows.items()):
            updated, changes = sync_workflow_text(
                content,
                kit_sha,
                go_patches,
                inject_kit_ref=inject_kit_ref,
            )
            if changes:
                _validate_workflow_content(updated, f"{repo}/{rel_path}")
                repo_changes[rel_path] = changes
        if not repo_changes:
            continue
        drifting[repo] = repo_changes
        if write:
            status, _ = open_or_update_repo_pr(
                repo,
                branch,
                kit_sha,
                go_patches,
                token=token or "",
                inject_kit_ref=inject_kit_ref,
            )
            outcomes[repo] = status
        else:
            outcomes[repo] = "drift"

    return drifting, outcomes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync bonjoski/.github workflow SHA pins, kit_ref inputs, and Go patch versions."
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--repo-dir",
        help="Path to a single local repository checkout to check or update",
    )
    target_group.add_argument(
        "--portfolio",
        action="store_true",
        help="Scan public bonjoski repositories via GitHub API and optionally open reviewable PRs",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check",
        action="store_true",
        help="Check for pin drift (exit 0 if aligned, 2 if drift detected)",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="Update pins locally (--repo-dir) or open reviewable PRs (--portfolio)",
    )
    parser.add_argument(
        "--repos",
        nargs="+",
        default=None,
        help="Optional subset of repository names under bonjoski/ when using --portfolio",
    )
    parser.add_argument(
        "--include-self",
        action="store_true",
        help="Include bonjoski/.github itself when scanning --portfolio",
    )
    parser.add_argument(
        "--kit-sha",
        default=None,
        help="Explicit 40-char commit SHA for bonjoski/.github (verified via GitHub API unless --offline-kit-sha)",
    )
    parser.add_argument(
        "--offline-kit-sha",
        action="store_true",
        help="Trust --kit-sha without calling api.github.com (only valid with --repo-dir)",
    )
    parser.add_argument(
        "--go-version",
        default=None,
        help="Override Go patch version (X.Y.Z) instead of querying go.dev",
    )
    parser.add_argument(
        "--no-go-sync",
        action="store_true",
        help="Skip go_version / go-version patch alignment",
    )
    parser.add_argument(
        "--no-inject-kit-ref",
        action="store_true",
        help="Only update existing kit_ref lines instead of inserting missing kit_ref pins",
    )
    parser.add_argument(
        "--summary-file",
        default=None,
        help="Optional markdown summary output file (e.g. GITHUB_STEP_SUMMARY)",
    )
    args = parser.parse_args(argv)

    token = (
        os.environ.get("PORTFOLIO_SYNC_TOKEN")
        or os.environ.get("GH_TOKEN")
        or os.environ.get("GITHUB_TOKEN")
        or ""
    ).strip() or None

    if args.offline_kit_sha:
        if not args.repo_dir or not args.kit_sha:
            raise PinSyncError("--offline-kit-sha requires both --repo-dir and --kit-sha")
        kit_sha = args.kit_sha.strip().lower()
        if not _SHA40_RE.match(kit_sha):
            raise PinSyncError(f"Invalid --kit-sha {args.kit_sha!r}")
    else:
        kit_sha = resolve_verified_kit_head(token=token, kit_sha=args.kit_sha)

    if args.no_go_sync:
        go_patches = None
    elif args.go_version:
        go_patches = parse_go_version_override(args.go_version)
    else:
        go_patches = fetch_latest_go_patches()

    inject_kit_ref = not args.no_inject_kit_ref

    if args.repo_dir:
        repo_path = Path(os.path.abspath(os.path.expanduser(args.repo_dir)))
        changes = sync_local_repo(
            repo_path,
            kit_sha,
            go_patches,
            write=args.write,
            inject_kit_ref=inject_kit_ref,
        )
        if not changes:
            print(f"✔ {repo_path.name} workflow pins are aligned with {kit_sha[:7]}.")
            return 0
        for rel_path, items in sorted(changes.items()):
            print(f"• {rel_path}: {'; '.join(items)}")
        if args.check:
            print("Caller pin drift detected (--check mode).", file=sys.stderr)
            return 2
        print(f"✔ Updated {len(changes)} workflow file(s) in {repo_path}.")
        return 0

    drifting, outcomes = sync_portfolio(
        kit_sha=kit_sha,
        go_patches=go_patches,
        token=token,
        repos_filter=args.repos,
        include_self=args.include_self,
        write=args.write,
        inject_kit_ref=inject_kit_ref,
    )

    summary_lines = [
        f"## Caller Pin Sync (`bonjoski/.github` @ `{kit_sha[:7]}`)",
        "",
    ]
    if not drifting:
        msg = f"✔ All scanned public caller repositories are aligned with `{kit_sha[:7]}`."
        print(msg)
        summary_lines.append(msg)
    else:
        summary_lines.extend(
            [
                "| Repository | Status | Files & Pin Updates |",
                "| :--- | :--- | :--- |",
            ]
        )
        for repo, files_map in sorted(drifting.items()):
            status = outcomes[repo]
            details = "<br>".join(f"`{f}`: {'; '.join(items)}" for f, items in sorted(files_map.items()))
            summary_lines.append(f"| `bonjoski/{repo}` | `{status}` | {details} |")
            print(f"• bonjoski/{repo} [{status}]: " + " | ".join(f"{f}: {'; '.join(i)}" for f, i in sorted(files_map.items())))

    if args.summary_file:
        summary_path = Path(os.path.abspath(os.path.expanduser(args.summary_file)))
        parent_fd = bom_validator._open_dir_chain_nofollow(summary_path.parent, create=False)
        try:
            existing = ""
            if summary_path.exists():
                existing = bom_validator.read_regular_file_nofollow(summary_path, max_bytes=_MAX_WORKFLOW_BYTES).decode("utf-8")
            combined = existing + ("\n" if existing and not existing.endswith("\n") else "") + "\n".join(summary_lines) + "\n"
            installer._write_file_atomic_dirfd(parent_fd, summary_path.name, combined.encode("utf-8"), 0o644)
        finally:
            os.close(parent_fd)

    if drifting and args.check:
        print(f"Pin drift detected in {len(drifting)} repository(ies) (--check mode).", file=sys.stderr)
        return 2

    if drifting and args.write:
        print(f"✔ Synced caller pins across {len(drifting)} repository(ies) via reviewable PRs.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (
        PinSyncError,
        installer.InstallSecurityError,
        tool_syncer.SyncSecurityError,
        bom_validator.BOMValidationError,
        json.JSONDecodeError,
        urllib.error.URLError,
        subprocess.CalledProcessError,
        OSError,
    ) as exc:
        print(f"::error::bonjoski caller pin sync blocked: {exc}", file=sys.stderr)
        raise SystemExit(1)
