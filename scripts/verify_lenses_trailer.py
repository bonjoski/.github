#!/usr/bin/env python3
"""Fail-closed Coppermind-Lenses git trailer & signature verifier (RFC-2026-12-17-98).

Verifies that commits in a PR range (or push target) carry both:
  1. A valid cryptographic commit signature:
     - When `--verify-github-sig` is enabled (mandatory in CI), requires GitHub's
       `commit.verification.verified == true` via `gh api` and rejects bad/expired/
       revoked git signatures (`%G?` in {B, X, Y, R}).
     - When running offline without `--verify-github-sig`, requires local git
       signature verification (`%G?` in {G, U}; rejects unverified `E` and `N`).
  2. A valid `Coppermind-Lenses:` RFC-822 git trailer parsed strictly via
     `git log -1 --format=%(trailers:key=Coppermind-Lenses,valueonly,unfold)`
     (preventing commit-body spoofing) with 0 CRITICAL and 0 HIGH findings across
     all 4 required lenses (`security-architect`, `systems-architect`,
     `drift-auditor`, `red-team`), or a structured break-glass `degraded-manual`
     trailer. Merge commits in a PR range are verified for signatures and must
     either carry a valid trailer or match a pure conflict-free 3-way
     `git merge-tree --write-tree` of their two parents.

Safe Harbor Scope: Purely local, stdlib-only single-repository CI gate helper.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REQUIRED_LENSES = (
    "security-architect",
    "systems-architect",
    "drift-auditor",
    "red-team",
)

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/@-]+$")
_SAFE_REPO_FULL_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_SCOPE_SUFFIX_RE = re.compile(r"^\(scope=bonjoski(?:/[A-Za-z0-9._-]+)?\)$")
_LENS_ENTRY_RE = re.compile(
    r"^(security-architect|systems-architect|drift-auditor|red-team)=(0|[0-9]+c/[0-9]+h/[0-9]+m/[0-9]+l)$"
)
_LOCAL_VERIFIED_SIG_CODES = frozenset({"G", "U"})
_BAD_SIG_CODES = frozenset({"B", "X", "Y", "R"})


class TrailerVerificationError(Exception):
    """Raised fail-closed when signature or Coppermind-Lenses trailer verification fails."""


def validate_safe_ref(ref: str) -> str:
    """Validate a git ref or SHA to prevent argument injection or path traversal."""
    cleaned = ref.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or ".." in cleaned
        or not _SAFE_REF_RE.match(cleaned)
    ):
        raise TrailerVerificationError(f"Unsafe or malformed git ref: {ref!r}")
    return cleaned


def validate_sha40(sha: str) -> str:
    """Validate a strict 40-character hexadecimal git commit SHA."""
    cleaned = sha.strip()
    if not _SHA40_RE.match(cleaned):
        raise TrailerVerificationError(f"Expected 40-hex commit SHA, got: {sha!r}")
    return cleaned.lower()


def validate_repo_full(repo_full: str) -> str:
    """Validate owner/repo slug before interpolating into gh api paths."""
    cleaned = repo_full.strip()
    if not _SAFE_REPO_FULL_RE.match(cleaned) or ".." in cleaned:
        raise TrailerVerificationError(f"Invalid repository slug (expected owner/repo): {repo_full!r}")
    return cleaned


def _validate_degraded_manual_trailer(value: str) -> None:
    prefix = "degraded-manual ("
    if not value.startswith(prefix) or not value.endswith(")"):
        raise TrailerVerificationError(
            f"Malformed degraded-manual Coppermind-Lenses trailer: {value!r}"
        )
    inner = value[len(prefix) : -1].strip()
    clauses = [c.strip() for c in inner.split(";") if c.strip()]
    has_unavail = False
    has_sentinel_zero = False
    has_reason = False
    for clause in clauses:
        if clause == "coppermind-unavailable":
            if has_unavail:
                raise TrailerVerificationError(f"Duplicate clause in degraded-manual trailer: {value!r}")
            has_unavail = True
        elif clause.startswith("sentinel="):
            if has_sentinel_zero or clause != "sentinel=0":
                raise TrailerVerificationError(f"Invalid or duplicate sentinel clause in degraded-manual trailer: {value!r}")
            has_sentinel_zero = True
        elif clause.startswith("reason="):
            if has_reason or not clause[len("reason=") :].strip():
                raise TrailerVerificationError(f"Empty or duplicate reason in degraded-manual trailer: {value!r}")
            has_reason = True
        else:
            raise TrailerVerificationError(f"Unexpected clause {clause!r} in degraded-manual trailer: {value!r}")
    if not (has_unavail and has_sentinel_zero and has_reason):
        raise TrailerVerificationError(
            f"Malformed degraded-manual Coppermind-Lenses trailer: {value!r}"
        )


def validate_lenses_trailer_value(raw_value: str) -> None:
    """Validate a single Coppermind-Lenses trailer value fail-closed.

    Accepts either:
      - Standard 4-lens verdict with 0 critical and 0 high findings:
        `security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/<repo>)`
        or severity tuples like `0c/0h/0m/1l` where c == 0 and h == 0.
      - Break-glass degraded-manual trailer:
        `degraded-manual (coppermind-unavailable; sentinel=0; reason=<text>)`
    """
    value = " ".join(raw_value.strip().split())
    if not value:
        raise TrailerVerificationError("Empty Coppermind-Lenses trailer value")

    if value.startswith("degraded-manual"):
        _validate_degraded_manual_trailer(value)
        return

    scope_match = re.search(r"\s+(\(scope=[^)]+\))$", value)
    if not scope_match:
        raise TrailerVerificationError(
            f"Coppermind-Lenses trailer missing required '(scope=bonjoski[/<repo>])': {value!r}"
        )
    scope_part = scope_match.group(1)
    if not _SCOPE_SUFFIX_RE.match(scope_part):
        raise TrailerVerificationError(f"Invalid Coppermind-Lenses scope suffix: {scope_part!r}")

    lenses_part = value[: scope_match.start()].strip()
    if not lenses_part:
        raise TrailerVerificationError(f"Missing lens verdicts in Coppermind-Lenses trailer: {value!r}")

    seen: dict[str, str] = {}
    for token in lenses_part.split(","):
        item = token.strip()
        m = _LENS_ENTRY_RE.match(item)
        if not m:
            raise TrailerVerificationError(
                f"Invalid lens entry {item!r} in Coppermind-Lenses trailer: {value!r}"
            )
        lens, verdict = m.group(1), m.group(2)
        if lens in seen:
            raise TrailerVerificationError(f"Duplicate lens {lens!r} in Coppermind-Lenses trailer")
        if verdict != "0":
            c_str, h_str, _, _ = verdict.split("/")
            crit = int(c_str[:-1])
            high = int(h_str[:-1])
            if crit != 0 or high != 0:
                raise TrailerVerificationError(
                    f"Lens {lens!r} reported blocking findings ({verdict}) in Coppermind-Lenses trailer"
                )
        seen[lens] = verdict

    missing = [lens for lens in REQUIRED_LENSES if lens not in seen]
    if missing:
        raise TrailerVerificationError(
            f"Coppermind-Lenses trailer missing required lens(es): {', '.join(missing)}"
        )


def _run_git(repo_dir: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise TrailerVerificationError(
            f"git {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout


def _commit_parents(repo_dir: Path, sha: str) -> list[str]:
    raw = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", sha]).strip()
    parts = [validate_sha40(tok) for tok in raw.split() if tok]
    return parts[1:]


def _is_merge_commit(repo_dir: Path, sha: str) -> bool:
    return len(_commit_parents(repo_dir, sha)) >= 2


def _verify_commit_signature(
    repo_dir: Path,
    sha: str,
    *,
    repo_full: str = "",
    verify_github_sig: bool = False,
) -> str:
    sig_code = _run_git(repo_dir, ["log", "-1", "--format=%G?", sha]).strip()
    if sig_code in _BAD_SIG_CODES:
        raise TrailerVerificationError(
            f"Commit {sha[:12]} has invalid/expired/revoked signature (git %G?={sig_code!r})."
        )

    if verify_github_sig:
        safe_repo = validate_repo_full(repo_full)
        proc = subprocess.run(
            [
                "gh",
                "api",
                f"repos/{safe_repo}/commits/{sha}",
                "--jq",
                "[.commit.verification.verified, .commit.verification.reason] | @json",
            ],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise TrailerVerificationError(
                f"GitHub commit signature API check failed for {sha[:12]}: {proc.stderr.strip()}"
            )
        try:
            verified, reason = json.loads(proc.stdout.strip())
        except (json.JSONDecodeError, ValueError) as exc:
            raise TrailerVerificationError(
                f"Unexpected GitHub verification payload for {sha[:12]}: {proc.stdout!r}"
            ) from exc
        if verified is not True:
            raise TrailerVerificationError(
                f"Commit {sha[:12]} signature not verified by GitHub (reason={reason!r})."
            )
        return f"{sig_code}:gh-verified"

    if sig_code not in _LOCAL_VERIFIED_SIG_CODES:
        raise TrailerVerificationError(
            f"Commit {sha[:12]} failed local cryptographic signature check (git %G?={sig_code!r}; "
            "expected 'G'/'U' or --verify-github-sig)."
        )
    return sig_code


def _extract_lenses_trailers(repo_dir: Path, sha: str) -> list[str]:
    raw = _run_git(
        repo_dir,
        ["log", "-1", "--format=%(trailers:key=Coppermind-Lenses,valueonly,unfold)", sha],
    )
    return [ln.strip() for ln in raw.splitlines() if ln.strip()]


def _verify_commit_trailer(repo_dir: Path, sha: str) -> str:
    values = _extract_lenses_trailers(repo_dir, sha)
    if not values:
        raise TrailerVerificationError(
            f"Commit {sha[:12]} is missing a 'Coppermind-Lenses:' git trailer."
        )
    if len(values) > 1:
        raise TrailerVerificationError(
            f"Commit {sha[:12]} contains multiple Coppermind-Lenses trailers ({len(values)}); expected 1."
        )
    validate_lenses_trailer_value(values[0])
    return values[0]


def _is_pure_mechanical_merge(repo_dir: Path, sha: str, parents: list[str]) -> bool:
    """Return True iff sha is a 2-parent merge whose tree equals an unedited 3-way merge."""
    if len(parents) != 2:
        return False
    proc = subprocess.run(
        ["git", "merge-tree", "--write-tree", parents[0], parents[1]],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return False
    merged_tree = proc.stdout.splitlines()[0].strip() if proc.stdout.splitlines() else ""
    actual_tree = _run_git(repo_dir, ["rev-parse", f"{sha}^{{tree}}"]).strip()
    return bool(merged_tree) and merged_tree == actual_tree


def verify_repo_trailers(
    repo_dir: Path,
    *,
    event_name: str = "push",
    base_ref: str = "origin/main",
    pr_head_sha: str = "",
    head_sha: str = "",
    repo_full: str = "",
    verify_github_sig: bool = False,
) -> list[tuple[str, str, str]]:
    """Verify cryptographic signatures and Coppermind-Lenses trailers for target commits.

    Returns a list of `(sha, sig_status, trailer_summary)` tuples verified.
    """
    verified: list[tuple[str, str, str]] = []

    if event_name == "pull_request":
        safe_base = validate_safe_ref(base_ref)
        if pr_head_sha:
            target_head = validate_sha40(pr_head_sha)
        elif _is_merge_commit(repo_dir, "HEAD"):
            target_head = validate_sha40(_run_git(repo_dir, ["rev-parse", "HEAD^2"]))
        else:
            target_head = validate_sha40(_run_git(repo_dir, ["rev-parse", "HEAD"]))

        rev_out = _run_git(repo_dir, ["rev-list", f"{safe_base}..{target_head}"])
        commits = [validate_sha40(ln) for ln in rev_out.splitlines() if ln.strip()]
        if not commits:
            raise TrailerVerificationError(
                f"No commits found in PR range {safe_base}..{target_head[:12]} (fail closed)."
            )
        for sha in commits:
            sig = _verify_commit_signature(
                repo_dir, sha, repo_full=repo_full, verify_github_sig=verify_github_sig
            )
            parents = _commit_parents(repo_dir, sha)
            if len(parents) >= 2:
                if _extract_lenses_trailers(repo_dir, sha):
                    trailer = _verify_commit_trailer(repo_dir, sha)
                    verified.append((sha, sig, trailer))
                elif _is_pure_mechanical_merge(repo_dir, sha, parents):
                    verified.append((sha, sig, "(pure-mechanical-merge)"))
                else:
                    raise TrailerVerificationError(
                        f"Merge commit {sha[:12]} modified tree or resolved conflicts without a Coppermind-Lenses trailer."
                    )
            else:
                trailer = _verify_commit_trailer(repo_dir, sha)
                verified.append((sha, sig, trailer))
        return verified

    target_sha = validate_sha40(head_sha) if head_sha else validate_sha40(_run_git(repo_dir, ["rev-parse", "HEAD"]))
    sig = _verify_commit_signature(
        repo_dir, target_sha, repo_full=repo_full, verify_github_sig=verify_github_sig
    )

    parents = _commit_parents(repo_dir, target_sha)
    if len(parents) >= 2:
        if _extract_lenses_trailers(repo_dir, target_sha):
            trailer = _verify_commit_trailer(repo_dir, target_sha)
            verified.append((target_sha, sig, trailer))
            return verified
        if not _is_pure_mechanical_merge(repo_dir, target_sha, parents):
            raise TrailerVerificationError(
                f"Merge commit {target_sha[:12]} modified tree or resolved conflicts without a Coppermind-Lenses trailer."
            )
        parent2 = parents[1]
        p2_sig = _verify_commit_signature(
            repo_dir, parent2, repo_full=repo_full, verify_github_sig=verify_github_sig
        )
        p2_trailer = _verify_commit_trailer(repo_dir, parent2)
        verified.append((parent2, p2_sig, p2_trailer))
        return verified

    trailer = _verify_commit_trailer(repo_dir, target_sha)
    verified.append((target_sha, sig, trailer))
    return verified


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify cryptographic commit signatures and Coppermind-Lenses trailers fail-closed."
    )
    parser.add_argument("--repo-dir", default=".", help="Path to git checkout")
    parser.add_argument(
        "--event-name",
        default=os.environ.get("GITHUB_EVENT_NAME", "push"),
        help="GitHub event name (pull_request, push, workflow_dispatch)",
    )
    parser.add_argument("--base-ref", default="origin/main", help="Base ref for pull_request commit range")
    parser.add_argument("--pr-head-sha", default="", help="PR head commit SHA (on pull_request)")
    parser.add_argument("--head-sha", default="", help="Target commit SHA (on push/workflow_dispatch)")
    parser.add_argument("--repo-full", default=os.environ.get("GITHUB_REPOSITORY", ""), help="owner/repo slug")
    parser.add_argument(
        "--verify-github-sig",
        action="store_true",
        help="Require GitHub commit.verification.verified == true via gh api",
    )
    args = parser.parse_args(argv)

    try:
        results = verify_repo_trailers(
            Path(args.repo_dir),
            event_name=args.event_name,
            base_ref=args.base_ref,
            pr_head_sha=args.pr_head_sha,
            head_sha=args.head_sha,
            repo_full=args.repo_full,
            verify_github_sig=args.verify_github_sig,
        )
    except TrailerVerificationError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    for sha, sig, trailer in results:
        print(f"✔ Verified signed commit {sha[:12]} (sig={sig}) Coppermind-Lenses: {trailer}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
