#!/usr/bin/env python3
"""Sync scripts/pinned-tools.json against cryptographically signed latest bonjoski Releases.

Security invariants:
  1. Zero external dependencies (Python 3 stdlib only).
  2. Reuses install_bonjoski_tool fail-closed URL validation, HTTPS redirect
     pinning, anti-tar-slip/anti-bomb extraction, and validate_bom_artifacts full
     ancestor dir_fd + O_NOFOLLOW confinement for manifest reads/writes.
  3. GitHub API requests restricted strictly to HTTPS api.github.com (netloc
     exact match, <= 4 MiB response cap).
  4. Fail-closed cryptographic release verification: requires a verified
     annotated tag (git/ref/tags/<tag> -> git/tags/<sha> verification.verified=true)
     AND a verified target commit before inspecting assets.
  5. Asset downloads require exact tag-to-URL binding
     (https://github.com/bonjoski/<tool>/releases/download/<tag>/...) and
     mandatory SHA-256 asset digest verification (fail closed when absent/empty)
     before computing dual CNSA-2.0 SHA-512 archive and extracted-binary digests.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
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
import validate_bom_artifacts as bom_validator  # noqa: E402

_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)*$")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_MAX_API_BYTES = 4 * 1024 * 1024  # 4 MiB cap on release metadata JSON
_PLATFORM_SUFFIXES: dict[str, tuple[str, ...]] = {
    "linux_amd64": ("_linux_amd64.tar.gz", "_Linux_x86_64.tar.gz"),
    "darwin_arm64": ("_darwin_arm64.tar.gz", "_Darwin_arm64.tar.gz"),
}


class SyncSecurityError(ValueError):
    """Raised when release metadata, signature verification, or asset checks fail closed."""


class _GitHubAPIRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Restrict GitHub API redirects strictly to HTTPS on api.github.com (default port)."""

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
        if parsed.scheme != "https" or (parsed.netloc or "").lower() != "api.github.com":
            raise SyncSecurityError(f"Refusing untrusted GitHub API redirect: {newurl!r}")
        if parsed.username is not None or parsed.password is not None:
            raise SyncSecurityError(f"Refusing API redirect with credentials: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _github_api_get_json(path: str, token: str | None = None) -> dict[str, Any]:
    """Perform a bounded HTTPS GET against api.github.com and parse JSON object."""
    if not path.startswith("/"):
        raise SyncSecurityError(f"Invalid GitHub API relative path: {path!r}")
    url = f"https://api.github.com{path}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "bonjoski-pinned-tools-sync/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_GitHubAPIRedirectHandler())
    with opener.open(req, timeout=30) as resp:
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        parsed = urllib.parse.urlparse(final_url)
        if parsed.scheme != "https" or (parsed.netloc or "").lower() != "api.github.com":
            raise SyncSecurityError(f"Refusing untrusted API final URL: {final_url!r}")
        raw = resp.read(_MAX_API_BYTES + 1)
        if len(raw) > _MAX_API_BYTES:
            raise SyncSecurityError(f"GitHub API payload exceeds {_MAX_API_BYTES} bytes for {path}")

    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise SyncSecurityError(f"Unexpected non-object GitHub API JSON for {path}")
    return payload


def verify_signed_release_tag(tool: str, tag: str, token: str | None = None) -> str:
    """Fail-closed check that `tag` is a GitHub-verified signed annotated tag on a verified commit."""
    if not installer._SAFE_BIN_RE.match(tool):
        raise SyncSecurityError(f"Invalid tool name: {tool!r}")
    if not _TAG_RE.match(tag):
        raise SyncSecurityError(f"Invalid release tag_name {tag!r} for {tool}")

    encoded_tag = urllib.parse.quote(tag, safe="")
    ref_obj = _github_api_get_json(
        f"/repos/bonjoski/{tool}/git/ref/tags/{encoded_tag}",
        token=token,
    )
    obj = ref_obj.get("object")
    if not isinstance(obj, dict) or obj.get("type") != "tag":
        raise SyncSecurityError(
            f"Refusing unannotated or non-tag release ref for {tool}@{tag}: {obj!r}"
        )
    tag_sha = str(obj.get("sha", "")).strip().lower()
    if not _SHA40_RE.match(tag_sha):
        raise SyncSecurityError(f"Invalid tag object SHA {tag_sha!r} for {tool}@{tag}")

    tag_obj = _github_api_get_json(
        f"/repos/bonjoski/{tool}/git/tags/{tag_sha}",
        token=token,
    )
    if str(tag_obj.get("tag", "")).strip() != tag:
        raise SyncSecurityError(
            f"Annotated tag object name mismatch for {tool}@{tag}: got {tag_obj.get('tag')!r}"
        )
    tag_ver = tag_obj.get("verification")
    if not isinstance(tag_ver, dict) or tag_ver.get("verified") is not True:
        reason = tag_ver.get("reason") if isinstance(tag_ver, dict) else "missing"
        raise SyncSecurityError(
            f"Tag {tool}@{tag} lacks GitHub-verified cryptographic signature (reason={reason!r})"
        )

    target = tag_obj.get("object")
    if not isinstance(target, dict) or target.get("type") != "commit":
        raise SyncSecurityError(f"Tag {tool}@{tag} does not target a commit: {target!r}")
    commit_sha = str(target.get("sha", "")).strip().lower()
    if not _SHA40_RE.match(commit_sha):
        raise SyncSecurityError(f"Invalid tagged commit SHA {commit_sha!r} for {tool}@{tag}")

    commit_obj = _github_api_get_json(
        f"/repos/bonjoski/{tool}/commits/{commit_sha}",
        token=token,
    )
    commit_ver = (
        commit_obj.get("commit", {}).get("verification")
        if isinstance(commit_obj.get("commit"), dict)
        else None
    )
    if not isinstance(commit_ver, dict) or commit_ver.get("verified") is not True:
        reason = commit_ver.get("reason") if isinstance(commit_ver, dict) else "missing"
        raise SyncSecurityError(
            f"Tagged commit {commit_sha} for {tool}@{tag} lacks verified signature (reason={reason!r})"
        )
    return commit_sha


def fetch_latest_release(tool: str, token: str | None = None) -> dict[str, Any]:
    """Fetch and signature-verify latest release JSON from api.github.com for bonjoski/<tool>."""
    if not installer._SAFE_BIN_RE.match(tool):
        raise SyncSecurityError(f"Invalid tool name: {tool!r}")

    payload = _github_api_get_json(f"/repos/bonjoski/{tool}/releases/latest", token=token)
    if payload.get("draft") or payload.get("prerelease"):
        raise SyncSecurityError(f"Refusing draft/prerelease latest release for {tool}")
    tag = str(payload.get("tag_name", "")).strip()
    if not _TAG_RE.match(tag):
        raise SyncSecurityError(f"Invalid release tag_name {tag!r} for {tool}")

    verify_signed_release_tag(tool, tag, token=token)
    return payload


def select_platform_asset(
    tool: str,
    platform_name: str,
    assets: list[dict[str, Any]],
) -> dict[str, Any]:
    """Select exactly one matching .tar.gz release asset for a target platform."""
    suffixes = _PLATFORM_SUFFIXES.get(platform_name)
    if not suffixes:
        raise SyncSecurityError(f"Unsupported platform {platform_name!r}")

    matches: list[dict[str, Any]] = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", ""))
        if any(name.endswith(sfx) for sfx in suffixes):
            matches.append(asset)

    if len(matches) != 1:
        names = [str(m.get("name", "")) for m in matches]
        raise SyncSecurityError(
            f"Expected exactly 1 {platform_name} asset for {tool}, found {len(matches)}: {names}"
        )
    return matches[0]


def verify_and_hash_asset(
    tool: str,
    binary_name: str,
    platform_name: str,
    asset: dict[str, Any],
    *,
    expected_tag: str,
) -> dict[str, str]:
    """Download, bind URL to expected_tag, verify SHA-256, extract safely, and hash SHA-512."""
    if not _TAG_RE.match(expected_tag):
        raise SyncSecurityError(f"Invalid expected release tag {expected_tag!r} for {tool}")
    url = str(asset.get("browser_download_url", "")).strip()
    installer.validate_release_url(url, tool)
    expected_tag_prefix = f"https://github.com/bonjoski/{tool}/releases/download/{expected_tag}/"
    if not url.startswith(expected_tag_prefix):
        raise SyncSecurityError(
            f"Asset URL {url!r} does not match expected release tag prefix {expected_tag_prefix!r}"
        )

    raw_digest = asset.get("digest")
    if not isinstance(raw_digest, str) or not raw_digest.strip():
        raise SyncSecurityError(
            f"Missing immutable sha256 digest on release asset for {tool}@{expected_tag}/{platform_name}"
        )
    match = _SHA256_RE.match(raw_digest.strip().lower())
    if not match:
        raise SyncSecurityError(
            f"Malformed asset digest {raw_digest!r} for {tool}@{expected_tag}/{platform_name}"
        )
    expected_sha256 = match.group(1)

    archive_bytes = installer._download_release_archive(url)
    actual_sha256 = hashlib.sha256(archive_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise SyncSecurityError(
            f"SHA-256 digest mismatch for {tool}/{platform_name}: "
            f"expected {expected_sha256}, got {actual_sha256}"
        )

    archive_sha512 = hashlib.sha512(archive_bytes).hexdigest()
    with tempfile.TemporaryDirectory(prefix=f"sync-{tool}-") as tmp:
        tmp_path = Path(tmp)
        extracted_path = installer.extract_verified_binary(
            archive_bytes,
            archive_sha512,
            binary_name,
            tmp_path,
        )
        bin_bytes = extracted_path.read_bytes()

    binary_sha512 = hashlib.sha512(bin_bytes).hexdigest()
    return {
        "url": url,
        "sha512": archive_sha512,
        "binary_sha512": binary_sha512,
    }


def sync_manifest(
    manifest: dict[str, Any],
    *,
    tool_filter: list[str] | None = None,
    token: str | None = None,
    today: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Return an updated manifest copy and list of human-readable change summaries."""
    tools_obj = manifest.get("tools")
    if not isinstance(tools_obj, dict) or not tools_obj:
        raise SyncSecurityError("Manifest missing non-empty 'tools' object")

    selected_tools = list(tools_obj.keys()) if tool_filter is None else tool_filter
    if not selected_tools:
        raise SyncSecurityError("At least one tool must be selected when --tools is specified")
    for t in selected_tools:
        if t not in tools_obj:
            raise SyncSecurityError(f"Requested tool {t!r} not found in manifest")

    updated = json.loads(json.dumps(manifest))
    changes: list[str] = []

    for tool in selected_tools:
        entry = updated["tools"][tool]
        binary_name = str(entry.get("binary", tool)).strip()
        if not installer._SAFE_BIN_RE.match(binary_name):
            raise SyncSecurityError(f"Invalid binary name {binary_name!r} for {tool}")

        release = fetch_latest_release(tool, token=token)
        tag = str(release["tag_name"]).strip()
        assets = release.get("assets")
        if not isinstance(assets, list):
            raise SyncSecurityError(f"Missing assets list in release {tag} for {tool}")

        current_ver = str(entry.get("version", "")).strip()
        platforms = entry.get("platforms", {})
        if not isinstance(platforms, dict) or not platforms:
            raise SyncSecurityError(f"Manifest entry for {tool} missing platforms")

        new_platforms: dict[str, dict[str, str]] = {}
        plat_changed = False
        for plat_name in platforms.keys():
            asset = select_platform_asset(tool, plat_name, assets)
            hashed = verify_and_hash_asset(
                tool,
                binary_name,
                plat_name,
                asset,
                expected_tag=tag,
            )
            new_platforms[plat_name] = hashed
            if platforms.get(plat_name) != hashed:
                plat_changed = True

        if current_ver != tag or plat_changed:
            entry["version"] = tag
            entry["platforms"] = new_platforms
            changes.append(f"{tool}: {current_ver or '(none)'} -> {tag}")

    if changes:
        updated["updated_at"] = today or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    return updated, changes


def _read_manifest_nofollow(manifest_path: Path) -> dict[str, Any]:
    raw_bytes = bom_validator.read_regular_file_nofollow(manifest_path, max_bytes=_MAX_API_BYTES)
    loaded = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(loaded, dict):
        raise SyncSecurityError(f"Manifest must be a JSON object: {manifest_path}")
    return loaded


def _write_manifest_atomic(manifest_path: Path, payload_obj: dict[str, Any]) -> None:
    if not manifest_path.name or manifest_path.name in (".", ".."):
        raise SyncSecurityError(f"Invalid manifest filename: {manifest_path}")
    parent_fd = bom_validator._open_dir_chain_nofollow(manifest_path.parent, create=False)
    payload = (json.dumps(payload_obj, indent=2) + "\n").encode("utf-8")
    try:
        installer._write_file_atomic_dirfd(parent_fd, manifest_path.name, payload, 0o644)
    finally:
        os.close(parent_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync scripts/pinned-tools.json against signed latest bonjoski GitHub Releases."
    )
    parser.add_argument(
        "--manifest",
        default=str(SCRIPTS_DIR / "pinned-tools.json"),
        help="Path to pinned-tools.json manifest",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check",
        action="store_true",
        help="Check whether pinned-tools.json is up to date (exit 0 if fresh, 2 if drift detected).",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="Atomically update pinned-tools.json when newer signed releases are found.",
    )
    parser.add_argument(
        "--tools",
        nargs="+",
        default=None,
        help="Optional subset of tool names to sync",
    )
    args = parser.parse_args(argv)

    manifest_path = Path(os.path.abspath(os.path.expanduser(args.manifest)))
    manifest = _read_manifest_nofollow(manifest_path)
    token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip() or None

    updated, changes = sync_manifest(manifest, tool_filter=args.tools, token=token)
    if not changes:
        print("✔ pinned-tools.json is already up to date.")
        return 0

    for ch in changes:
        print(f"• {ch}")

    if args.check:
        print("Drift detected in pinned-tools.json (--check mode).", file=sys.stderr)
        return 2

    _write_manifest_atomic(manifest_path, updated)
    print(f"✔ Updated {manifest_path} ({len(changes)} tool(s) refreshed).")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (
        SyncSecurityError,
        installer.InstallSecurityError,
        bom_validator.BOMValidationError,
        json.JSONDecodeError,
        urllib.error.URLError,
        OSError,
    ) as exc:
        print(f"::error::bonjoski pinned-tools sync blocked: {exc}", file=sys.stderr)
        raise SystemExit(1)
