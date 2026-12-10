#!/usr/bin/env python3
"""Fail-closed, SHA-512-pinned binary installer for bonjoski CI dogfooding (RFC-2026-11-22-50).

Security invariants:
  1. Zero external dependencies (Python 3 stdlib only).
  2. Strict URL & per-hop redirect allowlist: HTTPS only on github.com /
     objects.githubusercontent.com / release-assets.githubusercontent.com.
  3. Dual exact 128-hex SHA-512 verification (CNSA 2.0 compliant):
     - Archive SHA-512 verified BEFORE any tar/gzip extraction.
     - Extracted binary SHA-512 verified against manifest BEFORE atomic write
       and on every local cache hit (zero untrusted cache marker files).
  4. Anti-tar-slip, anti-gzip-bomb & dir_fd/O_NOFOLLOW extraction: rejects '..',
     absolute paths, symlinks, hardlinks, duplicate binary members, and symlinked
     destination directories; extracts ONLY the expected binary with mode 0755.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import io
import json
import os
import platform
import re
import secrets
import stat
import sys
import tarfile
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_SHA512_RE = re.compile(r"^[0-9a-f]{128}$")
_SAFE_BIN_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_ALLOWED_PREFIX = "https://github.com/bonjoski/"
_ALLOWED_DOWNLOAD_HOSTS = frozenset({
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})
_MAX_ARCHIVE_BYTES = 128 * 1024 * 1024  # 128 MiB cap on downloaded release archive
_MAX_BINARY_BYTES = 128 * 1024 * 1024  # 128 MiB cap on extracted/cached binary
_MAX_TOTAL_TAR_BYTES = 256 * 1024 * 1024  # 256 MiB cap across all tar member headers
_MAX_REDIRECTS = 5


class InstallSecurityError(ValueError):
    """Raised whenever a download, checksum, or archive violates fail-closed invariants."""


class _PinnedHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every redirect hop BEFORE connecting (HTTPS-only + host allowlist)."""

    max_redirections = _MAX_REDIRECTS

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
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https":
            raise InstallSecurityError(f"Refusing non-HTTPS redirect target: {newurl!r}")
        if parsed.username is not None or parsed.password is not None:
            raise InstallSecurityError(f"Refusing redirect URL with embedded credentials: {newurl!r}")
        if host not in _ALLOWED_DOWNLOAD_HOSTS:
            raise InstallSecurityError(f"Refusing redirect to untrusted host {host!r}: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def detect_platform() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    arch_map = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64",
    }
    arch = arch_map.get(mach)
    if sys_name not in ("linux", "darwin") or not arch:
        raise InstallSecurityError(f"Unsupported platform {sys_name}/{mach}")
    return f"{sys_name}_{arch}"


def validate_release_url(url: str, expected_tool: str) -> None:
    if not _SAFE_BIN_RE.match(expected_tool):
        raise InstallSecurityError(f"Invalid expected tool name: {expected_tool!r}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.netloc != "github.com":
        raise InstallSecurityError(f"Refusing untrusted download URL host: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise InstallSecurityError(f"Refusing download URL with embedded credentials: {url!r}")
    if parsed.query or parsed.fragment:
        raise InstallSecurityError(f"Refusing download URL with query or fragment: {url!r}")
    lower_path = parsed.path.lower()
    if any(tok in lower_path for tok in ("%2e", "%2f", "%5c", "\\")):
        raise InstallSecurityError(f"Refusing encoded traversal sequence in URL path: {url!r}")
    if any(seg == ".." for seg in parsed.path.split("/")):
        raise InstallSecurityError(f"Refusing path traversal ('..') in URL: {url!r}")
    required_prefix = f"{_ALLOWED_PREFIX}{expected_tool}/releases/download/"
    if not url.startswith(required_prefix):
        raise InstallSecurityError(
            f"Refusing URL outside allowlisted release path {required_prefix!r}: {url!r}"
        )


def verify_sha512(data: bytes, expected_sha512: str) -> None:
    expected = expected_sha512.strip().lower()
    if not _SHA512_RE.match(expected):
        raise InstallSecurityError(f"Invalid expected SHA-512 digest: {expected_sha512!r}")
    actual = hashlib.sha512(data).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise InstallSecurityError(
            f"SHA-512 mismatch: expected {expected}, got {actual}"
        )


def _normalize_member_path(name: str) -> str:
    if "\x00" in name:
        raise InstallSecurityError(f"Null byte in archive member name: {name!r}")
    if name.startswith("/") or name.startswith("\\"):
        raise InstallSecurityError(f"Absolute path in archive member: {name!r}")
    # Strip benign leading './' emitted by BSD/GNU tar
    cleaned = name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    parts = [p for p in cleaned.replace("\\", "/").split("/") if p]
    if any(p == ".." for p in parts):
        raise InstallSecurityError(f"Path traversal ('..') detected in archive member: {name!r}")
    return "/".join(parts)


def _open_dest_dir_nofollow(dest_dir: Path, *, create: bool) -> int | None:
    if dest_dir.is_symlink():
        raise InstallSecurityError(f"Refusing symlink destination directory: {dest_dir}")
    if create:
        dest_dir.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(dest_dir, flags)
    except FileNotFoundError:
        if not create:
            return None
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise InstallSecurityError(
                f"Refusing symlink or non-directory destination: {dest_dir}"
            ) from exc
        raise
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise InstallSecurityError(f"Refusing non-directory destination: {dest_dir}")
    return fd


def _write_file_atomic_dirfd(dir_fd: int, filename: str, payload: bytes, mode: int) -> None:
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        st = None
    if st is not None and stat.S_ISLNK(st.st_mode):
        raise InstallSecurityError(f"Refusing to overwrite symlink target: {filename}")

    tmp_name = f".{filename}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(tmp_name, open_flags, mode, dir_fd=dir_fd)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        raise


def _read_regular_nofollow_dirfd(
    dir_fd: int, filename: str, max_bytes: int, label: str
) -> tuple[bytes, int] | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise InstallSecurityError(f"Refusing symlink {label}: {filename}") from exc
        raise
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise InstallSecurityError(f"Refusing non-regular {label}: {filename}")
        if st.st_size > max_bytes:
            raise InstallSecurityError(f"{label} exceeds {max_bytes} byte limit: {filename}")
        data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise InstallSecurityError(f"{label} exceeds {max_bytes} byte limit: {filename}")
        return data, st.st_mode


def _download_release_archive(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "bonjoski-paved-road-installer/2.0"})
    opener = urllib.request.build_opener(_PinnedHTTPSRedirectHandler())
    with opener.open(req, timeout=45) as resp:
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        if final_url:
            parsed = urllib.parse.urlparse(final_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme != "https" or host not in _ALLOWED_DOWNLOAD_HOSTS:
                raise InstallSecurityError(f"Refusing untrusted final download URL: {final_url!r}")
        archive_bytes = resp.read(_MAX_ARCHIVE_BYTES + 1)
        if len(archive_bytes) > _MAX_ARCHIVE_BYTES:
            raise InstallSecurityError(
                f"Downloaded archive exceeds {_MAX_ARCHIVE_BYTES} byte limit"
            )
        return archive_bytes


def extract_verified_binary(
    archive_bytes: bytes,
    expected_sha512: str,
    binary_name: str,
    dest_dir: Path,
    expected_binary_sha512: str | None = None,
) -> Path:
    if not _SAFE_BIN_RE.match(binary_name):
        raise InstallSecurityError(f"Invalid binary name: {binary_name!r}")

    verify_sha512(archive_bytes, expected_sha512)
    if expected_binary_sha512 is not None:
        exp_bin = expected_binary_sha512.strip().lower()
        if not _SHA512_RE.match(exp_bin):
            raise InstallSecurityError(
                f"Invalid expected binary SHA-512 digest: {expected_binary_sha512!r}"
            )
    else:
        exp_bin = None

    extracted_payload: bytes | None = None
    total_tar_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
        while True:
            member = tf.next()
            if member is None:
                break
            # Reject symlinks, hardlinks, devices, FIFOs anywhere in the archive
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise InstallSecurityError(
                    f"Forbidden special archive member ({member.type!r}): {member.name!r}"
                )
            norm = _normalize_member_path(member.name)
            if member.size < 0:
                raise InstallSecurityError(f"Negative archive member size: {member.name!r}")
            total_tar_bytes += member.size
            if total_tar_bytes > _MAX_TOTAL_TAR_BYTES:
                raise InstallSecurityError(
                    f"Archive decompressed size exceeds {_MAX_TOTAL_TAR_BYTES} byte limit"
                )
            if member.isdir() or norm in ("", "."):
                continue
            if not member.isreg():
                raise InstallSecurityError(f"Unsupported non-regular archive member: {member.name!r}")
            if norm == binary_name or Path(norm).name == binary_name and "/" not in norm:
                if extracted_payload is not None:
                    raise InstallSecurityError(
                        f"Duplicate archive entry for binary {binary_name!r}: {member.name!r}"
                    )
                if member.size > _MAX_BINARY_BYTES:
                    raise InstallSecurityError(
                        f"Archive member {member.name!r} exceeds {_MAX_BINARY_BYTES} byte limit"
                    )
                fh = tf.extractfile(member)
                if fh is None:
                    raise InstallSecurityError(f"Unable to read archive member: {member.name!r}")
                payload = fh.read(_MAX_BINARY_BYTES + 1)
                if len(payload) > _MAX_BINARY_BYTES:
                    raise InstallSecurityError(
                        f"Archive member {member.name!r} exceeds {_MAX_BINARY_BYTES} byte limit"
                    )
                extracted_payload = payload

    if not extracted_payload:
        raise InstallSecurityError(f"Expected binary {binary_name!r} not found in archive")

    if exp_bin is not None:
        verify_sha512(extracted_payload, exp_bin)

    dir_fd = _open_dest_dir_nofollow(dest_dir, create=True)
    assert dir_fd is not None
    try:
        _write_file_atomic_dirfd(
            dir_fd,
            binary_name,
            extracted_payload,
            stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH,
        )
    finally:
        os.close(dir_fd)

    return dest_dir / binary_name


def install_tool(
    manifest: dict[str, Any],
    tool_name: str,
    dest_dir: Path,
    target_platform: str | None = None,
) -> Path:
    tools = manifest.get("tools", {})
    if tool_name not in tools:
        raise InstallSecurityError(f"Unknown tool {tool_name!r} (not in pinned manifest)")
    entry = tools[tool_name]
    plat = target_platform or detect_platform()
    plat_entry = entry.get("platforms", {}).get(plat)
    if not plat_entry:
        raise InstallSecurityError(f"No pinned artifact for {tool_name} on platform {plat}")

    url = str(plat_entry.get("url", ""))
    raw_sha = plat_entry.get("sha512")
    if not isinstance(raw_sha, str):
        raise InstallSecurityError(f"Missing or invalid sha512 digest for {tool_name}/{plat}")
    expected_sha = raw_sha.strip().lower()
    if not _SHA512_RE.match(expected_sha):
        raise InstallSecurityError(f"Invalid expected SHA-512 digest: {raw_sha!r}")

    raw_bin_sha = plat_entry.get("binary_sha512")
    if not isinstance(raw_bin_sha, str):
        raise InstallSecurityError(
            f"Missing or invalid binary_sha512 digest for {tool_name}/{plat}"
        )
    expected_bin_sha = raw_bin_sha.strip().lower()
    if not _SHA512_RE.match(expected_bin_sha):
        raise InstallSecurityError(f"Invalid expected binary SHA-512 digest: {raw_bin_sha!r}")

    binary_name = str(entry.get("binary", ""))
    if not _SAFE_BIN_RE.match(binary_name):
        raise InstallSecurityError(f"Invalid binary name: {binary_name!r}")

    validate_release_url(url, tool_name)

    dir_fd = _open_dest_dir_nofollow(dest_dir, create=False)
    if dir_fd is not None:
        try:
            cached = _read_regular_nofollow_dirfd(
                dir_fd, binary_name, _MAX_BINARY_BYTES, "cached binary"
            )
            if cached is not None:
                cached_bytes, cached_mode = cached
                if (cached_mode & stat.S_IXUSR) != 0:
                    actual_bin_sha = hashlib.sha512(cached_bytes).hexdigest()
                    if hmac.compare_digest(actual_bin_sha, expected_bin_sha):
                        return dest_dir / binary_name
        finally:
            os.close(dir_fd)

    archive_bytes = _download_release_archive(url)
    return extract_verified_binary(
        archive_bytes,
        expected_sha,
        binary_name,
        dest_dir,
        expected_binary_sha512=expected_bin_sha,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install SHA-512-verified bonjoski release binaries.")
    parser.add_argument("tools", nargs="+", help="Tool names from pinned-tools.json (e.g. argus soulcaster)")
    parser.add_argument(
        "--manifest",
        default=str(Path(__file__).resolve().parent / "pinned-tools.json"),
        help="Path to pinned-tools.json manifest",
    )
    parser.add_argument(
        "--dest",
        default=str(Path.home() / ".local" / "bin"),
        help="Destination directory for verified binaries",
    )
    parser.add_argument("--platform", default="", help="Override platform (linux_amd64|darwin_arm64)")
    parser.add_argument("--github-path", action="store_true", help="Append --dest to $GITHUB_PATH if set")
    args = parser.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    # Preserve symlink leaf so install_tool / _open_dest_dir_nofollow refuses symlinked --dest fail-closed.
    dest_dir = Path(os.path.abspath(os.path.expanduser(args.dest)))

    for tool in args.tools:
        out = install_tool(manifest, tool, dest_dir, args.platform or None)
        print(f"✔ Installed verified {tool} -> {out}")

    if args.github_path and os.environ.get("GITHUB_PATH"):
        with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as gh_path:
            gh_path.write(str(dest_dir) + "\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except InstallSecurityError as exc:
        print(f"::error::bonjoski pinned installer blocked: {exc}", file=sys.stderr)
        raise SystemExit(1)
