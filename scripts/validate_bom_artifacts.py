#!/usr/bin/env python3
"""Fail-closed CycloneDX SBOM & CBOM validator, normalizer, and checksum generator.

Pure Python 3 stdlib (zero external dependencies). Enforces:
  1. Full component-by-component dir_fd O_DIRECTORY|O_NOFOLLOW traversal + S_ISREG
     + 32 MiB anti-DoS cap on all reads, and dir_fd O_CREAT|O_EXCL|O_NOFOLLOW +
     os.replace atomic writes (blocking leaf AND ancestor/grandparent symlink escapes,
     wrapping all OSError failures into BOMValidationError exit 10).
  2. Strict CycloneDX 1.6 / 1.7 structural validation (`bomFormat`, `specVersion`,
     truthy `serialNumber`, `metadata`, `components`, and recursive `cryptoProperties`).
  3. Default-deny Private-Key & Secret Material Quarantine across the entire JSON
     tree (including nested `components[]` and `metadata.component.components[]`),
     NFKC + zero-width normalized before matching:
     - Blocks PEM/OpenSSH/PGP private-key headers (raw + decoded JSON strings).
     - Default-deny allowlist on CycloneDX `related-crypto-material` `value`: ONLY
       explicitly public types (`public-key`, `certificate`, `initialization-vector`,
       `nonce`, `salt`, `tag`, `digest`, `ciphertext`, `signature`) may carry raw
       `value`; `private-key`, `secret-key`, `password`, `credential`, `token`,
       `shared-secret`, `key`, or unknown types with non-empty `value` fail closed.
     - Blocks high-confidence GitHub, AWS, OpenAI/Anthropic, and Slack token prefixes.
     - Supports generic `--forbid-term` substring checks for repo hygiene policies.
  4. Deterministic CycloneDX 1.6 empty-CBOM normalization (`normalize-empty-cbom`).
  5. Dual CNSA 2.0 SHA-512 + legacy SHA-256 checksum manifests (`checksums`).

Exit codes:
  0  - Success / all checks passed
  2  - Invalid CLI usage
  10 - Fail-closed validation, schema, symlink, depth, or quarantine violation
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import unicodedata
import uuid
from pathlib import Path
from typing import Any

MAX_BOM_BYTES = 32 * 1024 * 1024  # 32 MiB anti-DoS ceiling
MAX_JSON_DEPTH = 64
ALLOWED_SPEC_VERSIONS = frozenset({"1.6", "1.7"})

# Default-deny allowlist for CycloneDX relatedCryptoMaterialProperties.type when
# a raw `value` field is present. Any other/secret/unknown type fails closed.
PUBLIC_CRYPTO_MATERIAL_TYPES = frozenset(
    {
        "public-key",
        "certificate",
        "initialization-vector",
        "nonce",
        "salt",
        "tag",
        "digest",
        "ciphertext",
        "signature",
    }
)

SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
SAFE_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}\Z")
SAFE_SHA40_RE = re.compile(r"^[0-9a-f]{40}\Z")
SAFE_LANGUAGES_RE = re.compile(
    r"^(?:none|(?:go|java|python|csharp)(?:,(?:go|java|python|csharp))*)\Z"
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----\s*BEGIN\s+[A-Z0-9 -]{0,40}PRIVATE\s+KEY(?:\s+BLOCK)?\s*-----",
    re.IGNORECASE,
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("api_sk_token", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
)

_EMPTY_CBOM_NAMESPACE = uuid.UUID("c3a5e2f0-8a42-4b7d-9e81-01c0b0e7f123")

# macOS root-level OS symlinks (e.g. /var -> private/var, /tmp -> private/tmp)
# permitted strictly at top-level index 0 of absolute paths on Darwin.
_DARWIN_OS_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})


class BOMValidationError(ValueError):
    """Raised on any fail-closed BOM schema, symlink, size, or quarantine violation."""


def _normalize_for_scan(text: str) -> str:
    """NFKC-normalize and strip invisible format/zero-width characters before scanning."""
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in normalized if unicodedata.category(ch) != "Cf")


def validate_slug(slug: str) -> str:
    """Validate an artifact/repo slug against strict ASCII allowlist (fail-closed)."""
    if not isinstance(slug, str) or not SAFE_SLUG_RE.match(slug) or ".." in slug:
        raise BOMValidationError(
            f"Invalid repo_slug {slug!r}: must match ^[a-z0-9][a-z0-9._-]{{0,63}}$ with no '..'."
        )
    return slug


def validate_languages(languages: str) -> str:
    """Strictly validate canonical comma-separated cbomkit language allowlist without mutating."""
    if not isinstance(languages, str) or not SAFE_LANGUAGES_RE.match(languages):
        raise BOMValidationError(
            f"Invalid cbom_languages {languages!r}: must be exact canonical 'none' or lowercase comma-separated subset of go,java,python,csharp (no whitespace or empty items)."
        )
    return languages


def validate_kit_ref(kit_ref: str) -> str:
    """Validate optional kit_ref as either empty (default) or a 40-char lowercase commit SHA."""
    if not isinstance(kit_ref, str):
        raise BOMValidationError("kit_ref must be a string.")
    if kit_ref == "":
        return ""
    if not SAFE_SHA40_RE.match(kit_ref):
        raise BOMValidationError(
            f"Invalid kit_ref {kit_ref!r}: must be empty or a 40-char lowercase hex commit SHA."
        )
    return kit_ref


def _open_dir_chain_nofollow(directory: Path, *, create: bool) -> int:
    """Open `directory` by walking every component via dir_fd + O_DIRECTORY|O_NOFOLLOW.

    Blocks leaf, parent, grandparent, and intermediate symlink escapes fail-closed.
    """
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    parts = directory.parts
    if not parts:
        try:
            return os.open(".", dir_flags)
        except OSError as exc:
            raise BOMValidationError(f"Failed to open current directory: {exc}") from exc

    is_abs = directory.is_absolute()
    if is_abs:
        start_path = parts[0]
        segs = parts[1:]
    else:
        start_path = "."
        segs = parts

    try:
        cur_fd = os.open(start_path, dir_flags)
    except OSError as exc:
        raise BOMValidationError(f"Failed to open base directory {start_path!r}: {exc}") from exc

    try:
        for idx, seg in enumerate(segs):
            if seg in ("", "."):
                continue
            if seg == "..":
                raise BOMValidationError(f"Refusing path traversal ('..') in path: {directory}")

            allow_darwin_root_link = (
                is_abs
                and idx == 0
                and sys.platform == "darwin"
                and seg in _DARWIN_OS_ROOT_SYMLINKS
            )
            step_flags = dir_flags if allow_darwin_root_link else (dir_flags | nofollow)

            try:
                next_fd = os.open(seg, step_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise BOMValidationError(f"Directory component {seg!r} does not exist in {directory}")
                try:
                    os.mkdir(seg, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise BOMValidationError(f"Failed to create directory component {seg!r} in {directory}: {exc}") from exc
                try:
                    next_fd = os.open(seg, step_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise BOMValidationError(f"Refusing symlinked or invalid directory component {seg!r} in {directory}: {exc}") from exc
            except OSError as exc:
                raise BOMValidationError(f"Refusing symlinked or inaccessible directory component {seg!r} in {directory}: {exc}") from exc

            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def read_regular_file_nofollow(path: Path, max_bytes: int = MAX_BOM_BYTES) -> bytes:
    """Read a regular file fail-closed using full ancestor dir_fd O_NOFOLLOW + S_ISREG + cap."""
    if not path.name or path.name in (".", ".."):
        raise BOMValidationError(f"Invalid input filename: {path}")

    dir_fd = _open_dir_chain_nofollow(path.parent, create=False)
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path.name, flags, dir_fd=dir_fd)
        except OSError as exc:
            raise BOMValidationError(f"Failed to open regular file {path} (symlink or unreadable): {exc}") from exc

        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BOMValidationError(f"Refusing non-regular file: {path}")
        if st.st_size > max_bytes:
            raise BOMValidationError(
                f"File {path} exceeds maximum allowed size ({st.st_size} > {max_bytes} bytes)."
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise BOMValidationError(f"File {path} exceeded {max_bytes}-byte read cap.")
        return data
    except BOMValidationError:
        raise
    except OSError as exc:
        raise BOMValidationError(f"I/O failure reading {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def atomic_write_nofollow(path: Path, payload: bytes, mode: int = 0o644) -> None:
    """Atomically write bytes via ancestor-confined dir_fd + O_CREAT|O_EXCL|O_NOFOLLOW + os.replace."""
    if not path.name or path.name in (".", ".."):
        raise BOMValidationError(f"Invalid output filename: {path}")

    dir_fd = _open_dir_chain_nofollow(path.parent, create=True)
    tmp_name = f".{path.name}.tmp.{secrets.token_hex(8)}"
    tmp_fd = -1
    try:
        try:
            existing = os.lstat(path.name, dir_fd=dir_fd)
            if stat.S_ISLNK(existing.st_mode):
                raise BOMValidationError(f"Refusing to overwrite symlink target: {path}")
            if not stat.S_ISREG(existing.st_mode):
                raise BOMValidationError(f"Refusing to overwrite non-regular target: {path}")
        except FileNotFoundError:
            pass

        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tmp_fd = os.open(tmp_name, open_flags, mode, dir_fd=dir_fd)
        with os.fdopen(tmp_fd, "wb") as fh:
            tmp_fd = -1
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BOMValidationError:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    except OSError as exc:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise BOMValidationError(f"Atomic write failed for {path}: {exc}") from exc
    finally:
        os.close(dir_fd)


def _scan_text_for_quarantine(
    text: str,
    location: str,
    forbid_terms: tuple[str, ...],
) -> list[str]:
    """Check normalized text for private-key blocks, secrets, and forbidden terms."""
    violations: list[str] = []
    norm = _normalize_for_scan(text)

    if _PEM_PRIVATE_KEY_RE.search(norm):
        violations.append(f"{location}: private-key PEM block detected (quarantined)")

    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(norm):
            violations.append(f"{location}: secret token pattern '{label}' detected (quarantined)")

    if forbid_terms:
        lower_norm = norm.lower()
        for term in forbid_terms:
            if term and term in lower_norm:
                violations.append(f"{location}: forbidden hygiene term {term!r} detected")

    return violations


def _check_crypto_asset_component(comp: dict[str, Any], loc: str) -> tuple[bool, list[str]]:
    """Inspect a CycloneDX component object for cryptoProperties structure and secret material."""
    raw_type = comp.get("type")
    if not isinstance(raw_type, str):
        return False, []
    comp_type = _normalize_for_scan(raw_type).strip().lower()
    if comp_type != "cryptographic-asset":
        return False, []

    violations: list[str] = []
    cprops = comp.get("cryptoProperties")
    if not isinstance(cprops, dict):
        violations.append(f"{loc}: type 'cryptographic-asset' missing 'cryptoProperties' object")
        return True, violations

    asset_type = _normalize_for_scan(str(cprops.get("assetType", ""))).strip().lower()
    if asset_type == "related-crypto-material":
        rcm = cprops.get("relatedCryptoMaterialProperties")
        if isinstance(rcm, dict):
            mat_type = _normalize_for_scan(str(rcm.get("type", ""))).strip().lower()
            raw_val = rcm.get("value")
            has_value = (isinstance(raw_val, str) and bool(_normalize_for_scan(raw_val).strip())) or (
                raw_val is not None and not isinstance(raw_val, str)
            )
            if has_value and mat_type not in PUBLIC_CRYPTO_MATERIAL_TYPES:
                violations.append(
                    f"{loc}: non-public related-crypto-material type {mat_type!r} exposes raw 'value' (quarantined)"
                )
    return True, violations


def validate_cyclonedx_document(
    doc: Any,
    *,
    kind: str,
    forbid_terms: tuple[str, ...] = (),
) -> tuple[list[str], dict[str, Any]]:
    """Validate CycloneDX 1.6/1.7 structure and fail-closed recursive quarantine invariants."""
    violations: list[str] = []
    if not isinstance(doc, dict):
        return [f"{kind}: root JSON value must be an object"], {}

    bom_format = doc.get("bomFormat")
    if bom_format != "CycloneDX":
        violations.append(f"{kind}: expected bomFormat 'CycloneDX', got {bom_format!r}")

    spec_version = doc.get("specVersion")
    if spec_version not in ALLOWED_SPEC_VERSIONS:
        violations.append(
            f"{kind}: expected specVersion in {sorted(ALLOWED_SPEC_VERSIONS)}, got {spec_version!r}"
        )

    serial_number = doc.get("serialNumber")
    if not isinstance(serial_number, str) or not serial_number.strip():
        violations.append(f"{kind}: missing or empty required 'serialNumber' string")

    version = doc.get("version")
    if version is not None and (isinstance(version, bool) or not isinstance(version, int) or version < 1):
        violations.append(f"{kind}: invalid integer 'version' field: {version!r}")

    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        violations.append(f"{kind}: missing or non-object 'metadata' block")

    components = doc.get("components", [])
    if not isinstance(components, list):
        violations.append(f"{kind}: 'components' must be a list")
        components = []
    else:
        for idx, comp in enumerate(components):
            if not isinstance(comp, dict):
                violations.append(f"{kind}: components[{idx}] must be an object")

    crypto_assets = 0

    # Iterative depth-bounded walk over the entire JSON tree:
    # - Validates EVERY cryptographic-asset component at ANY nesting depth
    #   (top-level components[], nested components[].components[], metadata.component.components[]).
    # - Scans EVERY key and string value for PEM/secret/hygiene quarantine.
    stack: list[tuple[Any, str, int]] = [(doc, kind, 0)]
    while stack:
        node, loc, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            violations.append(f"{loc}: JSON nesting exceeds maximum allowed depth ({MAX_JSON_DEPTH})")
            break
        if isinstance(node, dict):
            is_crypto, c_viols = _check_crypto_asset_component(node, loc)
            if is_crypto:
                crypto_assets += 1
            violations.extend(c_viols)
            for k, v in node.items():
                if isinstance(k, str):
                    violations.extend(_scan_text_for_quarantine(k, f"{loc}.{k}", forbid_terms))
                stack.append((v, f"{loc}.{k}", depth + 1))
        elif isinstance(node, list):
            for i, item in enumerate(node):
                stack.append((item, f"{loc}[{i}]", depth + 1))
        elif isinstance(node, str):
            violations.extend(_scan_text_for_quarantine(node, loc, forbid_terms))

    summary = {
        "kind": kind,
        "spec_version": spec_version,
        "components": len(components),
        "crypto_assets": crypto_assets,
    }
    return violations, summary


def validate_bom_file(
    path: Path,
    *,
    kind: str,
    forbid_terms: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Read, parse, and validate a single CycloneDX JSON file fail-closed."""
    raw_bytes = read_regular_file_nofollow(path, MAX_BOM_BYTES)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BOMValidationError(f"{kind} ({path}): invalid UTF-8: {exc}") from exc

    raw_violations = _scan_text_for_quarantine(raw_text, f"{kind}:raw", forbid_terms)

    try:
        doc = json.loads(raw_text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise BOMValidationError(f"{kind} ({path}): invalid or overly nested JSON: {exc}") from exc

    doc_violations, summary = validate_cyclonedx_document(doc, kind=kind, forbid_terms=forbid_terms)
    all_violations = raw_violations + doc_violations
    if all_violations:
        deduped = list(dict.fromkeys(all_violations))
        joined = "; ".join(deduped[:10])
        if len(deduped) > 10:
            joined += f" (+{len(deduped) - 10} more)"
        raise BOMValidationError(f"{kind} ({path}) failed validation: {joined}")
    summary["path"] = str(path)
    return summary


def build_empty_cbom(
    *,
    repo: str,
    version: str,
    commit: str,
    tool_name: str = "bonjoski-bom-normalizer",
    tool_version: str = "1.0.0",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Construct a deterministic, spec-compliant CycloneDX 1.6 empty CBOM document."""
    slug = validate_slug(repo)
    if not SAFE_VERSION_RE.match(version):
        raise BOMValidationError(f"Invalid --version {version!r}")
    if commit and not SAFE_COMMIT_RE.match(commit):
        raise BOMValidationError(f"Invalid --commit {commit!r}")

    ts = timestamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    serial = f"urn:uuid:{uuid.uuid5(_EMPTY_CBOM_NAMESPACE, f'{slug}:{version}:{commit}')}"

    properties = [
        {"name": "cbom:scan-status", "value": "verified-zero-cryptographic-assets"},
    ]
    if commit:
        properties.append({"name": "cbom:git-commit", "value": commit.lower()})

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": tool_name,
                        "version": tool_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/{slug}@{version}",
                "name": slug,
                "version": version,
            },
            "properties": properties,
        },
        "components": [],
    }


def write_dual_checksums(
    files: list[Path],
    *,
    sha512_out: Path,
    sha256_out: Path,
) -> tuple[list[str], list[str]]:
    """Compute SHA-512 and SHA-256 digests over regular files and write separate manifests."""
    if not files:
        raise BOMValidationError("At least one input file is required for checksum generation.")

    sha512_lines: list[str] = []
    sha256_lines: list[str] = []
    seen_names: set[str] = set()

    for fpath in files:
        data = read_regular_file_nofollow(fpath, MAX_BOM_BYTES)
        name = fpath.name
        if not name or name in (".", "..") or name in seen_names:
            raise BOMValidationError(f"Duplicate or invalid checksum target filename: {name!r}")
        seen_names.add(name)
        sha512_lines.append(f"{hashlib.sha512(data).hexdigest()}  {name}")
        sha256_lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}")

    atomic_write_nofollow(sha512_out, ("\n".join(sha512_lines) + "\n").encode("utf-8"))
    atomic_write_nofollow(sha256_out, ("\n".join(sha256_lines) + "\n").encode("utf-8"))
    return sha512_lines, sha256_lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed CycloneDX SBOM & CBOM validator, normalizer, and checksum tool."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate SBOM and/or CBOM CycloneDX JSON artifacts.")
    p_val.add_argument("--sbom", type=Path, help="Path to CycloneDX SBOM JSON file.")
    p_val.add_argument("--cbom", type=Path, help="Path to CycloneDX CBOM JSON file.")
    p_val.add_argument(
        "--forbid-term",
        action="append",
        default=[],
        help="Optional case-insensitive forbidden substring (repeatable).",
    )

    p_norm = sub.add_parser(
        "normalize-empty-cbom",
        help="Emit a deterministic CycloneDX 1.6 empty CBOM for zero-crypto repos.",
    )
    p_norm.add_argument("--out", type=Path, required=True, help="Output CBOM JSON file path.")
    p_norm.add_argument("--repo", required=True, help="Short repository slug (allowlisted ASCII).")
    p_norm.add_argument("--version", default="0.0.0", help="Release tag or version string.")
    p_norm.add_argument("--commit", default="", help="Git commit SHA (7-64 hex chars).")
    p_norm.add_argument("--timestamp", default="", help="Optional RFC3339 UTC timestamp.")

    p_chk = sub.add_parser(
        "checksums",
        help="Write dual SHA-512 and SHA-256 checksum manifests for BOM files.",
    )
    p_chk.add_argument("--sha512-out", type=Path, required=True, help="Output SHA-512 manifest.")
    p_chk.add_argument("--sha256-out", type=Path, required=True, help="Output SHA-256 manifest.")
    p_chk.add_argument("files", nargs="+", type=Path, help="BOM files to hash.")

    p_inputs = sub.add_parser(
        "validate-inputs",
        help="Validate workflow inputs (repo_slug, cbom_languages, optional kit_ref) fail-closed.",
    )
    p_inputs.add_argument("--repo-slug", required=True, help="Repository artifact prefix.")
    p_inputs.add_argument("--cbom-languages", default="go", help="Canonical comma-separated languages or 'none'.")
    p_inputs.add_argument("--kit-ref", default="", help="Optional 40-char commit SHA pinning helper kit.")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "validate":
            if not args.sbom and not args.cbom:
                print("ERROR: specify at least one of --sbom or --cbom", file=sys.stderr)
                return 2
            forbid = tuple(
                _normalize_for_scan(t).strip().lower()
                for t in args.forbid_term
                if t and t.strip()
            )
            results: list[dict[str, Any]] = []
            if args.sbom:
                results.append(validate_bom_file(args.sbom, kind="sbom", forbid_terms=forbid))
            if args.cbom:
                results.append(validate_bom_file(args.cbom, kind="cbom", forbid_terms=forbid))
            for r in results:
                print(
                    f"✔ Verified {r['kind'].upper()} CycloneDX {r['spec_version']} "
                    f"({r['components']} components, {r['crypto_assets']} crypto assets): {r['path']}"
                )
            return 0

        if args.cmd == "normalize-empty-cbom":
            doc = build_empty_cbom(
                repo=args.repo,
                version=args.version,
                commit=args.commit,
                timestamp=args.timestamp or None,
            )
            payload = (json.dumps(doc, indent=2, sort_keys=False) + "\n").encode("utf-8")
            atomic_write_nofollow(args.out, payload)
            print(f"✔ Wrote normalized empty CycloneDX 1.6 CBOM: {args.out}")
            return 0

        if args.cmd == "checksums":
            sha512_lines, sha256_lines = write_dual_checksums(
                args.files,
                sha512_out=args.sha512_out,
                sha256_out=args.sha256_out,
            )
            print(
                f"✔ Wrote {len(sha512_lines)} SHA-512 entries ({args.sha512_out}) and "
                f"{len(sha256_lines)} SHA-256 entries ({args.sha256_out})"
            )
            return 0

        if args.cmd == "validate-inputs":
            slug = validate_slug(args.repo_slug)
            langs = validate_languages(args.cbom_languages)
            ref = validate_kit_ref(args.kit_ref)
            print(f"✔ Validated workflow inputs: repo_slug={slug} cbom_languages={langs} kit_ref={ref or 'default'}")
            return 0

        return 2
    except BOMValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 10


if __name__ == "__main__":
    raise SystemExit(main())
