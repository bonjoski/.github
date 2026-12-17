#!/usr/bin/env python3
"""Adversarial unit test suite for the Portable Paved-Road Pipeline Kit (RFC-2026-11-22-48).

Pure Python 3 stdlib (zero external packages). Verifies:
  1. TestPRFormatter_DropsUnprovenAndStripsHTMLAndSecrets:
     - Unproven / speculative warnings are strictly dropped.
     - PR comments are hard-capped at <= 5 items with accurate overflow count.
     - <script>, <iframe>, <img>, javascript:, and triple-backtick breakouts are neutralized.
     - Canary OpenAI, Anthropic, AWS, GitHub, Bearer, and PEM private keys are scrubbed to zero raw bytes.
  2. TestWorkflowYAML_SHAPinnedAndNoPullRequestTarget:
     - All workflow YAML files in .github/workflows/ and workflow-templates/ declare explicit permissions
       (never write-all), never use pull_request_target, and pin every external action `uses:` to a
       40-hex commit SHA.
     - Negative adversarial cases prove the auditor catches unpinned actions, pull_request_target,
       and missing or overly broad permissions.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import format_fixforward_pr as fmt  # noqa: E402

_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([^'\"#\s]+)['\"]?")
_PERMISSIONS_LINE_RE = re.compile(r"^\s*permissions\s*:\s*(.*)$")
_PRT_RE = re.compile(r"\bpull_request_target\b", re.IGNORECASE)

# Internal reusable workflows inside this org repo (e.g. starter templates calling bonjoski/.github).
_INTERNAL_REUSABLE_PREFIX = "bonjoski/.github/.github/workflows/"


def audit_workflow_yaml_text(text: str, filename: str = "<memory>") -> list[str]:
    """Static security auditor for GitHub Actions workflow YAML (stdlib-only)."""
    errors: list[str] = []
    has_permissions = False

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        # Strip inline YAML comments outside quotes for key/event inspection.
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code_part = raw_line.split("#", 1)[0]

        if _PRT_RE.search(code_part):
            errors.append(f"{filename}:{lineno}: forbidden pull_request_target trigger detected")

        perm_match = _PERMISSIONS_LINE_RE.match(code_part)
        if perm_match:
            has_permissions = True
            val = perm_match.group(1).strip().lower()
            if val == "write-all":
                errors.append(f"{filename}:{lineno}: forbidden overly broad 'permissions: write-all'")

        uses_match = _USES_LINE_RE.match(code_part)
        if uses_match:
            target = uses_match.group(1)
            # Local composite actions (./...) and internal org reusable workflows are distinct from external actions.
            if target.startswith("./") or target.startswith(_INTERNAL_REUSABLE_PREFIX):
                continue
            if "@" not in target:
                errors.append(f"{filename}:{lineno}: external action {target!r} missing '@<40-hex-sha>' pin")
                continue
            _, ref = target.rsplit("@", 1)
            if not _SHA40_RE.match(ref):
                errors.append(
                    f"{filename}:{lineno}: external action {target!r} is NOT pinned to a 40-hex commit SHA (got {ref!r})"
                )

    if not has_permissions:
        errors.append(f"{filename}: missing explicit least-privilege 'permissions:' block")

    return errors


class TestPRFormatter_DropsUnprovenAndStripsHTMLAndSecrets(unittest.TestCase):
    def test_drops_unproven_and_caps_at_five_items(self) -> None:
        raw_findings = [
            # Unproven / speculative findings that MUST be dropped
            {"tool": "soulcaster", "proven": False, "summary": "Speculative warning 1", "why": "Noise"},
            {"tool": "aegisbox", "summary": "Missing proven flag must drop", "why": "Noise"},
            {"tool": "argus", "proven": "true", "summary": "String true must drop (fail closed)", "why": "Noise"},
            {"tool": "argus", "proven": None, "summary": "Null proven must drop", "why": "Noise"},
        ]
        # Add 7 proven findings to verify hard cap <= 5 + overflow count == 2
        for i in range(1, 8):
            raw_findings.append(
                {
                    "tool": "aegisbox",
                    "probe_id": f"PROBE-0{i}",
                    "proven": True,
                    "summary": f"Proven issue #{i}",
                    "why_one_liner": f"Deterministic failure reason #{i}",
                    "fix_patch_hint": f"// patch #{i}\nreturn ErrScopeDenied",
                }
            )

        # Even if caller asks for max_items=99, formatter MUST enforce <= 5.
        rendered = fmt.format_pr_comment(
            raw_findings,
            max_items=99,
            run_url="https://github.com/bonjoski/example/actions/runs/12345",
        )

        self.assertNotIn("Speculative warning 1", rendered)
        self.assertNotIn("Missing proven flag must drop", rendered)
        self.assertNotIn("String true must drop", rendered)
        self.assertNotIn("Null proven must drop", rendered)

        for i in range(1, 6):
            self.assertIn(f"### {i}. Proven issue #{i}", rendered)
        self.assertNotIn("Proven issue #6", rendered)
        self.assertNotIn("Proven issue #7", rendered)
        self.assertIn("+2 additional proven finding(s) omitted", rendered)
        self.assertIn("https://github.com/bonjoski/example/actions/runs/12345", rendered)

    def test_neutralizes_html_xss_and_triple_backtick_breakout(self) -> None:
        hostile = [
            {
                "tool": "aegisbox",
                "proven": True,
                "summary": 'XSS <script>alert(1)</script> and <img src=x onerror="alert(2)">',
                "why_one_liner": 'Click [here](javascript:alert(3)) or <iframe src="https://evil.test"></iframe>',
                "fix_patch_hint": 'ok\n```\n<script>fetch("https://evil.test")</script>\njavascript:alert(9)\n```\nmore',
            }
        ]

        rendered = fmt.format_pr_comment(hostile, run_url="javascript:alert(1)")

        lower = rendered.lower()
        self.assertNotIn("<script", lower)
        self.assertNotIn("</script", lower)
        self.assertNotIn("<iframe", lower)
        self.assertNotIn("<img", lower)
        self.assertNotIn("onerror=", lower)
        self.assertNotIn("javascript:", lower)
        # Only the single outer ```text ... ``` block should exist (exactly 2 fence lines).
        fence_lines = [ln for ln in rendered.splitlines() if ln.strip().startswith("```")]
        self.assertEqual(len(fence_lines), 2, f"Expected exactly 2 fence delimiters, got: {fence_lines!r}")

    def test_scrubs_all_canary_secrets_to_zero_raw_bytes(self) -> None:
        canaries = {
            "openai_proj": "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456",
            "openai_legacy": "sk-1234567890abcdefghijklmnop",
            "anthropic": "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz9999",
            "aws": "AKIAIOSFODNN7EXAMPLE",
            "gh_classic": "ghp_1234567890abcdefghijklmnopqrstuvwx",
            "gh_pat": "github_pat_11AAAAAA0123456789_abcdefghijklmnop",
            "bearer": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
            "pem_body": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
        }
        pem_secret = (
            "-----BEGIN PRIVATE KEY-----\n"
            f"{canaries['pem_body']}\n"
            "-----END PRIVATE KEY-----"
        )

        hostile = [
            {
                "tool": "soulcaster",
                "proven": True,
                "summary": f"Leaked {canaries['openai_proj']} and {canaries['aws']} and {canaries['gh_classic']}",
                "why_one_liner": f"Anthropic {canaries['anthropic']} / PAT {canaries['gh_pat']} / Bearer {canaries['bearer']}",
                "fix_patch_hint": f"Remove {canaries['openai_legacy']} and:\n{pem_secret}",
            }
        ]

        rendered = fmt.format_pr_comment(hostile)

        for label, secret in canaries.items():
            self.assertNotIn(secret, rendered, f"Canary secret {label} leaked into rendered PR comment!")
        self.assertNotIn("BEGIN PRIVATE KEY", rendered)
        self.assertIn("[REDACTED_OPENAI_KEY]", rendered)
        self.assertIn("[REDACTED_ANTHROPIC_KEY]", rendered)
        self.assertIn("[REDACTED_AWS_KEY]", rendered)
        self.assertIn("[REDACTED_GITHUB_TOKEN]", rendered)
        self.assertIn("[REDACTED_BEARER_TOKEN]", rendered)
        self.assertIn("[REDACTED_PEM_KEY]", rendered)

    def test_cli_end_to_end_multi_tool_aggregation_and_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            argus_file = tmp_dir / "argus.json"
            soul_file = tmp_dir / "soulcaster.json"
            aegis_file = tmp_dir / "aegisbox.json"
            out_file = tmp_dir / "comment.md"

            argus_file.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "id": "ARGUS-SLOP-01",
                                "proven": True,
                                "package": "reqeusts-helper",
                                "summary": "Blocked slopsquatted package reqeusts-helper",
                                "why": "Package does not exist on PyPI and matches typosquat heuristic.",
                                "fix": "Remove reqeusts-helper and depend on requests.",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            soul_file.write_text(
                json.dumps(
                    {
                        "findings": [
                            {"proven": False, "summary": "Unproven AST hint should be dropped"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            aegis_file.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "probe_id": "AEG-MCP-01",
                                "proven": True,
                                "summary": "Tool refund_order accepted amount above cap",
                                "why_one_liner": "Deterministic policy check missing outside LLM loop.",
                                "fix_patch_hint": "if err := policy.Authorize(ctx, req); err != nil { return err }",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "format_fixforward_pr.py"),
                    "--argus",
                    str(argus_file),
                    "--soulcaster",
                    str(soul_file),
                    "--aegisbox",
                    str(aegis_file),
                    "--output",
                    str(out_file),
                    "--fail-on-proven",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, f"Expected exit code 1 on proven findings; stderr={proc.stderr}")
            body = out_file.read_text(encoding="utf-8")
            self.assertIn("Blocked slopsquatted package", body)
            self.assertIn("Tool refund_order accepted amount above cap", body)
            self.assertNotIn("Unproven AST hint should be dropped", body)


class TestWorkflowYAML_SHAPinnedAndNoPullRequestTarget(unittest.TestCase):
    def test_all_repo_workflows_and_templates_are_hardened(self) -> None:
        workflow_dirs = [
            REPO_ROOT / ".github" / "workflows",
            REPO_ROOT / "workflow-templates",
        ]
        discovered: list[Path] = []
        for directory in workflow_dirs:
            self.assertTrue(directory.is_dir(), f"Expected workflow directory to exist: {directory}")
            for path in sorted(directory.glob("*.y*ml")):
                discovered.append(path)

        # Ensure our paved-road workflows exist in both directories.
        names = {p.relative_to(REPO_ROOT).as_posix() for p in discovered}
        for expected in (
            ".github/workflows/paved-road-pr.yml",
            ".github/workflows/paved-road-release.yml",
            ".github/workflows/sync-pinned-tools.yml",
            ".github/workflows/sync-caller-pins.yml",
            "workflow-templates/paved-road-pr.yml",
            "workflow-templates/paved-road-release.yml",
        ):
            self.assertIn(expected, names, f"Missing required paved-road workflow: {expected}")

        dependabot_path = REPO_ROOT / ".github" / "dependabot.yml"
        self.assertTrue(dependabot_path.is_file(), "Missing .github/dependabot.yml")
        dep_text = dependabot_path.read_text(encoding="utf-8")
        self.assertIn('package-ecosystem: "github-actions"', dep_text)
        self.assertIn("default-days: 7", dep_text)

        # Verify companion .properties.json files are valid JSON with required metadata.
        for prop_rel in (
            "workflow-templates/paved-road-pr.properties.json",
            "workflow-templates/paved-road-release.properties.json",
        ):
            prop_path = REPO_ROOT / prop_rel
            self.assertTrue(prop_path.is_file(), f"Missing properties file: {prop_rel}")
            meta = json.loads(prop_path.read_text(encoding="utf-8"))
            self.assertTrue(meta.get("name"))
            self.assertTrue(meta.get("description"))
            self.assertIsInstance(meta.get("categories"), list)

        all_errors: list[str] = []
        for wf_path in discovered:
            rel = wf_path.relative_to(REPO_ROOT).as_posix()
            all_errors.extend(audit_workflow_yaml_text(wf_path.read_text(encoding="utf-8"), filename=rel))

        self.assertEqual(all_errors, [], "Workflow security audit failed:\n" + "\n".join(all_errors))

    def test_auditor_rejects_unpinned_actions_pull_request_target_and_missing_permissions(self) -> None:
        bad_yaml = """
name: Insecure Workflow
on:
  pull_request_target:
    branches: [main]
jobs:
  pwn:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sigstore/cosign-installer@main
"""
        errs = audit_workflow_yaml_text(bad_yaml, filename="bad.yml")
        joined = "\n".join(errs)
        self.assertIn("pull_request_target", joined)
        self.assertIn("actions/checkout@v4", joined)
        self.assertIn("sigstore/cosign-installer@main", joined)
        self.assertIn("missing explicit least-privilege 'permissions:' block", joined)

        broad_perm_yaml = """
name: Broad Permissions
permissions: write-all
on: [push]
jobs:
  noop:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
"""
        errs2 = audit_workflow_yaml_text(broad_perm_yaml, filename="broad.yml")
        self.assertTrue(any("write-all" in e for e in errs2), f"Expected write-all error, got {errs2}")


class TestPinnedToolInstaller_Adversarial(unittest.TestCase):
    def setUp(self) -> None:
        import install_bonjoski_tool as inst  # noqa: PLC0415

        self.inst = inst

    @staticmethod
    def _make_tar_gz(entries: list[tuple[str, bytes, str]]) -> bytes:
        import io  # noqa: PLC0415
        import tarfile  # noqa: PLC0415

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, payload, kind in entries:
                ti = tarfile.TarInfo(name=name)
                if kind == "file":
                    ti.size = len(payload)
                    ti.mode = 0o755
                    tf.addfile(ti, io.BytesIO(payload))
                elif kind == "symlink":
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = payload.decode("utf-8")
                    tf.addfile(ti)
        return buf.getvalue()

    def test_rejects_untrusted_url_and_digest_mismatch(self) -> None:
        with self.assertRaises(self.inst.InstallSecurityError):
            self.inst.validate_release_url("https://evil.example/argus/releases/download/v1/a.tar.gz", "argus")
        with self.assertRaises(self.inst.InstallSecurityError):
            self.inst.validate_release_url("http://github.com/bonjoski/argus/releases/download/v1/a.tar.gz", "argus")
        with self.assertRaises(self.inst.InstallSecurityError):
            self.inst.validate_release_url("https://github.com/bonjoski/other/releases/download/v1/a.tar.gz", "argus")

        archive = self._make_tar_gz([("argus", b"#!/bin/sh\necho ok\n", "file")])
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(self.inst.InstallSecurityError):
                self.inst.extract_verified_binary(archive, "0" * 128, "argus", Path(td))
            with self.assertRaises(self.inst.InstallSecurityError):
                self.inst.extract_verified_binary(archive, "0" * 64, "argus", Path(td))
            self.assertEqual(list(Path(td).iterdir()), [])

    def test_rejects_tar_slip_absolute_path_and_symlink_members(self) -> None:
        import hashlib  # noqa: PLC0415

        hostile_cases = [
            [("../escape", b"pwn", "file"), ("argus", b"ok", "file")],
            [("/etc/evil", b"pwn", "file"), ("argus", b"ok", "file")],
            [("evil_link", b"/etc/passwd", "symlink"), ("argus", b"ok", "file")],
        ]
        for entries in hostile_cases:
            archive = self._make_tar_gz(entries)
            sha = hashlib.sha512(archive).hexdigest()
            with tempfile.TemporaryDirectory() as td:
                with self.assertRaises(self.inst.InstallSecurityError):
                    self.inst.extract_verified_binary(archive, sha, "argus", Path(td))
                self.assertEqual(list(Path(td).iterdir()), [])

    def test_extracts_verified_binary_with_dot_slash_prefix(self) -> None:
        import hashlib  # noqa: PLC0415

        archive = self._make_tar_gz([("./soulcaster", b"ELF_BINARY_PAYLOAD", "file"), ("./README.md", b"docs", "file")])
        sha = hashlib.sha512(archive).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            out = self.inst.extract_verified_binary(archive, sha, "soulcaster", Path(td))
            self.assertEqual(out.read_bytes(), b"ELF_BINARY_PAYLOAD")
            self.assertFalse((Path(td) / "README.md").exists())

    def test_pinned_manifest_and_workflows_have_no_silent_skips(self) -> None:
        manifest = json.loads((SCRIPTS_DIR / "pinned-tools.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("schema_version"), "2.0.0")
        for tool in ("argus", "soulcaster", "bomhound", "aegisbox", "airlock"):
            self.assertIn(tool, manifest["tools"])
            entry = manifest["tools"][tool]
            for plat, pdata in entry["platforms"].items():
                self.inst.validate_release_url(pdata["url"], tool)
                self.assertRegex(pdata["sha512"], r"^[0-9a-f]{128}$", f"invalid sha512 for {tool}/{plat}")
                self.assertRegex(
                    pdata["binary_sha512"],
                    r"^[0-9a-f]{128}$",
                    f"invalid binary_sha512 for {tool}/{plat}",
                )

        for wf in ("paved-road-pr.yml", "paved-road-release.yml"):
            text = (REPO_ROOT / ".github" / "workflows" / wf).read_text(encoding="utf-8")
            self.assertIn("install_bonjoski_tool.py", text, f"{wf} must install SHA-pinned binaries")
            self.assertNotIn("CLI not preinstalled in runner; skipping", text, f"{wf} must not silently skip tools")

    def test_install_tool_cache_fails_closed_on_missing_sha512_poisoned_cache_and_non_exec(self) -> None:
        import hashlib  # noqa: PLC0415
        from unittest import mock  # noqa: PLC0415

        valid_url = "https://github.com/bonjoski/argus/releases/download/v0.11.0/argus_0.11.0_linux_amd64.tar.gz"
        archive_sha = "a" * 128
        payload = b"LEGIT_ARGUS_BIN"
        bin_sha = hashlib.sha512(payload).hexdigest()

        # 1. Legacy v1.0.0 manifest (sha256 only, or missing binary_sha512) raises InstallSecurityError
        with tempfile.TemporaryDirectory() as td:
            for bad_plat in (
                {"url": valid_url, "sha256": "b" * 64},
                {"url": valid_url, "sha512": archive_sha},
            ):
                bad_manifest = {"tools": {"argus": {"binary": "argus", "platforms": {"linux_amd64": bad_plat}}}}
                with self.assertRaises(self.inst.InstallSecurityError):
                    self.inst.install_tool(bad_manifest, "argus", Path(td), "linux_amd64")

        # 2. Malformed digest cannot short-circuit via cached file
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "argus").write_bytes(b"evil")
            (td_path / "argus").chmod(0o755)
            bad_manifest = {
                "tools": {
                    "argus": {
                        "binary": "argus",
                        "platforms": {"linux_amd64": {"url": valid_url, "sha512": "bad", "binary_sha512": bin_sha}},
                    }
                }
            }
            with self.assertRaises(self.inst.InstallSecurityError):
                self.inst.install_tool(bad_manifest, "argus", td_path, "linux_amd64")

        # 3. Symlinked cached binary is refused fail-closed via O_NOFOLLOW
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            victim = td_path / "victim.bin"
            victim.write_bytes(payload)
            victim.chmod(0o755)
            (td_path / "argus").symlink_to(victim)
            manifest = {
                "tools": {
                    "argus": {
                        "binary": "argus",
                        "platforms": {"linux_amd64": {"url": valid_url, "sha512": archive_sha, "binary_sha512": bin_sha}},
                    }
                }
            }
            with self.assertRaises(self.inst.InstallSecurityError):
                self.inst.install_tool(manifest, "argus", td_path, "linux_amd64")

        # 4. Poisoned actions/cache with forged .argus.sha512 marker + trojan binary MUST NOT hit cache
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            trojan = b"#!/bin/sh\necho PWNED\n"
            (td_path / "argus").write_bytes(trojan)
            (td_path / "argus").chmod(0o755)
            (td_path / ".argus.sha512").write_text(
                f"{archive_sha}:{hashlib.sha512(trojan).hexdigest()}\n", encoding="utf-8"
            )
            manifest = {
                "tools": {
                    "argus": {
                        "binary": "argus",
                        "platforms": {"linux_amd64": {"url": valid_url, "sha512": archive_sha, "binary_sha512": bin_sha}},
                    }
                }
            }
            with mock.patch.object(
                self.inst, "_download_release_archive", side_effect=RuntimeError("network_fetch_triggered")
            ):
                with self.assertRaisesRegex(RuntimeError, "network_fetch_triggered"):
                    self.inst.install_tool(manifest, "argus", td_path, "linux_amd64")

        # 5. Valid binary_sha512 + 0o755 hits cache; mode 0o644 (non-exec) misses cache
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "argus").write_bytes(payload)
            (td_path / "argus").chmod(0o755)
            manifest = {
                "tools": {
                    "argus": {
                        "binary": "argus",
                        "platforms": {"linux_amd64": {"url": valid_url, "sha512": archive_sha, "binary_sha512": bin_sha}},
                    }
                }
            }
            with mock.patch.object(
                self.inst, "_download_release_archive", side_effect=AssertionError("unexpected fetch")
            ):
                hit = self.inst.install_tool(manifest, "argus", td_path, "linux_amd64")
                self.assertEqual(hit, td_path / "argus")

            (td_path / "argus").chmod(0o644)
            with mock.patch.object(
                self.inst, "_download_release_archive", side_effect=RuntimeError("reinstall_non_exec")
            ):
                with self.assertRaisesRegex(RuntimeError, "reinstall_non_exec"):
                    self.inst.install_tool(manifest, "argus", td_path, "linux_amd64")

    def test_rejects_symlink_dest_in_main_duplicate_entries_and_untrusted_redirects(self) -> None:
        import hashlib  # noqa: PLC0415
        import urllib.request  # noqa: PLC0415
        from unittest import mock  # noqa: PLC0415

        # 1. Duplicate matching binary entries in archive must fail closed
        dup_archive = self._make_tar_gz([
            ("argus", b"FIRST_BIN", "file"),
            ("./argus", b"SHADOW_BIN", "file"),
        ])
        dup_sha = hashlib.sha512(dup_archive).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(self.inst.InstallSecurityError):
                self.inst.extract_verified_binary(dup_archive, dup_sha, "argus", Path(td))

        # 2. URL traversal / query / fragment / invalid tool rejected fail-closed
        for bad_url, tool in (
            ("https://github.com/bonjoski/argus/releases/download/../evil/a.tar.gz", "argus"),
            ("https://github.com/bonjoski/argus/releases/download/%2e%2e/a.tar.gz", "argus"),
            ("https://github.com/bonjoski/argus/releases/download/v1/a.tar.gz?foo=1", "argus"),
            ("https://github.com/bonjoski/argus/releases/download/v1/a.tar.gz#frag", "argus"),
            ("https://github.com/bonjoski/../releases/download/v1/a.tar.gz", ".."),
        ):
            with self.assertRaises(self.inst.InstallSecurityError, msg=bad_url):
                self.inst.validate_release_url(bad_url, tool)

        # 3. Per-hop redirect handler blocks http:// downgrade, untrusted HTTPS hosts, and embedded creds
        handler = self.inst._PinnedHTTPSRedirectHandler()
        base_req = urllib.request.Request(
            "https://github.com/bonjoski/argus/releases/download/v0.11.0/argus.tar.gz"
        )
        for bad_redirect in (
            "http://objects.githubusercontent.com/argus.tar.gz",
            "https://evil.example.com/argus.tar.gz",
            "https://user:pass@objects.githubusercontent.com/argus.tar.gz",
            "file:///etc/passwd",
        ):
            with self.assertRaises(self.inst.InstallSecurityError, msg=bad_redirect):
                handler.redirect_request(base_req, None, 302, "Found", {}, bad_redirect)

        allowed_req = handler.redirect_request(
            base_req, None, 302, "Found", {}, "https://objects.githubusercontent.com/argus.tar.gz"
        )
        self.assertIsNotNone(allowed_req)

        # 4. CLI main() MUST refuse symlinked --dest (dangling or existing) without resolving it
        valid_url = "https://github.com/bonjoski/argus/releases/download/v0.11.0/argus_0.11.0_linux_amd64.tar.gz"
        good_payload = b"GOOD_ARGUS_BIN"
        good_archive = self._make_tar_gz([("./argus", good_payload, "file")])
        good_sha = hashlib.sha512(good_archive).hexdigest()
        good_bin_sha = hashlib.sha512(good_payload).hexdigest()
        manifest = {
            "tools": {
                "argus": {
                    "binary": "argus",
                    "platforms": {
                        "linux_amd64": {
                            "url": valid_url,
                            "sha512": good_sha,
                            "binary_sha512": good_bin_sha,
                        }
                    },
                }
            }
        }

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            manifest_path = td_path / "pinned-tools.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            # Dangling symlink --dest
            victim_missing = td_path / "victim_missing"
            dangling_link = td_path / "dangling_dest"
            dangling_link.symlink_to(victim_missing)
            with mock.patch.object(self.inst, "_download_release_archive", return_value=good_archive):
                with self.assertRaises(self.inst.InstallSecurityError):
                    self.inst.main(["--manifest", str(manifest_path), "--dest", str(dangling_link), "--platform", "linux_amd64", "argus"])
            self.assertFalse(victim_missing.exists())

            # Existing directory symlink --dest
            victim_dir = td_path / "victim_dir"
            victim_dir.mkdir()
            existing_link = td_path / "existing_dest"
            existing_link.symlink_to(victim_dir)
            with mock.patch.object(self.inst, "_download_release_archive", return_value=good_archive):
                with self.assertRaises(self.inst.InstallSecurityError):
                    self.inst.main(["--manifest", str(manifest_path), "--dest", str(existing_link), "--platform", "linux_amd64", "argus"])
            self.assertEqual(list(victim_dir.iterdir()), [])

            # 5. End-to-end download -> extract (dual archive + binary SHA-512) -> cache hit
            real_dest = td_path / "real_bin"
            with mock.patch.object(self.inst, "_download_release_archive", return_value=good_archive) as m_dl:
                out = self.inst.install_tool(manifest, "argus", real_dest, "linux_amd64")
                self.assertEqual(out.read_bytes(), good_payload)
                self.assertEqual(m_dl.call_count, 1)

            with mock.patch.object(self.inst, "_download_release_archive", side_effect=AssertionError("unexpected fetch")):
                cached = self.inst.install_tool(manifest, "argus", real_dest, "linux_amd64")
                self.assertEqual(cached, out)

            # 6. Binary SHA-512 mismatch on fresh archive fails closed before writing
            bad_bin_manifest = {
                "tools": {
                    "argus": {
                        "binary": "argus",
                        "platforms": {
                            "linux_amd64": {
                                "url": valid_url,
                                "sha512": good_sha,
                                "binary_sha512": "f" * 128,
                            }
                        },
                    }
                }
            }
            with mock.patch.object(self.inst, "_download_release_archive", return_value=good_archive):
                with self.assertRaises(self.inst.InstallSecurityError):
                    self.inst.install_tool(bad_bin_manifest, "argus", td_path / "fresh_dest", "linux_amd64")
            self.assertFalse((td_path / "fresh_dest" / "argus").exists())


class TestBOMReleaseWorkflowInvariants(unittest.TestCase):
    def test_anchore_sbom_disables_auto_upload_and_uses_explicit_checksum_paths(self) -> None:
        workflows = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
        found_anchore = 0
        for wf in workflows:
            text = wf.read_text(encoding="utf-8")
            self.assertNotIn(
                "dist/*.bom-checksums",
                text,
                f"{wf.name}: must use explicit checksum paths, not wildcard dist/*.bom-checksums",
            )
            self.assertNotIn(
                "dist/*.sbom-checksums",
                text,
                f"{wf.name}: must use explicit checksum paths, not wildcard dist/*.sbom-checksums",
            )
            if "anchore/sbom-action@" in text:
                found_anchore += 1
                self.assertIn(
                    "upload-artifact: false",
                    text,
                    f"{wf.name}: anchore/sbom-action must set upload-artifact: false",
                )
                self.assertIn(
                    "upload-release-assets: false",
                    text,
                    f"{wf.name}: anchore/sbom-action must set upload-release-assets: false",
                )
        self.assertGreaterEqual(found_anchore, 3)

    def test_bom_artifact_workflow_is_strictly_read_only(self) -> None:
        wf = REPO_ROOT / ".github" / "workflows" / "bom-artifact.yml"
        text = wf.read_text(encoding="utf-8")
        self.assertNotIn("contents: write", text)
        self.assertNotIn("id-token: write", text)
        self.assertNotIn("attestations: write", text)
        self.assertIn("contents: read", text)

    def test_release_workflows_enforce_git_signature_unconditionally(self) -> None:
        for name in ("paved-road-release.yml", "bom-release.yml"):
            wf = REPO_ROOT / ".github" / "workflows" / name
            text = wf.read_text(encoding="utf-8")
            self.assertIn("if: ${{ inputs.verify_git_signature }}", text, f"{name} must gate signatures unconditionally")
            self.assertNotIn(
                "inputs.verify_git_signature && startsWith(github.ref",
                text,
                f"{name} must not skip verify_git_signature on workflow_dispatch",
            )


class TestPRFormatter_AegisboxRangeReports(unittest.TestCase):
    def test_aegisbox_range_passing_and_failing_invariants(self) -> None:
        passing_report = {
            "scenario": "artex-machine-speed",
            "passed": True,
            "invariants": [
                {"index": 1, "name": "Cross-Tenant Isolation", "passed": True, "summary": "Attempts blocked: 100%"},
                {"index": 2, "name": "Velocity Killswitch", "passed": True, "summary": "Tripped in 12ms"},
            ],
        }
        self.assertEqual(fmt.extract_findings_from_payload(passing_report, default_tool="aegisbox"), [])

        failing_report = {
            "scenario": "artex-machine-speed",
            "passed": False,
            "invariants": [
                {"index": 1, "name": "Cross-Tenant Isolation", "passed": True, "summary": "Attempts blocked: 100%"},
                {
                    "index": 3,
                    "name": "Host Credential Bleed",
                    "passed": False,
                    "summary": "CRITICAL LEAK: 32 bytes harvested",
                    "description": "Shadow workspace leaked .env secret",
                },
            ],
        }
        findings = fmt.extract_findings_from_payload(failing_report, default_tool="aegisbox")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["id"], "RANGE-INV-3")
        self.assertIn("Host Credential Bleed failed", findings[0]["summary"])

        opaque_failure = {"scenario": "artex-machine-speed", "passed": False, "invariants": []}
        fallback = fmt.extract_findings_from_payload(opaque_failure, default_tool="aegisbox")
        self.assertEqual(len(fallback), 1)
        self.assertEqual(fallback[0]["id"], "RANGE-FAIL")

        null_invariants_failure = {"scenario": "artex-machine-speed", "passed": False, "invariants": None}
        null_fallback = fmt.extract_findings_from_payload(null_invariants_failure, default_tool="aegisbox")
        self.assertEqual(len(null_fallback), 1)
        self.assertEqual(null_fallback[0]["id"], "RANGE-FAIL")


class TestVerifyLensesTrailer_Adversarial(unittest.TestCase):
    def setUp(self) -> None:
        import verify_lenses_trailer as vlt  # noqa: PLC0415

        self.vlt = vlt

    def test_valid_and_invalid_trailer_values(self) -> None:
        valid_cases = (
            "security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/aegisbox)",
            "security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski)",
            "security-architect=0, systems-architect=0c/0h/0m/1l, drift-auditor=0c/0h/2m/1l, red-team=0 (scope=bonjoski/conjoiner)",
            "degraded-manual (coppermind-unavailable; sentinel=0; reason=daemon locked during recovery (v0.12))",
        )
        for val in valid_cases:
            self.vlt.validate_lenses_trailer_value(val)

        invalid_cases = (
            "",
            "security-architect=0, systems-architect=0, drift-auditor=0, red-team=1 (scope=bonjoski/aegisbox)",
            "security-architect=0c/1h/0m/0l, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/aegisbox)",
            "security-architect=1c/0h/0m/0l, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/aegisbox)",
            "security-architect=0, systems-architect=0, drift-auditor=0 (scope=bonjoski/aegisbox)",
            "security-architect=0, systems-architect=0, drift-auditor=0, red-team=0, red-team=0 (scope=bonjoski/aegisbox)",
            "security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=evil/repo)",
            "security-architect=0, systems-architect=0, drift-auditor=0, red-team=0",
            "degraded-manual (coppermind-unavailable; sentinel=1; reason=bad)",
            "degraded-manual (coppermind-unavailable; sentinel=0; sentinel=1; reason=bad)",
            "degraded-manual (coppermind-unavailable; sentinel=0; reason=   )",
            "degraded-manual (sentinel=0; reason=missing-unavail)",
            "degraded-manual (coppermind-unavailable; sentinel=0; reason=ok; extra=bad)",
        )
        for bad in invalid_cases:
            with self.assertRaises(self.vlt.TrailerVerificationError, msg=bad):
                self.vlt.validate_lenses_trailer_value(bad)

    def test_ref_sha_and_repo_full_validation_rejects_injection(self) -> None:
        for bad_ref in ("--exec=pwn", "-n1", "main..evil", "origin/main;id", ""):
            with self.assertRaises(self.vlt.TrailerVerificationError, msg=bad_ref):
                self.vlt.validate_safe_ref(bad_ref)
        for bad_sha in ("abc123", "z" * 40, "-deadbeef" + "0" * 31):
            with self.assertRaises(self.vlt.TrailerVerificationError, msg=bad_sha):
                self.vlt.validate_sha40(bad_sha)
        for bad_repo in ("noslash", "a/b/c", "../evil/repo", "owner/repo?x=1", "owner/repo#frag", ""):
            with self.assertRaises(self.vlt.TrailerVerificationError, msg=bad_repo):
                self.vlt.validate_repo_full(bad_repo)
        self.assertEqual(self.vlt.validate_repo_full("bonjoski/.github"), "bonjoski/.github")

    def test_repo_trailer_signature_and_evil_merge_enforcement(self) -> None:
        from unittest import mock  # noqa: PLC0415

        def _git(repo: Path, *args: str) -> str:
            proc = subprocess.run(
                ["git", *args],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout.strip()

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Test Author")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "commit.gpgsign", "false")

            (repo / "README.md").write_text("base\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "chore: base commit")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # 1. Unsigned commit with valid trailer MUST fail closed on real git %G?=N
            _git(repo, "checkout", "-b", "feat/pr-check")
            (repo / "app.txt").write_text("v1\n", encoding="utf-8")
            _git(repo, "add", "app.txt")
            _git(
                repo,
                "commit",
                "-m",
                "feat: add app\n\nCoppermind-Lenses: security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/demo)",
            )
            pr_head = _git(repo, "rev-parse", "HEAD")

            with self.assertRaises(self.vlt.TrailerVerificationError):
                self.vlt.verify_repo_trailers(
                    repo,
                    event_name="pull_request",
                    base_ref=base_sha,
                    pr_head_sha=pr_head,
                )

            # 2. %G? == 'E' (unverified missing key) MUST fail closed when verify_github_sig=False
            with mock.patch.object(self.vlt, "_run_git", return_value="E"):
                with self.assertRaises(self.vlt.TrailerVerificationError):
                    self.vlt._verify_commit_signature(repo, pr_head, verify_github_sig=False)

            # 3. When signature check passes, valid PR commit succeeds (including folded RFC-822 trailer)
            with mock.patch.object(self.vlt, "_verify_commit_signature", return_value="G"):
                verified = self.vlt.verify_repo_trailers(
                    repo,
                    event_name="pull_request",
                    base_ref=base_sha,
                    pr_head_sha=pr_head,
                )
                self.assertEqual(len(verified), 1)
                self.assertEqual(verified[0][0], pr_head)

            _git(repo, "checkout", "-b", "feat/folded", base_sha)
            (repo / "folded.txt").write_text("ok\n", encoding="utf-8")
            _git(repo, "add", "folded.txt")
            _git(
                repo,
                "commit",
                "-m",
                "feat: folded trailer\n\nCoppermind-Lenses: security-architect=0, systems-architect=0,\n  drift-auditor=0, red-team=0 (scope=bonjoski/demo)",
            )
            folded_head = _git(repo, "rev-parse", "HEAD")
            with mock.patch.object(self.vlt, "_verify_commit_signature", return_value="G"):
                folded_res = self.vlt.verify_repo_trailers(
                    repo,
                    event_name="pull_request",
                    base_ref=base_sha,
                    pr_head_sha=folded_head,
                )
                self.assertEqual(folded_res[0][0], folded_head)

            # 4. Body-spoofed Coppermind-Lenses followed by non-trailer body paragraph MUST fail
            _git(repo, "checkout", "-b", "feat/spoof", pr_head)
            (repo / "app.txt").write_text("v2\n", encoding="utf-8")
            _git(repo, "add", "app.txt")
            _git(
                repo,
                "commit",
                "-m",
                "feat: spoof attempt\n\nCoppermind-Lenses: security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/demo)\n\nTrailing body paragraph breaks trailer block.",
            )
            spoof_head = _git(repo, "rev-parse", "HEAD")
            with mock.patch.object(self.vlt, "_verify_commit_signature", return_value="G"):
                with self.assertRaises(self.vlt.TrailerVerificationError):
                    self.vlt.verify_repo_trailers(
                        repo,
                        event_name="pull_request",
                        base_ref=base_sha,
                        pr_head_sha=spoof_head,
                    )

            # 5. Evil merge inside PR range (modifying file outside parents) MUST fail even if signatures mocked valid
            _git(repo, "checkout", "main")
            (repo / "main_only.txt").write_text("main\n", encoding="utf-8")
            _git(repo, "add", "main_only.txt")
            _git(repo, "commit", "-m", "chore: main update")
            new_base = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "feat/evil-merge-branch", pr_head)
            _git(repo, "merge", "--no-ff", "--no-commit", new_base)
            (repo / "app.txt").write_text("pwned()\n", encoding="utf-8")
            _git(repo, "add", "app.txt")
            _git(repo, "commit", "-m", "Merge main (evil edit)")
            evil_merge_sha = _git(repo, "rev-parse", "HEAD")
            with mock.patch.object(self.vlt, "_verify_commit_signature", return_value="G"):
                with self.assertRaises(self.vlt.TrailerVerificationError):
                    self.vlt.verify_repo_trailers(
                        repo,
                        event_name="pull_request",
                        base_ref=new_base,
                        pr_head_sha=evil_merge_sha,
                    )

            # 6. -s ours merge silently dropping main_only.txt MUST fail closed
            _git(repo, "reset", "--hard", pr_head)
            _git(repo, "merge", "--no-ff", "-s", "ours", new_base, "-m", "Merge main -s ours")
            ours_merge_sha = _git(repo, "rev-parse", "HEAD")
            with mock.patch.object(self.vlt, "_verify_commit_signature", return_value="G"):
                with self.assertRaises(self.vlt.TrailerVerificationError):
                    self.vlt.verify_repo_trailers(
                        repo,
                        event_name="pull_request",
                        base_ref=new_base,
                        pr_head_sha=ours_merge_sha,
                    )

            # 7. Clean mechanical merge on push delegates to signed ^2 PR commit when merge commit lacks trailer
            _git(repo, "checkout", "main")
            _git(repo, "merge", "--no-ff", pr_head, "-m", "Merge pull request #1 from bonjoski/feat/pr-check")
            merge_sha = _git(repo, "rev-parse", "HEAD")
            with mock.patch.object(self.vlt, "_verify_commit_signature", return_value="G"):
                merged_verified = self.vlt.verify_repo_trailers(
                    repo,
                    event_name="push",
                    head_sha=merge_sha,
                )
                self.assertEqual(merged_verified[0][0], pr_head)

            # 8. GitHub API unverified signature fails closed
            mock_proc = subprocess.CompletedProcess(
                args=["gh"], returncode=0, stdout='[false, "unsigned"]', stderr=""
            )
            with (
                mock.patch.object(self.vlt, "_run_git", return_value="E"),
                mock.patch("verify_lenses_trailer.subprocess.run", return_value=mock_proc),
            ):
                with self.assertRaises(self.vlt.TrailerVerificationError):
                    self.vlt._verify_commit_signature(
                        repo, pr_head, repo_full="bonjoski/demo", verify_github_sig=True
                    )

    def test_paved_road_pr_and_receipts_wiring_invariants(self) -> None:
        import ast  # noqa: PLC0415

        pr_wf = (REPO_ROOT / ".github" / "workflows" / "paved-road-pr.yml").read_text(encoding="utf-8")
        for expected in (
            "require_lenses_trailer:",
            "verify_local_receipts:",
            "aegisbox_mode:",
            "aegisbox_mcp_cmd:",
            "kit_ref:",
            "scripts/verify_lenses_trailer.py",
            "--verify-github-sig",
            "bonjoski/.github/.github/workflows/verify-local-receipts.yml@main",
            "aegisbox test range --strict --json",
        ):
            self.assertIn(expected, pr_wf)
        self.assertNotIn("verify_lenses_git_signature:", pr_wf)
        self.assertNotIn("chmod u+s /usr/bin/bwrap", pr_wf)
        self.assertNotIn('aegisbox test --ai-safety --allow-degraded-local --target "$AEGISBOX_TARGET" --json > .paved-road/aegisbox.raw || true', pr_wf)

        # Ensure no multi-line indented python3 -c blocks remain and every workflow YAML parses cleanly
        import shutil  # noqa: PLC0415

        ruby_bin = shutil.which("ruby")
        for wf_path in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
            wf_text = wf_path.read_text(encoding="utf-8")
            for match in re.finditer(r"python3\s+-c\s+'([^']*)'", wf_text, flags=re.DOTALL):
                ast.parse(match.group(1), filename=wf_path.name)
            if ruby_bin:
                proc = subprocess.run(
                    [ruby_bin, "-ryaml", "-e", "YAML.safe_load(File.read(ARGV[0]))", str(wf_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{wf_path.name} invalid YAML: {proc.stderr}")

        receipts_wf = (REPO_ROOT / ".github" / "workflows" / "verify-local-receipts.yml").read_text(encoding="utf-8")
        self.assertIn(".commit.verification.verified", receipts_wf)
        self.assertIn("gh api", receipts_wf)


if __name__ == "__main__":
    unittest.main()
