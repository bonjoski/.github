#!/usr/bin/env python3
"""Unit and adversarial security tests for scripts/sync_caller_pins.py."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

_STUB_CRED = "unit-test-placeholder"

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sync_caller_pins as caller_sync  # noqa: E402
import validate_bom_artifacts as bom_validator  # noqa: E402

OLD_SHA = "221990f7fede186eea2d1a017372e8cd476cf1eb"
MID_SHA = "5c95f5f0b0d71a7bf076439e523fd52a61128d25"
NEW_SHA = "870f7dbcc2e502cf9e6fa1bd0c0cf693b4652a99"
GO_PATCHES = {(1, 27): (1, 27, 5), (1, 26): (1, 26, 12)}


class TestValidationAndRedirects(unittest.TestCase):
    def test_redirect_handler_and_input_validation_fail_closed(self) -> None:
        handler = caller_sync._GoDevRedirectHandler()
        req = urllib.request.Request("https://go.dev/dl/?mode=json")
        for bad_url in (
            "http://go.dev/dl/?mode=json",
            "https://go.dev:8443/dl/?mode=json",
            "https://evil.example.com/dl/?mode=json",
            "https://user:pass@go.dev/dl/?mode=json",
        ):
            with self.assertRaises(caller_sync.PinSyncError, msg=bad_url):
                handler.redirect_request(req, None, 302, "Found", {}, bad_url)

        for bad_repo in ("../evil", "a/b", "", "repo;id", "-flag", ".", ".."):
            with self.assertRaises(caller_sync.PinSyncError, msg=bad_repo):
                caller_sync.validate_repo_name(bad_repo)

        with self.assertRaises(caller_sync.PinSyncError):
            caller_sync.parse_go_version_override("١.٢٧.٥")

        for bad_branch in ("-exec=pwn", "main..evil", "/leading", "trailing/", "a//b", ""):
            with self.assertRaises(caller_sync.PinSyncError, msg=bad_branch):
                caller_sync.validate_branch_name(bad_branch)

    def test_resolve_verified_kit_head_enforces_verified_commit(self) -> None:
        def ok_api(method: str, path: str, token: str | None = None, body: object = None) -> dict:
            if path == "/repos/bonjoski/.github/git/ref/heads/main":
                return {"object": {"type": "commit", "sha": NEW_SHA}}
            if path == f"/repos/bonjoski/.github/commits/{NEW_SHA}":
                return {"commit": {"verification": {"verified": True, "reason": "valid"}}}
            raise AssertionError(f"unexpected call {method} {path}")

        with mock.patch.object(caller_sync, "_github_api_request", side_effect=ok_api):
            self.assertEqual(caller_sync.resolve_verified_kit_head(), NEW_SHA)

        def unverified_api(method: str, path: str, token: str | None = None, body: object = None) -> dict:
            if path == "/repos/bonjoski/.github/git/ref/heads/main":
                return {"object": {"type": "commit", "sha": NEW_SHA}}
            return {"commit": {"verification": {"verified": False, "reason": "unsigned"}}}

        with mock.patch.object(caller_sync, "_github_api_request", side_effect=unverified_api):
            with self.assertRaises(caller_sync.PinSyncError):
                caller_sync.resolve_verified_kit_head()


class TestWorkflowTransform(unittest.TestCase):
    def test_updates_uses_kit_ref_go_version_and_checkout_ref(self) -> None:
        caller_yaml = f"""name: Release Pipeline
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  paved-road-release:
    permissions:
      contents: write
    uses: bonjoski/.github/.github/workflows/paved-road-release.yml@{OLD_SHA}
    with:
      kit_ref: "{OLD_SHA}"
      go_version: "1.27"
      verify_git_signature: true
  helper:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: bonjoski/.github
          ref: {OLD_SHA}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: bonjoski/other
          ref: {MID_SHA}
"""
        updated, changes = caller_sync.sync_workflow_text(caller_yaml, NEW_SHA, GO_PATCHES)
        self.assertGreaterEqual(len(changes), 4)
        self.assertIn(f"paved-road-release.yml@{NEW_SHA}", updated)
        self.assertIn(f'kit_ref: "{NEW_SHA}"', updated)
        self.assertIn('go_version: "1.27.5"', updated)
        self.assertIn(f"repository: bonjoski/.github\n          ref: {NEW_SHA}", updated)
        # Must NOT touch unrelated checkout ref
        self.assertIn(f"repository: bonjoski/other\n          ref: {MID_SHA}", updated)

        # Idempotent second pass
        updated2, changes2 = caller_sync.sync_workflow_text(updated, NEW_SHA, GO_PATCHES)
        self.assertEqual(updated2, updated)
        self.assertEqual(changes2, [])

    def test_injects_missing_kit_ref_and_preserves_main_and_constraints(self) -> None:
        pr_yaml = f"""name: Paved-Road Security Gate
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  paved-road-pr:
    uses: bonjoski/.github/.github/workflows/paved-road-pr.yml@{MID_SHA}
    secrets: inherit
    with:
      base_ref: origin/main
      run_argus: true
  receipts:
    uses: bonjoski/.github/.github/workflows/verify-local-receipts.yml@{MID_SHA}
    with:
      require_sbom: false
  internal-self-call:
    uses: bonjoski/.github/.github/workflows/verify-local-receipts.yml@main
  matrix-ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e
        with:
          go-version: '>=1.24'
"""
        updated, changes = caller_sync.sync_workflow_text(pr_yaml, NEW_SHA, GO_PATCHES)
        self.assertIn(f"paved-road-pr.yml@{NEW_SHA}", updated)
        self.assertIn(f'      kit_ref: "{NEW_SHA}"', updated)
        self.assertIn(f"verify-local-receipts.yml@{NEW_SHA}", updated)
        # verify-local-receipts does not accept kit_ref, so only 1 kit_ref injected
        self.assertEqual(updated.count("kit_ref:"), 1)
        # @main and >=1.24 must stay untouched
        self.assertIn("verify-local-receipts.yml@main", updated)
        self.assertIn("go-version: '>=1.24'", updated)
        self.assertTrue(any("kit_ref: (missing)" in c for c in changes))

    def test_updates_empty_or_main_kit_ref_without_duplication_and_skips_block_scalars(self) -> None:
        yaml_in = f"""name: Gate
on: [pull_request]
permissions:
  contents: read
jobs:
  pr:
    uses: bonjoski/.github/.github/workflows/paved-road-pr.yml@{MID_SHA}
    with:
      kit_ref: ""
      base_ref: origin/main
  rel:
    uses: bonjoski/.github/.github/workflows/paved-road-release.yml@{MID_SHA}
    with:
      kit_ref: main
  script-check:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cat <<'EOF'
          go_version: "1.27"
          kit_ref: "{OLD_SHA}"
          EOF
"""
        updated, _ = caller_sync.sync_workflow_text(yaml_in, NEW_SHA, GO_PATCHES)
        self.assertEqual(updated.count(f'kit_ref: "{NEW_SHA}"'), 2)
        # Inside run: | block scalar must remain untouched
        self.assertIn('go_version: "1.27"', updated)
        self.assertIn(f'kit_ref: "{OLD_SHA}"', updated)
        caller_sync._validate_workflow_content(updated, "test.yml")

        dup_yaml = f"""name: Dup
on: [pull_request]
permissions:
  contents: read
jobs:
  pr:
    uses: bonjoski/.github/.github/workflows/paved-road-pr.yml@{NEW_SHA}
    with:
      kit_ref: "{NEW_SHA}"
      kit_ref: ""
"""
        with self.assertRaises(caller_sync.PinSyncError):
            caller_sync._validate_workflow_content(dup_yaml, "dup.yml")


class TestLocalAndPortfolioCLI(unittest.TestCase):
    def test_local_repo_check_write_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            wf_file = wf_dir / "bom.yml"
            wf_file.write_text(
                f"""name: BOM
on: [push]
permissions:
  contents: read
jobs:
  bom:
    uses: bonjoski/.github/.github/workflows/bom-artifact.yml@{OLD_SHA}
    with:
      repo_slug: demo
      kit_ref: "{OLD_SHA}"
""",
                encoding="utf-8",
            )

            rc_check = caller_sync.main(
                [
                    "--repo-dir",
                    str(root),
                    "--check",
                    "--kit-sha",
                    NEW_SHA,
                    "--offline-kit-sha",
                    "--go-version",
                    "1.27.5",
                ]
            )
            self.assertEqual(rc_check, 2)
            self.assertIn(OLD_SHA, wf_file.read_text(encoding="utf-8"))

            rc_write = caller_sync.main(
                [
                    "--repo-dir",
                    str(root),
                    "--write",
                    "--kit-sha",
                    NEW_SHA,
                    "--offline-kit-sha",
                    "--go-version",
                    "1.27.5",
                ]
            )
            self.assertEqual(rc_write, 0)
            self.assertIn(NEW_SHA, wf_file.read_text(encoding="utf-8"))

            rc_clean = caller_sync.main(
                [
                    "--repo-dir",
                    str(root),
                    "--check",
                    "--kit-sha",
                    NEW_SHA,
                    "--offline-kit-sha",
                    "--go-version",
                    "1.27.5",
                ]
            )
            self.assertEqual(rc_clean, 0)

            # Symlinked workflow file must fail closed
            victim = root / "victim.yml"
            victim.write_text("name: evil\n", encoding="utf-8")
            os.unlink(wf_file)
            os.symlink(victim, wf_file)
            with self.assertRaises(bom_validator.BOMValidationError):
                caller_sync.sync_local_repo(root, NEW_SHA, GO_PATCHES, write=False)

            # Dangling symlink at .github/workflows must fail closed (not silent {})
            dangling_root = root / "dangling_repo"
            (dangling_root / ".github").mkdir(parents=True)
            os.symlink(root / "nonexistent_dir", dangling_root / ".github" / "workflows")
            with self.assertRaises(bom_validator.BOMValidationError):
                caller_sync.sync_local_repo(dangling_root, NEW_SHA, GO_PATCHES, write=False)

    def test_portfolio_repos_filter_rejects_private_and_mismatch(self) -> None:
        with mock.patch.object(
            caller_sync,
            "_github_api_request",
            return_value={
                "name": "secret-repo",
                "full_name": "bonjoski/secret-repo",
                "private": True,
                "default_branch": "main",
            },
        ):
            with self.assertRaises(caller_sync.PinSyncError):
                caller_sync.sync_portfolio(
                    kit_sha=NEW_SHA,
                    go_patches=GO_PATCHES,
                    token=_STUB_CRED,
                    repos_filter=["secret-repo"],
                    write=False,
                )

        with mock.patch.object(
            caller_sync,
            "_github_api_request",
            return_value={
                "name": "renamed-repo",
                "full_name": "otherorg/renamed-repo",
                "private": False,
                "default_branch": "main",
            },
        ):
            with self.assertRaises(caller_sync.PinSyncError):
                caller_sync.sync_portfolio(
                    kit_sha=NEW_SHA,
                    go_patches=GO_PATCHES,
                    token=_STUB_CRED,
                    repos_filter=["old-name"],
                    write=False,
                )

    def test_portfolio_check_and_write_requires_token_and_opens_pr(self) -> None:
        stale_wf = f"""name: Paved-Road Security Gate
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  paved-road-pr:
    uses: bonjoski/.github/.github/workflows/paved-road-pr.yml@{OLD_SHA}
    with:
      base_ref: origin/main
      kit_ref: "{OLD_SHA}"
"""
        encoded_wf = base64.b64encode(stale_wf.encode("utf-8")).decode("ascii")

        def fake_api(method: str, path: str, token: str | None = None, body: object = None) -> object:
            if path.startswith("/users/bonjoski/repos"):
                return [
                    {"name": ".github", "default_branch": "main", "archived": False, "disabled": False, "fork": False},
                    {"name": "demo-repo", "default_branch": "main", "archived": False, "disabled": False, "fork": False},
                ]
            if path == "/repos/bonjoski/demo-repo/contents/.github/workflows?ref=main":
                return [{"name": "paved-road.yml", "type": "file"}]
            if path == "/repos/bonjoski/demo-repo/contents/.github/workflows/paved-road.yml?ref=main":
                return {"encoding": "base64", "content": encoded_wf}
            raise AssertionError(f"unexpected API call {method} {path}")

        with mock.patch.object(caller_sync, "_github_api_request", side_effect=fake_api):
            with self.assertRaises(caller_sync.PinSyncError):
                caller_sync.sync_portfolio(
                    kit_sha=NEW_SHA,
                    go_patches=GO_PATCHES,
                    token=None,
                    write=True,
                )

            drifting, outcomes = caller_sync.sync_portfolio(
                kit_sha=NEW_SHA,
                go_patches=GO_PATCHES,
                token=_STUB_CRED,
                write=False,
            )
            self.assertEqual(list(drifting.keys()), ["demo-repo"])
            self.assertEqual(outcomes["demo-repo"], "drift")

        with (
            mock.patch.object(caller_sync, "_github_api_request", side_effect=fake_api),
            mock.patch.object(
                caller_sync,
                "open_or_update_repo_pr",
                return_value=("created (#42)", {".github/workflows/paved-road.yml": ["kit_ref"]}),
            ) as mock_pr,
        ):
            drifting, outcomes = caller_sync.sync_portfolio(
                kit_sha=NEW_SHA,
                go_patches=GO_PATCHES,
                token=_STUB_CRED,
                write=True,
            )
            self.assertEqual(outcomes["demo-repo"], "created (#42)")
            mock_pr.assert_called_once()


if __name__ == "__main__":
    unittest.main()
