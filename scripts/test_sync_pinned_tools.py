#!/usr/bin/env python3
"""Unit and adversarial security tests for scripts/sync_pinned_tools.py."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import install_bonjoski_tool as installer  # noqa: E402
import sync_pinned_tools as syncer  # noqa: E402
import validate_bom_artifacts as bom_validator  # noqa: E402


def _make_targz(members: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class TestSelectPlatformAsset(unittest.TestCase):
    def test_matches_goreleaser_and_bomhound_naming(self) -> None:
        assets = [
            {"name": "argus_0.12.6_linux_amd64.tar.gz"},
            {"name": "argus_0.12.6_darwin_arm64.tar.gz"},
            {"name": "argus_0.12.6_linux_arm64.tar.gz"},
        ]
        self.assertEqual(
            syncer.select_platform_asset("argus", "linux_amd64", assets)["name"],
            "argus_0.12.6_linux_amd64.tar.gz",
        )
        self.assertEqual(
            syncer.select_platform_asset("argus", "darwin_arm64", assets)["name"],
            "argus_0.12.6_darwin_arm64.tar.gz",
        )

        bh_assets = [
            {"name": "bomhound_Linux_x86_64.tar.gz"},
            {"name": "bomhound_Darwin_arm64.tar.gz"},
        ]
        self.assertEqual(
            syncer.select_platform_asset("bomhound", "linux_amd64", bh_assets)["name"],
            "bomhound_Linux_x86_64.tar.gz",
        )
        self.assertEqual(
            syncer.select_platform_asset("bomhound", "darwin_arm64", bh_assets)["name"],
            "bomhound_Darwin_arm64.tar.gz",
        )

    def test_fails_closed_on_missing_or_ambiguous_asset(self) -> None:
        with self.assertRaises(syncer.SyncSecurityError):
            syncer.select_platform_asset("argus", "linux_amd64", [])
        with self.assertRaises(syncer.SyncSecurityError):
            syncer.select_platform_asset(
                "argus",
                "linux_amd64",
                [
                    {"name": "argus_0.12.6_linux_amd64.tar.gz"},
                    {"name": "argus_Linux_x86_64.tar.gz"},
                ],
            )


class TestGitHubAPIAndSignatureVerification(unittest.TestCase):
    def test_redirect_handler_blocks_ports_non_https_and_foreign_hosts(self) -> None:
        handler = syncer._GitHubAPIRedirectHandler()
        req = urllib.request.Request("https://api.github.com/repos/bonjoski/argus/releases/latest")
        for bad_url in (
            "https://api.github.com:8443/repos/bonjoski/argus/releases/latest",
            "http://api.github.com/repos/bonjoski/argus/releases/latest",
            "https://evil.example.com/releases/latest",
            "https://user:pass@api.github.com/releases/latest",
        ):
            with self.assertRaises(syncer.SyncSecurityError):
                handler.redirect_request(req, None, 302, "Found", {}, bad_url)

    def test_verify_signed_release_tag_enforces_verified_annotated_tag_and_commit(self) -> None:
        tag_sha = "a" * 40
        commit_sha = "b" * 40

        def valid_api(path: str, token: str | None = None) -> dict:
            if path.endswith("/git/ref/tags/v0.12.6"):
                return {"object": {"type": "tag", "sha": tag_sha}}
            if path.endswith(f"/git/tags/{tag_sha}"):
                return {
                    "tag": "v0.12.6",
                    "verification": {"verified": True, "reason": "valid"},
                    "object": {"type": "commit", "sha": commit_sha},
                }
            if path.endswith(f"/commits/{commit_sha}"):
                return {"commit": {"verification": {"verified": True, "reason": "valid"}}}
            raise AssertionError(f"unexpected path {path}")

        with mock.patch.object(syncer, "_github_api_get_json", side_effect=valid_api):
            self.assertEqual(syncer.verify_signed_release_tag("argus", "v0.12.6"), commit_sha)

        # Reject lightweight tag pointing directly to commit
        with mock.patch.object(
            syncer,
            "_github_api_get_json",
            return_value={"object": {"type": "commit", "sha": commit_sha}},
        ):
            with self.assertRaises(syncer.SyncSecurityError):
                syncer.verify_signed_release_tag("argus", "v0.12.6")

        # Reject unverified annotated tag signature
        def unsigned_tag_api(path: str, token: str | None = None) -> dict:
            if path.endswith("/git/ref/tags/v0.12.6"):
                return {"object": {"type": "tag", "sha": tag_sha}}
            return {
                "tag": "v0.12.6",
                "verification": {"verified": False, "reason": "unsigned"},
                "object": {"type": "commit", "sha": commit_sha},
            }

        with mock.patch.object(syncer, "_github_api_get_json", side_effect=unsigned_tag_api):
            with self.assertRaises(syncer.SyncSecurityError):
                syncer.verify_signed_release_tag("argus", "v0.12.6")

        # Reject verified tag pointing to unverified commit
        def unsigned_commit_api(path: str, token: str | None = None) -> dict:
            if path.endswith("/git/ref/tags/v0.12.6"):
                return {"object": {"type": "tag", "sha": tag_sha}}
            if path.endswith(f"/git/tags/{tag_sha}"):
                return {
                    "tag": "v0.12.6",
                    "verification": {"verified": True, "reason": "valid"},
                    "object": {"type": "commit", "sha": commit_sha},
                }
            return {"commit": {"verification": {"verified": False, "reason": "unsigned"}}}

        with mock.patch.object(syncer, "_github_api_get_json", side_effect=unsigned_commit_api):
            with self.assertRaises(syncer.SyncSecurityError):
                syncer.verify_signed_release_tag("argus", "v0.12.6")

    def test_fetch_latest_release_rejects_port_mismatch_and_calls_tag_verify(self) -> None:
        class FakeResp:
            def __init__(self, body: bytes, final_url: str) -> None:
                self._body = body
                self._url = final_url

            def __enter__(self) -> FakeResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def geturl(self) -> str:
                return self._url

            def read(self, n: int = -1) -> bytes:
                return self._body[:n] if n >= 0 else self._body

        class FakeOpener:
            def __init__(self, body: bytes, final_url: str) -> None:
                self._resp = FakeResp(body, final_url)

            def open(self, req: object, timeout: int = 30) -> FakeResp:
                return self._resp

        with mock.patch.object(
            urllib.request,
            "build_opener",
            return_value=FakeOpener(b"{}", "https://api.github.com:8443/repos/bonjoski/argus/releases/latest"),
        ):
            with self.assertRaises(syncer.SyncSecurityError):
                syncer.fetch_latest_release("argus")

        release_bytes = json.dumps({"tag_name": "v0.12.6", "draft": False, "prerelease": False, "assets": []}).encode()
        with (
            mock.patch.object(
                urllib.request,
                "build_opener",
                return_value=FakeOpener(release_bytes, "https://api.github.com/repos/bonjoski/argus/releases/latest"),
            ),
            mock.patch.object(syncer, "verify_signed_release_tag", return_value="b" * 40) as mock_verify,
        ):
            got = syncer.fetch_latest_release("argus")
            self.assertEqual(got["tag_name"], "v0.12.6")
            mock_verify.assert_called_once_with("argus", "v0.12.6", token=None)


class TestVerifyAndHashAsset(unittest.TestCase):
    def test_rejects_untrusted_url_missing_digest_tag_mismatch_and_sha256_mismatch(self) -> None:
        bad_asset = {
            "name": "argus_0.12.6_linux_amd64.tar.gz",
            "browser_download_url": "https://evil.example.com/argus.tar.gz",
            "digest": "sha256:" + ("a" * 64),
        }
        with self.assertRaises(installer.InstallSecurityError):
            syncer.verify_and_hash_asset("argus", "argus", "linux_amd64", bad_asset, expected_tag="v0.12.6")

        # Reject asset URL from older tag v0.11.0 under v0.12.6
        downgrade_asset = {
            "name": "argus_0.11.0_linux_amd64.tar.gz",
            "browser_download_url": "https://github.com/bonjoski/argus/releases/download/v0.11.0/argus_0.11.0_linux_amd64.tar.gz",
            "digest": "sha256:" + ("a" * 64),
        }
        with self.assertRaises(syncer.SyncSecurityError):
            syncer.verify_and_hash_asset("argus", "argus", "linux_amd64", downgrade_asset, expected_tag="v0.12.6")

        # Reject missing or empty digest fail-closed
        no_digest_asset = {
            "name": "argus_0.12.6_linux_amd64.tar.gz",
            "browser_download_url": "https://github.com/bonjoski/argus/releases/download/v0.12.6/argus_0.12.6_linux_amd64.tar.gz",
        }
        with self.assertRaises(syncer.SyncSecurityError):
            syncer.verify_and_hash_asset("argus", "argus", "linux_amd64", no_digest_asset, expected_tag="v0.12.6")

        tar_bytes = _make_targz([("argus", b"#!/bin/sh\necho ok\n")])
        mismatch_asset = {
            "name": "argus_0.12.6_linux_amd64.tar.gz",
            "browser_download_url": "https://github.com/bonjoski/argus/releases/download/v0.12.6/argus_0.12.6_linux_amd64.tar.gz",
            "digest": "sha256:" + ("0" * 64),
        }
        with mock.patch.object(installer, "_download_release_archive", return_value=tar_bytes):
            with self.assertRaises(syncer.SyncSecurityError):
                syncer.verify_and_hash_asset("argus", "argus", "linux_amd64", mismatch_asset, expected_tag="v0.12.6")

    def test_rejects_tar_slip_archive(self) -> None:
        evil_tar = _make_targz([("../argus", b"bad")])
        sha256_hex = hashlib.sha256(evil_tar).hexdigest()
        asset = {
            "name": "argus_0.12.6_linux_amd64.tar.gz",
            "browser_download_url": "https://github.com/bonjoski/argus/releases/download/v0.12.6/argus_0.12.6_linux_amd64.tar.gz",
            "digest": f"sha256:{sha256_hex}",
        }
        with mock.patch.object(installer, "_download_release_archive", return_value=evil_tar):
            with self.assertRaises(installer.InstallSecurityError):
                syncer.verify_and_hash_asset("argus", "argus", "linux_amd64", asset, expected_tag="v0.12.6")

    def test_computes_exact_archive_and_binary_sha512(self) -> None:
        payload = b"ELF-mock-binary-payload"
        good_tar = _make_targz([("argus", payload)])
        sha256_hex = hashlib.sha256(good_tar).hexdigest()
        url = "https://github.com/bonjoski/argus/releases/download/v0.12.6/argus_0.12.6_linux_amd64.tar.gz"
        asset = {
            "name": "argus_0.12.6_linux_amd64.tar.gz",
            "browser_download_url": url,
            "digest": f"sha256:{sha256_hex}",
        }
        with mock.patch.object(installer, "_download_release_archive", return_value=good_tar):
            result = syncer.verify_and_hash_asset("argus", "argus", "linux_amd64", asset, expected_tag="v0.12.6")

        self.assertEqual(result["url"], url)
        self.assertEqual(result["sha512"], hashlib.sha512(good_tar).hexdigest())
        self.assertEqual(result["binary_sha512"], hashlib.sha512(payload).hexdigest())


class TestSyncManifestAndCLI(unittest.TestCase):
    def _sample_manifest(self, version: str, url: str, tar_bytes: bytes, bin_bytes: bytes) -> dict:
        return {
            "schema_version": "2.0.0",
            "updated_at": "2026-12-10",
            "tools": {
                "argus": {
                    "version": version,
                    "binary": "argus",
                    "platforms": {
                        "linux_amd64": {
                            "url": url,
                            "sha512": hashlib.sha512(tar_bytes).hexdigest(),
                            "binary_sha512": hashlib.sha512(bin_bytes).hexdigest(),
                        }
                    },
                }
            },
        }

    def test_check_and_write_idempotency(self) -> None:
        old_bin = b"old-bin"
        old_tar = _make_targz([("argus", old_bin)])
        new_bin = b"new-bin"
        new_tar = _make_targz([("argus", new_bin)])

        old_url = "https://github.com/bonjoski/argus/releases/download/v0.11.0/argus_0.11.0_linux_amd64.tar.gz"
        new_url = "https://github.com/bonjoski/argus/releases/download/v0.12.6/argus_0.12.6_linux_amd64.tar.gz"

        release_json = {
            "tag_name": "v0.12.6",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "argus_0.12.6_linux_amd64.tar.gz",
                    "browser_download_url": new_url,
                    "digest": f"sha256:{hashlib.sha256(new_tar).hexdigest()}",
                }
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = Path(tmp) / "pinned-tools.json"
            manifest_path.write_text(
                json.dumps(self._sample_manifest("v0.11.0", old_url, old_tar, old_bin)),
                encoding="utf-8",
            )

            with (
                mock.patch.object(syncer, "fetch_latest_release", return_value=release_json),
                mock.patch.object(installer, "_download_release_archive", return_value=new_tar),
            ):
                rc_check = syncer.main(["--manifest", str(manifest_path), "--check"])
                self.assertEqual(rc_check, 2)
                self.assertEqual(json.loads(manifest_path.read_text())["tools"]["argus"]["version"], "v0.11.0")

                rc_write = syncer.main(["--manifest", str(manifest_path), "--write"])
                self.assertEqual(rc_write, 0)
                updated = json.loads(manifest_path.read_text())
                self.assertEqual(updated["tools"]["argus"]["version"], "v0.12.6")
                self.assertEqual(
                    updated["tools"]["argus"]["platforms"]["linux_amd64"]["binary_sha512"],
                    hashlib.sha512(new_bin).hexdigest(),
                )

                rc_clean = syncer.main(["--manifest", str(manifest_path), "--check"])
                self.assertEqual(rc_clean, 0)

    def test_refuses_leaf_and_ancestor_symlinked_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.json"
            real.write_text("{}", encoding="utf-8")
            link = root / "pinned-tools.json"
            os.symlink(real, link)
            with self.assertRaises(bom_validator.BOMValidationError):
                syncer.main(["--manifest", str(link), "--check"])

            real_dir = root / "real_dir"
            real_dir.mkdir()
            (real_dir / "sub").mkdir()
            (real_dir / "sub" / "pinned-tools.json").write_text("{}", encoding="utf-8")
            link_dir = root / "link_dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(bom_validator.BOMValidationError):
                syncer.main(["--manifest", str(link_dir / "sub" / "pinned-tools.json"), "--check"])


if __name__ == "__main__":
    unittest.main()
