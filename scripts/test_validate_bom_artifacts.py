#!/usr/bin/env python3
"""Adversarial unit tests for scripts/validate_bom_artifacts.py (RFC-2026-12-10-85 UNIT-01).

Pure Python 3 stdlib. Verifies CycloneDX 1.6/1.7 validation (including required
serialNumber and deep-nesting RecursionError handling), default-deny private-key
and secret-material quarantine across nested components/ZWSP/\\uXXXX smuggling,
full ancestor-chain dir_fd O_NOFOLLOW anti-symlink guards, deterministic
empty-CBOM normalization, dual SHA-512/SHA-256 checksum manifests, and strict
canonical workflow input validation.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import validate_bom_artifacts as vba  # noqa: E402


def _sample_sbom(spec_version: str = "1.6") -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-10T17:00:00Z",
            "component": {"type": "application", "name": "example", "version": "1.0.0"},
        },
        "components": [
            {"type": "library", "name": "golang.org/x/sys", "version": "v0.30.0"}
        ],
    }


def _sample_cbom(spec_version: str = "1.6") -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-10T17:00:00Z",
            "component": {"type": "application", "name": "example", "version": "1.0.0"},
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "256",
                        "mode": "gcm",
                    },
                },
            }
        ],
    }


class TestValidateBOMArtifacts(unittest.TestCase):
    def test_valid_cyclonedx_16_and_17_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sbom_path = root / "app.sbom.cdx.json"
            cbom_path = root / "app.cbom.cdx.json"
            sbom_path.write_text(json.dumps(_sample_sbom("1.6")), encoding="utf-8")
            cbom_path.write_text(json.dumps(_sample_cbom("1.7")), encoding="utf-8")

            rc = vba.main(["validate", "--sbom", str(sbom_path), "--cbom", str(cbom_path)])
            self.assertEqual(rc, 0)

    def test_rejects_invalid_format_spec_version_missing_serial_and_deep_nesting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "bad.cdx.json"

            doc = _sample_sbom("1.4")
            bad.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--sbom", str(bad)]), 10)

            doc["specVersion"] = "1.6"
            doc["bomFormat"] = "SPDX"
            bad.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--sbom", str(bad)]), 10)

            no_serial = _sample_sbom("1.6")
            del no_serial["serialNumber"]
            bad.write_text(json.dumps(no_serial), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--sbom", str(bad)]), 10)

            # Deeply nested JSON triggering RecursionError in json.loads -> clean exit 10
            deep = '{"a":' * 5000 + "1" + "}" * 5000
            bad.write_text(deep, encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--sbom", str(bad)]), 10)

    def test_quarantines_pem_private_key_including_unicode_escape_and_zwsp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cbom_path = root / "leak.cbom.cdx.json"

            doc = _sample_cbom("1.6")
            doc["components"][0]["description"] = "-----BEGIN EC PRIVATE KEY-----\nMIGH..."
            cbom_path.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--cbom", str(cbom_path)]), 10)

            escaped_raw = json.dumps(_sample_cbom("1.6")).replace(
                "AES-256-GCM", "\\u002d----BEGIN PRIVATE KEY-----"
            )
            cbom_path.write_text(escaped_raw, encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--cbom", str(cbom_path)]), 10)

            doc2 = _sample_cbom("1.6")
            doc2["components"][0]["description"] = "-----BEGIN \u200bPRIVATE KEY-----"
            cbom_path.write_text(json.dumps(doc2), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--cbom", str(cbom_path)]), 10)

    def test_quarantines_nested_secret_key_zwsp_and_allows_public_material(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cbom_path = root / "privkey.cbom.cdx.json"

            # 1. Nested components[0].components[0] with private-key raw value -> fail closed
            doc_nested = _sample_cbom("1.6")
            doc_nested["components"][0]["components"] = [
                {
                    "type": "cryptographic-asset",
                    "name": "nested-priv",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "private-key",
                            "value": "MIIEvQIBADANBgkqhkiG9w0BAQE",
                        },
                    },
                }
            ]
            cbom_path.write_text(json.dumps(doc_nested), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--cbom", str(cbom_path)]), 10)

            # 2. Nested under metadata.component.components[] with secret-key -> fail closed
            doc_meta = _sample_cbom("1.6")
            doc_meta["metadata"]["component"]["components"] = [
                {
                    "type": "cryptographic-asset",
                    "name": "sym-key",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "secret-key",
                            "value": "00112233445566778899aabbccddeeff",
                        },
                    },
                }
            ]
            cbom_path.write_text(json.dumps(doc_meta), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--cbom", str(cbom_path)]), 10)

            # 3. Zero-width char smuggling in type='private\u200b-key' -> fail closed
            doc_zwsp = _sample_cbom("1.6")
            doc_zwsp["components"].append(
                {
                    "type": "cryptographic\u200b-asset",
                    "name": "zwsp-key",
                    "cryptoProperties": {
                        "assetType": "related-crypto\u200b-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "private\u200b-key",
                            "value": "raw-secret-bytes",
                        },
                    },
                }
            )
            cbom_path.write_text(json.dumps(doc_zwsp), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--cbom", str(cbom_path)]), 10)

            # 4. Explicitly public material (public-key) with value -> allowed
            doc_pub = _sample_cbom("1.6")
            doc_pub["components"].append(
                {
                    "type": "cryptographic-asset",
                    "name": "ed25519-pub",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "public-key",
                            "value": "MCowBQYDK2VwAyEAexamplepublickey",
                        },
                    },
                }
            )
            cbom_path.write_text(json.dumps(doc_pub), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--cbom", str(cbom_path)]), 0)

    def test_quarantines_ci_secrets_and_generic_forbid_term(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sbom_path = root / "secret.sbom.cdx.json"
            doc = _sample_sbom("1.6")
            doc["metadata"]["properties"] = [
                {"name": "token", "value": "ghp_" + "A" * 36}
            ]
            sbom_path.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(vba.main(["validate", "--sbom", str(sbom_path)]), 10)

            clean = _sample_sbom("1.6")
            clean["metadata"]["properties"] = [{"name": "origin", "value": "InternalOnlyRepo"}]
            sbom_path.write_text(json.dumps(clean), encoding="utf-8")
            self.assertEqual(
                vba.main(["validate", "--sbom", str(sbom_path), "--forbid-term", "internalonlyrepo"]),
                10,
            )

    def test_refuses_leaf_and_grandparent_symlinks_on_read_and_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.sbom.cdx.json"
            real.write_text(json.dumps(_sample_sbom("1.6")), encoding="utf-8")
            link = root / "link.sbom.cdx.json"
            os.symlink(real, link)
            self.assertEqual(vba.main(["validate", "--sbom", str(link)]), 10)

            out_link = root / "out-link.cbom.cdx.json"
            os.symlink(root / "target.json", out_link)
            self.assertEqual(
                vba.main(
                    [
                        "normalize-empty-cbom",
                        "--out",
                        str(out_link),
                        "--repo",
                        "homebrew-tap",
                        "--version",
                        "1.0.0",
                    ]
                ),
                10,
            )

            # Grandparent / intermediate symlink escape on BOTH read and write
            outside = root / "outside"
            (outside / "sub").mkdir(parents=True)
            (outside / "sub" / "sbom.json").write_text(json.dumps(_sample_sbom("1.6")), encoding="utf-8")
            ws = root / "ws"
            ws.mkdir()
            os.symlink(outside, ws / "dist")

            self.assertEqual(
                vba.main(["validate", "--sbom", str(ws / "dist" / "sub" / "sbom.json")]),
                10,
            )
            self.assertEqual(
                vba.main(
                    [
                        "normalize-empty-cbom",
                        "--out",
                        str(ws / "dist" / "sub2" / "out.cbom.json"),
                        "--repo",
                        "demo",
                        "--version",
                        "1.0.0",
                    ]
                ),
                10,
            )
            self.assertFalse((outside / "sub2" / "out.cbom.json").exists())

    def test_normalize_empty_cbom_is_deterministic_and_valid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out1 = root / "tap1.cbom.cdx.json"
            out2 = root / "tap2.cbom.cdx.json"
            argv_base = [
                "normalize-empty-cbom",
                "--repo",
                "homebrew-tap",
                "--version",
                "v1.0.0",
                "--commit",
                "abcdef1234567",
                "--timestamp",
                "2026-12-10T17:00:00Z",
            ]
            self.assertEqual(vba.main(argv_base + ["--out", str(out1)]), 0)
            self.assertEqual(vba.main(argv_base + ["--out", str(out2)]), 0)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(vba.main(["validate", "--cbom", str(out1)]), 0)

    def test_checksums_writes_exact_sha512_and_sha256_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f1 = root / "app.sbom.cdx.json"
            f2 = root / "app.cbom.cdx.json"
            f1.write_text(json.dumps(_sample_sbom("1.6")), encoding="utf-8")
            f2.write_text(json.dumps(_sample_cbom("1.6")), encoding="utf-8")
            out512 = root / "app.bom-checksums.sha512.txt"
            out256 = root / "app.bom-checksums.sha256.txt"

            rc = vba.main(
                [
                    "checksums",
                    "--sha512-out",
                    str(out512),
                    "--sha256-out",
                    str(out256),
                    str(f1),
                    str(f2),
                ]
            )
            self.assertEqual(rc, 0)
            lines512 = out512.read_text(encoding="utf-8").strip().splitlines()
            lines256 = out256.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(
                lines512[0],
                f"{hashlib.sha512(f1.read_bytes()).hexdigest()}  app.sbom.cdx.json",
            )
            self.assertEqual(
                lines256[1],
                f"{hashlib.sha256(f2.read_bytes()).hexdigest()}  app.cbom.cdx.json",
            )

    def test_validate_inputs_strict_canonical_enforcement(self) -> None:
        self.assertEqual(
            vba.main(["validate-inputs", "--repo-slug", "homebrew-tap", "--cbom-languages", "none"]),
            0,
        )
        self.assertEqual(
            vba.main(
                [
                    "validate-inputs",
                    "--repo-slug",
                    "fabrial",
                    "--cbom-languages",
                    "go,python",
                    "--kit-ref",
                    "a" * 40,
                ]
            ),
            0,
        )
        # Non-canonical / whitespace / empty segments must all fail closed
        for bad_langs in ("None", " none ", ",go", "go, ", "go;id", ""):
            self.assertEqual(
                vba.main(["validate-inputs", "--repo-slug", "fabrial", "--cbom-languages", bad_langs]),
                10,
                f"expected exit 10 for cbom_languages={bad_langs!r}",
            )
        # Unsafe slug or non-40-hex kit_ref must fail closed
        self.assertEqual(
            vba.main(["validate-inputs", "--repo-slug", "../escape", "--cbom-languages", "go"]),
            10,
        )
        self.assertEqual(
            vba.main(["validate-inputs", "--repo-slug", "fabrial\n", "--cbom-languages", "go"]),
            10,
        )
        self.assertEqual(
            vba.main(
                [
                    "validate-inputs",
                    "--repo-slug",
                    "fabrial",
                    "--cbom-languages",
                    "go",
                    "--kit-ref",
                    "main",
                ]
            ),
            10,
        )


if __name__ == "__main__":
    unittest.main()
