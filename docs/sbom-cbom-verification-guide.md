# Verifying `@bonjoski` Release SBOMs & CBOMs

Every `@bonjoski` open-source software release ships cryptographically signed, schema-validated CycloneDX `1.6` Software and Cryptographic Bills of Materials alongside dual SHA-512 and SHA-256 checksum manifests:

| Release Asset | Contents | Signing & Verification |
| :--- | :--- | :--- |
| `<repo>.sbom.cdx.json` | Software Bill of Materials (dependencies + unabridged Apache-2.0 §4c / 17 U.S.C. § 1202 legal copyrights via `anchore/sbom-action` + `bomhound`) | Keyless Sigstore Cosign OIDC (`.cosign.bundle`) + GitHub Artifact Attestation (`actions/attest`) + `<repo>.sbom-checksums.sha512.txt` / `.sha256.txt` |
| `<repo>.cbom.cdx.json` | Cryptographic Bill of Materials (`cryptoProperties` algorithms, primitives, curves, protocols, and OIDs) | Detached OpenPGP signature (`.asc`) with dedicated Ed25519 CBOM key `8E06187489DFE006` (`11B35E660FE8B2A7822A9AEA8E06187489DFE006`, see [`SECURITY.md`](../SECURITY.md) and [`keys/bonjoski-cbom-signing.asc`](../keys/bonjoski-cbom-signing.asc)) + `<repo>.cbom-checksums.sha512.txt` / `.sha256.txt` (+ `.asc`) |

---

## End-User Verification Recipe

Download the latest release BOM assets (e.g., for `fabrial`) and verify checksums, Sigstore Cosign OIDC signatures, GitHub Artifact Attestations, and OpenPGP signatures:

```bash
REPO="fabrial"
TAG="$(gh release view --repo "bonjoski/${REPO}" --json tagName --jq .tagName)"

mkdir -p "verify-${REPO}" && cd "verify-${REPO}"
gh release download "$TAG" --repo "bonjoski/${REPO}" \
  --pattern "${REPO}.sbom*" \
  --pattern "${REPO}.cbom*"

# 1. Verify SBOM dual checksums, keyless Cosign OIDC bundle & GitHub Artifact Attestation
shasum -a 512 -c "${REPO}.sbom-checksums.sha512.txt"
shasum -a 256 -c "${REPO}.sbom-checksums.sha256.txt"

for f in "${REPO}.sbom.cdx.json" "${REPO}.sbom-checksums.sha512.txt"; do
  cosign verify-blob \
    --bundle "${f}.cosign.bundle" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    --certificate-identity-regexp "^https://github\.com/bonjoski/\.github/\.github/workflows/(bom-release|paved-road-release)\.yml@" \
    --certificate-github-workflow-repository "bonjoski/${REPO}" \
    "$f"
done

gh attestation verify "${REPO}.sbom-checksums.sha512.txt" \
  --repo "bonjoski/${REPO}" \
  --signer-repo "bonjoski/.github" \
  --predicate-type https://cyclonedx.org/bom

# 2. Import dedicated CBOM signing key (11B35E660FE8B2A7822A9AEA8E06187489DFE006) & verify CBOM signatures/checksums
curl -fsSL https://raw.githubusercontent.com/bonjoski/.github/main/keys/bonjoski-cbom-signing.asc | gpg --import
gpg --verify "${REPO}.cbom.cdx.json.asc" "${REPO}.cbom.cdx.json"
gpg --verify "${REPO}.cbom-checksums.sha512.txt.asc" "${REPO}.cbom-checksums.sha512.txt"
shasum -a 512 -c "${REPO}.cbom-checksums.sha512.txt"
shasum -a 256 -c "${REPO}.cbom-checksums.sha256.txt"
```

*(Repositories built with `paved-road-release.yml` also bind the CycloneDX SBOM attestation directly to the release binary artifact, so `gh attestation verify` works on both the downloaded binary and `${REPO}.sbom-checksums.sha512.txt`.)*

---

## Security & Fail-Closed Guarantees

- **Zero Private-Key / Secret Leakage:** Every BOM passes a fail-closed default-deny quarantine gate (`scripts/validate_bom_artifacts.py`) rejecting PEM/OpenSSH/PGP private-key blocks (including JSON `\uXXXX` and zero-width escape variants), any non-public CycloneDX `related-crypto-material` raw `value` across nested components, and CI credential tokens before signing or release upload.
- **No Un-Enriched SBOM Races:** `anchore/sbom-action` runs strictly with `upload-artifact: false` and `upload-release-assets: false`; only `bomhound`-enriched, validated SBOMs are signed and published.
- **Immutable Supply-Chain Pins:** All third-party GitHub Actions are pinned to 40-char commit SHAs, callers can pass `kit_ref` (40-char commit SHA) to pin helper scripts identically, and `bomhound` / `soulcaster` binaries are verified against dual archive + binary SHA-512 digests before execution.
