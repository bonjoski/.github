# Security Policy

## Supported Versions

Only the latest release or active `main` branch of each repository receives security updates.

| Version / Branch | Supported          |
| ---------------- | ------------------ |
| `main` (Latest)  | :white_check_mark: |
| Older releases   | :x:                |

## Reporting a Vulnerability

Please do **NOT** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Instead, please use **GitHub Private Vulnerability Reporting**:
1. Navigate to the **Security** tab of the affected repository.
2. Click **Report a vulnerability** to create a private security advisory.
3. Provide details including:
   - Summary and potential impact of the vulnerability
   - Step-by-step instructions or proof-of-concept to reproduce
   - Suggested mitigation or fix (if available)

Alternatively, you may contact the maintainer directly using the contact information on the [@bonjoski GitHub Profile](https://github.com/bonjoski).

### Cryptographic Signing & Release Verification

All authoritative commits, release tags, and security advisories across the `@bonjoski` ecosystem are cryptographically signed:

- **Maintainer GPG Key ID:** `7BB5B44244E586B0` *(commits, release tags, and software releases)*
- **CBOM Release Signing GPG Key:** `181137C94A91162C` (Fingerprint `5E978F0DB635D8EED6EFC56F181137C94A91162C`, public key: [`keys/bonjoski-cbom-signing.asc`](keys/bonjoski-cbom-signing.asc)) *(dedicated Ed25519 key for detached `.cbom.cdx.json.asc` and `.cbom-checksums.*.asc` signatures)*
- **Tag & Commit Verification:** `git tag -v <tag>` / `git log --show-signature`
- **Artifact Provenance:** Release binaries ship with dual SHA-512/SHA-256 checksums, CycloneDX `1.6` SBOMs (`bomhound`, signed via Cosign OIDC + GitHub Artifact Attestations), CycloneDX `1.6` CBOMs (signed with `8E06187489DFE006`), and SLSA v1.0 / in-toto provenance attestations (`soulcaster` / GitHub Artifact Attestations). See [`docs/sbom-cbom-verification-guide.md`](docs/sbom-cbom-verification-guide.md).

### Expected Response Times
- **Initial Acknowledgment**: Within 48 hours
- **Triage & Status Updates**: Within 7 business days
- **Coordinated Disclosure**: Security advisories will be published alongside patched releases.
