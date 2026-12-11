# @bonjoski Default Community & Security Files

This repository provides account-wide default health, community, and security configuration for [@bonjoski](https://github.com/bonjoski) repositories.

---

## ⚖️ Safe Harbor & Developer Tooling Scope

All repositories under `@bonjoski` operate strictly within personal, single-developer workstation Developer Experience (DevEx) boundaries:

- **100% Local Workstation Execution:** All tools and runtimes execute exclusively on the local machine (`localhost`), with zero multi-tenant cloud control planes, zero centralized fleet telemetry, and zero enterprise SaaS subscriptions.
- **Public OS Primitives:** Execution confinement and secrets management utilize standard, public operating system primitives (Apple Seatbelt, Linux Landlock LSM, macOS Hypervisor, local Touch ID / TPM2).
- **Personal Developer Productivity:** Built for individual software engineering and agentic workflows (Antigravity, Cursor, Claude Code) without commercial competition against enterprise security offerings.
- **Permissive Open Source:** Distributed under permissive open-source licenses (MIT / Apache-2.0).

---

## 📦 Reusable Release & Verification Guides

- [Verifying `@bonjoski` Release SBOMs & CBOMs](docs/sbom-cbom-verification-guide.md) — End-user recipe for verifying CycloneDX SBOM/CBOM release assets, dual SHA-512/SHA-256 checksums, keyless Sigstore Cosign bundles, and GitHub Artifact Attestations.
- [Paved-Road CI & Production Readiness Guide](docs/paved-road-ci-and-production-guide.md) — Reusable diff-only PR checks and release receipt workflows.
