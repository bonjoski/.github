# `@bonjoski` Default Community & Security Files

This repository provides account-wide default health, community, reusable CI workflows, and security configuration for [@bonjoski](https://github.com/bonjoski) repositories.

---

## ⚖️ Safe Harbor & Developer Tooling Scope

All repositories under `@bonjoski` operate strictly within personal, single-developer workstation Developer Experience (DevEx) boundaries:

- **100% Local Workstation Execution:** All tools and runtimes execute exclusively on the local machine (`localhost`), with zero multi-tenant cloud control planes, zero centralized fleet telemetry, and zero enterprise SaaS subscriptions.
- **Public OS Primitives:** Execution confinement and secrets management utilize standard, public operating system primitives (Apple Seatbelt, Linux Landlock LSM, macOS Hypervisor, local Touch ID / TPM2).
- **Personal Developer Productivity:** Built for individual software engineering and agentic workflows (Antigravity, Cursor, Claude Code) without commercial competition against enterprise security offerings.
- **Permissive Open Source:** Distributed under permissive open-source licenses (MIT / Apache-2.0).

---

## 🔄 Reusable Workflows & Opt-In Recipes

### 1. Diff-Only PR Gate (`paved-road-pr.yml`)

[`paved-road-pr.yml`](.github/workflows/paved-road-pr.yml) installs SHA-512-verified binaries from [`scripts/pinned-tools.json`](scripts/pinned-tools.json), runs diff-only `argus` and `soulcaster` checks, and optionally enforces `aegisbox` adversarial verification, signed `Coppermind-Lenses:` commit trailers, and local cryptographic receipts:

```yaml
jobs:
  paved-road-pr:
    uses: bonjoski/.github/.github/workflows/paved-road-pr.yml@<40-char-sha>
    with:
      base_ref: origin/main
      run_argus: true
      run_soulcaster: true
      # Optional: run aegisbox adversarial range (default when target/cmd unset)
      # or local AI-safety probes (--mcp-cmd / --cli-cmd / loopback --target)
      run_aegisbox: true
      aegisbox_mode: auto # auto | range | ai-safety | both
      # Optional: require GPG/GitHub-signed commits with a valid Coppermind-Lenses trailer
      require_lenses_trailer: true
      # Optional: invoke verify-local-receipts.yml for SLSA v1.0, CycloneDX SBOM & BLPR-v1 receipts
      verify_local_receipts: true
      blpr_dir: .fabrial/receipts
      require_blpr: false
      fail_on_proven: true
```

- **`run_aegisbox` modes:**
  - `range` (default in `auto` when no target/command is set): executes `aegisbox test range --strict --json` with SHA-512-pinned `aegisbox` + `airlock` (verifying cross-tenant isolation, velocity killswitch, host credential masking, and $N=8$ concurrency).
  - `ai-safety`: executes `aegisbox test --ai-safety --allow-degraded-local --json` against `aegisbox_mcp_cmd` (local STDIO MCP server), `aegisbox_cli_cmd`, or strictly loopback `aegisbox_target` (`127.0.0.1` / `localhost` / `[::1]`).
  - `both`: executes both `range` and `ai-safety` and aggregates proven findings into the Fix-Forward summary.
- **`require_lenses_trailer`:** Strictly parses RFC-822 `Coppermind-Lenses:` trailers via `git log --format='%(trailers:key=Coppermind-Lenses,valueonly,unfold)'` on cryptographically signed commits verified via GitHub's commit verification API (plus local git signature checks and pure-merge `merge-tree` enforcement) and fails closed on unsigned commits, body-spoofed trailers, evil merges, or any `CRITICAL`/`HIGH` lens count (`>0`).
- **`verify_local_receipts`:** Calls [`verify-local-receipts.yml`](.github/workflows/verify-local-receipts.yml) to validate local `soulcaster` SLSA v1.0 / in-toto provenance, `bomhound` CycloneDX SBOMs, `BLPR-v1` DSSE receipts (`blpr_dir`), and PR/HEAD commit signatures.

### 2. Automated Portfolio Pin-Sync Pipeline (`sync-pinned-tools.yml`, Dependabot & `sync-caller-pins.yml`)

All three dependency layers stay aligned automatically via reviewable Pull Requests (never pushing directly to protected `main`):

1. **Tool binaries ([`sync-pinned-tools.yml`](.github/workflows/sync-pinned-tools.yml)):** Runs weekly Mondays at `13:00 UTC` (and on `workflow_dispatch`) via [`scripts/sync_pinned_tools.py`](scripts/sync_pinned_tools.py) — queries latest GitHub Releases for `argus`, `soulcaster`, `bomhound`, `aegisbox`, and `airlock`, verifies signed release tags/commits and **SHA-512** archive + binary digests (`schema_version: 2.0.0`), runs `scripts/test_*.py`, and opens a PR updating [`scripts/pinned-tools.json`](scripts/pinned-tools.json).
2. **Reusable workflow action SHAs ([`.github/dependabot.yml`](.github/dependabot.yml)):** Weekly Monday `github-actions` updates with a 7-day cooldown keep `actions/*`, `sigstore/cosign-installer`, and `anchore/sbom-action` SHA-pinned and current.
3. **Caller workflow/`kit_ref` SHA pins & Go patch versions ([`sync-caller-pins.yml`](.github/workflows/sync-caller-pins.yml)):** Runs weekly Mondays at `14:00 UTC` (and on `workflow_dispatch`) via [`scripts/sync_caller_pins.py`](scripts/sync_caller_pins.py) — verifies `bonjoski/.github` `main` commit signature, resolves latest stable Go patch versions from `go.dev`, and opens reviewable PRs across public caller repositories (`uses: bonjoski/.github/...@<SHA>`, `kit_ref: "<SHA>"`, `actions/checkout` `ref`, and `go_version`) when `PORTFOLIO_SYNC_TOKEN` (`repo` + `workflow` scope) is set (or emits a fail-closed drift report in `--check` mode). Locally, export `GH_TOKEN` (from `gh auth token`) and run `python3 scripts/sync_caller_pins.py --portfolio --include-self --check` (or `--write`).

### 3. Receipt-Based Releases (`paved-road-release.yml` & `bom-release.yml`)

- [`paved-road-release.yml`](.github/workflows/paved-road-release.yml) enforces fail-closed GitHub commit signature verification, `soulcaster` SLSA v1.0 / in-toto provenance with post-build TOCTOU SHA-256/SHA-512 verification, `bomhound` CycloneDX SBOM generation, keyless Sigstore Cosign signing, and GitHub Artifact Attestations.
- [`bom-release.yml`](.github/workflows/bom-release.yml) provides release CycloneDX SBOM, checksum, and commit-signature parity for non-Go / multi-platform release flows.

---

## 📦 Reusable Release & Verification Guides

- [Verifying `@bonjoski` Release SBOMs & CBOMs](docs/sbom-cbom-verification-guide.md) — End-user recipe for verifying CycloneDX SBOM/CBOM release assets, dual SHA-512/SHA-256 checksums, keyless Sigstore Cosign bundles, and GitHub Artifact Attestations.
- [Paved-Road CI & Production Readiness Guide](docs/paved-road-ci-and-production-guide.md) — Reusable diff-only PR checks, local receipt verification, and release receipt workflows.
