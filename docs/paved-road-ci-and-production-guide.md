# Portable Paved-Road CI & Production Readiness Guide

> **Reference Blueprint:** `RFC-2026-11-22-48` (*Portable Paved-Road Pipeline & Production Readiness Kit*)  
> **Scope:** Single-Repository Open-Source GitHub Action Workflows, In-App Developer Libraries & Closed Learning Flywheel

> [!NOTE]
> **Safe Harbor & Local-First Scope:** Everything in this kit is 100% single-repository open-source tooling (static GitHub Action templates invoking local single-binary CLIs plus in-process Go/TS/Python developer library recipes). There is **zero** centralized SaaS control plane, **zero** inline enterprise AI proxy/firewall, and **zero** fleet telemetry.

---

## 1. End-to-End Flow (Stages 4, 5 & Closed Loop to Stage 0)

```mermaid
flowchart LR
    PR["PR Opened"] --> Gate["Stage 4A: paved-road-pr.yml<br/>(<30s diff-only proven checks)"]
    Gate --> Fix["Zero-Noise Fix-Forward Comment<br/>(<=5 proven hits, HTML/secret scrubbed)"]
    Fix -->|Merged| Rel["Stage 4B: paved-road-release.yml<br/>(soulcaster SLSA + bomhound SBOM + cosign)"]
    Rel --> Prod["Stage 5A: In-App Blast-Radius Guard<br/>(delimiter fence + conjoiner policy)"]
    Prod -.->|Near-Miss| Lesson["Stage 5B: lesson-to-capsule.md<br/>(+1 Coppermind Card +1 Aegisbox Probe)"]
    Lesson -.->|Feeds Next PR| Gate
```

---

## 2. Stage 4A — `<30s` Diff-Only Proven PR Gate (`paved-road-pr.yml`)

Traditional security pipelines dump hundreds of unverified legacy warnings on every PR. The Paved-Road PR Gate runs **only on the PR diff** and **only surfaces proven findings**:

1. **`argus vet --lockfile <path> --json`**: Intercepts newly added slopsquatted or typosquatted packages across modified lockfiles.
2. **`soulcaster verify-patch -patch .paved-road/pr.patch -json`**: Differential AST security check strictly on modified lines.
3. **`aegisbox test` (`range` or `--ai-safety --allow-degraded-local --json`)** *(optional)*: Runs either the ARTEX adversarial range (`range`) or deterministic abuse-case probes against a local MCP STDIO command (`aegisbox_mcp_cmd`), CLI handler (`aegisbox_cli_cmd`), or strictly loopback (`127.0.0.1`) endpoint (`aegisbox_target`).
4. **Signed `Coppermind-Lenses:` Trailer Gate (`require_lenses_trailer`)** *(optional)*: Verifies cryptographic commit signatures and strict RFC-822 `Coppermind-Lenses:` trailers (`0` critical/high findings) across PR commits.
5. **Local Receipt Verification (`verify_local_receipts`)** *(optional)*: Invokes `verify-local-receipts.yml` to validate local `soulcaster` SLSA v1.0 provenance, `bomhound` CycloneDX SBOMs, and `BLPR-v1` DSSE receipts.
6. **Zero-Noise Fix-Forward Formatter ([`scripts/format_fixforward_pr.py`](../scripts/format_fixforward_pr.py))**:
   - Drops any finding where `proven != true`.
   - Caps PR comments to **at most 5 findings** (with overflow count linked to the workflow summary).
   - Strips `<script>`, `<iframe>`, `<img>`, `javascript:`, and triple-backtick code-fence breakouts.
   - Scrubs OpenAI, Anthropic, AWS, GitHub, Bearer, and PEM private key patterns before emitting output.

### Adopt in Any Repository (Copy-Paste)

Drop [`workflow-templates/paved-road-pr.yml`](../workflow-templates/paved-road-pr.yml) into `.github/workflows/paved-road-pr.yml`:

```yaml
name: Paved-Road Diff-Only PR Gate

permissions:
  contents: read

on:
  pull_request:
    branches: [ main ]

jobs:
  paved-road-pr:
    uses: bonjoski/.github/.github/workflows/paved-road-pr.yml@main
    with:
      base_ref: origin/main
      run_argus: true
      run_soulcaster: true
      run_aegisbox: false
      aegisbox_mode: auto
      require_lenses_trailer: false
      verify_local_receipts: false
      post_pr_comment: false
      fail_on_proven: true
```

### Security Invariants
- All third-party actions are **40-character commit SHA pinned**.
- Explicit least-privilege `permissions: contents: read` on the diff runner.
- Strictly uses `on: pull_request` (never privileged fork triggers).
- Optional PR commenting runs in an isolated job with zero PR code checkout.

---

## 3. Stage 4B — Receipt-Based Release Promotion (`paved-road-release.yml`)

Replace manual release checklists with verifiable cryptographic receipts:

1. **Commit Signature Check:** Fails closed if the release tag commit is unsigned (`git commit -S` or `locksmith git-sign`).
2. **SLSA v1.0 / in-toto Provenance (`soulcaster`):** Wraps the build command, emits `.intoto.jsonl`, and re-verifies exact SHA-256 digests post-build to defend against TOCTOU tampering.
3. **Legal-Attributed CycloneDX SBOM (`bomhound`):** Generates and validates `sbom.cdx.json` (`Apache 2.0 §4c / 17 U.S.C. §1202`).
4. **Standard OSS Attestation (`cosign` / `slsa-verifier` / `actions/attest-build-provenance`):** Signs and verifies the release artifact bundle with keyless Sigstore OIDC identity matching the repository.

Drop [`workflow-templates/paved-road-release.yml`](../workflow-templates/paved-road-release.yml) into `.github/workflows/paved-road-release.yml` and customize `build_command` and `artifact_path`.

---

## 4. Stage 5A — 4-Point In-App AI Blast-Radius Readiness Guard

Before shipping any LLM tool-calling or RAG handler, embed all four deterministic controls **in-process outside the LLM loop** (`< 0.5ms` overhead, zero proxy hops):

1. **XML Delimiter Fencing:** Wrap untrusted user/RAG text in strict XML boundary delimiters (e.g. `<untrusted_artifact>...</untrusted_artifact>` with tag escaping/sanitization, or an optional local sanitization helper) so untrusted data is structurally isolated from instructions.
2. **Deterministic Tool Allowlist & Monetary/Turn Ceilings (`conjoiner/pkg/aiboundary`):** Enforce `BlastRadiusPolicy.Authorize(ctx, req)` before every tool handler.
3. **Strict JSON Schema Parsing (`ValidateStrictJSON`):** Use `DisallowUnknownFields()` and reject trailing concatenated JSON objects.
4. **1-Flip Read-Only Kill-Switch (`atomic.Bool`):** Pause mutating AI tools instantaneously during incidents without taking down read-only tools or deterministic routes.

Copy-pasteable Go, TypeScript, and Python middleware recipes live in:
[`bonjoski/conjoiner/docs/use-cases/02-in-app-ai-blast-radius-middleware.md`](https://github.com/bonjoski/conjoiner/blob/main/docs/use-cases/02-in-app-ai-blast-radius-middleware.md)

---

## 5. Stage 5B — Closed Production-to-Ideation Flywheel

Whenever staging or production surfaces a bug or near-miss, do not leave the lesson buried in an incident doc. Within 10 minutes, complete [`docs/templates/lesson-to-capsule.md`](templates/lesson-to-capsule.md) to emit:
- **+1 `coppermind` MentorCard + AbuseCaseCriterion** (teaching developers & POs during Phase 0/1).
- **+1 `aegisbox` regression probe** (verifying the bug class cannot regress in Stage 4A PRs).

---

## 6. Local Verification & Adversarial Tests

Run the exact same checks locally before pushing:

```bash
# Run formatter & workflow SHA-pinning adversarial test suite
python3 -m unittest discover -s scripts -p "test_*.py" -v

# Preview Fix-Forward formatting locally against sample JSON reports
python3 scripts/format_fixforward_pr.py --aegisbox report.json --max-items 5
```


---

## Fail-Closed SHA-Pinned Tool Bootstrapping (`RFC-2026-11-22-50`)

Both reusable workflows (`paved-road-pr.yml` and `paved-road-release.yml`) now install verified release binaries via `scripts/install_bonjoski_tool.py` + `scripts/pinned-tools.json` (`argus v0.12.6`, `soulcaster v0.5.3`, `bomhound v0.4.3`, `aegisbox v0.9.7`, `airlock v0.13.9`):
* Verifies exact 128-hex archive `sha512` BEFORE extraction AND exact 128-hex `binary_sha512` before atomic install and on every cache hit (zero unverified `curl | sh`, zero untrusted cache markers).
* Rejects tar-slip (`..`), absolute paths, and symlink/hardlink archive members.
* Fails closed instead of silently skipping when an enabled tool is missing.

### 3-Layer Automated Pin-Sync (`UNIT-07`)
* **Layer 1 (`scripts/pinned-tools.json`):** `sync-pinned-tools.yml` + `scripts/sync_pinned_tools.py` refreshes signed tool releases weekly on Mondays via PR.
* **Layer 2 (`.github/dependabot.yml`):** Weekly `github-actions` updates with 7-day cooldown keep third-party action SHAs inside `bonjoski/.github` current.
* **Layer 3 (`sync-caller-pins.yml` + `scripts/sync_caller_pins.py`):** Syncs caller `bonjoski/.github` workflow SHAs, `kit_ref` inputs, `actions/checkout` refs, and Go patch versions (`go_version`) via reviewable PRs:
  ```bash
  # Check public caller pin drift across bonjoski repositories (with GH_TOKEN exported from `gh auth token`)
  python3 scripts/sync_caller_pins.py --portfolio --include-self --check

  # Open/update reviewable PRs for drifting public caller repositories
  python3 scripts/sync_caller_pins.py --portfolio --include-self --write
  ```
