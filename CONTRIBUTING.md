# Contributing to `bonjoski` Open-Source Projects

Thank you for your interest in contributing to the `bonjoski` ecosystem. These repositories provide foundational, local-first security and developer tooling licensed under the **Apache License 2.0**.

## Philosophy & Quality Bar

`bonjoski` repositories are built with AI-assisted and agentic workflows—we **welcome AI-authored contributions** while holding a strict bar against unverified, low-signal slop. Because these tools sit in security-sensitive, developer-infrastructure paths, architecture, threat models, invariants, simplicity, and automated verification matter deeply.

Before writing code or opening an issue:
- Read the target repository's `README.md`, `AGENTS.md`, and `llms.txt` (if present) and point your AI agent at them so changes follow the repo's architecture, invariants, and coding conventions.
- Prefer small, focused, idiomatic changes with solid tests over sprawling abstractions or speculative configurability.

## AI / LLM-Assisted Contributions Policy

You are encouraged to use AI/LLM tools when preparing contributions, provided you follow these expectations:

1. **Verification-First Gate:** Every change must be verified locally—unit tests, race/fuzz or adversarial boundary tests (where applicable), and builds must pass before opening a PR. Unverified raw LLM output is not accepted.
2. **Architecture & Invariant Alignment:** Point your AI agent (and yourself) at the target repository's `AGENTS.md` and `llms.txt` first. Keep diffs small, focused, idiomatic, and free of speculative abstractions or boilerplate.
3. **Human Accountability (No AI `Co-Authored-By:` Trailers):** You stand behind the behavior and Apache 2.0 terms of what you submit. Do not list AI tools or models as co-authors in commits or PRs.
4. **Concise, Curated Summaries:** Lead PR descriptions and commit messages with a concise **1–3 sentence *what + why* summary** rather than verbose machine changelogs.
5. **Observed Impact Radius:** Bug reports and fixes must state the real-world impact radius (observed failure vs. hypothetical edge case); not every speculative finding warrants a change.
6. **Drafts & Questions:** Rough or unverified work is welcome when clearly labeled `WIP` or `draft` in the title.
7. **Maintainer Discretion:** Unverified AI-generated PRs or speculative bug reports may be closed without review. Repeat violations may result in a contributor block.

## Pull Request Checklist

Before marking a PR ready for review, verify that:
- The diff is small, focused, and matches the target repository's `AGENTS.md` invariants, style, and idioms.
- Unit tests (and adversarial/boundary tests where applicable) pass locally.
- Commit messages and the PR description follow the concise *what + why* standard.
- No secrets, private URLs, or unverified machine output are included.

## Security Disclosures

**Do NOT report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Follow [`SECURITY.md`](SECURITY.md) and submit reports privately via **GitHub Private Vulnerability Reporting** on the affected repository's **Security** tab.
