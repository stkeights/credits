# Agent Rules & Skills Index

> Load only the rules and skills relevant to your current task. Keep root `AGENTS.md` strictly under 100 lines by registering all stack packs, domain packs, and new skills here instead of inline in `AGENTS.md`. Enforce zero-token mechanical checks in [`.agents/fitness.json`](./fitness.json), per-repo autonomy & command-family allowlists in `.agents/interlinked.toml`, deterministic lifecycle hooks in [`.agents/hooks.json`](./hooks.json), and ruled-out experiments in [`docs/decisions/TOMBSTONES.md`](../docs/decisions/TOMBSTONES.md).

## Core Rules (`.agents/rules/`)

- [`engineering.md`](./rules/engineering.md) — Deep modules, Functional Core / Imperative Shell, Rule of Three vs. knowledge-DRY, build-vs-buy minimalism, & fitness functions.
- [`agent-legibility.md`](./rules/agent-legibility.md) — The 7 Laws of Dual-Sympathy (Human + Agent) Code: LoB, literal grep-ability, inverted-pyramid files, & token efficiency.
- [`verification.md`](./rules/verification.md) — Evidence-based completion, `Single → Affected → Full` test progression, immutable characterization tests, and 2-hypothesis stop rule.
- [`security.md`](./rules/security.md) — OWASP ASVS 5.0 / NIST SSDF / CWE Top 25 defaults: boundary parsing, deny-by-default auth, resource bounds, and secrets hygiene.
- [`git-workflow.md`](./rules/git-workflow.md) — Protected `main`, worktrees, parallel ownership, atomic commits, zero AI co-author trailers, `.git-blame-ignore-revs`, & Draft PRs.
- [`documentation.md`](./rules/documentation.md) — Diátaxis separation, Google Style Guide voice, cognitive ergonomics, and same-PR code-to-docs parity.

## Core On-Demand Skills (`.agents/skills/`)

| Skill | When to Use |
| :--- | :--- |
| [`orient-codebase`](./skills/orient-codebase/SKILL.md) | Short cold-start orientation: handoff, lockfile posture, INDEX as catalog, then the active slice. |
| [`spec-feature`](./skills/spec-feature/SKILL.md) | Lean 1-page Given/When/Then spec and non-goals before ambiguous or Tier 3 builds. |
| [`threat-model`](./skills/threat-model/SKILL.md) | Shift-left STRIDE/LINDDUN and attack-tree modeling across trust boundaries, authz, keys, and Lethal Trifecta. |
| [`plan-and-verify`](./skills/plan-and-verify/SKILL.md) | Tier 2/3 spine: blast radius, plan, implement, verify, and evidence. |
| [`agent-orchestration`](./skills/agent-orchestration/SKILL.md) | Opt-in fan-out for disjoint shards: leases, workers, and fan-in. |
| [`review-change`](./skills/review-change/SKILL.md) | Diff or PR review for spec fit, risk, tests, and docs; no drive-by rewrites. |
| [`safe-refactor`](./skills/safe-refactor/SKILL.md) | Legacy/brownfield refactors: characterization tests, impact map, Strangler Fig slices. |
| [`systematic-debug`](./skills/systematic-debug/SKILL.md) | Root-cause debugging for unclear bugs or failures surviving 2 hypotheses. |
| [`convergent-audit`](./skills/convergent-audit/SKILL.md) | Bounded security and fault audit with deterministic gate, retraction pass, and sign-off. |
| [`performance-audit`](./skills/performance-audit/SKILL.md) | Measure-first optimization: USE, open-loop latency, Roofline, then a focused change. |
| [`git-pr-workflow`](./skills/git-pr-workflow/SKILL.md) | Atomic commits, small-batch PRs, stacking, and Draft PRs. |
| [`sync-docs`](./skills/sync-docs/SKILL.md) | Same-PR code-to-docs parity, Diátaxis authoring, and doctest/link verification. |
| [`compound-and-prune`](./skills/compound-and-prune/SKILL.md) | After bugs or repeated mistakes: tag escapes and graduate rules to fitness checks. |
| [`garbage-collect`](./skills/garbage-collect/SKILL.md) | Periodic entropy sweeps via `interlinked doctor`, retiring expired landmines and dead links. |
| [`audit-context`](./skills/audit-context/SKILL.md) | Drift, link, command, and token-budget audit of agent instructions. |
| [`session-handoff`](./skills/session-handoff/SKILL.md) | Compact gitignored `.agents/handoff.md` before context rot or tool switches. |
| [`record-decision`](./skills/record-decision/SKILL.md) | Concise ADRs in `docs/decisions/`, or tombstones for rolled-back experiments. |

## Installed Stack & Domain Packs

<!-- Appended during bootstrap or incremental pack installation. -->
- Stack Rule: [`rust.md`](./rules/rust.md) — Rust deterministic gates (Clippy, Miri, cargo-audit), unsafe/panic kill-list, fitness functions, and fuzz/PBT standards.
- Stack Skill: [`unsafe-review`](./skills/unsafe-review/SKILL.md) — Review Rust unsafe and FFI for SAFETY proofs, aliasing, layout, and Miri.
- Stack Rule: [`typescript-node.md`](./rules/typescript-node.md) — TypeScript/Node strict typecheck, boundary schemas, security kill-list, fitness functions, and PBT standards.
- Stack Skill: [`bundle-budget`](./skills/bundle-budget/SKILL.md) — Measure production JS/CSS bundles against route budgets, splitting, and unused client code.
- Rule: [`api-design.md`](./rules/api-design.md) — RFC 9457 errors, idempotency keys, cursor pagination, response caps, & ergonomic CLIs.
- Skill: [`contract-and-compat`](./skills/contract-and-compat/SKILL.md) — Audit API/CLI/wire/SDK contracts for RFC 9457 uniformity, idempotency, schema diffs, & `N`/`N-1` wire compatibility.
- Rule: [`data-migrations.md`](./rules/data-migrations.md) — Expand-and-Contract zero-downtime migrations, additive contracts, & rollback safety.
- Skill: [`migration-plan`](./skills/migration-plan/SKILL.md) — Plan idempotent expand/contract deploys, lock-safe DDL, and snapshot verification.
- Rule: [`data-and-storage.md`](./rules/data-and-storage.md) — Transaction isolation anomalies, `EXPLAIN (ANALYZE, BUFFERS)` index discipline, storage checksums, RUM tradeoffs, & SQLite defaults.
- Skill: [`storage-and-query-audit`](./skills/storage-and-query-audit/SKILL.md) — Audit isolation anomalies, `EXPLAIN (ANALYZE, BUFFERS)` plans, RLS tenant escapes, checksums, SQLite defaults, & crash recovery.
- Rule: [`observability.md`](./rules/observability.md) — Structured logging, correlation IDs, safe error separation, & graceful shutdown.
- Skill: [`operability-and-slo`](./skills/operability-and-slo/SKILL.md) — Gate production readiness on OTel traces, cardinality caps, multi-burn-rate SLOs, safe-modes, draining, & restore drills.
- Skill: [`incident-and-forensics`](./skills/incident-and-forensics/SKILL.md) — Run mitigate-first triage, pre-restart volatile capture, Bayesian bisection, & 5-Whys regression graduation.
- Rule: [`devops-release.md`](./rules/devops-release.md) — Hardened containers, SHA-pinned CI actions, DORA delivery checks, dependency vetting, & SemVer releases.
- Skill: [`cicd-and-build-hardening`](./skills/cicd-and-build-hardening/SKILL.md) — Harden cold-clone setup, pinned toolchains, SHA-pinned Actions, small DORA batches, sub-60s DAG CI, & OIDC auth.
- Skill: [`release-and-supply-chain`](./skills/release-and-supply-chain/SKILL.md) — Verify bit-exact reproducible builds, CycloneDX/SPDX SBOM + VEX, SLSA provenance, canary rollouts, & change-fail gates.
- Skill: [`dependency-upgrade`](./skills/dependency-upgrade/SKILL.md) — Upgrade lockfiles in small batches with CVE vetting, characterization, frozen installs, & rollback.
- Rule: [`testing-architecture.md`](./rules/testing-architecture.md) — Anti-theater testing, Red-Green TDD, deterministic fakes, and 4-quadrant coverage.
- Skill: [`mutation-tdd`](./skills/mutation-tdd/SKILL.md) — Prove test teeth via Red-Green spec tests, mutation testing, and property/oracle checks.
- Rule: [`architecture-health.md`](./rules/architecture-health.md) — Deep modules, Parnas file splitting, pattern selection, & Day-1 Quality Ratchets.
- Skill: [`architecture-review`](./skills/architecture-review/SKILL.md) — Objective codebase health audit (complexity, duplication, dead code, layer boundaries).
- Skill: [`design-and-modularize`](./skills/design-and-modularize/SKILL.md) — Pattern Selection Matrix & Parnas/Connascence file-splitting criteria.
- Rule: [`crypto-and-protocols.md`](./rules/crypto-and-protocols.md) — Constant-time & zeroization, CSPRNG/AEAD, NIST/RFC vectors, Sans-I/O determinism, & canonical wire formats.
- Skill: [`protocol-audit`](./skills/protocol-audit/SKILL.md) — Bounded verification of crypto hygiene, test vectors, determinism firewalls, soundness, & wire integrity.
