# xcr-org mainnet launch & stabilization plan

As of 29 Dec 2026, 6:43 PM AEST. Execution guide for the five consolidated public repositories ahead of `xcr-mainnet-2027` genesis and Phase 2 post-launch hardening.

| Consolidated public set | BTC checkpoint (AEST) | Genesis (10:00 AM AEST) | Actions cap resets |
| --- | --- | --- | --- |
| 5 repos | 29–31 Dec | 1 Jan 00Z | 3,000 min (1 Jan) |

> **Governance alert — Enterprise trial cancelled 26 Dec:** The `stkeights` GitHub Enterprise trial was cancelled on 26 Dec 2026 (01:56 UTC), reverting the organization to the **Free plan**. Enterprise-governed 2FA, billing, and org policies were detached, and any internal repositories were converted to private. Live checks show all five core repos plus `.github` are `public`, while `xcr-tui` is `private` and archived. Branch protection on `xcr-core` `main` is currently **disabled**.

## Verified repository and CI status

Live GitHub state reflects the 5-repository consolidation; older launch-plan references to a 7-repo layout (`xcr-gateway`, `xcr-ui`, `xcr-desktop`, `xcr-ios`, `xcr-android`, `xcr-web`) are superseded.

| Repository | HEAD / Branch | Visibility | Open CI / status |
| --- | --- | --- | --- |
| xcr-protocol | `3c2684a` · `main` | Public | CodeQL `Analyze (rust)` passed; `Analyze (actions)` failed (1 annotation, 28 Dec). No releases. |
| xcr-core | `baf0740` · `main` | Public | `main` unprotected. `v0.5.204-testnet` live on 5 DO droplets. `release/0.5` (`6fd5de6`) failed CI & CodeQL on 26 Dec. |
| xcr-apps | `6f47e98` · `main` | Public | Desktop release workflow restored for monorepo (27 Dec); Azure signing set to warn-only. |
| xcr-services | `c2da1ad` · `main` | Public | Explorer snapshot workflow restored at root (27 Dec); latest push 29 Dec 03:52 UTC. |
| xcr-websites | `d3815be` · `main` | Public | CodeQL JS/TS & Rust passed; `Analyze (actions)` failed (1 annotation, 28 Dec). PR #4 links 5-repo layout. |
| .github | `61b226b` · `main` | Public | CodeQL `Analyze (actions)` failed (1 annotation, 26 Dec); org profile & shared files. |

## Day-by-day execution checklist

### 29 Dec AEST — Ceremony Day 1 & org security audit

- Confirm Bitcoin genesis checkpoint ceremony opened at **10:00 AM AEST** (`2026-12-29T00:00:00Z`) and record candidate BTC anchor block hashes.
- Verify `stkeights` Free-plan settings in GitHub UI: re-enforce owner 2FA, confirm no unintended private repos beyond archived `xcr-tui`, and audit member roles.
- Triage CodeQL `Analyze (actions)` annotations locally on `xcr-protocol`, `xcr-websites`, and `.github` without burning scarce Actions minutes.
- Confirm `release/0.5` (`6fd5de6`, 4 Dec) is either retired or rebased; do not cut mainnet binaries from stale branches.

### 30 Dec AEST — Ceremony Day 2 & T-48h standby mesh

- Run local/offline release verification: zero `registry+` entries in `Cargo.lock`, `overflow-checks = true`, and NIST FIPS 203/204 + Wycheproof vectors.
- Bring ASN-diverse bootstrap nodes online in `--mainnet` standby across North America, Europe, Asia, and Oceania ahead of genesis.
- Stage `xcr-protocol` final tag and pin exact SHA inside `xcr-core`, preparing `v1.0.0` manifests with k-of-n hybrid Ed25519 + ML-DSA-65 signatures.
- Verify `/.well-known/security.txt` on `xcr-credits.com`, `.org`, `.dev`, and `.net` matches `SECURITY.md`.

### 31 Dec AEST — Ceremony cutoff & synchronized release DAG

- Lock Bitcoin genesis checkpoint at **10:00 PM AEST** (`2026-12-31T12:00:00Z`) and commit final genesis state root (0 initial XCR allocation verified).
- Execute release DAG in strict order: `xcr-protocol` → `xcr-core` (`core-1.0.0`) → `xcr-apps` → `xcr-services` → `xcr-websites`.
- Publish signed SHA-256 + ML-DSA-65 checksums and verify bootstrap nodes accept the locked genesis config with zero peer divergence.

### 1 Jan 10:00 AEST — Mainnet genesis & Actions quota reset

- Verify automatic transition to `xcr-mainnet-2027` at **2027-01-01T00:00:00Z** (10:00 AM AEST) across all bootstrap regions.
- Confirm first 60-second epoch seals, sub-second fast-path finality, and supply invariant (PoNC issuance minus 15% burned fees).
- After GitHub Actions 3,000-minute monthly cap resets, re-run full cross-platform CI and CodeQL matrices across all 5 public repos.

## Phase 2 post-genesis stabilization

- **Freeze `xcr-protocol` read-only (`Governance`)** — Enable branch protection / archive consensus rules post-genesis so all future changes require versioned proposals and independent review.
- **Clear CodeQL `Analyze (actions)` failures (`CI`)** — Fix workflow annotation findings in `xcr-protocol`, `xcr-websites`, and `.github`; retire stale `release/0.5` branch checks on `xcr-core`.
- **Enable branch protection on `xcr-core` (`Security`)** — Require green CI, signed commits, and PR reviews on `main` once Actions minutes reset on 1 January.
- **Complete 5-repo consolidation follow-through (`Topology`)** — Confirm redirects/deprecations from legacy split repos (`xcr-evm-swaps`, `xcr-explorer`, `xcr-mobile`) and update the launch doc to match the 5-repo layout.

### Post-genesis monitoring & update safety

Run 60-second automated invariant checks watching total supply (cumulative PoNC issuance minus 15% burned fees), quorum liveness, and cross-region state-root agreement. Keep consensus nodes on **verify-and-stage** P2P updates with monotonic `BUILD_NUMBER` anti-rollback rather than unattended restarts.

### Pre-launch CI optimization for 3,000-minute cap

Defer non-blocking macOS/Windows matrix re-runs until after the 1 Jan quota reset. Gate heavy builds on release tags and path filters so only genesis-critical changes consume runners during the 29–31 Dec window.

## Go / No-Go verification criteria

| Gate | Verification command or target | Status |
| --- | --- | --- |
| Zero external deps | `rg "registry\+" Cargo.lock` returns 0 matches | `Verify local` |
| Memory safety | 0 `unsafe` outside OS/GPU/mobile FFI boundaries | `Verify local` |
| Overflow checks | `overflow-checks = true` in all `[profile.release]` | `Verify local` |
| NIST PQC KATs | FIPS 203/204 + Wycheproof vectors 100% pass | `Verify local` |
| Side-channel wipe | No secret `/` or `%`; `wipe_bytes` intact in ASM | `Verify local` |
| Genesis anchor | Locked BTC checkpoint + 0 initial XCR allocation | `In window` |
| Release signing | k-of-n hybrid Ed25519 + ML-DSA-65 manifests | `Dec 31` |

## Risk register

### Actions 3,000-minute cap exhaustion

`High`

Heavy cross-platform builds across five active repos can block release tagging before the 1 Jan reset.

Mitigation: Run Rust checks and reproducible builds locally on 29–31 Dec; reserve hosted Actions exclusively for final genesis release tags until 1 Jan UTC.

### Free-plan downgrade governance gap

`High`

Detaching `stkeights` from the cancelled Enterprise trial removed centralized 2FA and policy enforcement; `xcr-core` `main` is unprotected.

Mitigation: Manually verify owner 2FA, collaborator permissions, and repo visibility on 29 Dec; turn on branch protection once CI is green post-reset.

### Unresolved CodeQL & stale release branch noise

`Medium`

`Analyze (actions)` failures on `xcr-protocol`, `xcr-websites`, and `.github`—plus failing `release/0.5` checks—obscure genuine security regressions.

Mitigation: Note that Rust and JS/TS scans passed on 28 Dec; inspect the single workflow annotation per repo and archive or delete stale `release/0.5` after launch.

### Launch-plan topology drift

`Low`

The Drive launch doc still references a 7-repo DAG, while GitHub operates a 5-repo consolidated structure with optional Authenticode signing set to warn-only.

Mitigation: Follow the 5-repo release sequence (`protocol → core → apps → services → websites`) and update the Drive doc post-genesis.

## Sources

1. [Credits (XCR) Mainnet Security & Launch Plan](https://docs.google.com/document/d/1hOXU0ifyKnFI0ocvdmFAQpdWn20ocRNHjx-mREqd86o/edit) (Google Doc).
2. GitHub repositories: [xcr-protocol](https://github.com/stkeights/credits-protocol), [xcr-core](https://github.com/stkeights/credits), [xcr-apps](https://github.com/stkeights/credits), [xcr-services](https://github.com/stkeights/credits), [xcr-websites](https://github.com/stkeights/credits-websites), [.github](https://github.com/stkeights/credits).
3. GitHub release: [xcr-core v0.5.204-testnet](https://github.com/stkeights/credits/releases/tag/v0.5.204-testnet) (26 Dec 2026).
4. GitHub Support notices (26 Dec 2026): *xcr-org Enterprise trial cancellation* and *removal from enterprise* (Gmail).
5. GitHub Actions CodeQL notifications (26–28 Dec 2026): `xcr-protocol` ([run 52322089486](https://github.com/stkeights/credits-protocol/actions/runs/52322089486)), `xcr-websites` ([run 52320405257](https://github.com/stkeights/credits-websites/actions/runs/52320405257)), `xcr-core` `release/0.5` ([run 51937998985](https://github.com/stkeights/credits/actions/runs/51937998985), [run 51937999012](https://github.com/stkeights/credits/actions/runs/51937999012)).
