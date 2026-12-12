<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) — Architecture Blueprint

> **Version:** 0.5.8 (December 2026) · **Mainnet Launch:** 1 January 2027 at 00:00 UTC (`1,798,761,600`), or earlier once readiness gates pass

This blueprint provides a high-level architectural overview of **Credits (`XCR`)**: its core design commitments, how it compares with existing payment rails, how its two-layer consensus separates Sybil-resistant participation from sub-second finality, and how the multi-repository codebase is organised.

Related specifications: [Whitepaper](WHITEPAPER.md) · [Consensus (`PoNC`)](CONSENSUS_PONC.md) · [Long-Term Sustainability](LONG_TERM_SUSTAINABILITY.md) · [Upgrades](UPGRADES.md)

---

## Core Design Commitments

1. **Verifiable Fair Launch:** Zero premine, venture allocation, or founder reserve. Mainnet epoch 0 (`xcr-mainnet-2027`) anchors deterministically to the first Bitcoin block timestamped at or after genesis (`2027-01-01T00:00:00Z`, Unix `1,798,761,600`—or an earlier readiness timestamp) once buried under six subsequent Bitcoin confirmations.
2. **One issuance schedule:** From epoch 0, XCR is issued on a fixed, declining schedule with no price oracle, no basket, and no loan between people. Each seal publishes verified compute per credit. That rate is a measure. It does not move credits.
3. **Participation from Everyday Hardware:** Consumer laptops and desktops participate from genesis via a memory-hard CPU workload, while GPUs and dedicated servers supply zero-knowledge proving capacity strictly when transaction demand requires it.
4. **Post-Quantum Security from Genesis:** Accounts, validator votes, multisig, P2P transport encryption, and stealth addresses combine battle-tested classical primitives with NIST-standardised post-quantum cryptography (`ML-DSA-65` and `ML-KEM-768`).

---

## 1. Payment Rail Comparison

| Dimension | Physical Cash | Cards & Banks | Bitcoin (+ Lightning) | PoS Smart Chains | Monero | Fiat Stablecoins | **Credits (`XCR`)** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Initial supply** | N/A | N/A | Earned from block 0 | Premined / presold | Earned from block 0 | Minted by issuer | **Earned from epoch 0** |
| **Finality** | Instant *(in person)* | 1–3 business days | ~60m L1 / instant LN | ~0.4–13 s *(or min)* | ~20 min | Chain-dependent | **~150–250 ms (final)** |
| **Typical fee** | Zero | 1.5–3.5% + $0.30 | Variable (cents–dollars) | ~$0.001–$0.02+ | ~$0.02 | Chain-dependent | **3 free/day, then ~0.05–0.1¢** |
| **Validators / miners** | N/A | Licensed banks | Industrial ASICs | Staked capital + servers | CPUs *(mostly pooled)* | Issuer custodian | **Laptops & provers; no pools** |
| **Custody & censorship** | Bearer | Custodial | Self-custody | Self-custody | Self-custody | Issuer freeze keys | **Self-custody; zero freeze keys** |
| **Privacy** | Private in person | Identity-linked | Public ledger | Public ledger | Opaque by default | Public ledger | **Stealth + STARK pool + selective compliance proofs** |
| **Quantum safety** | N/A | Institution-dependent | Draft (`BIP-360`) | Roadmapped | None | Chain-dependent | **Hybrid PQ from genesis** |
| **Purchasing power** | Local fiat | Local fiat | Fixed 21 M cap | Variable issuance | Tail emission | Pegged to 1 fiat | **Declining schedule; work per credit** |

For granular evaluations against top networks and DeFi infrastructure, see [Coin Comparison](https://github.com/xcr-org/xcr-core/blob/main/docs/CRYPTO_COIN_COMPARISON.md) and [Protocol Comparison](https://github.com/xcr-org/xcr-core/blob/main/docs/CRYPTO_PROTOCOL_COMPARISON.md).

---

## 2. Two-Layer Consensus Architecture

Proof of Stake requires pre-existing token distribution at genesis, whereas traditional Proof of Work couples payment latency to slow block intervals. Credits decouples these responsibilities into two distinct layers: **Layer A** handles fair, pool-free hardware participation on a 60-second cadence, while **Layer B** delivers sub-second payment finality via compute-elected committees.

```mermaid
flowchart TD
    subgraph LayerA["Layer A — Sybil-Resistant Participation (60-Second Epochs)"]
        CPU["Laptops & Desktops: Memory-hard CPU VM (CpuVm)"]
        GPU["GPUs & Servers: On-demand ZK Proving (RecursiveZkState)"]
        DAG["On-Chain Epoch Share-DAG: Direct solo payouts (top 2 shares/worker)"]
        CPU --> DAG
        GPU --> DAG
    end

    subgraph LayerB["Layer B — Compute-Elected Committee (Real-Time Settlement)"]
        DAG -->|"Difficulty-weighted lottery over recent compute"| Committee["Epoch Committee (up to 21 validators)"]
        Committee -->|"Single-owner transfers (1 network RTT)"| FastPath["Fast Path (~150–250 ms finality)"]
        Committee -->|"Shared-state contracts, new accounts & claims"| EpochSeal["Epoch Seal (deterministic batch every 60 s)"]
    end

    FastPath --> Header["Compact Epoch Header (188 bytes for light clients)"]
    EpochSeal --> Header
```

### How it works

1. **CPU work and on-demand proving.**
   - **Ordinary computers** run a cache-hard virtual machine (`CpuVm`) on background threads (Eco, Balanced or Max, or `--threads N`), earning rewards weighted by difficulty.
   - **GPUs and servers** earn by producing proofs (`RecursiveZkState`), but only while there are transactions to prove.
2. **The Share-DAG pays solo machines.** Shares go straight into an on-chain record, which keeps each worker's two best shares per epoch, so a single computer receives steady payouts every 60 seconds without a pool.
3. **One round trip to finality.** A single-owner payment locks `(sender, nonce)` and collects committee votes in one round trip. Votes are batched under one hybrid signature per validator.
4. **Shared state changes at the epoch seal.** A contract operation (an order, a pool swap, a vault withdrawal, a cancellable send), opening an Account and claiming a stealth output do not run when they arrive. The committee lists them in the epoch's seal, and every node runs them in that order at the seal's time. They confirm within a minute on the public networks ([Consensus](CONSENSUS_PONC.md), sections 4.2.1 and 4.2.2). A three-round BFT DAG (`BftDagEngine`, about 450 ms) is implemented and tested in `xcr-consensus`; the node does not route operations through it today.
5. **The 70 / 15 / 15 fee split.** 70% of each fee pays the epoch's workers, 15% goes to the Security Endurance Pool (which pays out gradually, rationed over up to three years when fee income is quiet), and 15% is burned (redirected to the Security Endurance Pool once live supply reaches the one-year fee floor).
6. **Archiving and governance.** Accounts inactive for two years or more on test networks (25 years on Mainnet) move out of validators' active memory into a 32-byte Merkle root and revive in one round trip with a compact inclusion proof; balances never expire. Upgrades need at least 85% of compute support for 30 days, then a 30-day review period. Only consensus-bug fixes may activate at a fixed epoch, under a published policy, and mainnet has no coin-weighted parameter voting (see [Upgrades](UPGRADES.md)).

---

## 3. Symbol, ticker and units

- **Double-Bar V.** Combines `∀` (U+2200, "for all") and "V" ("verified value") with parallel currency bars. It can be written by hand in three strokes.
- **Why `XCR`.** Under ISO 4217 conventions, an `X` prefix marks a currency not issued by a single state (`XAU`, `XAG`, `XDR`).
- **Units (exact `u64` integers).**
  - `1.000000 XCR` is one Credit (1,000,000 bits).
  - `0.010000 XCR` is one Chip (10,000 bits).
  - `0.000001 XCR` is one bit, the smallest unit.

---

## 4. Ecosystem and repository layout

The node, the protocol, and the console are one git repository, [`xcr-org/xcr-console`](https://github.com/xcr-org/xcr-console). It contains three Cargo workspaces. A crate may depend on a layer above it and never on a layer below ([Upgrades](UPGRADES.md), section 10). Building from the repository root applies the root `[workspace.package]` table to path dependencies, so the three version tables stay aligned at `0.5.7`.

```text
xcr-console/
├── crates/                         Console workspace (the binary and its six crates)
│   ├── xcr-console-sys/            Win32 and POSIX terminal FFI. The only console crate that may use unsafe.
│   ├── xcr-console-render/         Palette, cell canvas, differential painter
│   ├── xcr-console-node/           Data directory, node lifecycle, headless peer/daemon hooks
│   ├── xcr-console-wallet/         Sealed wallet file, addresses, payments
│   ├── xcr-console-ui/             Wallet and miner views. No I/O.
│   └── xcr-console/                The binary: CLI routing and the event loop
├── immutable/                      Protocol workspace. No sockets. No third-party crates.
│   └── crates/                     primitives, messages, sys, crypto, proofs, consensus, ledger, contracts
├── core/                           Node workspace. No third-party crates.
│   ├── docs/                       Specifications, including this blueprint and TESTING.md
│   ├── crates/                     p2p, wal, node, wallet, cli, claims, sim, testnet, and the rest
│   └── scripts/                    install.sh, install.ps1, redeploy-testnet-node.sh
├── .github/workflows/              The only workflows GitHub runs
│   ├── protocol.yml                Test layers 1–2 on every push to main
│   ├── build.yml                   Console release on a v* tag
│   └── chaos-launch-soak.yml       Manual multi-process soak
└── Cargo.toml                      Console workspace. Path-depends on core/ and immutable/.
```

Other repositories, still separate:

- **`xcr-gateway`**: HTTP gateway (`xcr-http-kit` and the payment workers).
- **`xcr-ui`**: design system and the multi-chain library.
- **`xcr-mobile`**: shared phone engine plus the Android and iOS workspaces. The old `xcr-android` and `xcr-ios` GitHub repositories have been removed.
- **`xcr-desktop`**: windowed desktop app, after the console launch.
- **`xcr-websites`**: `xcr-credits.com`, `.org`, `.dev`, and `.net`.
- **`xcr-keys`**: air-gapped release-key ceremony.

`core/.github` and `immutable/.github` are not executed. Do not add a job there and expect it to run.
