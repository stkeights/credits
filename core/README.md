<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# <img src="assets/brand/credits-mark.svg" width="28" height="28" align="top" alt="Credits logo" /> Credits (`XCR`)

**An open electronic currency built for sub-second payments, everyday privacy, participation from ordinary computers, and long-term security against quantum computers.**

---

## Overview

Credits (`XCR`, symbol `∀`) is an open-source currency protocol written in Rust. The **25 crates in this core repository** and the 14 rules crates in [`xcr-protocol`](https://github.com/stkeights/credits-protocol) (protocol primitives, post-quantum cryptography, zero-knowledge proofs, storage, peer-to-peer mesh, node, wallet library, TUI console, operator key ceremony CLI and `xcr-cli`) compile with **zero external Rust dependencies**.

| | |
| :--- | :--- |
| **Ticker and symbol** | `XCR`, written `∀` ("for all") |
| **Units** | 1 XCR = 100 Chips = 1,000,000,000,000 bits (`10^12`), using exact 128-bit integer arithmetic |
| **Mainnet launch** | `2027-01-01T00:00:00Z` (`MAINNET_GENESIS_UNIX = 1_798_761_600`, chain ID `xcr-mainnet-2027`). Until then, the public practice network `xcr-testnet-beta-2027` runs. |
| **Initial allocation** | None. Every XCR is earned by taking part in the network. |
| **Settlement** | About 150–250 ms for ordinary payments, and for private payments through the shielded pool once the wallet has made its proof (**private by default from Mainnet genesis**, `shielded_pool_deposits: true`, `fast_pool_spends: true`). Contract operations, new accounts and claims confirm when the 60-second epoch is sealed. |
| **Fees** | A fraction of a cent, after 3 free transfers a day. 70% goes to network workers, 15% to a long-term security pool and 15% is burned. |
| **Quantum security** | Accounts, validator votes, multisig, network encryption and stealth addresses all combine classical and post-quantum cryptography (ML-DSA-65, ML-KEM-768). |
| **Safety and licence** | `unsafe` code is forbidden in 20 of the 25 crates · Zero external dependencies · Rust 2024 edition · AGPL-3.0-only |

### Ecosystem repositories

| Repository | Contents |
| :--- | :--- |
| **[`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol)** | Zero-dependency deterministic protocol rules layer (14 crates: primitives, codecs, OS CSPRNG, post-quantum cryptography, `PoNC`, Bulletproofs, STARK engine & circuits, consensus, epoch sealing kernel, ledger state, wire protocol, contracts and state transitions; zero network sockets) |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** *(this repository)* | Zero-dependency core runtime, TUI console & operator key tooling (25 crates): dual-stack UDP sockets (`xcr-net-socket`), P2P mesh (`xcr-p2p`), crash-safe WAL (`xcr-wal-store`), pure node library (`xcr-node`), ledger executor (`xcr-ledger-executor`), P2P self-updater (`xcr-self-update`), wallet libraries (`xcr-sdk`, `xcr-wallet`), `xcr-cli`, unified TUI/headless `xcr-console` (6 crates), air-gapped `xcr-operator-keys`, and verification suites |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** | Unified zero-third-party-dependency 40-FPS terminal application (`xcr-console`, 6 crates): Wallet + Compute / Node (`Miner & Node`) tabs, background daemon, and headless server (`peer`, `daemon`, `genesis-status`, `compact-wal`, `repair-wal`, `self-check`), plus Linux (`install.sh`) and Windows (`install.ps1`) source installers |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** | Air-gapped custodian key-ceremony utility (`crates/xcr-operator-keys`) |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** | Zero-dependency headless HTTP/JSON-RPC gateway workspace (5 crates: `xcr-http-kit`, `xcr-tx-broadcaster`, `xcr-merchant-pos`, `xcr-http402`, `xcr-gateway`) |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** | Loopback-only browser wallet interface and standalone sandbox |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** | Keyless read-only public network status and validator snapshotter |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** | Immutable Solidity EVM atomic-swap contract (`CreditAtomicSwap.sol`) and Hardhat test suite |
| **[`stkeights/credits`](https://github.com/stkeights/credits)** | Shared `#![forbid(unsafe_code)]` `egui` design system (`xcr-ui`) and unified feature-gated multi-chain library (`xcr-multichain`) |
| **[`stkeights/credits`](https://github.com/stkeights/credits)**, **[`stkeights/credits`](https://github.com/stkeights/credits)** | Windowed desktop wallet (`xcr-desktop`) and unified mobile wallet engine with native `android/` and `ios/` apps (`xcr-mobile`) |
| **[`stkeights/credits-websites`](https://github.com/stkeights/credits-websites)** | Public websites (`xcr-credits.com`, `.org`, `.dev`, `.net`), brand kit and source-generated developer reference (`scripts/dev-site.rs`) |

---

## Design principles

1. **A fair launch, open to ordinary computers.** There is no premine, venture allocation or token sale. Laptops and desktops earn by running a memory-hard CPU workload. GPUs and servers earn by producing proofs when there are transactions to prove, and stay idle otherwise. Rewards are shared out every 60 seconds by the protocol itself, so nobody needs a mining pool.

2. **Fast settlement and sustainable fees.** A payment from a single owner settles in one network round trip (about 150–250 ms), with no public mempool for others to front-run. Operations on shared state (orders, pool swaps, vault withdrawals, opening an account) run in one agreed order when the epoch is sealed, within a minute. Fees are split 70% to the workers in that epoch, 15% to an on-chain Security Endurance Pool that pays out gradually (rationed over up to three years when fee income is quiet), and 15% burned.

3. **Privacy built in, with disclosure on the user's terms.**
   - The base layer has no freeze or blacklist keys.
   - Standard payments are **private by default from Mainnet genesis** (`shielded_pool_deposits: true`, `fast_pool_spends: true`) using the quantum-safe Suite `0x02` SHA3-384 STARK shielded pool (60-bit note range checks, native-only `asset_id == ZERO`, turnstile conservation, and viewing keys for user-controlled disclosure).
   - Public Account and stealth-address fast transfers use one-time stealth addresses; under `IFR-11` compact plaintext mode, plaintext-amount `FastTransfer`, `BatchFastTransfer`, and `DirectStealthTransfer` payments default to compact 0-byte range proofs bound to a deterministic plaintext commitment and checked 128-bit `Amount(u128)` arithmetic, while optional 672-byte Bulletproofs remain supported for confidential-amount envelopes.
   - When a regulated merchant or institution needs assurance, the wallet can attach a zero-knowledge Proof of Innocence (`CleanSet` `XCS3`) to a payment from the private balance, which shows that the funds come from a published set of clean deposits without showing which ones, plus an encrypted ISO 20022 receipt. Neither reveals the user's balance or history.

4. **One issuance schedule, from epoch 0.** New XCR follows a fixed, declining schedule with no price feed, no basket, and no loan between people. Each seal publishes how much verified compute one credit paid for. That rate is a measure. It does not move credits.

5. **Self-custody and a built-in exchange.**
   - **Wallet:**
     - An everyday Spending Account with daily limits.
     - A Safety Vault whose withdrawals wait 24 hours and can be cancelled.
     - Encrypted keystores, Shamir backup shares, k-of-n multisig (`xcrmsig1_`) and offline QR signing.
     - Optional safeguards: cancellable sends, a new-recipient shield with a co-pilot, and a duress PIN with guardians who can cancel a forced vault withdrawal.
   - **Exchange:**
     - Tokens, an on-chain order book and liquidity pools, with swaps routed to the best price.
     - Trade-only market-making keys, bound to price and volume limits that you set.
     - Atomic swaps with Bitcoin (on-chain and Lightning) and Litecoin (open on Mainnet), plus EVM swap support on the practice network pending external contract audit.
     - Two-of-three peer-to-peer escrows for cash trades.

---

## Core workspace (zero external dependencies)

The rules every node must compute identically live in [`xcr-protocol`](https://github.com/stkeights/credits-protocol). This workspace keeps the node, the wallets and the verification suites, and calls those rules crates by the same names. `xcr-protocol` checks that its crates stay pure on the deterministic rules layer with zero network sockets.

| Crate | Purpose |
| :--- | :--- |
| **Rules, in `xcr-protocol` (14 crates)** | |
| `xcr-primitives` (Primitives) | Monetary amounts, the 70/15/15 fee split, the Security Endurance Pool, Account and Vault state, state commitments and inheritance primitives |
| `xcr-codec` (Messages) | Text and byte codecs (hex, base64url, wire encoding) with no access to the operating system |
| `xcr-csprng` (Sys) | Operating-system randomness (`BCryptGenRandom` / `/dev/urandom`) and volatile memory zeroization, with zero socket or filesystem code |
| `xcr-crypto` (Crypto) | SHA-256, SHA-3/SHAKE, ML-DSA (FIPS 204), ML-KEM (FIPS 203), hybrid accounts and multisig, hybrid stealth addresses, Curve25519, the hybrid network handshake, FORS, WOTS+ |
| `xcr-ponc` (Consensus) | Proof of Network Compute: the CPU workload, recursive ZK fold VM, and the epoch reward ledger (Share-DAG) |
| `xcr-bulletproofs` (Proofs) | Pedersen commitments, Bulletproofs, Borromean range proofs, confidential balances and ISO 20022 receipts |
| `xcr-stark` (Proofs) | Pure Goldilocks field, RPO-256 hash and FRI IOP zero-knowledge STARK engine |
| `xcr-stark-circuits` (Proofs) | Quantum-safe shielded-pool, clean-origin association-set, post-quantum proof-of-reserves and holder-consent STARK circuits |
| `xcr-consensus` (Consensus) | Committee election, the one-round-trip fast path, batched validator votes, committee-sealed epochs, BFT median clock, sequential seed delay, the BFT DAG, 85% compute upgrade signalling and the sealed work-per-credit rate |
| `xcr-epoch-kernel` (Consensus) | Epoch difficulty derivation, seal judgment, the emission schedule, seal-chain verification and the constitutional money-rule check |
| `xcr-state` (Ledger) | Ledger state, WAL framing and records, light-client leaf proofs, daily-limit and pool conservation checks, and the state root |
| `xcr-wire-protocol` (Messages) | The network wire protocol: the byte layout of every message nodes and wallets exchange, the `XCR1` frame, peer messages, and RPC requests and replies |
| `xcr-contracts` (Contracts) | Contract rules: the types, signing digests, signature checks and limits of every contract operation |
| `xcr-state-transition` (Contracts) | What each contract request does to the ledger, as a pure deterministic state-transition function returning the WAL records a node writes |
| **Node: how a node talks, stores and updates itself (`xcr-core`)** | |
| `crates/xcr-net-socket` | Dual-stack IPv4/IPv6 UDP socket configuration (`dual_stack_udp`) behind a safe Rust API |
| `crates/xcr-p2p` | Peer-to-peer mesh networking: `XQ02` datagram transport (`DatagramEndpoint`), Kademlia DHT, NAT traversal, delay-tolerant bridge, Bitcoin genesis header fetch and the wallet's RPC client |
| `crates/xcr-durable-fs` | Crash-safe file replacement: temporary file, `fsync`, rename, then `fsync` of the folder |
| `crates/xcr-wal-store` | Crash-safe write-ahead log (`wal_frame_io`, `wal_raid6_ecc`) of the ledger's records, replay and recovery from torn writes, compaction and catch-up snapshots |
| `crates/xcr-release` | Release manifests for nodes and apps: who may sign a release, and how a download is checked |
| `crates/xcr-secrets` | Local secrets of a node or wallet: the master seed, its per-network seed and the node's admin token |
| `crates/xcr-gpu-sys` | Optional bridge to OpenCL on Linux (`libOpenCL.so.1`) and Windows (`OpenCL.dll`), run in a separate `xcr-console gpu-worker` process, with automatic CPU fallback |
| `crates/xcr-crypto-simd` | Optional `core::arch` SIMD-accelerated `CryptoBackend` (`Q-05`: AVX2/SSE2 ChaCha20, SHA-NI SHA-256, AVX2 Keccak-f\[1600\], NEON ChaCha20) with runtime detection and automatic scalar fallback |
| `crates/xcr-node` | Pure node library: fast-path coordinator, batched vote signing, share and fast-path gossip, Dandelion++ outbound relay, snapshot server and state-sync client |
| `crates/xcr-ledger-executor` | The node's ledger executor: accounts, contracts, pools, vaults, handles and inheritance requests applied at epoch seals |
| `crates/xcr-self-update` | The node's peer-to-peer Merkle-swarm self-update daemon: canary rollout, shadow replay, executable swap and automatic rollback |
| **Client & Verification: wallets, tools and test harnesses (`xcr-core`)** | |
| `crates/xcr-sdk` | Wallet SDK: Argon2id `XCRENC06` keystore, duress policy, multipart QR codes, payment requests, Reed-Solomon & Shamir backups, multisig, swaps and escrows |
| `crates/xcr-wallet` | Wallet library that holds a wallet file and talks to a node; shared by the apps, the gateway and `xcr-cli` |
| `crates/xcr-cli` | Command-line wallet, exchange, swap, release-signing, P2P swarm release seeding, and audit tools |
| `crates/xcr-bench-fuzz` | Fuzzing and Byzantine-fault simulations |
| `crates/xcr-claims` | The claims ledger check: every documented claim in the [claims ledger](https://github.com/stkeights/credits/blob/main/docs/CLAIMS.md) names its status and the tests that prove it (testing layer 1) |
| `crates/xcr-sim` | Deterministic long-horizon simulations of the economic and permanent rules over 1,000 years and more (testing layer 5) |
| `crates/xcr-testnet` | Network and attack tests: a private network of real node processes on one machine, behind an impairment relay (`network_impairment`) that adds latency and packet loss and splits the network (testing layers 3 and 4) |

`xcr-csprng` (in `xcr-protocol`), `xcr-net-socket` (in `xcr-core`), and `xcr-gpu-sys` (in `xcr-core`) contain the minimal `unsafe` code needed to read operating-system entropy, wipe secrets from memory with volatile writes, set dual-stack UDP socket options, and load OpenCL on Linux and Windows. `xcr-secrets` denies `unsafe` code and allows it in one small module, `owner_only::windows_acl`, the Windows calls that give secret files an owner-only access-control list. `xcr-crypto-simd` denies `unsafe` code and allows it in two architecture-gated `core::arch` SIMD modules (`x86_64` and `aarch64`). The workspace lint `unsafe_code = "forbid"` applies to the other 27 crates across the two repositories (14 of 18 in `xcr-core` and 13 of 14 in `xcr-protocol`).

---

## Security & Audit Posture (Hand-Rolled Zero-Dependency Cryptography)

**Full transparency on cryptographic implementations:** Credits (`xcr-protocol` + `xcr-core`) deliberately ships with **zero third-party Rust (`crates.io`) dependencies**. Every cryptographic primitive — including SHA-256, SHA-3/SHAKE, ChaCha20-Poly1305, Argon2id, Curve25519/X25519/Edwards25519, P-256, secp256k1, FIPS 203 ML-KEM (512/768/1024), FIPS 204 ML-DSA (44/65/87), FIPS 205 SLH-DSA (`SLH-DSA-256s`), WOTS+, FORS, Bulletproofs, Goldilocks FRI STARKs, and Oblivious Message Retrieval (OMR) — is **implemented in-house in pure Rust** (with optional runtime-dispatched `core::arch` SIMD acceleration in `xcr-crypto-simd` verified bit-for-bit against scalar fallbacks).

Hand-rolled cryptography carries elevated implementation and side-channel risk until independently audited. Ahead of the `2027-01-01T00:00:00Z` Mainnet launch, every primitive is continuously tested against:
- Pinned NIST / FIPS / RFC / Wycheproof Known-Answer Test (KAT) vectors and cross-implementation differential fuzzing,
- Statistical constant-time Welch's t-test timing checks (`xcr-bench-fuzz --bin ct_timing`, dudect methodology),
- Stateful reference-model differential ledger tests, WAL crash-recovery / RAID-6 ECC suites, multi-node adversarial network impairment tests (`xcr-testnet`), and bounded model checking (`Kani`), and
- Independent external cryptographic & protocol security audits prior to Mainnet activation.

For the complete threat model, constant-time discipline, audit scope, and private vulnerability disclosure policy, read:
- **[`SECURITY.md`](https://github.com/stkeights/credits/blob/main/docs/SECURITY.md)** *(local workspace: `../.github/docs/SECURITY.md`)*
- **[`PROTOCOL_SPEC.md`](https://github.com/stkeights/credits/blob/main/docs/PROTOCOL_SPEC.md)** *(local workspace: `../.github/docs/PROTOCOL_SPEC.md`)*

---

## Quick start

### Install a release build

**Release order.** At launch, Credits publishes `xcr-cli` and **Credits Console** (`xcr-console` in [`stkeights/credits`](https://github.com/stkeights/credits)) for Linux and Windows: one unified terminal program combining the live Wallet tab, the Miner & Node tab, and full headless server mode (`xcr-console peer`). It creates or restores a wallet, shows the balance, sends, receives, mines, and runs as a standalone validator. The windowed desktop follows, Linux first and then Windows. Android follows those. Mac, iPhone and iPad are last, and they are looked at together. Each step waits until the one before it has been out long enough to see how people use it. The three public launch repositories are listed above (`xcr-protocol`, `xcr-core` and `xcr-console`).

Take the install script from a release tag (`<tag>` as listed on the [releases page](https://github.com/stkeights/credits/releases), for example `v0.5.2-testnet`), read it, then run it. Never pipe a script from the `main` branch into a shell: `main` changes with every push, and a tag does not.

```bash
# Linux (x86_64)
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/stkeights/credits/<tag>/scripts/install.sh
gh attestation verify install.sh --repo stkeights/credits   # releases from this one on; needs the GitHub CLI
less install.sh                      # read it
XCR_VERSION=<tag> sh install.sh
```

```powershell
# Windows command-line tools
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/stkeights/credits/<tag>/scripts/install.ps1 -OutFile install.ps1
notepad install.ps1                  # read it
$env:XCR_VERSION = "<tag>"; powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Credits Console (`xcr-console`, the terminal wallet, miner, and server node) is built from source. Clone [`stkeights/credits`](https://github.com/stkeights/credits), then run `sh install.sh` on Linux or `.\install.ps1` on Windows. The steps are in [Getting started](https://github.com/stkeights/credits/blob/main/docs/GETTING_STARTED.md).

What these commands trust: the script as it is at that tag. `XCR_VERSION` is required and must name an immutable release tag matching `^v[0-9].*` (refusing branch names, `release-channels`, and GitHub `latest`). It installs the updated version `XCR_VERSION` names and checks the signed archive manifest and archive with `xcr-release-verify`, a small program whose SHA-256 the script pins, under the authentication key and the release key the script pins. A forged or changed archive is refused even if whoever changed it also changed the checksum next to it. **Until the release key is pinned** (it is not yet) there is no authorisation key to check: for a testnet updated version the script says so in a warning and checks the archive only against the SHA-256 file published with that [updated version](https://github.com/stkeights/credits/releases), which catches a damaged download but not a forged one. **A Mainnet updated version is never installed that way:** asked for the `mainnet` channel or any tag not matching the canonical testnet format `^v[0-9]+\.[0-9]+\.[0-9]+-testnet([.-][0-9A-Za-z]+)?$`, a script that can't check the authentication key and the release key installs nothing and exits with status 1.

Building from source, described below, needs no download other than the source itself.

### Build from source (Rust 1.100.0; `rust-toolchain.toml` pinned)

When building offline against a sibling `../xcr-protocol` checkout instead of fetching `stkeights/credits-protocol` from GitHub, run `sh scripts/enable-local-patch.sh` (or `.\scripts\enable-local-patch.ps1` on Windows) first.

```bash
# Run the full test suite, including fuzzing and multi-process network tests
cargo test --workspace

# Run the end-to-end genesis & consensus demonstration
cargo run --release -p xcr-node --example genesis_simulation

# Show the mainnet genesis gate (1 January 2027 at 00:00 UTC) with xcr-console
xcr-console genesis-status

# Join the mainnet standby mesh ahead of launch
xcr-console peer --mainnet --bind 0.0.0.0:9500 --data-dir ./mainnet-peer --threads 4
```

### Try the public practice network (`xcr-testnet-beta-2027`)

Public validators in North America, Europe and Asia run the practice network, and Credits Desktop, Credits Mobile and `xcr-console peer --testnet` find them automatically. You can follow it live on [`xcr-credits.net`](https://xcr-credits.net/).

A wallet has different keys and addresses on each network, all from the same 24 recovery words, and every signature names the network and the run it was made for, so a payment or any other signed operation made on the practice network can never be replayed on mainnet, nor on a later run of the practice network. Give `xcr-cli` the network with `--testnet` (or `--devnet` for a local test network); without one it uses mainnet's keys and signs for mainnet. Use the same network as the node you talk to: a node refuses what a wallet signed for another network.

```bash
# Join the practice network and earn rewards into ./testnet-peer/node.wallet
xcr-console peer --testnet --bind 0.0.0.0:9501 --data-dir ./testnet-peer

# Register a @name.xcr handle, then send a free transfer to it
cargo run --release -p xcr-cli -- handle-register --testnet --wallet ./testnet-peer/node.wallet --handle @alice.xcr
cargo run --release -p xcr-cli -- pay-free --testnet --wallet ./testnet-peer/node.wallet --to @alice.xcr --amount 1.00
```

To run or update a practice-network validator on a Linux server (x86-64 or ARM64):

```bash
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/stkeights/credits/<tag>/scripts/redeploy-testnet-node.sh
less redeploy-testnet-node.sh        # read it
XCR_RELEASE=<tag> sh redeploy-testnet-node.sh
```

Run it as the user that owns the node; run it as root only to have it install the systemd service, and only after reading it. The script starts a validator if none is running and, run as root on a machine with systemd, installs it as the service `xcr-console`. It checks a download the same way as the installers above, and refuses to install or update a Mainnet node without a verified signature; `XCR_RELEASE=<tag>` installs one named release, and `XCR_INSTALL=source` builds from source instead of downloading. Its backups of the data directory hold the node's identity and node wallet, so only their owner can read them.

---

## Documentation

| Document | What it covers |
| :--- | :--- |
| [Getting started](https://github.com/stkeights/credits/blob/main/docs/GETTING_STARTED.md) | Installing and using Credits wallets, exchange, Safety Vault and earning |
| [Whitepaper](https://github.com/stkeights/credits/blob/main/docs/WHITEPAPER.md) | The full technical design: money, consensus, cryptography and self-custody |
| [Blueprint](https://github.com/stkeights/credits/blob/main/docs/BLUEPRINT.md) | The architecture, how Credits compares with other payment systems, and the code layout |
| [Consensus](https://github.com/stkeights/credits/blob/main/docs/CONSENSUS_PONC.md) | Proof of Network Compute, the reward ledger, committees and settlement |
| [Privacy and compliance](https://github.com/stkeights/credits/blob/main/docs/ZK_COMPLIANCE.md) | Stealth addresses, confidential amounts, the shielded pool, Proofs of Innocence and receipts |
| [Security](https://github.com/stkeights/credits/blob/main/docs/SECURITY.md) | Memory safety, constant-time cryptography, the threat model and how to verify it |
| [Upgrades](https://github.com/stkeights/credits/blob/main/docs/UPGRADES.md) | How the rules change after launch: 85% compute signalling, P2P Merkle-swarm self-updates, emergency fixes, immutable rules, and the three workspace layers |
| [Post-launch change boundaries](https://github.com/stkeights/credits/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md) | Cross-repository map of `[CONSENSUS-FROZEN]`, `[P2P-WIRE-FROZEN]`, `[UPGRADE-ABI-FROZEN]`, `[CUSTODY-STORAGE-FROZEN]`, `[INTEROP-FROZEN]`, and `[SAFE-LOCAL]` surfaces across all 13 repositories |
| [Key rotation plan](https://github.com/stkeights/credits/blob/main/docs/KEY_ROTATION_PLAN.md) | Key rotation active from Mainnet genesis (`KeyRotationRules::DEPLOYMENT`): durable FORS escape keys, `ReplaceEscapeKey`, stateless `SLH-DSA-256s` guardians, and the complete handler authorization inventory. |
| [Release and operations](https://github.com/stkeights/credits/blob/main/docs/RELEASE_AND_OPERATIONS.md) | Multi-repository release DAG, update tiers, CI invariants, `admin.cookie` IPC, and rapid-response security runbook |
| [Naming migration](https://github.com/stkeights/credits/blob/main/docs/NAMING_MIGRATION.md) | Canonical repository, crate, module and Rust identifier naming architecture across the 13-repository ecosystem |
| [Key ceremony](https://github.com/stkeights/credits/blob/main/docs/KEY_CEREMONY.md) | Step-by-step script and checklist for making the 3-of-5 release keys offline, and pinning them afterwards |
| [Reproducible builds](https://github.com/stkeights/credits/blob/main/docs/REPRODUCIBLE_BUILDS.md) | How anyone rebuilds a release byte for byte, how independent builders sign their hashes, and how to check a release yourself |
| [Governance and release process](https://github.com/stkeights/credits/blob/main/docs/GOVERNANCE.md) | Improvement proposals, pull request review, release branches and candidates, reproducible builds, signing, and the private security-fix route |
| [Testing](https://github.com/stkeights/credits/blob/main/docs/TESTING.md) | How the project proves the code does what the documents say: claims ledger, wiring, network, attack and long-horizon tests |
| [Supply management](https://github.com/stkeights/credits/blob/main/docs/SUPPLY_MANAGEMENT.md) | The supply line: why fee burns never take supply below a year of fees, its proofs and 1,000-year simulations, and the designs compared before it was chosen |
| [Self-regulation and simulations](https://github.com/stkeights/credits/blob/main/docs/SELF_REGULATION.md) | Living specification and 29.4-billion-epoch simulations from launch to Year 1,000 across difficulty, committee cohorts, handovers, fee rooms, endurance rationing and state hygiene |
| [Long-term sustainability](https://github.com/stkeights/credits/blob/main/docs/LONG_TERM_SUSTAINABILITY.md) | The long-horizon risks a currency faces over 50 to 1,000 years, the safeguard for each, and whether it is active, library only or reserved |
| [Formal specification](https://github.com/stkeights/credits/blob/main/docs/FORMAL_SPECIFICATION.md) | Language-independent mathematical Yellowpaper and pinned golden test vectors for future client re-implementations |
| [Offline payments](https://github.com/stkeights/credits/blob/main/docs/OFFLINE.md) | In-person offline payments, pre-funded allowances, and mesh relay |
| [Quantum readiness](https://github.com/stkeights/credits/blob/main/docs/QUANTUM_READINESS.md) | Which parts are quantum-safe, the decisions behind the migration, and the status of every item |
| [Code efficiency and quality](https://github.com/stkeights/credits/blob/main/docs/CODE_EFFICIENCY_AND_QUALITY.md) | Measured performance, bottlenecks, bugs found and code-quality findings, with the status of each |
| [Financial regulation](https://github.com/stkeights/credits/blob/main/docs/FINANCIAL_REGULATION.md) | The rules a network like Credits meets, and how it works with them without freeze keys or custody |
| [Hard lessons](https://github.com/stkeights/credits/blob/main/docs/HARD_LESSONS.md) | A timeline of crypto's hacks, frauds, pump-and-dumps and failed coins since 1983, the laws each produced, and what Credits takes from them |
| [Coin comparison](https://github.com/stkeights/credits/blob/main/docs/CRYPTO_COIN_COMPARISON.md) | The 50 largest cryptocurrencies compared with Credits |
| [Protocol comparison](https://github.com/stkeights/credits/blob/main/docs/CRYPTO_PROTOCOL_COMPARISON.md) | The 50 largest DeFi and infrastructure protocols, and which have Credits equivalents |
| [Bitcoin, Ethereum and XRP](https://github.com/stkeights/credits/blob/main/docs/BITCOIN_ETHEREUM_XRP.md) | A closer comparison. Launch works with Bitcoin, and a trade never leaves your wallet |

---

## Contributing and licence

Thank you for your interest in Credits. Code reviews, security reports, bug reports and benchmark results are all welcome through GitHub issues and pull requests. Please report security issues privately (see [docs/SECURITY.md](https://github.com/stkeights/credits/blob/main/docs/SECURITY.md)). Before contributing, read [CONTRIBUTING.md](CONTRIBUTING.md); [docs/GOVERNANCE.md](https://github.com/stkeights/credits/blob/main/docs/GOVERNANCE.md) describes how changes are proposed, reviewed and released.

Credits is free and open-source software, licensed under the [GNU Affero General Public License, Version 3.0](LICENSE) (`AGPL-3.0-only`, with Section 7 Additional Permission), including an explicit patent grant. Individuals, wallets, merchants, exchanges, hardware signers and app-store publishers can use, study, modify, integrate and distribute it without copyleft restrictions or a separate contributor licence agreement; see [LICENSING.md](LICENSING.md).

Files copied from other projects keep their own licences, as noted beside them (for example the [RPO reference files](https://github.com/stkeights/credits-protocol/blob/main/crates/proofs/xcr-stark/tests/vectors/rpo/README.md)).

AGPL-3.0-only does not grant trademark rights (Section 6). Use of the **Credits** and **XCR** names and the `∀` mark is covered by the [trademark and brand policy](TRADEMARK.md).
