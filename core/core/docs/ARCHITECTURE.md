<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) architecture standard

**Applies to:** the `xcr-console` repository (December 2026) · **Status:** active · **Mainnet genesis:** 9 December 2026, 20:51:22 UTC (`MAINNET_GENESIS_UNIX` in `genesis_beacon.rs`)

This standard sets out how the repository is divided, which way a crate may depend, and where a new change is added. How a change is proved is the [testing standard](https://github.com/xcr-org/xcr-core/blob/main/docs/TESTING.md). Which workflow runs each layer in this repository is [testing.md](testing.md). The layers here are dependency layers. The five layers in that document are the proofs.

The protocol, the node, and the console are one git repository. They stay three Cargo workspaces through launch, so a protocol crate cannot open a socket or take a third-party crate, and so the differential tests cannot put a crates.io dependency into the other builds.

---

## 1. One repository, three workspaces

The console, the protocol, and the node are the three Cargo workspaces. `core/tools/differential` is a fourth workspace. It is the differential tests of `xcr-crypto`.

The console workspace is the `Cargo.toml` at the repository root. Its members are the six crates under `crates/`. It links `immutable/` and `core/` by path. It does not list their crates as its own members.

`immutable/` is the protocol workspace: 14 crates. It opens no sockets and depends on no third-party crate. `xcr-state` does not open a socket.

`core/` is the node workspace. It holds the node, the wallet, the command-line tool, the claims ledger, the long-horizon simulator, and the testnet harness, and the storage, network, and release crates those are built on. It depends on no third-party crate.

`core/tools/differential` (package `xcr-differential`) is its own workspace, with its own `Cargo.toml` and its own `Cargo.lock`. It may depend on crates.io. It is not a member of the console workspace, of `immutable/`, or of `core/`, and it is not added to any of them.

Do not collapse the three workspaces before launch. A later change may join those three. `core/tools/differential` stays its own workspace after that.

Phone apps are `xcr-mobile`. Do not add `xcr-ios` or `xcr-android`.

```text
xcr-console/
├── Cargo.toml                              console workspace
├── crates/                                 layer 5, six crates
│   ├── xcr-console-sys/                    OS terminal edge
│   ├── xcr-console-render/
│   ├── xcr-console-node/
│   ├── xcr-console-wallet/
│   ├── xcr-console-ui/
│   └── xcr-console/
├── immutable/                              protocol workspace, 14 crates
│   ├── Cargo.toml                          no sockets, no third-party crates
│   └── crates/
│       ├── primitives/xcr-primitives/      layer 0
│       ├── messages/xcr-codec/             layer 0
│       ├── sys/xcr-csprng/                 layer 0, OS edge
│       ├── crypto/xcr-crypto/              layer 1
│       ├── proofs/xcr-bulletproofs/        layer 1
│       ├── proofs/xcr-stark/               layer 1
│       ├── proofs/xcr-stark-circuits/      layer 1
│       ├── consensus/xcr-ponc/             layer 2
│       ├── consensus/xcr-consensus/        layer 2
│       ├── consensus/xcr-epoch-kernel/     layer 2
│       ├── ledger/xcr-state/               layer 2
│       ├── contracts/xcr-contracts/        layer 2
│       ├── contracts/xcr-state-transition/ layer 2
│       └── messages/xcr-wire-protocol/     layer 2
├── core/                                   node workspace
│   ├── Cargo.toml
│   ├── crates/
│   │   ├── xcr-durable-fs/                 layer 3
│   │   ├── xcr-wal-store/                  layer 3
│   │   ├── xcr-net-socket/                 layer 3, OS edge
│   │   ├── xcr-p2p/                        layer 3
│   │   ├── xcr-secrets/                    layer 3, OS edge
│   │   ├── xcr-release/                    layer 3
│   │   ├── xcr-gpu-sys/                    layer 3, GPU edge
│   │   ├── xcr-ledger-executor/            layer 4
│   │   ├── xcr-node/                       layer 4
│   │   ├── xcr-self-update/                layer 4
│   │   ├── xcr-sdk/                        layer 4
│   │   ├── xcr-wallet/                     layer 4
│   │   ├── xcr-cli/                        layer 5
│   │   ├── xcr-testnet/                    layer 5
│   │   ├── xcr-sim/                        layer 5
│   │   ├── xcr-claims/                     layer 5
│   │   └── xcr-bench-fuzz/                 layer 5
│   └── tools/differential/                 own workspace; crates.io allowed
└── .github/workflows/                      the only workflows GitHub runs
    ├── protocol.yml                        claims and crate tests
    ├── build.yml                           console on a v* tag
    └── chaos-launch-soak.yml               manual
```

## 2. A crate depends only downward

Downward means toward layer 0. A crate depends only downward. It does not depend on a higher layer. `xcr-node` does not depend on `xcr-wallet`.

Layer 0 is primitives, codec, and csprng: `xcr-primitives`, `xcr-codec`, `xcr-csprng`. Layer 1 is crypto and the proofs: `xcr-crypto`, `xcr-bulletproofs`, `xcr-stark`, `xcr-stark-circuits`. Layer 2 is consensus, epoch-kernel, ponc, contracts, state, state-transition, and wire: `xcr-consensus`, `xcr-epoch-kernel`, `xcr-ponc`, `xcr-contracts`, `xcr-state`, `xcr-state-transition`, `xcr-wire-protocol`. Layer 3 is durable-fs, wal, net, p2p, secrets, release, and gpu: `xcr-durable-fs`, `xcr-wal-store`, `xcr-net-socket`, `xcr-p2p`, `xcr-secrets`, `xcr-release`, `xcr-gpu-sys`. Layer 4 is ledger-executor, node, self-update, sdk, and wallet: `xcr-ledger-executor`, `xcr-node`, `xcr-self-update`, `xcr-sdk`, `xcr-wallet`. Layer 5 is the command-line tool, the console crates, testnet, sim, claims, and bench-fuzz: `xcr-cli`, the six crates under `crates/`, `xcr-testnet`, `xcr-sim`, `xcr-claims`, `xcr-bench-fuzz`.

`unsafe` is forbidden. Each of the three workspaces sets `unsafe_code = "forbid"`. The exceptions are the operating-system and GPU edges that already exist: `xcr-csprng` (the operating-system random source and the memory wipe), `xcr-net-socket` (sockets), `xcr-secrets` (only `owner_only::windows_acl`), `xcr-gpu-sys` (OpenCL), and `xcr-console-sys` (the terminal). `xcr-gpu-sys` and `xcr-console-sys` allow `unsafe` for the whole crate, because the crate is the edge. The other three deny it and allow it only on those calls. A new crate does not relax the forbid.

The release profile in the console workspace, in `immutable/`, and in `core/` sets `overflow-checks = true`.

A wire tag or a WAL tag changes only with a new version and a blessed vector. The wire vectors are `immutable/crates/messages/xcr-wire-protocol/tests/vectors/rpc_wire.txt` and `p2p_wire.txt` beside it. The WAL vector is `immutable/crates/ledger/xcr-state/tests/vectors/wal_records.txt`. Blessing the vector means running the pinning test with `XCR_BLESS_VECTORS=1` and committing that file in the same change.

## 3. Where a change is added

New node behaviour goes through an existing module under `core/crates/xcr-node/src/mesh_node/`. New CLI flags go through `core/crates/xcr-cli/src/commands/`. Do not grow `core/crates/xcr-node/src/mesh_node/contract_ops.rs`, `core/crates/xcr-node/src/mesh_node/fast_pay.rs`, or `core/crates/xcr-cli/src/main.rs`.

## 4. What GitHub runs

GitHub Actions reads workflows only from `.github/workflows` at the repository root. The files under `core/.github` and `immutable/.github` are not runs.

`.github/workflows/protocol.yml` runs the claims ledger and the crate tests. `.github/workflows/nightly.yml`, when that file is present, runs the simulator, the differential workspace, and the network harness. It is not in the tree above. `.github/workflows/build.yml` builds the console on a tag that matches `v*`. `.github/workflows/chaos-launch-soak.yml` is started by hand.

## Not part of this standard

Pinning the release authority key, the Bitcoin checkpoint, introducers, and Cloudflare secrets are operations. They are not part of this standard. Windows Authenticode is not required for the console release: `.github/workflows/build.yml` publishes the unsigned `xcr-console.exe` archive. Signing stays a later step for the desktop and the node installers.
