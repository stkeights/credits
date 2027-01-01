<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits shared UI (`xcr-ui`)

`xcr-ui` holds the Rust design system and Other-assets library that Credits Desktop and Credits mobile share. The whole workspace forbids `unsafe` code.

The phone wallet engine and the Android / iOS shells live in [`xcr-org/xcr-mobile`](https://github.com/xcr-org/xcr-mobile).

| Crate | Used by | Purpose |
| :--- | :--- | :--- |
| `crates/xcr-ui` | [`xcr-desktop`](https://github.com/xcr-org/xcr-desktop), [`xcr-mobile`](https://github.com/xcr-org/xcr-mobile) | The design system for `egui`: colour, spacing and type tokens, the embedded fonts (Credits Inter, JetBrains Mono), Phosphor icons, the brand mark, light and dark palettes checked against WCAG AA, phone and desktop density, and the shared components. |
| `crates/xcr-multichain` | [`xcr-mobile`](https://github.com/xcr-org/xcr-mobile), [`xcr-desktop`](https://github.com/xcr-org/xcr-desktop) | The opt-in "Other assets" wallet for **Bitcoin and Litecoin**, derived on the device from the Credits wallet's master seed. Additional chains (Ethereum, Base, Arbitrum, Solana and the XRP Ledger) are not linked into this workspace until reviewed. It is off until the user turns it on, and it contacts no server while it is off. |

## Build and test

You need Rust 1.100.0 or later (see `rust-toolchain.toml`). On Linux, also install the GUI headers that CI installs: `pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev`.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features
cargo test --workspace --all-features

# Check dependencies for known vulnerabilities, banned crates, licences and unknown sources (deny.toml)
cargo deny check advisories bans licenses sources
```

`.github/workflows/ci.yml` runs these checks on Linux, Windows and macOS, alongside a weekly scheduled CVE sweep and an informational `cargo-geiger` unsafe census.

## Security & audit posture

- **Memory safety & panic hygiene:** Both `xcr-ui` and `xcr-multichain` enforce `#![forbid(unsafe_code)]`, `overflow-checks = true` in release profiles, and workspace-wide Clippy `unwrap_used` / `expect_used` / `panic` denial in production code.
- **Single TLS provider:** `xcr-multichain` configures `ureq` with `rustls-no-provider` + `rustls` (`ring`) and Mozilla roots, banning duplicate C/asm TLS stacks (`aws-lc-rs`, `aws-lc-sys`, `openssl`, `native-tls`) in `deny.toml`.
- **Audit status:** No independent third-party security audit of `xcr-ui` or `xcr-multichain` has been completed prior to Mainnet launch; automated verification suites and CI supply-chain checks must not be treated as a completed third-party audit. See the canonical [Credits Security Guide (`SECURITY.md`)](https://github.com/xcr-org/.github/blob/main/docs/SECURITY.md) for the full threat model, zeroization limits, and disclosure policy.

## Use

These crates are not published to crates.io. Depend on them by commit hash (`rev`) or git tag:

```toml
xcr-ui = { git = "https://github.com/xcr-org/xcr-ui.git", rev = "<40-hex-commit>" }
xcr-multichain = { git = "https://github.com/xcr-org/xcr-ui.git", rev = "<40-hex-commit>" }
```

The phone engine is a separate repository:

```toml
xcr-mobile = { git = "https://github.com/xcr-org/xcr-mobile.git", rev = "<40-hex-commit>" }
# or, inside that monorepo, path = "crates/xcr-mobile"
```

To see every component in light and dark mode, at phone and desktop density:

```bash
cargo run -p xcr-ui --example gallery
```

## Maintain

- **Protocol pins:** each crate's `Cargo.toml` pins [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) and [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) by commit `rev`. Change the `rev` across crates together.
- **Releases:** after a change is on `main`, downstream repositories (including `xcr-mobile`) update their `xcr-ui` commit `rev` (or `ui-X.Y.Z` tag).
- **Live servers:** to verify every default Bitcoin and Litecoin server and price source of `xcr-multichain` against live endpoints, run `cargo test -p xcr-multichain --test live -- --ignored --nocapture`.
- **Independent updates:** a release of these crates never affects validator consensus and never requires a node upgrade.

## Documentation

- [`docs/DESIGN.md`](docs/DESIGN.md): the visual and accessibility specification shared by the apps and the websites.
- [`docs/MOBILE.md`](docs/MOBILE.md): pointer to the phone wallet docs in `xcr-mobile`.
- [`crates/xcr-ui/assets/fonts/README.md`](crates/xcr-ui/assets/fonts/README.md): the embedded fonts and how Credits Inter is built.

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) | Sealed consensus, cryptography, zero-knowledge, STARK, PoNC and wire-protocol rules crates |
| [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) | Runtime node library (`xcr-node`), command-line wallet (`xcr-cli`), wallet SDK (`xcr-sdk`), release verifier (`xcr-release`) and protocol specifications |
| [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) | Self-hosted headless merchant gateway (`xcr-gateway`): checkout, `HTTP 402` payment and reverse-proxy endpoints, metered streams, `/mcp` agent allowances and keyless transaction relay |
| [`xcr-org/xcr-web-wallet`](https://github.com/xcr-org/xcr-web-wallet) | Loopback browser wallet UI (`xcr-web-wallet`), `<xcr-micropass>` popup and standalone practice-chain sandbox |
| [`xcr-org/xcr-explorer`](https://github.com/xcr-org/xcr-explorer) | Keyless read-only public network explorer and `--snapshot` emitter (`xcr-explorer`) |
| [`xcr-org/xcr-evm-swaps`](https://github.com/xcr-org/xcr-evm-swaps) | Ownerless Solidity SHA-256 HTLC atomic-swap contract (`CreditAtomicSwap.sol`) |
| [`xcr-org/xcr-console`](https://github.com/xcr-org/xcr-console) | Unified zero-third-party-dependency 40-FPS terminal wallet, miner and server node (`xcr-console`), with `install.sh` and `install.ps1` installers |
| [`xcr-org/xcr-keys`](https://github.com/xcr-org/xcr-keys) | Phrase-stretched launch and keyholder ceremony tool (`xcr-keys`) |
| [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) (this repository) | Shared design system (`xcr-ui`) and Bitcoin/Litecoin library (`xcr-multichain`) |
| [`xcr-org/xcr-mobile`](https://github.com/xcr-org/xcr-mobile) | Shared phone engine (`xcr-mobile`) plus Android and iOS platform workspaces |
| [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop) | Credits Desktop (`xcr-desktop`) for Linux and Windows (post-launch; macOS later), and its signed update manifests |
| [`xcr-org/xcr-websites`](https://github.com/xcr-org/xcr-websites) | The Credits websites (`xcr-credits.com`, `.org`, `.dev`, `.net`) and brand kit |

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the project's [governance and release process](https://github.com/xcr-org/.github/blob/main/docs/GOVERNANCE.md). Please report security issues privately through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new).

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Use of the brand is governed by [`TRADEMARK.md`](TRADEMARK.md).
