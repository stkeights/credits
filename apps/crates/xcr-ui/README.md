<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits shared UI (`xcr-ui`)

`xcr-ui` holds the Rust design system and multi-chain assets library that Credits Desktop and Credits Mobile share. The workspace forbids `unsafe` code.

The phone wallet engine and the Android / iOS shells live in [`apps/apps/mobile/`](../../apps/mobile/) inside [`stkeights/credits`](https://github.com/stkeights/credits).

| Crate | Used by | Purpose |
| :--- | :--- | :--- |
| `crates/xcr-ui` | `apps/desktop`, `apps/mobile` | The design system for `egui`: colour, spacing and type tokens, the embedded fonts (Credits Inter, JetBrains Mono), Phosphor icons, the brand mark, light and dark palettes checked against WCAG AA, phone and desktop density, and the shared components. |
| `crates/xcr-multichain` | `apps/mobile`, `apps/desktop` | The opt-in "Other assets" wallet for **Bitcoin and Litecoin**, derived on the device from the Credits wallet's master seed. Additional chains (Ethereum, Base, Arbitrum, Solana and the XRP Ledger) are not linked into this workspace until reviewed. It is off until the user turns it on, and it contacts no server while it is off. |

## Build and test

You need Rust 1.100.0 or later (see `rust-toolchain.toml`). On Linux, also install the GUI headers: `pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev`.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features
cargo test --workspace --all-features

# Check dependencies for known vulnerabilities, banned crates, licences and unknown sources (deny.toml)
cargo deny check advisories bans licenses sources
```

Run these checks locally from `apps/` (the monorepo workspace root for `xcr-ui` and `xcr-multichain`).

## Security & audit posture

- **Memory safety & panic hygiene:** Both `xcr-ui` and `xcr-multichain` enforce `#![forbid(unsafe_code)]`, `overflow-checks = true` in release profiles, and workspace-wide Clippy `unwrap_used` / `expect_used` / `panic` denial in production code.
- **Single TLS provider:** `xcr-multichain` configures `ureq` with `rustls-no-provider` + `rustls` (`ring`) and Mozilla roots, banning duplicate C/asm TLS stacks (`aws-lc-rs`, `aws-lc-sys`, `openssl`, `native-tls`) in `deny.toml`.
- **Audit status:** No independent third-party security audit of `xcr-ui` or `xcr-multichain` has been completed prior to Mainnet launch; automated verification suites and supply-chain checks must not be treated as a completed third-party audit. See [`docs/SECURITY.md`](../../../docs/SECURITY.md) for the full threat model, zeroization limits, and disclosure policy.

## Use

These crates are not published to crates.io. Inside `stkeights/credits`, depend on them via local path dependencies (relative to `apps/`):

```toml
xcr-ui = { path = "crates/xcr-ui/crates/xcr-ui" }
xcr-multichain = { path = "crates/xcr-ui/crates/xcr-multichain" }
```

The phone engine lives in the same `apps/` workspace:

```toml
xcr-mobile = { path = "apps/mobile/crates/xcr-mobile" }
```

To see every component in light and dark mode, at phone and desktop density:

```bash
cargo run -p xcr-ui --example gallery
```

## Maintain

- **Protocol pins:** each crate's `Cargo.toml` pins [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) by commit `rev`. Runtime crates (`core/crates/*`) use local path dependencies inside this monorepo.
- **Live servers:** to verify every default Bitcoin and Litecoin server and price source of `xcr-multichain` against live endpoints, run `cargo test -p xcr-multichain --test live -- --ignored --nocapture`.
- **Independent updates:** a release of these crates never affects validator consensus and never requires a node upgrade.

## Documentation

- [`docs/DESIGN.md`](docs/DESIGN.md): the visual and accessibility specification shared by the apps and the websites.
- [`docs/MOBILE.md`](docs/MOBILE.md): pointer to the phone wallet docs in `apps/apps/mobile/`.
- [`crates/xcr-ui/assets/fonts/README.md`](crates/xcr-ui/assets/fonts/README.md): the embedded fonts and how Credits Inter is built.

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) | Sealed consensus, cryptography, zero-knowledge, STARK, PoNC and wire-protocol rules crates |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Unified Credits monorepo (`core/`, `services/`, `apps/`, and `docs/`) |

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and [`docs/GOVERNANCE.md`](../../../docs/GOVERNANCE.md). Please report security issues privately through [GitHub Security Advisories](https://github.com/stkeights/credits/security/advisories/new).

## Licence

Licensed under **AGPL-3.0-only**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Use of the brand is governed by [`TRADEMARK.md`](TRADEMARK.md).
