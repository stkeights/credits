<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits shared UI and mobile engine (`xcr-ui`)

`xcr-ui` holds the Rust crates that the Credits apps share, so that Credits Desktop, Credits for iPhone and iPad, and Credits for Android (the mobile apps are coming soon) use one design system and one wallet engine. The whole workspace forbids `unsafe` code.

| Crate | Used by | Purpose |
| :--- | :--- | :--- |
| `crates/xcr-ui` | [`xcr-desktop`](https://github.com/xcr-org/xcr-desktop), [`xcr-ios`](https://github.com/xcr-org/xcr-ios), [`xcr-android`](https://github.com/xcr-org/xcr-android) | The design system for `egui`: colour, spacing and type tokens, the embedded fonts (Credits Inter, JetBrains Mono), Phosphor icons, the brand mark, light and dark palettes checked against WCAG AA, phone and desktop density, and the shared components. |
| `crates/xcr-mobile` | [`xcr-ios`](https://github.com/xcr-org/xcr-ios), [`xcr-android`](https://github.com/xcr-org/xcr-android) | The platform-independent phone wallet: the light client and background controller (`core`), the touch screens (`ui`), the `winit` and `wgpu` runner (`runner`), the QR scanner (`rqrr`), the open-source licence audit (`licences::audit`), and a phone-sized desktop preview window (feature `desktop-preview`). |
| `crates/xcr-multichain` | `xcr-mobile`, [`xcr-desktop`](https://github.com/xcr-org/xcr-desktop) | The opt-in "Other assets" wallet. Launch offers Bitcoin, derived on the device from the Credits wallet's master seed. Litecoin, Ethereum, Base, Arbitrum, Solana and the XRP Ledger stay in the crate and are not offered until they have been reviewed. It is off until the user turns it on, and it contacts no server while it is off. |

Platform code lives in the app repositories: the background node and self-updater in `xcr-desktop`; UIKit, the Keychain and the AVFoundation camera in `xcr-ios`; `NativeActivity`, the Android Keystore and the NDK camera in `xcr-android`.

## Build and test

You need Rust 1.88 or later. On Linux, also install the GUI headers that CI installs: `pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev`.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace

# Check dependencies for known vulnerabilities, banned crates and unknown sources (deny.toml)
cargo deny check advisories bans sources
```

`.github/workflows/ci.yml` runs these checks on Linux, Windows and macOS, and also confirms that `xcr-mobile` builds for `aarch64-apple-ios` without its preview or demo code.

## Use

These crates are not published to crates.io. Depend on them by git tag:

```toml
xcr-ui = { git = "https://github.com/xcr-org/xcr-ui.git", tag = "ui-X.Y.Z" }
xcr-mobile = { git = "https://github.com/xcr-org/xcr-ui.git", tag = "ui-X.Y.Z" }
```

To see every component in light and dark mode, at phone and desktop density:

```bash
cargo run -p xcr-ui --example gallery
```

## Maintain

- **Core pin:** each crate's `Cargo.toml` pins [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) by git tag (`core-X.Y.Z`). Change the tag in all three crates together.
- **Licence notices:** `crates/xcr-mobile/tests/licence_notices.rs` compares `crates/xcr-mobile/assets/licences.txt` with the dependency tree on every test run. When you change the core tag, run `cargo fetch`, not `cargo update`, so that third-party crate versions stay as locked. If a dependency does change, regenerate the notices with `XCR_UPDATE_LICENCES=1 cargo test -p xcr-mobile --test licence_notices`.
- **Releases:** after the change is on `main`, tag `ui-X.Y.Z`. The app repositories pin that tag.
- **Live servers:** `.github/workflows/live-servers.yml` asks every default chain server and price source of `xcr-multichain` a real question once a week and whenever the defaults change. To run it yourself: `cargo test -p xcr-multichain --test live -- --ignored --nocapture`.
- **Independent updates:** a release of these crates never affects validator consensus and never requires a node upgrade.

## Documentation

- [`docs/DESIGN.md`](docs/DESIGN.md): the visual and accessibility specification shared by the apps and the websites.
- [`docs/MOBILE.md`](docs/MOBILE.md): the phone wallet's screens, architecture and snapshot tests.
- [`crates/xcr-ui/assets/fonts/README.md`](crates/xcr-ui/assets/fonts/README.md): the embedded fonts and how Credits Inter is built.

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) | Core protocol, node engine (`xcr-node-engine`), command-line wallet (`xcr-cli`), wallet SDK (`xcr-sdk`) and protocol specifications |
| [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) | Self-hosted merchant gateway (`xcr-gateway`): checkout and `HTTP 402` payment endpoints, browser wallet, practice-network explorer feed and the EVM atomic-swap contract |
| [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) (this repository) | Shared design system (`xcr-ui`), mobile wallet engine (`xcr-mobile`) and multi-chain wallet library (`xcr-multichain`) |
| [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop) | Credits Desktop (`xcr-desktop`) for Windows and Linux (macOS coming soon), and its signed update manifests |
| [`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios) | Credits for iPhone and iPad (`xcr-ios`), coming soon |
| [`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android) | Credits for Android (`xcr-android`), coming soon |
| [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) | The Credits websites (`xcr-credits.com`, `.org`, `.dev`, `.net`) and brand kit |

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the project's [governance and release process](https://github.com/xcr-org/xcr-core/blob/main/docs/GOVERNANCE.md). Please report security issues privately through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new).

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Use of the brand is governed by [`TRADEMARK.md`](TRADEMARK.md).
