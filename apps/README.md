<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Shared UI & Mobile Engine (`xcr-ui`)

Shared `#![forbid(unsafe_code)]` client and user-interface bridge crates connecting [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) to the three dedicated platform applications (**Desktop**, **iOS**, and **Android**) with **zero duplicated wallet or design-system code**:

| Crate | Consumed By | Purpose |
| :--- | :--- | :--- |
| **`crates/xcr-ui`** | [`xcr-desktop`](https://github.com/xcr-org/xcr-desktop), [`xcr-ios`](https://github.com/xcr-org/xcr-ios), [`xcr-android`](https://github.com/xcr-org/xcr-android) | Shared `egui` design system: typography (`Inter`, `JetBrains Mono`), `Phosphor` icons, brand marks, WCAG-checked light/dark palettes, `Desktop` & `Phone` density scales, and reusable wallet components |
| **`crates/xcr-mobile`** | [`xcr-ios`](https://github.com/xcr-org/xcr-ios), [`xcr-android`](https://github.com/xcr-org/xcr-android) | Platform-independent mobile wallet engine (`core` light client, background controller, `rqrr` QR scanner, hardware-unlock rules), touch-first screens (`ui`), `winit` + `wgpu` lifecycle (`runner`), open-source licence auditor (`licences::audit`), and optional `desktop-preview` runner (`preview`) |

Platform-specific OS integration (macOS/Windows/Linux background node & self-updater; iOS UIKit, Keychain/Face ID, AVFoundation camera & `Info.plist`; Android `NativeActivity`, Keystore JNI, NDK Camera2 & APK packaging) lives exclusively in the three downstream repositories:

- **[`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop)** — Credits Desktop (Windows, macOS, Linux)
- **[`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios)** — Credits for iPhone & iPad (iOS)
- **[`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android)** — Credits for Android

See [`docs/DESIGN.md`](docs/DESIGN.md) for the shared visual and accessibility specification, and [`docs/MOBILE.md`](docs/MOBILE.md) for the shared mobile wallet capabilities and snapshot suite.

## Building, Testing & Release Tagging (`ui-X.Y.Z`)

- **Upstream Pin:** Both `crates/xcr-ui/Cargo.toml` and `crates/xcr-mobile/Cargo.toml` pin [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) by git tag (`core-X.Y.Z`).
- **Licence Manifest Invariant (`cargo fetch`):** `crates/xcr-mobile/tests/licence_notices.rs` audits `assets/licences.txt` against `Cargo.lock` on every test run. When bumping `core-X.Y.Z`, run **`cargo fetch`** (not `cargo update`) so third-party crate versions stay pinned; after pushing `main`, tag **`ui-X.Y.Z`** for `xcr-desktop`, `xcr-ios`, and `xcr-android`.
- **Independent Updates (Tier 1):** UI and mobile-engine releases never affect validator consensus or require node upgrades.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

## License

Licensed under **Apache-2.0** ([`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md)); brand usage is governed by [`TRADEMARK.md`](TRADEMARK.md).
