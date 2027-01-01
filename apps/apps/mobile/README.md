<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits mobile (`xcr-mobile`)

One git repository for the Credits phone apps: the shared wallet engine and the Android and iOS shells.

```text
xcr-mobile/
  crates/xcr-mobile/   shared light client, touch screens, winit + wgpu runner (no JNI / Keychain FFI)
  android/             Android Cargo workspace (`crates/xcr-android`) — NativeActivity, Keystore, NDK Camera2
  ios/                 iOS Cargo workspace (`crates/xcr-ios`) — UIKit, Keychain, AVFoundation
```

`android/` and `ios/` are **sibling Cargo workspaces**. They path-depend on `crates/xcr-mobile`. JNI, Keystore, Keychain and camera FFI stay in the platform crates only. The design system (`xcr-ui`) and Other-assets library (`xcr-multichain`) stay in [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) and are pinned by git `rev`.

**Status: after the desktop apps.** Credits launches with the command-line wallet and Credits Console; the windowed desktop follows; Android then iOS. Developed here in the open. Store packaging is still manual (see `android/docs/ANDROID.md` and `ios/docs/IOS.md`).

## Build

You need Rust 1.100.0 or later.

```sh
# Shared engine
cargo test --workspace

# Android preview (host OS) — from android/
cd android && cargo run -p xcr-android --bin credits-android

# iOS preview (host OS) — from ios/
cd ios && cargo run -p xcr-ios --bin credits-ios
```

Device builds: Android needs the NDK and `cargo-apk` (`android/docs/ANDROID.md`). iOS needs macOS and Xcode (`ios/docs/IOS.md`).

## Develop

Each workspace has its own `Cargo.lock`. Run checks from that workspace root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check advisories bans sources
```

`.github/workflows/` (`ci-shared.yml`, `ci-android.yml`, `ci-ios.yml`) runs shared, Android and iOS jobs on `push` (`main`, `release/**`), `pull_request`, and `workflow_dispatch`.

## Documentation

- [`docs/MOBILE.md`](docs/MOBILE.md): shared screens and architecture
- [`android/docs/ANDROID.md`](android/docs/ANDROID.md): Android integration
- [`ios/docs/IOS.md`](ios/docs/IOS.md): iOS integration
- [`docs/DESIGN.md` in xcr-ui](https://github.com/xcr-org/xcr-ui/blob/main/docs/DESIGN.md): design system

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) | Shared design system (`xcr-ui`) and Bitcoin/Litecoin library (`xcr-multichain`) |
| [`xcr-org/xcr-mobile`](https://github.com/xcr-org/xcr-mobile) (this repository) | Shared phone engine + Android + iOS |
| [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop) | Credits Desktop |

## Security & audit posture

Credits Mobile has **not yet undergone an independent third-party security audit**. All core Credits cryptography (`xcr-crypto`, `xcr-bulletproofs`, `xcr-stark`, `xcr-ponc`) is hand-rolled, zero-third-party-dependency safe Rust verified against RFC/NIST CAVP test vectors and internal verification suites. Do not treat pre-audit builds as audited software, and report security issues privately through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new).

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and [governance](https://github.com/xcr-org/.github/blob/main/docs/GOVERNANCE.md). Report security issues privately through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new).

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Brand use is governed by [`TRADEMARK.md`](TRADEMARK.md).
