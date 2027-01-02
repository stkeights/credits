<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits mobile (`xcr-mobile`)

One git repository for the Credits phone apps: the shared wallet engine and the Android and iOS shells.

```text
xcr-mobile/
  crates/xcr-mobile/   shared light client, touch screens, winit + wgpu runner (no JNI / Keychain FFI)
  android/             Android Cargo workspace (`crates/xcr-android`) — NativeActivity, Keystore, NDK Camera2
  ios/                 iOS Cargo workspace (`crates/xcr-ios`) — UIKit, Keychain, AVFoundation
```

`android/` and `ios/` are **sibling Cargo workspaces**. They path-depend on `crates/xcr-mobile`. JNI, Keystore, Keychain and camera FFI stay in the platform crates only. The design system (`xcr-ui`) and multi-chain assets library (`xcr-multichain`) live in [`apps/crates/xcr-ui/`](../../crates/xcr-ui/) inside `stkeights/credits` and are consumed via local path dependencies.

**Status: after the desktop apps.** Credits launches with the command-line wallet and Credits Console; the windowed desktop follows; Android then iOS. Developed here in the open. Store packaging is still manual (see `android/docs/ANDROID.md` and `ios/docs/IOS.md`).

## Build

You need Rust 1.100.0 or later.

```sh
# Shared engine (run from apps/, the workspace root)
cargo test --workspace -p xcr-mobile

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

Note: Android (`android/`) and iOS (`ios/`) are excluded from `apps/Cargo.toml` so desktop/web builds do not require NDK or Xcode toolchains.

## Documentation

- [`docs/MOBILE.md`](docs/MOBILE.md): shared screens and architecture
- [`android/docs/ANDROID.md`](android/docs/ANDROID.md): Android integration
- [`ios/docs/IOS.md`](ios/docs/IOS.md): iOS integration
- [`docs/DESIGN.md` in xcr-ui](../../crates/xcr-ui/docs/DESIGN.md): design system

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Unified Credits monorepo (`core/`, `services/`, `apps/`, and `docs/`) |
| [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) | Sealed consensus, cryptography, zero-knowledge, STARK, PoNC and wire-protocol crates |

## Security & audit posture

Credits Mobile has **not yet undergone an independent third-party security audit**. All core Credits cryptography (`xcr-crypto`, `xcr-bulletproofs`, `xcr-stark`, `xcr-ponc`) is hand-rolled, zero-third-party-dependency safe Rust verified against RFC/NIST CAVP test vectors and internal verification suites. Do not treat pre-audit builds as audited software, and report security issues privately through [GitHub Security Advisories](https://github.com/stkeights/credits/security/advisories/new).

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and [governance](../../../docs/GOVERNANCE.md). Report security issues privately through [GitHub Security Advisories](https://github.com/stkeights/credits/security/advisories/new).

## Licence

Licensed under **AGPL-3.0-only**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Brand use is governed by [`TRADEMARK.md`](TRADEMARK.md).
