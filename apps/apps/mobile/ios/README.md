# Credits for iPhone and iPad (`ios/`)

iOS Cargo workspace inside [`xcr-org/xcr-mobile`](https://github.com/xcr-org/xcr-mobile).

- Platform crate: `crates/xcr-ios` (UIKit, Keychain, AVFoundation)
- Shared engine: path dependency on `../../../crates/xcr-mobile`
- Build notes: [`docs/IOS.md`](docs/IOS.md)

From this directory:

```sh
cargo run -p xcr-ios --bin credits-ios
cargo build -p xcr-ios --bin credits-ios --target aarch64-apple-ios --release   # device, needs macOS + Xcode
```
