# Credits for Android (`android/`)

Android Cargo workspace inside [`xcr-org/xcr-mobile`](https://github.com/xcr-org/xcr-mobile).

- Platform crate: `crates/xcr-android` (NativeActivity, Keystore JNI, NDK Camera2)
- Shared engine: path dependency on `../../../crates/xcr-mobile`
- Build notes: [`docs/ANDROID.md`](docs/ANDROID.md)

From this directory:

```sh
cargo run -p xcr-android --bin credits-android
cargo apk run -p xcr-android --lib --release   # device, needs NDK + cargo-apk
```
