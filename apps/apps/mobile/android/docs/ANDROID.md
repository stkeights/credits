<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits for Android: platform guide

`xcr-android` is the Android platform layer for **Credits (`XCR`)**. Wallet state, cryptography ([`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) and [`stkeights/credits`](https://github.com/stkeights/credits)), the shared design system ([`stkeights/credits`](https://github.com/stkeights/credits)) and the touch screens ([`stkeights/credits`](https://github.com/stkeights/credits)) are shared. This directory contains only the `NativeActivity` entry point, the Keystore and camera bindings, the manifest metadata, the linker settings, the licence notices and the build checks.

For the wallet's screens and the design system, see [`docs/MOBILE.md`](../../docs/MOBILE.md) in `xcr-mobile` and [`docs/DESIGN.md`](https://github.com/stkeights/credits/blob/main/docs/DESIGN.md) in `xcr-ui`. The Android shell path-depends on `crates/xcr-mobile` and pins `xcr-ui` in [`crates/xcr-android/Cargo.toml`](../crates/xcr-android/Cargo.toml).

## Platform integration (`crates/xcr-android`)

- **NativeActivity (`src/android.rs`):** exports `android_main` through `winit`'s `android-native-activity` backend and renders with `wgpu` (Vulkan, with a GLES fallback). Data is stored in the app-private folder from `Context.getFilesDir()`. Layout follows the window's content rectangle, so nothing sits under the status or gesture bars. The clipboard is reached over JNI. Everything the app copies is marked `EXTRA_IS_SENSITIVE`, so Android 13 and later hide it in the clipboard preview, and is cleared after 60 seconds if the clipboard still holds it (Android 10+ hides the clipboard from apps in the background, so a clear due then waits until the app is back in front, for up to 10 minutes). The recovery phrase is never copied: it is shown only to be written down. The app reads the clipboard only when you press Paste. The window sets `FLAG_SECURE`, which keeps it out of screenshots, screen recordings and the recent-apps thumbnail. When the app goes to the background, it drops the GPU surface and pauses polling, and the wallet locks after 2 minutes away.
- **Android Keystore (`src/android_keystore.rs`):** the two-slot Argon2id wallet file (`XCRENC06` in `xcr-sdk`'s `keystore_v6.rs`, backed up via 24 words or Reed–Solomon `reed_solomon_backup.rs`) is encrypted with the passcode and with a random device secret. That secret is wrapped by a non-exportable AES-256-GCM key in the Android Keystore, so a copy of the wallet file cannot be opened or brute-forced on another device. On a phone with a screen lock the key is made in StrongBox where there is one (otherwise the TEE) and needs the owner: it works for 30 seconds after a strong biometric or the screen-lock PIN, pattern or password (`setUserAuthenticationParameters` with `AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL` on Android 11+, `setUserAuthenticationValidityDurationSeconds` on 8 to 10), never while the phone is locked (`setUnlockedDeviceRequired`, Android 9+), and survives a new fingerprint (`setInvalidatedByBiometricEnrollment(false)`). So malware, a rooted shell or `adb` on a phone that is only unlocked cannot quietly decrypt the device secret. When the 30 seconds have passed, the app shows Android's confirm-credential screen (`KeyguardManager.createConfirmDeviceCredentialIntent`, which offers the biometric too on Android 10+) and tries again once. Secrets written by earlier versions under the old key (no user authentication) are wrapped again under the new key the next time they are read, and the old key is deleted when nothing uses it, so existing wallets keep opening. A phone without a screen lock can't make such a key and keeps the old kind until a lock is set. Turning the screen lock off makes Android destroy the key; the wallet is then restored from its recovery phrase.
- **Camera (`src/android_camera.rs`):** streams greyscale frames from `libcamera2ndk` through an `AImageReader`, with no Java code, into the QR decoder in `xcr-mobile` (`rqrr`). The app requests `android.permission.CAMERA` over JNI and waits for the answer.
- **Accessibility, haptics and time zone (`src/android.rs`):** reads the system font scale (`Configuration.fontScale`) and Android's "Remove animations" setting (`animator_duration_scale`), plays native haptics via `View.performHapticFeedback`, and supplies the device's local time zone (`java.util.TimeZone.getDefault()`).
- **Packaging settings:** `[package.metadata.android]` in [`Cargo.toml`](../crates/xcr-android/Cargo.toml) targets API 35 (`target_sdk_version = 35`, `min_sdk_version = 26`), sets `allow_backup = false`, and bundles adaptive launcher icons (`@mipmap/ic_launcher`, `@mipmap/ic_launcher_round`) and launch theme from `res/`. `.cargo/config.toml` links `aarch64-linux-android` and `x86_64-linux-android` with `-Wl,-z,max-page-size=16384` for devices with 16 KB pages.
- **Licence notices (`assets/licences.txt`):** checked against the dependency tree of the three Android targets on every `cargo test`, through `xcr_mobile::licences::audit`.

`unsafe` code is denied across the crate and allowed only in marked blocks at the Android boundary (`android_main`, JNI and the NDK camera).

## Build and install on a device

1. Install the Android SDK and NDK.

2. Install `cargo-apk` and the Rust targets:

   ```sh
   cargo install cargo-apk
   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
   ```

3. Connect a phone over USB, then build, install and start the app:

   ```sh
   cargo apk run -p xcr-android --lib --release
   ```

`cargo apk` generates the Android manifest from `[package.metadata.android]` in [`crates/xcr-android/Cargo.toml`](../crates/xcr-android/Cargo.toml): package `org.credits.mobile`, the `INTERNET` and `CAMERA` permissions, the API levels above and a portrait `NativeActivity`. You can also build with `xbuild` (`x build --platform android`).

No workflow in this repository builds an APK or app bundle, signs one, or uploads one to Google Play.

## Run the preview on a desktop

You can run the wallet in a phone-sized window on Windows, macOS or Linux. The preview keeps its data in its own `android-preview` folder, separate from Credits Desktop.

```sh
cargo run -p xcr-android --bin credits-android
```

Environment variables for the preview:

| Variable | Effect |
|---|---|
| `XCR_MOBILE_DEMO=1` | Opens a populated offline demo wallet with tokens, pools, orders and activity. |
| `XCR_MOBILE_FAKE_BIOMETRIC=1` | Uses an in-memory secure store that reports a device biometric, so you can try the hardware-unlock screens. |
| `XCR_MOBILE_DATA_DIR=<path>` | Keeps the preview's data in `<path>`. Use a temporary folder with the setting above. |
| `XCR_MOBILE_FAKE_CAMERA=<text>` | Shows the scanner a QR code of `<text>`. |
| `XCR_MOBILE_OPEN_LINK=<link>` | Opens a payment link (`xcr:…` or `https://xcr-credits.com/pay#…`) at start, as a tapped NFC tag or intent would on a phone. |
| `XCR_MOBILE_TEXT_SCALE=1.5` | Scales text, to test larger font scales. |
| `XCR_MOBILE_REDUCE_MOTION=1` | Turns animations off. |

These settings exist only in the desktop preview. CI searches the device library to confirm that none of them is present.

## Remaining work

- **Biometric unlock with a per-use `CryptoObject`:** `BiometricPrompt` reports its result through `AuthenticationCallback`, an abstract Java class that JNI cannot subclass, and this `NativeActivity` app ships no Java code. A `BiometricPrompt` bound to each Keystore operation (instead of the 30-second window above) and the app's own biometric unlock setting therefore need a small Kotlin or Java shim (for example a `GameActivity`, or a dex built with Gradle). Until then the setting does not appear, and the passcode together with the owner-authenticated, Keystore-bound device secret protects the wallet.
- **Google Play packaging:** an Android App Bundle (AAB) and Play App Signing.
