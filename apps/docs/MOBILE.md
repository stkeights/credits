<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Mobile Engine (`xcr-mobile`)

`crates/xcr-mobile` is the shared `#![forbid(unsafe_code)]` phone wallet engine and touch UI consumed by **[`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios)** and **[`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android)**. It holds, sends, receives, trades, and invests XCR and native tokens as a multi-node post-quantum light client, signing everything locally on the phone.

## Shared Screens & Wallet Capabilities

A bottom bar with five labelled destinations ([`DESIGN.md`](DESIGN.md) §7–§8). Deeper screens push over them with Back, and the system Back gesture closes the scanner, then the review sheet, then the screen.

| Tab | Features |
|---|---|
| **Home** | Balance card (total, available vs. vault, hide-balance eye) with Send, Receive, Swap, and Scan; incoming cancellable funds shown separately as "On the way"; contextual action prompts (offline notice, recovery phrase backup, active cash trade, unlocking vault withdrawal, claimable held payment, practice coins); holdings priced at market; activity grouped by day |
| **Pay** | **Send:** XCR or any held token via typed, pasted, or QR-scanned recipient; private (stealth) or public payments; `xcr:` payment links prefilling amount and note; saved contacts and spending envelopes; cancel window on public/`@handle` sends. **Receive:** QR code + grouped address for stealth (`xcrsid1_` / `xcrstealth2_`) or public Pocket; automatic stealth claiming. **More ways to pay:** fiat-denominated requests, pay buttons, pre-signed sends, sponsored fees, scoped keys, offline payments, merchant receipts & refunds, and `@handle` registration |
| **Trade** | **Swap:** best-price routing across AMM pools and the limit order book, plus atomic multi-step bundles. **Orders:** live order book and open-order management. **Other coins:** cross-chain HTLC atomic swaps (Bitcoin, Lightning, Ethereum, USDT, USDC, Litecoin). **Cash:** 2-of-3 P2P escrow with seller bond |
| **Grow** | Pool liquidity provision (0.30% swap fee) and 24-hour Safety Vault |
| **You** | Together (held payments, group pledges, burn receipts, polls); Ownership (deeds, endorsements, deposit filter); Family & recovery (Family Pockets, vault guardian key); Security (biometric unlock, recovery phrase checkup, alerts, contacts, envelopes, duress PIN); Offline & connectivity; Settings (appearance, network, licences); Advanced (proof of reserves, tax export) |

Every signing flow opens a plain-language review sheet with a 0.6 s hold-to-confirm button (or instant confirmation via keyboard / screen-reader activate gesture). Wallets use the standard `XCRENC01` keystore and 24-word recovery phrase shared with [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop).

## Architecture Split

```
xcr-org/xcr-ui
  crates/xcr-ui       shared egui design system (Desktop + iOS + Android)
  crates/xcr-mobile   shared light client, controller, touch screens, winit+wgpu runner,
                      pure-Rust rqrr QR decoder, licence auditor, and desktop preview

xcr-org/xcr-ios
  crates/xcr-ios      UIKit + Metal entry, Keychain + Face ID/Touch ID, AVFoundation camera,
                      Info.plist, PrivacyInfo.xcprivacy, iOS App Store licences.txt

xcr-org/xcr-android
  crates/xcr-android  NativeActivity android_main + Vulkan/GLES, Android Keystore JNI,
                      NDK Camera2 QR frames, Play Store licences.txt
```

### Send Safety

Recipient parsing and stealth resolution live exclusively in `xcr-core` (`xcr_sdk::parse_recipient`, `xcr_sdk::resolve_stealth_target`, and `xcr_cli::resolve_recipient_destination`), refusing unrecognized input before any transaction can be signed.

### Headless & GPU Screen Snapshots

Every screen renders at phone dimensions in light and dark mode during `cargo test` (`every_screen_draws`). Reference PNG snapshots live in `crates/xcr-mobile/tests/snapshots/`:

```powershell
cargo test -p xcr-mobile --test screens screen_snapshots -- --ignored
$env:UPDATE_SNAPSHOTS = "1"; cargo test -p xcr-mobile --test screens screen_snapshots -- --ignored
$env:XCR_SCREENS_DIR = "target/screens"; cargo test -p xcr-mobile --test screens render_all_screens -- --ignored
```

