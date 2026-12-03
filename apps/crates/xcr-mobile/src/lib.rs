//
//                                           ::::||::::
//                                      ::::||||||||||||::::
//                                 ::::||||||||||||||||||||||::::
//                             :::|||||||||||||::::::|||||||||||||:::
//                             |||||||||||::::::::::::::::|||||||||||
//                             ||||||:::::|::::::::::::::|:::::||||||
//                             |||||:::::∀∀::::::::::::::∀∀:::::|||||
//                             ||||||:::|∀∀∀|::::::::::|∀∀∀|:::||||||
//                             |||||||||||∀∀∀||||||||||∀∀∀|||||||||||
//                             |||||||||∀∀∀∀∀∀∀∀∀∀∀∀∀∀∀∀∀∀∀∀|||||||||
//                             :::::|||||:::∀∀∀::::::∀∀∀:::|||||:::::
//                             :::::||||||||:∀∀:||||:∀∀:||||||||:::::
//                             ::::::||||::∀∀∀∀∀∀∀∀∀∀∀∀∀∀:|||||::::::
//                             ::::::||||||:::∀∀∀::∀∀∀:::||||||::::::
//                              ::::::|||||||||∀∀∀∀∀∀|||||||||::::::
//                              :::::::|||||||||∀∀∀∀|||||||||:::::::
//                               :::::::||||||||:∀∀:||||||||:::::::
//                                ::::::::|||||||::|||||||::::::::
//                                  :::::::::||||||||||:::::::::
//                                    :::::::::::||:::::::::::
//                                      ::::::::::::::::::::
//                                        ::::::::::::::::
//                                            ::::::::
//
//                              SPDX-License-Identifier: Apache-2.0
//

//! **Credits Mobile (`xcr-mobile`)** — the shared, platform-independent foundation of the Credits
//! mobile wallets (`xcr-ios` and `xcr-android`).
//!
//! The mobile app is a wallet, not a node. It doesn't prove on the GPU and it doesn't run a mesh
//! peer; it talks to network nodes over RPC and signs everything locally with the seed kept on the
//! phone.
//!
//! Everything shared between iOS and Android lives here:
//!
//! - [`core`]: wallet keystore, network light client, market maths and the background controller.
//! - [`ui`]: touch-first egui screens (Home, Pay, Trade, Grow, You), built from `xcr-ui`.
//! - [`runner`]: the `winit` + `wgpu` + `egui` event loop, including surface teardown and
//!   recreation across `Suspended` / `Resumed`.
//! - [`preview`] (feature `desktop-preview`): phone-sized host preview runner shared by `xcr-ios`
//!   and `xcr-android` so neither repository duplicates preview harness code.

#![forbid(unsafe_code)]

pub mod core;
pub mod licences;
#[cfg(all(
    feature = "desktop-preview",
    any(windows, target_os = "macos", target_os = "linux")
))]
pub mod preview;
pub mod runner;
pub mod ui;

pub use runner::{Haptic, Insets, Platform, run};
