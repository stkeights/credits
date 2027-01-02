// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency native Credits (XCR) Desktop application library.
//!
//! Exposes the domain models, strictly-local encrypted Address Book, live public status
//! feed parser, truthful transparency audit, non-blocking backend controller, and native
//! `xcr-mia-ui` / `xcr-mia-gpu` presentation layer.

#![forbid(unsafe_code)]

pub mod backend;
pub mod domain;
pub mod ui;
pub mod updater;

pub use xcr_mia_gpu;
pub use xcr_mia_ui;

include!(concat!(env!("OUT_DIR"), "/desktop_version_meta.rs"));

/// Short Git SHA embedded at build time by `build.rs`.
pub const APP_GIT_SHA: &str = env!("XCR_DESKTOP_COMPUTED_GIT_SHA");

/// Canonical full desktop version (`<major>.<minor>.<build>.<sha>`).
pub const APP_FULL_VERSION: &str = env!("XCR_DESKTOP_FULL_VERSION");
