// SPDX-License-Identifier: AGPL-3.0-only
//! Hardware & OS abstraction layer (HAL): programmatic app icon, native desktop windowing,
//! system tray, single-instance focus, and clipboard.

#[forbid(unsafe_code)]
pub mod icon;
#[forbid(unsafe_code)]
pub mod window;

#[cfg(target_os = "windows")]
mod window_win32;

#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
mod window_linux;
