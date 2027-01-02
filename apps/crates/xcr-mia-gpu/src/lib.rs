// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency AGPL-3.0-only software framebuffer RHI, OS windowing, system tray,
//! and clipboard HAL for Credits Desktop (`xcr-mia-gpu`).

#[forbid(unsafe_code)]
pub mod rhi;
pub mod hal;

pub use hal::icon::generate_credits_icon_rgba;
pub use hal::window::{
    KeyCode, Modifiers, MouseButton, TrayAction, TrayMenuState, WindowConfig, WindowEvent,
    WindowHandle, WindowHostCallbacks, clipboard_get_text, clipboard_set_text,
    focus_existing_instance, run_headless_window, run_native_window,
};
pub use rhi::{Color, PixelFormat, RectI, SoftwareFramebuffer, Viewport};
