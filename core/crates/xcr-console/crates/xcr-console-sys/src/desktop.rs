// SPDX-License-Identifier: AGPL-3.0-only
//! Native zero-dependency Desktop Application Container & System Tray host for Credits Console.
//!
//! - **Windows (`desktop::win`):** Native Win32 DPI-aware window (`CreateWindowExW` + dark title
//!   bar via dynamically loaded `dwmapi.dll`) with ClearType double-buffered GDI cell renderer,
//!   single-instance window activation, and a `Shell_NotifyIconW` system-tray ("Hidden Icons")
//!   icon with live mining indicator, tooltip, balloon hint, and native context menu.
//! - **Linux (`desktop::linux`):** 100% safe pure-Rust (`#![forbid(unsafe_code)]`) X11 wire
//!   protocol client over `UnixStream` + built-in 8×16 bitmap font renderer + single-instance
//!   Unix socket + D-Bus `org.kde.StatusNotifierItem` / `com.canonical.dbusmenu` tray host
//!   (zero `libX11`, zero `libdbus`, static `musl` compatible).

#![deny(unsafe_code)]

pub(crate) mod bitmap_font;
pub(crate) mod icon;
#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[allow(unsafe_code)]
#[cfg(windows)]
mod win;

use std::io;
use std::time::Duration;

use crate::{Event, sanitize_terminal_text};

/// Mouse button reported by [`Event::MouseClick`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Command dispatched by the native OS system-tray ("Hidden Icons") menu or icon click.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrayCommand {
    /// Restore and bring the Credits Console window to the foreground.
    ShowWindow,
    /// Start or stop the local background miner/node.
    ToggleMiner,
    /// Cleanly stop the local background miner/node and exit Credits Console completely.
    QuitAndStopMiner,
}

/// Single rendered TUI grid cell passed from `xcr-console` to [`DesktopHost::present_cells`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameCell {
    pub ch: char,
    pub fg: [u8; 3],
    pub bg: [u8; 3],
    pub bold: bool,
}

impl Default for FrameCell {
    #[inline]
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: [226, 232, 240],
            bg: [11, 15, 25],
            bold: false,
        }
    }
}

/// Live node/miner status reflected in the system-tray icon badge, hover tooltip, and menu.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayStatus {
    pub network: String,
    pub miner_running: bool,
    pub miner_pid: Option<u32>,
    pub epoch: Option<u64>,
    pub peers: Option<u64>,
}

impl TrayStatus {
    /// Formats a sanitized, bounded hover tooltip (`<= 120` UTF-16 code units, safe for Win32
    /// `NOTIFYICONDATAW.szTip` and Linux StatusNotifierItem tooltips).
    pub fn tooltip_text(&self) -> String {
        let net = sanitize_terminal_text(if self.network.trim().is_empty() {
            "Credits"
        } else {
            self.network.trim()
        });
        let raw = if self.miner_running {
            match (self.epoch, self.peers) {
                (Some(ep), Some(peers)) => {
                    format!("Credits Console ({net}) — Mining active · Ep {ep} · {peers} peers")
                }
                (Some(ep), None) => {
                    format!("Credits Console ({net}) — Mining active · Ep {ep}")
                }
                (None, _) => {
                    if let Some(pid) = self.miner_pid {
                        format!("Credits Console ({net}) — Mining active (PID {pid})")
                    } else {
                        format!("Credits Console ({net}) — Mining active")
                    }
                }
            }
        } else if let Some(ep) = self.epoch {
            format!("Credits Console ({net}) — Idle · Ep {ep} (click to open)")
        } else {
            format!("Credits Console ({net}) — Idle (click to open)")
        };
        truncate_utf16_units(&raw, 120)
    }

    /// Formats the disabled informational status line inside the tray right-click menu.
    pub fn menu_status_label(&self) -> String {
        let raw = if self.miner_running {
            match (self.epoch, self.peers) {
                (Some(ep), Some(peers)) => format!("Status: Mining · Ep {ep} · {peers} peers"),
                (Some(ep), None) => format!("Status: Mining · Ep {ep}"),
                (None, _) => {
                    if let Some(pid) = self.miner_pid {
                        format!("Status: Mining (PID {pid})")
                    } else {
                        "Status: Mining active".to_owned()
                    }
                }
            }
        } else {
            "Status: Miner stopped".to_owned()
        };
        truncate_utf16_units(&raw, 64)
    }

    /// Label for the tray menu's miner toggle action.
    #[inline]
    pub const fn menu_toggle_label(&self) -> &'static str {
        if self.miner_running {
            "Stop Miner"
        } else {
            "Start Miner"
        }
    }
}

/// Truncates `text` cleanly at a Unicode scalar boundary so its UTF-16 encoding fits within
/// `max_units` code units (preserving valid UTF-8 and avoiding split surrogate pairs).
pub(crate) fn truncate_utf16_units(text: &str, max_units: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_units * 2));
    let mut units = 0usize;
    for ch in text.chars() {
        let need = ch.len_utf16();
        if units.saturating_add(need) > max_units {
            break;
        }
        out.push(ch);
        units += need;
    }
    out
}

/// Native desktop application container + system-tray host.
pub struct DesktopHost {
    #[cfg(windows)]
    inner: win::WinDesktopHost,
    #[cfg(all(unix, not(target_os = "macos")))]
    inner: linux::LinuxDesktopHost,
    #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
    _unsupported: (),
}

impl DesktopHost {
    /// Returns `true` when the active OS session exposes a graphical desktop display suitable for
    /// launching the native desktop container window.
    pub fn desktop_display_available() -> bool {
        #[cfg(windows)]
        {
            win::desktop_display_available()
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            linux::desktop_display_available()
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            false
        }
    }

    /// Returns `true` when the binary was launched directly by the OS shell / Explorer / Start Menu
    /// shortcut rather than from inside an interactive parent shell (`PowerShell`, `cmd`, `bash`).
    pub fn launched_without_parent_terminal() -> bool {
        #[cfg(windows)]
        {
            win::launched_without_parent_terminal()
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::io::IsTerminal as _;
            !io::stdin().is_terminal() && !io::stdout().is_terminal()
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            false
        }
    }

    /// Attempts to locate an already-running Credits Console desktop container owned by this user
    /// and restore/focus its window (including if it was hidden to the system tray).
    /// Returns `true` if an existing instance was activated and this process should exit cleanly.
    pub fn try_activate_existing() -> bool {
        #[cfg(windows)]
        {
            win::try_activate_existing()
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            linux::try_activate_existing()
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            false
        }
    }

    /// Opens the native desktop application container window and registers the system-tray icon.
    pub fn open(
        title: &str,
        cols: usize,
        rows: usize,
        initial_status: &TrayStatus,
    ) -> io::Result<Self> {
        #[cfg(windows)]
        {
            win::WinDesktopHost::open(title, cols, rows, initial_status)
                .map(|inner| Self { inner })
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            linux::LinuxDesktopHost::open(title, cols, rows, initial_status)
                .map(|inner| Self { inner })
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            let _ = (title, cols, rows, initial_status);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native desktop container is supported on Windows and Linux",
            ))
        }
    }

    /// Current character-grid dimensions `(cols, rows)` of the desktop container viewport.
    pub fn size(&self) -> (usize, usize) {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.size()
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            (crate::DEFAULT_COLS, crate::DEFAULT_ROWS)
        }
    }

    /// Returns `true` while the main desktop window is visible (not hidden in the system tray).
    pub fn is_visible(&self) -> bool {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.is_visible()
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            false
        }
    }

    /// Hides the window to the system tray ("Hidden Icons") while keeping the process running.
    pub fn hide_to_tray(&mut self) {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.hide_to_tray();
        }
    }

    /// Restores and brings the window to the foreground from the system tray.
    pub fn show_window(&mut self) {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.show_window();
        }
    }

    /// Presents a rendered cell grid (`cols * rows`) to the native window surface.
    pub fn present_cells(
        &mut self,
        cols: usize,
        rows: usize,
        cells: &[FrameCell],
        cursor: Option<(usize, usize)>,
    ) {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.present_cells(cols, rows, cells, cursor);
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            let _ = (cols, rows, cells, cursor);
        }
    }

    /// Volatile-zeroizes cached frame cell buffers so sensitive modals (passphrases, recovery
    /// phrases) cannot linger in desktop host memory after closing a prompt or hiding to tray.
    pub fn wipe_framebuffer(&mut self) {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.wipe_framebuffer();
        }
    }

    /// Updates the system-tray icon indicator (mining vs idle), hover tooltip, and menu labels.
    pub fn update_tray_status(&mut self, status: &TrayStatus) {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.update_tray_status(status);
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            let _ = status;
        }
    }

    /// Displays a non-intrusive system-tray balloon/toast notification (e.g. on first hide-to-tray).
    pub fn show_tray_balloon(&mut self, title: &str, body: &str) {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.show_tray_balloon(title, body);
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            let _ = (title, body);
        }
    }

    /// Polls for the next keyboard, mouse, resize, visibility, or tray event up to `timeout`.
    pub fn poll_event(&mut self, timeout: Duration) -> Option<Event> {
        #[cfg(any(windows, all(unix, not(target_os = "macos"))))]
        {
            self.inner.poll_event(timeout)
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            None
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn tray_status_sanitizes_network_and_caps_tooltip_utf16_length() {
        let mining = TrayStatus {
            network: "\x1b[31mMainnet\x07".to_owned(),
            miner_running: true,
            miner_pid: Some(4242),
            epoch: Some(12345),
            peers: Some(18),
        };
        let tip = mining.tooltip_text();
        assert!(tip.contains("Mainnet"));
        assert!(!tip.contains('\x1b'));
        assert!(tip.contains("Mining active"));
        assert!(tip.contains("Ep 12345"));
        assert!(tip.contains("18 peers"));
        assert!(tip.encode_utf16().count() <= 120);
        assert_eq!(mining.menu_toggle_label(), "Stop Miner");
        assert!(mining.menu_status_label().contains("Ep 12345"));

        let idle = TrayStatus {
            network: "A".repeat(200),
            miner_running: false,
            miner_pid: None,
            epoch: None,
            peers: None,
        };
        assert!(idle.tooltip_text().encode_utf16().count() <= 120);
        assert_eq!(idle.menu_toggle_label(), "Start Miner");
        assert_eq!(idle.menu_status_label(), "Status: Miner stopped");
    }
}
