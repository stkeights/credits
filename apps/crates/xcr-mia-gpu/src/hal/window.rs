// SPDX-License-Identifier: AGPL-3.0-only
//! Cross-platform native window, system tray, single-instance focus, clipboard,
//! and deterministic headless test runner contract.

use crate::rhi::SoftwareFramebuffer;

/// Mouse button identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Keyboard modifier state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Modifiers {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

/// Logical keyboard key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyCode {
    Escape,
    Enter,
    Tab,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Space,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    Char(char),
}

/// User action triggered from the OS system tray icon or popup menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrayAction {
    OpenWindow,
    ToggleMiner,
    QuitApp,
}

/// Dynamic state shown in the OS system tray tooltip and context menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayMenuState {
    pub status_line: String,
    pub miner_running: bool,
    pub miner_label: String,
    pub tooltip: String,
}

impl Default for TrayMenuState {
    fn default() -> Self {
        Self {
            status_line: "Miner: Idle".to_owned(),
            miner_running: false,
            miner_label: "Start Miner".to_owned(),
            tooltip: "Credits Desktop".to_owned(),
        }
    }
}

/// Native window creation and behavior configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowConfig {
    pub title: String,
    pub app_id: String,
    pub width: u32,
    pub height: u32,
    pub min_width: u32,
    pub min_height: u32,
    pub dark_titlebar: bool,
    pub hide_to_tray_on_close: bool,
    pub enable_tray: bool,
    pub detach_console: bool,
    pub tray_tooltip: String,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            title: "Credits".to_owned(),
            app_id: "XcrCreditsDesktopV2".to_owned(),
            width: 1280,
            height: 820,
            min_width: 860,
            min_height: 560,
            dark_titlebar: true,
            hide_to_tray_on_close: true,
            enable_tray: true,
            detach_console: true,
            tray_tooltip: "Credits Desktop".to_owned(),
        }
    }
}

/// Normalized OS window, pointer, keyboard, text, tray, and lifecycle event.
#[derive(Clone, Debug, PartialEq)]
pub enum WindowEvent {
    Resized {
        width: u32,
        height: u32,
        scale: f32,
    },
    MouseMove {
        x: f32,
        y: f32,
    },
    MouseDown {
        button: MouseButton,
        x: f32,
        y: f32,
        modifiers: Modifiers,
    },
    MouseUp {
        button: MouseButton,
        x: f32,
        y: f32,
        modifiers: Modifiers,
    },
    MouseWheel {
        dx: f32,
        dy: f32,
        x: f32,
        y: f32,
    },
    KeyDown {
        key: KeyCode,
        modifiers: Modifiers,
    },
    KeyUp {
        key: KeyCode,
        modifiers: Modifiers,
    },
    TextInput(String),
    FocusChanged(bool),
    CloseRequested,
    Tray(TrayAction),
    ShowRequested,
    SystemShutdown,
}

/// Imperative control handle passed into [`WindowHostCallbacks`] during event and frame handling.
#[derive(Clone, Debug)]
pub struct WindowHandle {
    visible: bool,
    quit_requested: bool,
    redraw_requested: bool,
    pointer_cursor: bool,
    pending_title: Option<String>,
    pending_tray_state: Option<TrayMenuState>,
    pending_visibility: Option<bool>,
}

impl WindowHandle {
    #[must_use]
    pub fn new(visible: bool) -> Self {
        Self {
            visible,
            quit_requested: false,
            redraw_requested: true,
            pointer_cursor: false,
            pending_title: None,
            pending_tray_state: None,
            pending_visibility: None,
        }
    }

    pub fn request_quit(&mut self) {
        self.quit_requested = true;
    }

    #[must_use]
    pub fn quit_requested(&self) -> bool {
        self.quit_requested
    }

    pub fn request_redraw(&mut self) {
        self.redraw_requested = true;
    }

    pub fn set_title(&mut self, title: &str) {
        self.pending_title = Some(title.to_owned());
    }

    pub fn set_tray_state(&mut self, state: TrayMenuState) {
        self.pending_tray_state = Some(state);
    }

    pub fn hide_to_tray(&mut self) {
        self.visible = false;
        self.pending_visibility = Some(false);
    }

    pub fn show_window(&mut self) {
        self.visible = true;
        self.pending_visibility = Some(true);
        self.redraw_requested = true;
    }

    pub fn set_pointer_cursor(&mut self, pointer: bool) {
        self.pointer_cursor = pointer;
    }

    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.visible
    }

    #[cfg_attr(not(any(target_os = "windows", target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn take_pending_title(&mut self) -> Option<String> {
        self.pending_title.take()
    }

    #[cfg_attr(not(any(target_os = "windows", target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn take_pending_tray_state(&mut self) -> Option<TrayMenuState> {
        self.pending_tray_state.take()
    }

    #[cfg_attr(not(any(target_os = "windows", target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn take_pending_visibility(&mut self) -> Option<bool> {
        self.pending_visibility.take()
    }

    #[cfg_attr(not(any(target_os = "windows", target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn wants_pointer_cursor(&self) -> bool {
        self.pointer_cursor
    }

    #[cfg_attr(not(any(target_os = "windows", target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn take_redraw_requested(&mut self) -> bool {
        let was = self.redraw_requested;
        self.redraw_requested = false;
        was
    }

    #[cfg_attr(not(any(target_os = "windows", target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn set_visible_actual(&mut self, visible: bool) {
        self.visible = visible;
    }
}

/// Application callback interface driven by [`run_native_window`] and [`run_headless_window`].
pub trait WindowHostCallbacks {
    fn on_event(&mut self, event: WindowEvent, handle: &mut WindowHandle);
    fn on_frame(&mut self, fb: &mut SoftwareFramebuffer, dt_secs: f32, handle: &mut WindowHandle);
}

/// Opens a native OS desktop window and runs the event + software-framebuffer presentation loop.
pub fn run_native_window<C: WindowHostCallbacks>(
    config: WindowConfig,
    callbacks: C,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        super::window_win32::run_win32_window(config, callbacks)
    }
    #[cfg(target_os = "linux")]
    {
        super::window_linux::run_linux_window(config, callbacks)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (config, callbacks);
        Err("native desktop windowing is not supported on this target OS".to_owned())
    }
}

/// Runs the window callback contract deterministically in memory without an OS display server.
pub fn run_headless_window<C: WindowHostCallbacks>(
    config: WindowConfig,
    events: &[WindowEvent],
    frames: usize,
    callbacks: &mut C,
) -> SoftwareFramebuffer {
    let init_w = config.width.max(1);
    let init_h = config.height.max(1);
    let mut fb = SoftwareFramebuffer::new(init_w, init_h);
    let mut handle = WindowHandle::new(true);

    callbacks.on_event(
        WindowEvent::Resized {
            width: init_w,
            height: init_h,
            scale: 1.0,
        },
        &mut handle,
    );

    for ev in events {
        if handle.quit_requested() {
            break;
        }
        if let WindowEvent::Resized { width, height, .. } = *ev
            && width > 0
            && height > 0
        {
            fb.resize(width, height);
        }
        callbacks.on_event(ev.clone(), &mut handle);
    }

    const FIXED_DT: f32 = 1.0 / 60.0;
    for _ in 0..frames {
        if handle.quit_requested() {
            break;
        }
        callbacks.on_frame(&mut fb, FIXED_DT, &mut handle);
    }

    fb
}

/// Reads plain UTF-8 text from the OS clipboard, if available.
#[must_use]
pub fn clipboard_get_text() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        super::window_win32::clipboard_get_text()
    }
    #[cfg(target_os = "linux")]
    {
        super::window_linux::clipboard_get_text()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        None
    }
}

/// Writes plain UTF-8 text to the OS clipboard, returning `true` on success.
pub fn clipboard_set_text(text: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        super::window_win32::clipboard_set_text(text)
    }
    #[cfg(target_os = "linux")]
    {
        super::window_linux::clipboard_set_text(text)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = text;
        false
    }
}

/// Activates an existing running desktop instance identified by `app_id` (even if hidden in the
/// system tray), returning `true` when an existing instance was signaled.
pub fn focus_existing_instance(app_id: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        super::window_win32::focus_existing_instance(app_id)
    }
    #[cfg(target_os = "linux")]
    {
        super::window_linux::focus_existing_instance(app_id)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = app_id;
        false
    }
}

/// Sanitizes an application identifier into a safe non-empty ASCII token for OS window class names
/// or per-user socket paths.
#[cfg_attr(not(any(target_os = "windows", target_os = "linux", test)), allow(dead_code))]
pub(crate) fn sanitize_app_id(app_id: &str) -> String {
    let clean: String = app_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .take(64)
        .collect();
    if clean.is_empty() {
        "XcrCreditsDesktopV2".to_owned()
    } else {
        clean
    }
}

/// Truncates `text` cleanly on a UTF-8 scalar boundary so its UTF-16 encoding fits within
/// `max_units` code units.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn truncate_utf16_units(text: &str, max_units: usize) -> &str {
    let mut units = 0usize;
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let len = ch.len_utf16();
        if units + len > max_units {
            break;
        }
        units += len;
        end = idx + ch.len_utf8();
    }
    &text[..end]
}

#[cfg(any(target_os = "windows", test))]
pub(crate) const fn translate_win32_vk(vk: u32) -> Option<KeyCode> {
    match vk {
        0x08 => Some(KeyCode::Backspace),
        0x09 => Some(KeyCode::Tab),
        0x0D => Some(KeyCode::Enter),
        0x1B => Some(KeyCode::Escape),
        0x20 => Some(KeyCode::Space),
        0x21 => Some(KeyCode::PageUp),
        0x22 => Some(KeyCode::PageDown),
        0x23 => Some(KeyCode::End),
        0x24 => Some(KeyCode::Home),
        0x25 => Some(KeyCode::Left),
        0x26 => Some(KeyCode::Up),
        0x27 => Some(KeyCode::Right),
        0x28 => Some(KeyCode::Down),
        0x2E => Some(KeyCode::Delete),
        0x70 => Some(KeyCode::F1),
        0x71 => Some(KeyCode::F2),
        0x72 => Some(KeyCode::F3),
        0x73 => Some(KeyCode::F4),
        0x74 => Some(KeyCode::F5),
        0x75 => Some(KeyCode::F6),
        0x76 => Some(KeyCode::F7),
        0x77 => Some(KeyCode::F8),
        0x78 => Some(KeyCode::F9),
        0x79 => Some(KeyCode::F10),
        0x7A => Some(KeyCode::F11),
        0x7B => Some(KeyCode::F12),
        0x30..=0x39 => Some(KeyCode::Char((vk as u8) as char)),
        0x41..=0x5A => Some(KeyCode::Char(((vk as u8) + 32) as char)),
        0xBA => Some(KeyCode::Char(';')),
        0xBB => Some(KeyCode::Char('=')),
        0xBC => Some(KeyCode::Char(',')),
        0xBD => Some(KeyCode::Char('-')),
        0xBE => Some(KeyCode::Char('.')),
        0xBF => Some(KeyCode::Char('/')),
        0xC0 => Some(KeyCode::Char('`')),
        0xDB => Some(KeyCode::Char('[')),
        0xDC => Some(KeyCode::Char('\\')),
        0xDD => Some(KeyCode::Char(']')),
        0xDE => Some(KeyCode::Char('\'')),
        _ => None,
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn decode_wm_char(
    code_unit: u16,
    pending_high_surrogate: &mut Option<u16>,
) -> Option<char> {
    if (0xD800..=0xDBFF).contains(&code_unit) {
        *pending_high_surrogate = Some(code_unit);
        return None;
    }
    if (0xDC00..=0xDFFF).contains(&code_unit) {
        let high = (*pending_high_surrogate).take()?;
        let ch = char::decode_utf16([high, code_unit]).next()?.ok()?;
        return (!ch.is_control()).then_some(ch);
    }
    *pending_high_surrogate = None;
    let ch = char::from_u32(u32::from(code_unit))?;
    (ch >= ' ' && ch != '\x7F').then_some(ch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rhi::Color;

    struct TestApp {
        events: Vec<WindowEvent>,
        frames: usize,
        last_tray: Option<TrayMenuState>,
    }

    impl WindowHostCallbacks for TestApp {
        fn on_event(&mut self, event: WindowEvent, handle: &mut WindowHandle) {
            if let WindowEvent::Tray(TrayAction::ToggleMiner) = event {
                let state = TrayMenuState {
                    status_line: "Miner: Running (12.4 kH/s)".to_owned(),
                    miner_running: true,
                    miner_label: "Stop Miner".to_owned(),
                    tooltip: "Credits — Mining".to_owned(),
                };
                handle.set_tray_state(state.clone());
                self.last_tray = Some(state);
            }
            if matches!(event, WindowEvent::CloseRequested) {
                handle.request_quit();
            }
            self.events.push(event);
        }

        fn on_frame(
            &mut self,
            fb: &mut SoftwareFramebuffer,
            dt_secs: f32,
            handle: &mut WindowHandle,
        ) {
            assert!(dt_secs > 0.0);
            self.frames += 1;
            fb.clear(Color::hex(0x094D8E));
            handle.set_pointer_cursor(true);
            handle.set_title("Credits — Updated");
        }
    }

    #[test]
    fn headless_window_delivers_events_updates_tray_and_renders_frames() {
        let cfg = WindowConfig {
            width: 64,
            height: 48,
            ..WindowConfig::default()
        };
        let scripted = vec![
            WindowEvent::MouseMove { x: 12.0, y: 24.0 },
            WindowEvent::Tray(TrayAction::ToggleMiner),
            WindowEvent::Resized {
                width: 80,
                height: 60,
                scale: 1.5,
            },
            WindowEvent::TextInput("∀".to_owned()),
        ];
        let mut app = TestApp {
            events: Vec::new(),
            frames: 0,
            last_tray: None,
        };
        let fb = run_headless_window(cfg, &scripted, 3, &mut app);
        assert_eq!(fb.width, 80);
        assert_eq!(fb.height, 60);
        assert_eq!(app.frames, 3);
        assert_eq!(app.events.len(), 5); // initial Resized + 4 scripted
        assert!(app.last_tray.as_ref().is_some_and(|t| t.miner_running));
        assert_eq!(fb.as_slice()[0], Color::hex(0x094D8E).to_argb_u32());
    }

    #[test]
    fn window_handle_pending_state_drains_cleanly() {
        let mut h = WindowHandle::new(true);
        assert!(h.is_visible());
        assert!(!h.quit_requested());
        assert!(h.take_redraw_requested());
        assert!(!h.take_redraw_requested());

        h.request_redraw();
        assert!(h.take_redraw_requested());

        h.set_title("Credits Test");
        assert_eq!(h.take_pending_title().as_deref(), Some("Credits Test"));
        assert_eq!(h.take_pending_title(), None);

        let tray = TrayMenuState {
            status_line: "Synced".to_owned(),
            miner_running: true,
            miner_label: "Stop Miner".to_owned(),
            tooltip: "Credits".to_owned(),
        };
        h.set_tray_state(tray.clone());
        assert_eq!(h.take_pending_tray_state(), Some(tray));
        assert_eq!(h.take_pending_tray_state(), None);

        h.hide_to_tray();
        assert!(!h.is_visible());
        assert_eq!(h.take_pending_visibility(), Some(false));

        h.show_window();
        assert!(h.is_visible());
        assert_eq!(h.take_pending_visibility(), Some(true));
        assert!(h.take_redraw_requested());

        h.set_pointer_cursor(true);
        assert!(h.wants_pointer_cursor());

        h.request_quit();
        assert!(h.quit_requested());
    }

    #[test]
    fn sanitize_and_win32_helpers_work() {
        assert_eq!(sanitize_app_id(""), "XcrCreditsDesktopV2");
        assert_eq!(sanitize_app_id("Credits/App 2!"), "CreditsApp2");
        assert_eq!(truncate_utf16_units("hello🦀world", 6), "hello");
        assert_eq!(truncate_utf16_units("hello🦀world", 7), "hello🦀");

        assert_eq!(translate_win32_vk(0x2E), Some(KeyCode::Delete));
        assert_eq!(translate_win32_vk(0x7B), Some(KeyCode::F12));
        assert_eq!(translate_win32_vk(u32::from(b'A')), Some(KeyCode::Char('a')));

        let mut hi = None;
        assert_eq!(decode_wm_char(0xD83D, &mut hi), None);
        assert_eq!(decode_wm_char(0xDE80, &mut hi), Some('🚀'));
        assert_eq!(decode_wm_char(0x001B, &mut hi), None);
    }
}
