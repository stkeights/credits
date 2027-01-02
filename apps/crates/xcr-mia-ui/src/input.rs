//! Immediate-mode UI input tracking, FNV-1a 64-bit widget ID hashing, scroll offsets,
//! keyboard/text event queues, and pointer/focus state management.

use std::collections::HashMap;

use xcr_mia_gpu::{KeyCode, Modifiers, MouseButton, WindowEvent};

/// Stable 64-bit identifier for interactive widgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WidgetId(pub u64);

/// Computes a deterministic 64-bit FNV-1a hash from `label`.
#[must_use]
pub fn hash_id(label: &str) -> u64 {
    const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01B3;
    let mut hash = FNV_OFFSET;
    for byte in label.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Combines a parent scope hash with a child label using FNV-1a mixing.
#[must_use]
pub fn hash_scoped_id(scope: u64, label: &str) -> u64 {
    const FNV_PRIME: u64 = 0x0100_0000_01B3;
    let mut hash = scope ^ hash_id(label);
    hash = hash.wrapping_mul(FNV_PRIME);
    hash
}

/// Per-frame and retained pointer, keyboard, scroll, and focus state consumed by [`crate::builder::Ui`].
#[derive(Debug, Default)]
pub struct UiInputState {
    /// Current pointer X position in logical/physical pixels.
    pub pointer_x: f32,
    /// Current pointer Y position in logical/physical pixels.
    pub pointer_y: f32,
    /// `true` while the primary (left) mouse button is held down.
    pub mouse_down: bool,
    /// `true` on the single frame the primary (left) mouse button transitioned to pressed.
    pub mouse_just_pressed: bool,
    /// `true` on the single frame the primary (left) mouse button transitioned to released.
    pub mouse_just_released: bool,
    /// `true` while the secondary (right) mouse button is held down.
    pub right_mouse_down: bool,
    /// `true` on the single frame the secondary (right) mouse button transitioned to pressed.
    pub right_mouse_just_pressed: bool,
    /// `true` on the single frame the secondary (right) mouse button transitioned to released.
    pub right_mouse_just_released: bool,
    /// Accumulated vertical scroll wheel delta for the current frame (positive = scroll up, negative = scroll down).
    pub scroll_delta_y: f32,
    /// Currently keyboard-focused interactive widget, if any.
    pub focused_widget: Option<WidgetId>,
    /// Currently pointer-hovered interactive widget, updated during frame build.
    pub hovered_widget: Option<WidgetId>,
    /// Accumulated time (in seconds) since last caret reset for blinking cursor animation.
    pub cursor_blink_time: f32,
    /// Key press events collected since the last [`Self::end_frame`].
    pub key_events: Vec<(KeyCode, Modifiers)>,
    /// UTF-8 text input chunks collected since the last [`Self::end_frame`].
    pub text_events: Vec<String>,
    /// Retained vertical scroll offset (in pixels, `>= 0.0`) keyed by scrollable container ID.
    pub scroll_offsets: HashMap<u64, f32>,
    /// Set to `true` during frame build whenever the pointer hovers a clickable/interactive widget.
    pub want_pointer_cursor: bool,

    // Internal retained interaction tracking.
    pub(crate) input_stream: Vec<InputStreamEvent>,
    pub(crate) active_widget: Option<WidgetId>,
    pub(crate) right_active_widget: Option<WidgetId>,
    pub(crate) caret_positions: HashMap<u64, usize>,
    pub(crate) select_all_widget: Option<WidgetId>,
    pub(crate) clicked_focusable_this_frame: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum InputStreamEvent {
    Key(KeyCode, Modifiers),
    Text(String),
}

impl UiInputState {
    /// Creates a clean initial [`UiInputState`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current pointer `(x, y)` coordinates.
    #[must_use]
    pub const fn pointer(&self) -> (f32, f32) {
        (self.pointer_x, self.pointer_y)
    }

    /// Feeds a raw [`WindowEvent`] from `xcr-mia-gpu` into this input state.
    pub fn feed_event(&mut self, event: &WindowEvent) {
        match event {
            WindowEvent::MouseMove { x, y } => {
                self.pointer_x = *x;
                self.pointer_y = *y;
            }
            WindowEvent::MouseDown { button, x, y, .. } => {
                self.pointer_x = *x;
                self.pointer_y = *y;
                match button {
                    MouseButton::Left => {
                        self.mouse_down = true;
                        self.mouse_just_pressed = true;
                    }
                    MouseButton::Right => {
                        self.right_mouse_down = true;
                        self.right_mouse_just_pressed = true;
                    }
                    MouseButton::Middle => {}
                }
            }
            WindowEvent::MouseUp { button, x, y, .. } => {
                self.pointer_x = *x;
                self.pointer_y = *y;
                match button {
                    MouseButton::Left => {
                        self.mouse_down = false;
                        self.mouse_just_released = true;
                    }
                    MouseButton::Right => {
                        self.right_mouse_down = false;
                        self.right_mouse_just_released = true;
                    }
                    MouseButton::Middle => {}
                }
            }
            WindowEvent::MouseWheel { dy, x, y, .. } => {
                self.pointer_x = *x;
                self.pointer_y = *y;
                self.scroll_delta_y += *dy;
            }
            WindowEvent::KeyDown { key, modifiers } => {
                self.key_events.push((*key, *modifiers));
                self.input_stream
                    .push(InputStreamEvent::Key(*key, *modifiers));
                self.cursor_blink_time = 0.0;
            }
            WindowEvent::TextInput(text) => {
                if !text.is_empty() {
                    self.text_events.push(text.clone());
                    self.input_stream.push(InputStreamEvent::Text(text.clone()));
                    self.cursor_blink_time = 0.0;
                }
            }
            WindowEvent::FocusChanged(false) => {
                self.mouse_down = false;
                self.right_mouse_down = false;
                self.active_widget = None;
                self.right_active_widget = None;
            }
            WindowEvent::FocusChanged(true)
            | WindowEvent::KeyUp { .. }
            | WindowEvent::Resized { .. }
            | WindowEvent::CloseRequested
            | WindowEvent::Tray(_)
            | WindowEvent::ShowRequested
            | WindowEvent::SystemShutdown => {}
        }
    }

    /// Advances frame-level timers and resets per-frame hit-test indicators.
    pub fn begin_frame(&mut self, dt_secs: f32) {
        let dt = if dt_secs.is_finite() && dt_secs >= 0.0 {
            dt_secs.min(0.25)
        } else {
            0.0
        };
        self.cursor_blink_time = (self.cursor_blink_time + dt) % 1.0;
        self.hovered_widget = None;
        self.want_pointer_cursor = false;
        self.clicked_focusable_this_frame = false;
    }

    /// Clears single-frame edge triggers and event queues after the frame completes.
    pub fn end_frame(&mut self) {
        if self.mouse_just_pressed && !self.clicked_focusable_this_frame {
            self.focused_widget = None;
            self.select_all_widget = None;
        }
        if self.mouse_just_released {
            self.active_widget = None;
        }
        if self.right_mouse_just_released {
            self.right_active_widget = None;
        }
        self.mouse_just_pressed = false;
        self.mouse_just_released = false;
        self.right_mouse_just_pressed = false;
        self.right_mouse_just_released = false;
        self.scroll_delta_y = 0.0;
        self.key_events.clear();
        self.text_events.clear();
        self.input_stream.clear();
    }

    /// Returns `true` when the blinking text caret should currently be drawn visible.
    #[must_use]
    pub fn caret_visible(&self) -> bool {
        self.cursor_blink_time < 0.55
    }

    /// Sets the scroll offset for `scroll_id` explicitly.
    pub fn set_scroll_offset(&mut self, scroll_id: u64, offset: f32) {
        self.scroll_offsets.insert(scroll_id, offset.max(0.0));
    }

    /// Returns the current scroll offset for `scroll_id` (`0.0` if unset).
    #[must_use]
    pub fn scroll_offset(&self, scroll_id: u64) -> f32 {
        self.scroll_offsets.get(&scroll_id).copied().unwrap_or(0.0)
    }
}
