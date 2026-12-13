// SPDX-License-Identifier: Apache-2.0
//! Native OS console geometry, raw non-blocking input/resize polling, secret prompt,
//! and zero-subprocess process inspection/termination (`kernel32` on Windows, `libc` on Unix).
//!
//! This is the ONLY crate in the `xcr-console` workspace permitted to use `unsafe_code`,
//! keeping all higher-level rendering, node, wallet, and UI crates `#![forbid(unsafe_code)]`.

mod ansi_input;
mod sanitize;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod win;

pub use sanitize::{
    is_unsafe_terminal_char, sanitize_terminal_preserve_spaces, sanitize_terminal_text,
};

use std::collections::VecDeque;
use std::io::{self, IsTerminal, Write};
use std::sync::Once;
use std::time::Duration;

use xcr_sdk::ZeroizingPassphrase;

/// Minimum usable layout dimensions even if a terminal reports tiny numbers.
pub const MIN_COLS: usize = 60;
pub const MIN_ROWS: usize = 20;
/// Fallback dimensions when stdout is not a live terminal (tests or pipes).
pub const DEFAULT_COLS: usize = 104;
pub const DEFAULT_ROWS: usize = 32;

/// Normalized keyboard input keys delivered to the 60-FPS TUI event loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    Left,
    Right,
    Up,
    Down,
    CtrlC,
}

/// Terminal input or viewport resize event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Key(Key),
    Resize(usize, usize),
}

/// Current terminal `(cols, rows)`.
///
/// Checks `CREDITS_TUI_SIZE` (`"COLSxROWS"` or `"COLS,ROWS"`), then native OS console window
/// dimensions, then `COLUMNS`/`LINES`, else `(104, 32)`, clamped to `(MIN_COLS, MIN_ROWS)`.
pub fn size() -> (usize, usize) {
    if let Some((c, r)) = env_override() {
        return (c.max(MIN_COLS), r.max(MIN_ROWS));
    }
    if let Some((c, r)) = os_size()
        && c > 0
        && r > 0
    {
        return (c.max(MIN_COLS), r.max(MIN_ROWS));
    }
    let cols = std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_COLS);
    let rows = std::env::var("LINES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_ROWS);
    (cols.max(MIN_COLS), rows.max(MIN_ROWS))
}

fn env_override() -> Option<(usize, usize)> {
    let raw = std::env::var("CREDITS_TUI_SIZE").ok()?;
    let (w, h) = raw.split_once(['x', 'X', ','])?;
    Some((w.trim().parse().ok()?, h.trim().parse().ok()?))
}

/// Switches on UTF-8 code pages and ANSI virtual-terminal output once per process.
pub fn init_console() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        #[cfg(windows)]
        win::enable_vt_and_utf8();
    });
}

/// Returns `true` when both `stdout` and `stdin` are attached to an interactive terminal.
pub fn is_interactive_tty() -> bool {
    io::stdout().is_terminal() && io::stdin().is_terminal()
}

/// RAII guard for the alternate screen buffer, hidden cursor, and non-blocking raw input mode.
pub struct RawSession {
    active: bool,
    queue: VecDeque<Event>,
    #[cfg(windows)]
    win_state: Option<win::SavedConsole>,
    #[cfg(windows)]
    high_surrogate: Option<u16>,
    #[cfg(unix)]
    unix_state: Option<unix::SavedTermios>,
    #[cfg(unix)]
    unix_decoder: ansi_input::UnixInputDecoder,
    #[cfg(unix)]
    last_size: (usize, usize),
}

impl RawSession {
    /// Enters raw full-screen mode when `enable_fullscreen && is_interactive_tty()`.
    pub fn enter(enable_fullscreen: bool) -> Self {
        #[cfg(windows)]
        win::snapshot_initial_console();
        init_console();
        let want_active = enable_fullscreen && is_interactive_tty();
        if !want_active {
            return Self {
                active: false,
                queue: VecDeque::new(),
                #[cfg(windows)]
                win_state: None,
                #[cfg(windows)]
                high_surrogate: None,
                #[cfg(unix)]
                unix_state: None,
                #[cfg(unix)]
                unix_decoder: ansi_input::UnixInputDecoder::new(),
                #[cfg(unix)]
                last_size: size(),
            };
        }

        #[cfg(windows)]
        let win_state = win::enter_raw_mode();

        #[cfg(unix)]
        let unix_state = unix::enter_raw_mode();

        print!("\x1b[?1049h\x1b[2J\x1b[H\x1b[?25l");
        let _ = io::stdout().flush();

        Self {
            active: true,
            queue: VecDeque::with_capacity(32),
            #[cfg(windows)]
            win_state,
            #[cfg(windows)]
            high_surrogate: None,
            #[cfg(unix)]
            unix_state,
            #[cfg(unix)]
            unix_decoder: ansi_input::UnixInputDecoder::new(),
            #[cfg(unix)]
            last_size: size(),
        }
    }

    /// Polls for the next keyboard or window-resize event up to `timeout`.
    pub fn poll_event(&mut self, timeout: Duration) -> Option<Event> {
        if let Some(ev) = self.queue.pop_front() {
            return Some(ev);
        }
        if !self.active {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            return None;
        }

        #[cfg(windows)]
        {
            if let Some(ref saved) = self.win_state {
                win::poll_console_events(
                    saved.stdin_handle,
                    timeout,
                    &mut self.high_surrogate,
                    &mut self.queue,
                );
            } else if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            self.queue.pop_front()
        }

        #[cfg(unix)]
        {
            let cur_size = size();
            if cur_size != self.last_size {
                self.last_size = cur_size;
                push_coalesced_resize(&mut self.queue, cur_size.0, cur_size.1);
                if let Some(ev) = self.queue.pop_front() {
                    return Some(ev);
                }
            }
            if let Some(ref saved) = self.unix_state {
                unix::poll_tty_events(saved.fd, timeout, &mut self.unix_decoder, &mut self.queue);
            } else if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            let after_size = size();
            if after_size != self.last_size {
                self.last_size = after_size;
                push_coalesced_resize(&mut self.queue, after_size.0, after_size.1);
            }
            self.queue.pop_front()
        }

        #[cfg(not(any(windows, unix)))]
        {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(50)));
            }
            None
        }
    }
}

impl Drop for RawSession {
    fn drop(&mut self) {
        if self.active {
            // Emit alternate-screen & cursor restore BEFORE restoring console output mode so
            // VT escape processing is still enabled on Windows.
            print!("\x1b[0m\x1b[?25h\x1b[?1049l");
            let _ = io::stdout().flush();
        }
        #[cfg(windows)]
        if let Some(saved) = self.win_state.take() {
            win::restore_raw_mode(saved);
        }
        #[cfg(unix)]
        if let Some(saved) = self.unix_state.take() {
            unix::restore_raw_mode(saved);
        }
    }
}

pub(crate) fn push_coalesced_resize(queue: &mut VecDeque<Event>, cols: usize, rows: usize) {
    if let Some(Event::Resize(c, r)) = queue.back_mut() {
        *c = cols;
        *r = rows;
    } else {
        queue.push_back(Event::Resize(cols, rows));
    }
}

/// Reads a single passphrase line for non-TUI CLI subcommands (`address` / `balance`) without
/// spawning `powershell.exe` or `stty`, and without copying secret bytes through `BufReader`.
/// Echo is suppressed via native console modes and always restored by an RAII guard and
/// Ctrl-C/signal handlers; temporary byte buffers are wiped before returning.
pub fn read_secret_line_plain(prompt: &str) -> Option<ZeroizingPassphrase> {
    if !io::stdin().is_terminal() {
        #[cfg(windows)]
        let raw = win::read_stdin_line()?;
        #[cfg(unix)]
        let raw = unix::read_fd0_line()?;
        #[cfg(not(any(windows, unix)))]
        let raw = {
            use std::io::BufRead;
            let mut buf = Vec::new();
            match io::stdin().lock().read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => {
                    xcr_secrets::wipe_vec(&mut buf);
                    return None;
                }
                Ok(_) => buf,
            }
        };
        return trim_line_zeroizing(raw);
    }

    #[cfg(windows)]
    win::snapshot_initial_console();
    init_console();
    let prompt_to_stdout = io::stdout().is_terminal();
    if !prompt.is_empty() {
        if prompt_to_stdout {
            print!("{prompt}");
            let _ = io::stdout().flush();
        } else {
            eprint!("{prompt}");
            let _ = io::stderr().flush();
        }
    }

    #[cfg(windows)]
    let res = win::read_no_echo_line();
    #[cfg(unix)]
    let res = unix::read_no_echo_line();
    #[cfg(not(any(windows, unix)))]
    let res: Option<Vec<u8>> = None;

    if prompt_to_stdout {
        println!();
    } else {
        eprintln!();
    }

    let raw = res?;
    trim_line_zeroizing(raw)
}

fn trim_line_zeroizing(mut raw: Vec<u8>) -> Option<ZeroizingPassphrase> {
    let parsed = std::str::from_utf8(&raw)
        .ok()
        .map(|s| ZeroizingPassphrase::new(s.trim_end_matches(&['\r', '\n'][..]).to_owned()));
    xcr_secrets::wipe_vec(&mut raw);
    parsed
}

/// Returns the executable image name for a live process `pid`, or `None` if `pid` is not alive.
/// Never spawns `tasklist.exe` or `/bin/kill`.
pub fn process_image_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        win::process_image_name(pid)
    }
    #[cfg(unix)]
    {
        unix::process_image_name(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        None
    }
}

/// Signals/terminates `pid` directly via native OS APIs without spawning `taskkill.exe` or `/bin/kill`.
pub fn terminate_process(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        win::terminate_process(pid)
    }
    #[cfg(unix)]
    {
        unix::terminate_process(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        false
    }
}

fn os_size() -> Option<(usize, usize)> {
    #[cfg(windows)]
    {
        win::query_size()
    }
    #[cfg(unix)]
    {
        unix::query_size()
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_clamps_to_minimums_and_self_process_image_resolves() {
        let (c, r) = size();
        assert!(c >= MIN_COLS);
        assert!(r >= MIN_ROWS);

        let me = process_image_name(std::process::id());
        assert!(me.is_some_and(|s| !s.is_empty()));
        assert_eq!(process_image_name(0), None);
        assert_eq!(process_image_name(u32::MAX), None);
    }

    #[test]
    fn trim_line_zeroizing_preserves_leading_and_trailing_passphrase_spaces() {
        let pass = trim_line_zeroizing(b"  correct horse  \r\n".to_vec()).expect("valid utf8");
        assert_eq!(pass.as_str(), "  correct horse  ");
        let lf = trim_line_zeroizing(b" lead\n".to_vec()).expect("valid utf8");
        assert_eq!(lf.as_str(), " lead");
    }
}
