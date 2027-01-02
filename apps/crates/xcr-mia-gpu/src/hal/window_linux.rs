// SPDX-License-Identifier: AGPL-3.0-only
//! 100% safe (`#[forbid(unsafe_code)]`), zero-dependency Linux desktop window, system tray,
//! single-instance activation, and clipboard HAL:
//! - Pure-Rust X11 wire client over `/tmp/.X11-unix/X<n>` (or TCP fallback) with `~/.Xauthority`
//!   `MIT-MAGIC-COOKIE-1` authentication and chunked 32-bit `PutImage` blitting.
//! - `WM_DELETE_WINDOW` hide-to-tray (`UnmapWindow`/`MapWindow`) and `_NET_WM_ICON`.
//! - Per-user Unix domain socket single-instance focus (`focus_existing_instance`).
//! - Best-effort background D-Bus `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` tray.
//! - Best-effort clipboard via `wl-paste`/`wl-copy`/`xclip`/`xsel`.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use crate::hal::icon::generate_credits_icon_rgba;
use crate::hal::window::{
    KeyCode, Modifiers, MouseButton, TrayAction, TrayMenuState, WindowConfig, WindowEvent,
    WindowHandle, WindowHostCallbacks, sanitize_app_id,
};
use crate::rhi::SoftwareFramebuffer;

// ── Single-Instance Unix Domain Socket ─────────────────────────────────────────────────────────

fn current_uid_string() -> String {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && let Some(uid) = rest.split_whitespace().next()
                && !uid.is_empty()
            {
                return uid.to_owned();
            }
        }
    }
    std::env::var("USER").unwrap_or_else(|_| "user".to_owned())
}

fn instance_socket_path(app_id: &str) -> PathBuf {
    let base = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let clean = sanitize_app_id(app_id);
    base.join(format!("{clean}-{}.sock", current_uid_string()))
}

pub(crate) fn focus_existing_instance(app_id: &str) -> bool {
    let path = instance_socket_path(app_id);
    if !path.exists() {
        return false;
    }
    match UnixStream::connect(&path) {
        Ok(mut stream) => {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
            stream.write_all(b"SHOW\n").is_ok() && stream.flush().is_ok()
        }
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            false
        }
    }
}

// ── Best-Effort Clipboard via wl-clipboard / xclip / xsel ─────────────────────────────────────

pub(crate) fn clipboard_get_text() -> Option<String> {
    let candidates: &[(&str, &[&str])] = &[
        ("wl-paste", &["--no-newline"]),
        ("xclip", &["-o", "-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--output"]),
    ];
    for &(bin, args) in candidates {
        if let Ok(output) = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            && output.status.success()
        {
            return Some(String::from_utf8_lossy(&output.stdout).into_owned());
        }
    }
    None
}

pub(crate) fn clipboard_set_text(text: &str) -> bool {
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-i", "-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    for &(bin, args) in candidates {
        if let Ok(mut child) = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let wrote = child
                .stdin
                .take()
                .is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
            if wrote && child.wait().is_ok_and(|st| st.success()) {
                return true;
            }
        }
    }
    false
}

// ── Pure-Rust X11 Wire Client ──────────────────────────────────────────────────────────────────

enum X11Transport {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl X11Transport {
    fn set_nonblocking(&self, nb: bool) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.set_nonblocking(nb),
            Self::Tcp(s) => s.set_nonblocking(nb),
        }
    }
}

impl Read for X11Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for X11Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

fn parse_display_env(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    let (host, rest) = trimmed.rsplit_once(':')?;
    let disp_str = rest.split('.').next()?;
    let disp_num: u16 = disp_str.parse().ok()?;
    let host_clean = host.strip_prefix("unix/").unwrap_or(host);
    Some((host_clean.to_owned(), disp_num))
}

fn read_xauthority_cookie(display_num: u16) -> Option<(Vec<u8>, Vec<u8>)> {
    let auth_path = std::env::var("XAUTHORITY")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".Xauthority"))
        })?;
    let bytes = std::fs::read(auth_path).ok()?;
    let target_disp = display_num.to_string();
    let mut off = 0usize;
    let mut fallback: Option<(Vec<u8>, Vec<u8>)> = None;

    while off + 2 <= bytes.len() {
        let _family = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
        off += 2;
        let read_vec = |o: &mut usize| -> Option<Vec<u8>> {
            if *o + 2 > bytes.len() {
                return None;
            }
            let n = u16::from_be_bytes([bytes[*o], bytes[*o + 1]]) as usize;
            *o += 2;
            if *o + n > bytes.len() {
                return None;
            }
            let v = bytes[*o..*o + n].to_vec();
            *o += n;
            Some(v)
        };
        let _addr = read_vec(&mut off)?;
        let number = read_vec(&mut off)?;
        let name = read_vec(&mut off)?;
        let data = read_vec(&mut off)?;
        if name == b"MIT-MAGIC-COOKIE-1" {
            if number == target_disp.as_bytes() || number.is_empty() {
                return Some((name, data));
            }
            if fallback.is_none() {
                fallback = Some((name, data));
            }
        }
    }
    fallback
}

#[inline]
const fn pad4(n: usize) -> usize {
    (4 - (n % 4)) % 4
}

struct X11Client {
    stream: X11Transport,
    rid_base: u32,
    rid_mask: u32,
    next_rid: u32,
    root: u32,
    root_visual: u32,
    root_depth: u8,
    max_req_words: usize,
    min_keycode: u8,
    max_keycode: u8,
    keymap: HashMap<u8, [u32; 2]>,
    window: u32,
    gc: u32,
    atom_wm_protocols: u32,
    atom_wm_delete_window: u32,
    atom_net_wm_name: u32,
    atom_utf8_string: u32,
    read_buf: Vec<u8>,
    blit_scratch: Vec<u8>,
}

impl X11Client {
    fn connect() -> io::Result<Self> {
        let display = std::env::var("DISPLAY").map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "DISPLAY environment variable is unset",
            )
        })?;
        let (host, disp_num) = parse_display_env(&display).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid DISPLAY specification")
        })?;

        let mut stream = if host.is_empty() || host == "localhost" {
            let sock = format!("/tmp/.X11-unix/X{disp_num}");
            if let Ok(u) = UnixStream::connect(&sock) {
                X11Transport::Unix(u)
            } else {
                let tcp = TcpStream::connect(("127.0.0.1", 6000u16.saturating_add(disp_num)))?;
                X11Transport::Tcp(tcp)
            }
        } else {
            let tcp = TcpStream::connect((host.as_str(), 6000u16.saturating_add(disp_num)))?;
            X11Transport::Tcp(tcp)
        };

        let (auth_name, auth_data) = read_xauthority_cookie(disp_num).unwrap_or_default();
        let mut setup = Vec::with_capacity(12 + auth_name.len() + auth_data.len() + 8);
        setup.push(b'l'); // little-endian
        setup.push(0);
        setup.extend_from_slice(&11u16.to_le_bytes());
        setup.extend_from_slice(&0u16.to_le_bytes());
        setup.extend_from_slice(&(auth_name.len() as u16).to_le_bytes());
        setup.extend_from_slice(&(auth_data.len() as u16).to_le_bytes());
        setup.extend_from_slice(&0u16.to_le_bytes());
        setup.extend_from_slice(&auth_name);
        setup.resize(setup.len() + pad4(auth_name.len()), 0);
        setup.extend_from_slice(&auth_data);
        setup.resize(setup.len() + pad4(auth_data.len()), 0);
        stream.write_all(&setup)?;
        stream.flush()?;

        let mut hdr = [0u8; 8];
        stream.read_exact(&mut hdr)?;
        if hdr[0] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "X11 server rejected connection setup",
            ));
        }
        let body_words = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        let mut body = vec![0u8; body_words * 4];
        stream.read_exact(&mut body)?;
        if body.len() < 40 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated X11 setup reply",
            ));
        }

        let rid_base = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        let rid_mask = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        let vendor_len = u16::from_le_bytes([body[16], body[17]]) as usize;
        let max_req_words = u16::from_le_bytes([body[18], body[19]]) as usize;
        let num_formats = body[21] as usize;
        let min_keycode = body[26];
        let max_keycode = body[27];

        let screens_off = 32 + vendor_len + pad4(vendor_len) + num_formats * 8;
        if screens_off + 40 > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing X11 root screen descriptor",
            ));
        }
        let root = u32::from_le_bytes([
            body[screens_off],
            body[screens_off + 1],
            body[screens_off + 2],
            body[screens_off + 3],
        ]);
        let root_visual = u32::from_le_bytes([
            body[screens_off + 32],
            body[screens_off + 33],
            body[screens_off + 34],
            body[screens_off + 35],
        ]);
        let root_depth = body[screens_off + 38];

        let mut client = Self {
            stream,
            rid_base,
            rid_mask,
            next_rid: 1,
            root,
            root_visual,
            root_depth,
            max_req_words: max_req_words.max(4096),
            min_keycode,
            max_keycode,
            keymap: HashMap::new(),
            window: 0,
            gc: 0,
            atom_wm_protocols: 0,
            atom_wm_delete_window: 0,
            atom_net_wm_name: 0,
            atom_utf8_string: 0,
            read_buf: Vec::with_capacity(4096),
            blit_scratch: Vec::new(),
        };
        client.load_keyboard_mapping()?;
        Ok(client)
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.rid_base | (self.next_rid & self.rid_mask);
        self.next_rid = self.next_rid.wrapping_add(1);
        id
    }

    fn read_reply_blocking(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let mut pkt = [0u8; 32];
            self.stream.read_exact(&mut pkt)?;
            match pkt[0] {
                1 => {
                    let extra_words =
                        u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) as usize;
                    let mut out = Vec::with_capacity(32 + extra_words * 4);
                    out.extend_from_slice(&pkt);
                    if extra_words > 0 {
                        let start = out.len();
                        out.resize(start + extra_words * 4, 0);
                        self.stream.read_exact(&mut out[start..])?;
                    }
                    return Ok(out);
                }
                0 => return Err(io::Error::other(format!("X11 error code {}", pkt[1]))),
                _ => self.read_buf.extend_from_slice(&pkt),
            }
        }
    }

    fn intern_atom(&mut self, name: &str) -> io::Result<u32> {
        let bytes = name.as_bytes();
        let pad = pad4(bytes.len());
        let len_words = ((8 + bytes.len() + pad) / 4) as u16;
        let mut req = Vec::with_capacity((len_words as usize) * 4);
        req.push(16); // InternAtom
        req.push(0); // only_if_exists = false
        req.extend_from_slice(&len_words.to_le_bytes());
        req.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(bytes);
        req.resize(req.len() + pad, 0);
        self.stream.write_all(&req)?;
        self.stream.flush()?;
        let rep = self.read_reply_blocking()?;
        Ok(u32::from_le_bytes([rep[8], rep[9], rep[10], rep[11]]))
    }

    fn load_keyboard_mapping(&mut self) -> io::Result<()> {
        let count = self
            .max_keycode
            .saturating_sub(self.min_keycode)
            .saturating_add(1);
        let mut req = [0u8; 8];
        req[0] = 101; // GetKeyboardMapping
        req[2..4].copy_from_slice(&2u16.to_le_bytes());
        req[4] = self.min_keycode;
        req[5] = count;
        self.stream.write_all(&req)?;
        self.stream.flush()?;
        let rep = self.read_reply_blocking()?;
        let syms_per_code = rep[1] as usize;
        if syms_per_code == 0 {
            return Ok(());
        }
        let data = &rep[32..];
        for i in 0..usize::from(count) {
            let base = i * syms_per_code * 4;
            if base + 4 > data.len() {
                break;
            }
            let unshifted = u32::from_le_bytes([
                data[base],
                data[base + 1],
                data[base + 2],
                data[base + 3],
            ]);
            let shifted = if syms_per_code >= 2 && base + 8 <= data.len() {
                u32::from_le_bytes([
                    data[base + 4],
                    data[base + 5],
                    data[base + 6],
                    data[base + 7],
                ])
            } else {
                0
            };
            self.keymap
                .insert(self.min_keycode.saturating_add(i as u8), [unshifted, shifted]);
        }
        Ok(())
    }

    fn change_property(
        &mut self,
        window: u32,
        prop: u32,
        ty: u32,
        format: u8,
        data: &[u8],
    ) -> io::Result<()> {
        let unit = match format {
            8 => 1,
            16 => 2,
            32 => 4,
            _ => return Ok(()),
        };
        let n_items = (data.len() / unit) as u32;
        let pad = pad4(data.len());
        let len_words = ((24 + data.len() + pad) / 4) as u16;
        let mut req = Vec::with_capacity((len_words as usize) * 4);
        req.push(18); // ChangeProperty
        req.push(0); // Replace
        req.extend_from_slice(&len_words.to_le_bytes());
        req.extend_from_slice(&window.to_le_bytes());
        req.extend_from_slice(&prop.to_le_bytes());
        req.extend_from_slice(&ty.to_le_bytes());
        req.push(format);
        req.extend_from_slice(&[0u8; 3]);
        req.extend_from_slice(&n_items.to_le_bytes());
        req.extend_from_slice(data);
        req.resize(req.len() + pad, 0);
        self.write_all_nonblocking(&req)
    }

    fn create_window_and_map(&mut self, config: &WindowConfig) -> io::Result<()> {
        let win = self.alloc_id();
        let gc = self.alloc_id();
        self.window = win;
        self.gc = gc;

        let width = config.width.clamp(1, u32::from(u16::MAX)) as u16;
        let height = config.height.clamp(1, u32::from(u16::MAX)) as u16;

        let event_mask: u32 = 0x0000_0001 // KeyPress
            | 0x0000_0002 // KeyRelease
            | 0x0000_0004 // ButtonPress
            | 0x0000_0008 // ButtonRelease
            | 0x0000_0040 // PointerMotion
            | 0x0000_8000 // Exposure
            | 0x0002_0000 // StructureNotify
            | 0x0020_0000; // FocusChange
        let value_mask: u32 = 0x0000_0002 | 0x0000_0800; // CWBackPixel | CWEventMask

        let mut req = Vec::with_capacity(40);
        req.push(1); // CreateWindow
        req.push(self.root_depth);
        req.extend_from_slice(&10u16.to_le_bytes());
        req.extend_from_slice(&win.to_le_bytes());
        req.extend_from_slice(&self.root.to_le_bytes());
        req.extend_from_slice(&80i16.to_le_bytes());
        req.extend_from_slice(&60i16.to_le_bytes());
        req.extend_from_slice(&width.to_le_bytes());
        req.extend_from_slice(&height.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(&1u16.to_le_bytes()); // InputOutput
        req.extend_from_slice(&self.root_visual.to_le_bytes());
        req.extend_from_slice(&value_mask.to_le_bytes());
        req.extend_from_slice(&0x000B_0F19u32.to_le_bytes());
        req.extend_from_slice(&event_mask.to_le_bytes());
        self.stream.write_all(&req)?;

        // CreateGC (opcode 55)
        let mut gc_req = [0u8; 16];
        gc_req[0] = 55;
        gc_req[2..4].copy_from_slice(&4u16.to_le_bytes());
        gc_req[4..8].copy_from_slice(&gc.to_le_bytes());
        gc_req[8..12].copy_from_slice(&win.to_le_bytes());
        self.stream.write_all(&gc_req)?;

        self.atom_wm_protocols = self.intern_atom("WM_PROTOCOLS")?;
        self.atom_wm_delete_window = self.intern_atom("WM_DELETE_WINDOW")?;
        self.atom_net_wm_name = self.intern_atom("_NET_WM_NAME")?;
        self.atom_utf8_string = self.intern_atom("UTF8_STRING")?;
        let atom_net_wm_icon = self.intern_atom("_NET_WM_ICON")?;

        self.set_title(&config.title)?;
        let app_class = sanitize_app_id(&config.app_id);
        let mut wm_class = Vec::with_capacity(app_class.len() * 2 + 2);
        wm_class.extend_from_slice(app_class.as_bytes());
        wm_class.push(0);
        wm_class.extend_from_slice(app_class.as_bytes());
        wm_class.push(0);
        self.change_property(win, 67 /* WM_CLASS */, 31 /* STRING */, 8, &wm_class)?;

        // WM_NORMAL_HINTS (atom 40, WM_SIZE_HINTS = 41): enforce PMinSize (1 << 4 = 16).
        let mut hints = [0u32; 18];
        hints[0] = 16; // PMinSize
        hints[5] = config.min_width.max(320);
        hints[6] = config.min_height.max(240);
        let mut hints_bytes = Vec::with_capacity(72);
        for word in hints {
            hints_bytes.extend_from_slice(&word.to_le_bytes());
        }
        self.change_property(win, 40, 41, 32, &hints_bytes)?;

        self.change_property(
            win,
            self.atom_wm_protocols,
            4, // ATOM
            32,
            &self.atom_wm_delete_window.to_le_bytes(),
        )?;

        self.set_window_icon(atom_net_wm_icon)?;
        self.map_window()?;
        self.stream.flush()?;
        self.stream.set_nonblocking(true)?;
        Ok(())
    }

    fn set_title(&mut self, title: &str) -> io::Result<()> {
        self.change_property(self.window, 39 /* WM_NAME */, 31 /* STRING */, 8, title.as_bytes())?;
        self.change_property(
            self.window,
            self.atom_net_wm_name,
            self.atom_utf8_string,
            8,
            title.as_bytes(),
        )?;
        let _ = self.stream.flush();
        Ok(())
    }

    fn set_window_icon(&mut self, atom_net_wm_icon: u32) -> io::Result<()> {
        let size = 32u32;
        let rgba = generate_credits_icon_rgba(size);
        let mut bytes = Vec::with_capacity((2 + (size as usize) * (size as usize)) * 4);
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        for px in rgba.as_chunks::<4>().0 {
            let word = (u32::from(px[3]) << 24)
                | (u32::from(px[0]) << 16)
                | (u32::from(px[1]) << 8)
                | u32::from(px[2]);
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        self.change_property(self.window, atom_net_wm_icon, 6 /* CARDINAL */, 32, &bytes)
    }

    fn map_window(&mut self) -> io::Result<()> {
        let mut req = [0u8; 8];
        req[0] = 8; // MapWindow
        req[2..4].copy_from_slice(&2u16.to_le_bytes());
        req[4..8].copy_from_slice(&self.window.to_le_bytes());
        self.write_all_nonblocking(&req)?;

        let mut cfg = [0u8; 16];
        cfg[0] = 12; // ConfigureWindow
        cfg[2..4].copy_from_slice(&4u16.to_le_bytes());
        cfg[4..8].copy_from_slice(&self.window.to_le_bytes());
        cfg[8..10].copy_from_slice(&0x0040u16.to_le_bytes()); // StackMode
        cfg[12..16].copy_from_slice(&0u32.to_le_bytes()); // Above
        self.write_all_nonblocking(&cfg)?;
        let _ = self.stream.flush();
        Ok(())
    }

    fn unmap_window(&mut self) -> io::Result<()> {
        let mut req = [0u8; 8];
        req[0] = 10; // UnmapWindow
        req[2..4].copy_from_slice(&2u16.to_le_bytes());
        req[4..8].copy_from_slice(&self.window.to_le_bytes());
        self.write_all_nonblocking(&req)?;
        let _ = self.stream.flush();
        Ok(())
    }

    fn present_framebuffer(&mut self, fb: &SoftwareFramebuffer) -> io::Result<()> {
        let width = fb.width.min(u32::from(u16::MAX)) as u16;
        let height = fb.height.min(u32::from(u16::MAX)) as u16;
        if width == 0 || height == 0 {
            return Ok(());
        }
        let w_usize = usize::from(width);
        let h_usize = usize::from(height);
        let row_bytes = w_usize * 4;
        let max_payload = (self.max_req_words.saturating_sub(8) * 4).min(60_000);
        let max_rows_per_req = (max_payload / row_bytes.max(1)).max(1).min(h_usize);

        self.blit_scratch.resize(max_rows_per_req * row_bytes, 0);

        let mut sent_rows = 0usize;
        while sent_rows < h_usize {
            let batch_rows = (h_usize - sent_rows).min(max_rows_per_req);
            let slice_len = batch_rows * row_bytes;
            let mut dst_off = 0usize;
            for r in sent_rows..sent_rows + batch_rows {
                let row_start = r.saturating_mul(fb.width as usize);
                let row_end = row_start.saturating_add(w_usize);
                if let Some(row) = fb.pixels.get(row_start..row_end) {
                    for &argb in row {
                        // Little-endian X11 ZPixmap BGRX/BGRA order matches `argb.to_le_bytes()`.
                        let bytes = argb.to_le_bytes();
                        self.blit_scratch[dst_off..dst_off + 4].copy_from_slice(&bytes);
                        dst_off += 4;
                    }
                } else {
                    self.blit_scratch[dst_off..dst_off + row_bytes].fill(0);
                    dst_off += row_bytes;
                }
            }

            let len_words = ((24 + slice_len) / 4) as u16;
            let mut hdr = [0u8; 24];
            hdr[0] = 72; // PutImage
            hdr[1] = 2; // ZPixmap
            hdr[2..4].copy_from_slice(&len_words.to_le_bytes());
            hdr[4..8].copy_from_slice(&self.window.to_le_bytes());
            hdr[8..12].copy_from_slice(&self.gc.to_le_bytes());
            hdr[12..14].copy_from_slice(&width.to_le_bytes());
            hdr[14..16].copy_from_slice(&(batch_rows as u16).to_le_bytes());
            hdr[16..18].copy_from_slice(&0i16.to_le_bytes());
            hdr[18..20].copy_from_slice(&(sent_rows as i16).to_le_bytes());
            hdr[20] = 0; // left_pad
            hdr[21] = self.root_depth;
            self.write_all_nonblocking(&hdr)?;
            // Write chunk directly from scratch without borrowing `self` twice.
            let mut remaining = 0usize;
            while remaining < slice_len {
                let mut spins = 0u32;
                loop {
                    match self.stream.write(&self.blit_scratch[remaining..slice_len]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "X11 write zero",
                            ));
                        }
                        Ok(n) => {
                            remaining += n;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            spins += 1;
                            if spins > 400 {
                                return Err(e);
                            }
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            sent_rows += batch_rows;
        }
        let _ = self.stream.flush();
        Ok(())
    }

    fn write_all_nonblocking(&mut self, mut buf: &[u8]) -> io::Result<()> {
        let mut spins = 0u32;
        while !buf.is_empty() {
            match self.stream.write(buf) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "X11 write zero")),
                Ok(n) => {
                    buf = &buf[n..];
                    spins = 0;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    spins += 1;
                    if spins > 400 {
                        return Err(e);
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn read_available_packets(&mut self) -> Vec<[u8; 32]> {
        let mut tmp = [0u8; 2048];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => self.read_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        let mut pkts = Vec::new();
        while self.read_buf.len() >= 32 {
            let mut pkt = [0u8; 32];
            pkt.copy_from_slice(&self.read_buf[..32]);
            self.read_buf.drain(..32);
            pkts.push(pkt);
        }
        pkts
    }

    fn map_keycode(&self, keycode: u8, state: u16) -> (Option<KeyCode>, Option<char>) {
        let shift = (state & 0x0001) != 0;
        let ctrl = (state & 0x0004) != 0;
        let alt = (state & 0x0008) != 0;
        let pair = self.keymap.get(&keycode).copied().unwrap_or([0, 0]);
        let sym = if shift && pair[1] != 0 {
            pair[1]
        } else {
            pair[0]
        };

        let key = match sym {
            0xFF08 => Some(KeyCode::Backspace),
            0xFF09 => Some(KeyCode::Tab),
            0xFF0D | 0xFF8D => Some(KeyCode::Enter),
            0xFF1B => Some(KeyCode::Escape),
            0xFFFF => Some(KeyCode::Delete),
            0xFF50 => Some(KeyCode::Home),
            0xFF51 => Some(KeyCode::Left),
            0xFF52 => Some(KeyCode::Up),
            0xFF53 => Some(KeyCode::Right),
            0xFF54 => Some(KeyCode::Down),
            0xFF55 => Some(KeyCode::PageUp),
            0xFF56 => Some(KeyCode::PageDown),
            0xFF57 => Some(KeyCode::End),
            0x0020 => Some(KeyCode::Space),
            0xFFBE => Some(KeyCode::F1),
            0xFFBF => Some(KeyCode::F2),
            0xFFC0 => Some(KeyCode::F3),
            0xFFC1 => Some(KeyCode::F4),
            0xFFC2 => Some(KeyCode::F5),
            0xFFC3 => Some(KeyCode::F6),
            0xFFC4 => Some(KeyCode::F7),
            0xFFC5 => Some(KeyCode::F8),
            0xFFC6 => Some(KeyCode::F9),
            0xFFC7 => Some(KeyCode::F10),
            0xFFC8 => Some(KeyCode::F11),
            0xFFC9 => Some(KeyCode::F12),
            0x0021..=0x007E => char::from_u32(sym).map(|c| KeyCode::Char(c.to_ascii_lowercase())),
            _ => None,
        };

        let text_char = if ctrl || alt {
            None
        } else if (0x0020..=0x007E).contains(&sym) {
            char::from_u32(sym)
        } else if (0x0100_0000..=0x0110_FFFF).contains(&sym) {
            char::from_u32(sym - 0x0100_0000).filter(|c| !c.is_control())
        } else {
            None
        };

        (key, text_char)
    }
}

fn modifiers_from_x11_state(state: u16) -> Modifiers {
    Modifiers {
        shift: (state & 0x0001) != 0,
        ctrl: (state & 0x0004) != 0,
        alt: (state & 0x0008) != 0,
    }
}

// ── Best-Effort Pure-Rust D-Bus StatusNotifierItem Tray Background Thread ─────────────────────

enum TrayUpdate {
    State(TrayMenuState),
    Shutdown,
}

struct DbusTrayHandle {
    tx: Sender<TrayUpdate>,
    rx: Receiver<TrayAction>,
    join: Option<thread::JoinHandle<()>>,
}

impl DbusTrayHandle {
    fn spawn(initial: TrayMenuState) -> Self {
        let (up_tx, up_rx) = mpsc::channel();
        let (act_tx, act_rx) = mpsc::channel();
        let join = thread::Builder::new()
            .name("xcr-linux-tray".to_owned())
            .spawn(move || run_dbus_tray_thread(initial, up_rx, act_tx))
            .ok();
        Self {
            tx: up_tx,
            rx: act_rx,
            join,
        }
    }

    fn update(&self, state: TrayMenuState) {
        let _ = self.tx.send(TrayUpdate::State(state));
    }

    fn try_recv_action(&self) -> Option<TrayAction> {
        self.rx.try_recv().ok()
    }
}

impl Drop for DbusTrayHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(TrayUpdate::Shutdown);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn run_dbus_tray_thread(
    initial: TrayMenuState,
    updates: Receiver<TrayUpdate>,
    actions: Sender<TrayAction>,
) {
    let Some(mut tray) = DbusTray::try_connect(initial) else {
        return;
    };
    loop {
        loop {
            match updates.try_recv() {
                Ok(TrayUpdate::State(state)) => tray.update_state(state),
                Ok(TrayUpdate::Shutdown) | Err(TryRecvError::Disconnected) => return,
                Err(TryRecvError::Empty) => break,
            }
        }
        tray.poll(&actions);
        thread::sleep(Duration::from_millis(50));
    }
}

struct DbusTray {
    stream: UnixStream,
    serial: u32,
    read_buf: Vec<u8>,
    state: TrayMenuState,
}

impl DbusTray {
    fn try_connect(state: TrayMenuState) -> Option<Self> {
        let addr_raw = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok()?;
        let stream = connect_dbus_address(&addr_raw)?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));

        let mut tray = Self {
            stream,
            serial: 1,
            read_buf: Vec::with_capacity(4096),
            state,
        };
        if !tray.authenticate_external() {
            return None;
        }
        tray.send_method_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
        )
        .ok()?;
        let bus_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        let mut req_body = Vec::new();
        dbus_write_string(&mut req_body, &bus_name);
        req_body.extend_from_slice(&0u32.to_le_bytes());
        tray.send_method_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            "su",
            &req_body,
        )
        .ok()?;
        let mut reg_body = Vec::new();
        dbus_write_string(&mut reg_body, "/StatusNotifierItem");
        tray.send_method_call(
            "org.kde.StatusNotifierWatcher",
            "/StatusNotifierWatcher",
            "org.kde.StatusNotifierWatcher",
            "RegisterStatusNotifierItem",
            "s",
            &reg_body,
        )
        .ok()?;

        let _ = tray.stream.set_nonblocking(true);
        Some(tray)
    }

    fn authenticate_external(&mut self) -> bool {
        let uid = current_uid_string();
        let mut hex_uid = String::with_capacity(uid.len() * 2);
        for b in uid.as_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex_uid, "{b:02x}");
        }
        let cmd = format!("\0AUTH EXTERNAL {hex_uid}\r\n");
        if self.stream.write_all(cmd.as_bytes()).is_err() {
            return false;
        }
        let mut line = [0u8; 256];
        let Ok(n) = self.stream.read(&mut line) else {
            return false;
        };
        if !line[..n].starts_with(b"OK ") {
            return false;
        }
        self.stream.write_all(b"BEGIN\r\n").is_ok()
    }

    fn next_serial(&mut self) -> u32 {
        let s = self.serial;
        self.serial = self.serial.wrapping_add(1).max(1);
        s
    }

    fn send_method_call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: &str,
        body: &[u8],
    ) -> io::Result<()> {
        let serial = self.next_serial();
        let msg = dbus_build_message(
            1,
            serial,
            Some(dest),
            Some(path),
            Some(iface),
            Some(member),
            None,
            sig,
            body,
        );
        self.stream.write_all(&msg)?;
        self.stream.flush()
    }

    fn send_signal(&mut self, path: &str, iface: &str, member: &str) {
        let serial = self.next_serial();
        let msg = dbus_build_message(
            4,
            serial,
            None,
            Some(path),
            Some(iface),
            Some(member),
            None,
            "",
            &[],
        );
        let _ = self.stream.write_all(&msg);
        let _ = self.stream.flush();
    }

    fn send_method_return(
        &mut self,
        reply_serial: u32,
        dest: Option<&str>,
        sig: &str,
        body: &[u8],
    ) {
        let serial = self.next_serial();
        let msg = dbus_build_message(
            2,
            serial,
            dest,
            None,
            None,
            None,
            Some(reply_serial),
            sig,
            body,
        );
        let _ = self.stream.write_all(&msg);
        let _ = self.stream.flush();
    }

    fn update_state(&mut self, next: TrayMenuState) {
        if self.state == next {
            return;
        }
        self.state = next;
        self.send_signal("/StatusNotifierItem", "org.kde.StatusNotifierItem", "NewIcon");
        self.send_signal(
            "/StatusNotifierItem",
            "org.kde.StatusNotifierItem",
            "NewToolTip",
        );
    }

    fn poll(&mut self, actions: &Sender<TrayAction>) {
        let mut tmp = [0u8; 2048];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => self.read_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        while self.read_buf.len() >= 16 {
            let body_len = u32::from_le_bytes([
                self.read_buf[4],
                self.read_buf[5],
                self.read_buf[6],
                self.read_buf[7],
            ]) as usize;
            let hdr_arr_len = u32::from_le_bytes([
                self.read_buf[12],
                self.read_buf[13],
                self.read_buf[14],
                self.read_buf[15],
            ]) as usize;
            let hdr_total = (16 + hdr_arr_len + 7) & !7;
            let total = hdr_total.saturating_add(body_len);
            if total > 1024 * 1024 {
                self.read_buf.clear();
                break;
            }
            if self.read_buf.len() < total {
                break;
            }
            let msg: Vec<u8> = self.read_buf.drain(..total).collect();
            self.handle_incoming(&msg, hdr_total, actions);
        }
    }

    fn handle_incoming(&mut self, msg: &[u8], body_off: usize, actions: &Sender<TrayAction>) {
        if msg[1] != 1 {
            return;
        }
        let reply_serial = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
        let hdr_arr_len = u32::from_le_bytes([msg[12], msg[13], msg[14], msg[15]]) as usize;
        let hdr_end = (16 + hdr_arr_len).min(msg.len());

        let mut path = String::new();
        let mut iface = String::new();
        let mut member = String::new();
        let mut sender = String::new();

        let mut p = 16usize;
        while p < hdr_end {
            p = (p + 7) & !7;
            if p + 4 > hdr_end {
                break;
            }
            let code = msg[p];
            p += 1;
            let sig_len = msg[p] as usize;
            p += 1 + sig_len + 1;
            if p > hdr_end {
                break;
            }
            match code {
                1 | 2 | 3 | 6 | 7 => {
                    p = (p + 3) & !3;
                    if p + 4 > hdr_end {
                        break;
                    }
                    let slen = u32::from_le_bytes([msg[p], msg[p + 1], msg[p + 2], msg[p + 3]])
                        as usize;
                    p += 4;
                    if p + slen + 1 > hdr_end {
                        break;
                    }
                    let s = String::from_utf8_lossy(&msg[p..p + slen]).into_owned();
                    p += slen + 1;
                    match code {
                        1 => path = s,
                        2 => iface = s,
                        3 => member = s,
                        7 => sender = s,
                        _ => {}
                    }
                }
                5 => {
                    p = (p + 3) & !3;
                    p += 4;
                }
                8 => {
                    if p < hdr_end {
                        let slen = msg[p] as usize;
                        p += 1 + slen + 1;
                    }
                }
                _ => break,
            }
        }

        let body = if body_off <= msg.len() {
            &msg[body_off..]
        } else {
            &[]
        };
        let dest = (!sender.is_empty()).then_some(sender.as_str());

        if path == "/StatusNotifierItem" {
            match (iface.as_str(), member.as_str()) {
                ("org.kde.StatusNotifierItem", "Activate") => {
                    let _ = actions.send(TrayAction::OpenWindow);
                    self.send_method_return(reply_serial, dest, "", &[]);
                }
                ("org.kde.StatusNotifierItem", "SecondaryActivate") => {
                    let _ = actions.send(TrayAction::ToggleMiner);
                    self.send_method_return(reply_serial, dest, "", &[]);
                }
                ("org.freedesktop.DBus.Properties", "Get") => {
                    let (_, prop) = dbus_read_two_strings(body);
                    let mut out = Vec::new();
                    self.write_sni_property_variant(&mut out, &prop);
                    self.send_method_return(reply_serial, dest, "v", &out);
                }
                ("org.freedesktop.DBus.Properties", "GetAll") => {
                    let mut dict = Vec::new();
                    for name in [
                        "Category",
                        "Id",
                        "Title",
                        "Status",
                        "IconPixmap",
                        "ToolTip",
                        "Menu",
                        "ItemIsMenu",
                    ] {
                        dbus_align(&mut dict, 8);
                        dbus_write_string(&mut dict, name);
                        self.write_sni_property_variant(&mut dict, name);
                    }
                    let mut out = Vec::new();
                    out.extend_from_slice(&(dict.len() as u32).to_le_bytes());
                    dbus_align(&mut out, 8);
                    out.extend_from_slice(&dict);
                    self.send_method_return(reply_serial, dest, "a{sv}", &out);
                }
                _ => self.send_method_return(reply_serial, dest, "", &[]),
            }
        } else if path == "/MenuBar" {
            match member.as_str() {
                "GetLayout" => {
                    let out = self.build_dbusmenu_layout();
                    self.send_method_return(reply_serial, dest, "u(ia{sv}av)", &out);
                }
                "Event" => {
                    if body.len() >= 4 {
                        let id = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                        match id {
                            1 => {
                                let _ = actions.send(TrayAction::OpenWindow);
                            }
                            3 => {
                                let _ = actions.send(TrayAction::ToggleMiner);
                            }
                            4 => {
                                let _ = actions.send(TrayAction::QuitApp);
                            }
                            _ => {}
                        }
                    }
                    self.send_method_return(reply_serial, dest, "", &[]);
                }
                _ => self.send_method_return(reply_serial, dest, "", &[]),
            }
        }
    }

    fn write_sni_property_variant(&self, out: &mut Vec<u8>, name: &str) {
        match name {
            "Category" => dbus_write_variant_string(out, "ApplicationStatus"),
            "Id" => dbus_write_variant_string(out, "xcr-credits-desktop"),
            "Title" => dbus_write_variant_string(out, "Credits"),
            "Status" => dbus_write_variant_string(out, "Active"),
            "Menu" => {
                dbus_write_signature(out, "o");
                dbus_write_string(out, "/MenuBar");
            }
            "ItemIsMenu" => {
                dbus_write_signature(out, "b");
                dbus_align(out, 4);
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            "IconPixmap" => {
                dbus_write_signature(out, "a(iiay)");
                let rgba = generate_credits_icon_rgba(24);
                let mut argb_be = Vec::with_capacity(rgba.len());
                for px in rgba.as_chunks::<4>().0 {
                    argb_be.push(px[3]);
                    argb_be.push(px[0]);
                    argb_be.push(px[1]);
                    argb_be.push(px[2]);
                }
                let mut elem = Vec::with_capacity(16 + argb_be.len());
                elem.extend_from_slice(&24i32.to_le_bytes());
                elem.extend_from_slice(&24i32.to_le_bytes());
                elem.extend_from_slice(&(argb_be.len() as u32).to_le_bytes());
                elem.extend_from_slice(&argb_be);
                dbus_align(out, 4);
                out.extend_from_slice(&(elem.len() as u32).to_le_bytes());
                dbus_align(out, 8);
                out.extend_from_slice(&elem);
            }
            "ToolTip" => {
                dbus_write_signature(out, "(sa(iiay)ss)");
                dbus_align(out, 8);
                dbus_write_string(out, "");
                dbus_align(out, 4);
                out.extend_from_slice(&0u32.to_le_bytes());
                dbus_write_string(out, "Credits");
                let tip = if self.state.tooltip.is_empty() {
                    "Credits Desktop"
                } else {
                    self.state.tooltip.as_str()
                };
                dbus_write_string(out, tip);
            }
            _ => dbus_write_variant_string(out, ""),
        }
    }

    fn build_dbusmenu_layout(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&1u32.to_le_bytes());
        dbus_align(&mut out, 8);
        out.extend_from_slice(&0i32.to_le_bytes());

        let mut root_props = Vec::new();
        dbus_write_string(&mut root_props, "children-display");
        dbus_write_variant_string(&mut root_props, "submenu");
        dbus_align(&mut out, 4);
        out.extend_from_slice(&(root_props.len() as u32).to_le_bytes());
        dbus_align(&mut out, 8);
        out.extend_from_slice(&root_props);

        let status_label = if self.state.status_line.is_empty() {
            "Status: Ready"
        } else {
            self.state.status_line.as_str()
        };
        let miner_label = if self.state.miner_label.is_empty() {
            if self.state.miner_running {
                "Stop Miner"
            } else {
                "Start Miner"
            }
        } else {
            self.state.miner_label.as_str()
        };
        let items: [(i32, &str, bool); 4] = [
            (1, "Open Credits", true),
            (2, status_label, false),
            (3, miner_label, true),
            (4, "Quit (Stop Miner & Exit)", true),
        ];
        let mut children = Vec::new();
        for (id, label, enabled) in items {
            dbus_write_signature(&mut children, "(ia{sv}av)");
            dbus_align(&mut children, 8);
            children.extend_from_slice(&id.to_le_bytes());
            let mut props = Vec::new();
            dbus_write_string(&mut props, "label");
            dbus_write_variant_string(&mut props, label);
            dbus_align(&mut props, 8);
            dbus_write_string(&mut props, "enabled");
            dbus_write_signature(&mut props, "b");
            dbus_align(&mut props, 4);
            props.extend_from_slice(&(if enabled { 1u32 } else { 0u32 }).to_le_bytes());
            dbus_align(&mut children, 4);
            children.extend_from_slice(&(props.len() as u32).to_le_bytes());
            dbus_align(&mut children, 8);
            children.extend_from_slice(&props);
            dbus_align(&mut children, 4);
            children.extend_from_slice(&0u32.to_le_bytes());
        }
        dbus_align(&mut out, 4);
        out.extend_from_slice(&(children.len() as u32).to_le_bytes());
        out.extend_from_slice(&children);
        out
    }
}

fn connect_dbus_address(raw: &str) -> Option<UnixStream> {
    for entry in raw.split(';') {
        let Some(params) = entry.strip_prefix("unix:") else {
            continue;
        };
        for kv in params.split(',') {
            if let Some(path) = kv.strip_prefix("path=")
                && let Ok(s) = UnixStream::connect(path)
            {
                return Some(s);
            }
            if let Some(abs) = kv.strip_prefix("abstract=")
                && let Ok(addr) = SocketAddr::from_abstract_name(abs.as_bytes())
                && let Ok(s) = UnixStream::connect_addr(&addr)
            {
                return Some(s);
            }
        }
    }
    None
}

#[inline]
fn dbus_align(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn dbus_write_string(buf: &mut Vec<u8>, s: &str) {
    dbus_align(buf, 4);
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn dbus_write_signature(buf: &mut Vec<u8>, sig: &str) {
    buf.push(sig.len() as u8);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);
}

fn dbus_write_variant_string(buf: &mut Vec<u8>, val: &str) {
    dbus_write_signature(buf, "s");
    dbus_write_string(buf, val);
}

fn dbus_read_two_strings(body: &[u8]) -> (String, String) {
    let read_one = |off: &mut usize| -> String {
        *off = (*off + 3) & !3;
        if *off + 4 > body.len() {
            return String::new();
        }
        let len = u32::from_le_bytes([
            body[*off],
            body[*off + 1],
            body[*off + 2],
            body[*off + 3],
        ]) as usize;
        *off += 4;
        if *off + len > body.len() {
            return String::new();
        }
        let s = String::from_utf8_lossy(&body[*off..*off + len]).into_owned();
        *off += len + 1;
        s
    };
    let mut off = 0usize;
    let first = read_one(&mut off);
    let second = read_one(&mut off);
    (first, second)
}

#[allow(clippy::too_many_arguments)]
fn dbus_build_message(
    msg_type: u8,
    serial: u32,
    dest: Option<&str>,
    path: Option<&str>,
    iface: Option<&str>,
    member: Option<&str>,
    reply_serial: Option<u32>,
    sig: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::new();
    let push_str_field = |f: &mut Vec<u8>, code: u8, vsig: &str, val: &str| {
        dbus_align(f, 8);
        f.push(code);
        dbus_write_signature(f, vsig);
        dbus_write_string(f, val);
    };
    if let Some(p) = path {
        push_str_field(&mut fields, 1, "o", p);
    }
    if let Some(i) = iface {
        push_str_field(&mut fields, 2, "s", i);
    }
    if let Some(m) = member {
        push_str_field(&mut fields, 3, "s", m);
    }
    if let Some(rs) = reply_serial {
        dbus_align(&mut fields, 8);
        fields.push(5);
        dbus_write_signature(&mut fields, "u");
        dbus_align(&mut fields, 4);
        fields.extend_from_slice(&rs.to_le_bytes());
    }
    if let Some(d) = dest {
        push_str_field(&mut fields, 6, "s", d);
    }
    if !sig.is_empty() {
        dbus_align(&mut fields, 8);
        fields.push(8);
        dbus_write_signature(&mut fields, "g");
        dbus_write_signature(&mut fields, sig);
    }

    let mut msg = Vec::with_capacity(16 + fields.len() + 8 + body.len());
    msg.push(b'l');
    msg.push(msg_type);
    msg.push(0);
    msg.push(1);
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    dbus_align(&mut msg, 8);
    msg.extend_from_slice(body);
    msg
}

// ── Native Linux X11 + D-Bus Event Loop Entrypoint ────────────────────────────────────────────

struct SocketCleanup(PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) fn run_linux_window<C: WindowHostCallbacks>(
    config: WindowConfig,
    mut callbacks: C,
) -> Result<(), String> {
    let mut x11 = X11Client::connect().map_err(|e| format!("X11 connect failed: {e}"))?;
    x11.create_window_and_map(&config)
        .map_err(|e| format!("X11 window creation failed: {e}"))?;

    let sock_path = instance_socket_path(&config.app_id);
    let _ = std::fs::remove_file(&sock_path);
    let instance_listener = UnixListener::bind(&sock_path)
        .ok()
        .and_then(|l| l.set_nonblocking(true).ok().map(|()| l));
    let _sock_cleanup = SocketCleanup(sock_path);

    let initial_tray = TrayMenuState {
        tooltip: if config.tray_tooltip.is_empty() {
            config.title.clone()
        } else {
            config.tray_tooltip.clone()
        },
        ..TrayMenuState::default()
    };
    let tray = config
        .enable_tray
        .then(|| DbusTrayHandle::spawn(initial_tray));

    let init_w = config.width.max(1);
    let init_h = config.height.max(1);
    let mut fb = SoftwareFramebuffer::new(init_w, init_h);
    let mut handle = WindowHandle::new(true);
    let mut visible = true;

    callbacks.on_event(
        WindowEvent::Resized {
            width: init_w,
            height: init_h,
            scale: 1.0,
        },
        &mut handle,
    );

    let mut last_frame = Instant::now();

    loop {
        // 1. Single-instance activation socket
        if let Some(ref listener) = instance_listener {
            while let Ok((mut conn, _)) = listener.accept() {
                let mut cmd = [0u8; 16];
                let _ = conn.set_read_timeout(Some(Duration::from_millis(50)));
                if conn.read(&mut cmd).is_ok() {
                    let _ = x11.map_window();
                    visible = true;
                    handle.set_visible_actual(true);
                    callbacks.on_event(WindowEvent::ShowRequested, &mut handle);
                }
            }
        }

        // 2. D-Bus StatusNotifierItem tray actions
        if let Some(ref tray_handle) = tray {
            while let Some(action) = tray_handle.try_recv_action() {
                if action == TrayAction::OpenWindow {
                    let _ = x11.map_window();
                    visible = true;
                    handle.set_visible_actual(true);
                }
                callbacks.on_event(WindowEvent::Tray(action), &mut handle);
            }
        }

        // 3. X11 wire events
        let pkts = x11.read_available_packets();
        for pkt in pkts {
            let code = pkt[0] & 0x7F;
            match code {
                2 | 3 => {
                    let keycode = pkt[1];
                    let state = u16::from_le_bytes([pkt[28], pkt[29]]);
                    let modifiers = modifiers_from_x11_state(state);
                    let (key, text_ch) = x11.map_keycode(keycode, state);
                    if let Some(k) = key {
                        let ev = if code == 2 {
                            WindowEvent::KeyDown { key: k, modifiers }
                        } else {
                            WindowEvent::KeyUp { key: k, modifiers }
                        };
                        callbacks.on_event(ev, &mut handle);
                    }
                    if code == 2
                        && let Some(ch) = text_ch
                    {
                        callbacks.on_event(WindowEvent::TextInput(ch.to_string()), &mut handle);
                    }
                }
                4 | 5 => {
                    let btn = pkt[1];
                    let x = f32::from(i16::from_le_bytes([pkt[24], pkt[25]]));
                    let y = f32::from(i16::from_le_bytes([pkt[26], pkt[27]]));
                    let state = u16::from_le_bytes([pkt[28], pkt[29]]);
                    let modifiers = modifiers_from_x11_state(state);
                    match btn {
                        1..=3 => {
                            let button = match btn {
                                2 => MouseButton::Middle,
                                3 => MouseButton::Right,
                                _ => MouseButton::Left,
                            };
                            let ev = if code == 4 {
                                WindowEvent::MouseDown {
                                    button,
                                    x,
                                    y,
                                    modifiers,
                                }
                            } else {
                                WindowEvent::MouseUp {
                                    button,
                                    x,
                                    y,
                                    modifiers,
                                }
                            };
                            callbacks.on_event(ev, &mut handle);
                        }
                        4 if code == 4 => callbacks.on_event(
                            WindowEvent::MouseWheel {
                                dx: 0.0,
                                dy: 1.0,
                                x,
                                y,
                            },
                            &mut handle,
                        ),
                        5 if code == 4 => callbacks.on_event(
                            WindowEvent::MouseWheel {
                                dx: 0.0,
                                dy: -1.0,
                                x,
                                y,
                            },
                            &mut handle,
                        ),
                        6 if code == 4 => callbacks.on_event(
                            WindowEvent::MouseWheel {
                                dx: -1.0,
                                dy: 0.0,
                                x,
                                y,
                            },
                            &mut handle,
                        ),
                        7 if code == 4 => callbacks.on_event(
                            WindowEvent::MouseWheel {
                                dx: 1.0,
                                dy: 0.0,
                                x,
                                y,
                            },
                            &mut handle,
                        ),
                        _ => {}
                    }
                }
                6 => {
                    let x = f32::from(i16::from_le_bytes([pkt[24], pkt[25]]));
                    let y = f32::from(i16::from_le_bytes([pkt[26], pkt[27]]));
                    callbacks.on_event(WindowEvent::MouseMove { x, y }, &mut handle);
                }
                9 => callbacks.on_event(WindowEvent::FocusChanged(true), &mut handle),
                10 => callbacks.on_event(WindowEvent::FocusChanged(false), &mut handle),
                12 => handle.request_redraw(),
                22 => {
                    let w = u32::from(u16::from_le_bytes([pkt[20], pkt[21]]));
                    let h = u32::from(u16::from_le_bytes([pkt[22], pkt[23]]));
                    if w > 0 && h > 0 && (w != fb.width || h != fb.height) {
                        fb.resize(w, h);
                        callbacks.on_event(
                            WindowEvent::Resized {
                                width: w,
                                height: h,
                                scale: 1.0,
                            },
                            &mut handle,
                        );
                    }
                }
                33 => {
                    let msg_type = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                    let data0 = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
                    if msg_type == x11.atom_wm_protocols && data0 == x11.atom_wm_delete_window {
                        if config.hide_to_tray_on_close && config.enable_tray {
                            let _ = x11.unmap_window();
                            visible = false;
                            handle.set_visible_actual(false);
                        } else {
                            callbacks.on_event(WindowEvent::CloseRequested, &mut handle);
                        }
                    }
                }
                _ => {}
            }
            if handle.quit_requested() {
                break;
            }
        }

        // Apply pending handle mutations.
        if let Some(title) = handle.take_pending_title() {
            let _ = x11.set_title(&title);
        }
        if let Some(state) = handle.take_pending_tray_state()
            && let Some(ref tray_handle) = tray
        {
            tray_handle.update(state);
        }
        if let Some(want_vis) = handle.take_pending_visibility() {
            if want_vis {
                let _ = x11.map_window();
                visible = true;
            } else {
                let _ = x11.unmap_window();
                visible = false;
            }
            handle.set_visible_actual(visible);
        }

        if handle.quit_requested() {
            break;
        }

        // 4. Frame callback + X11 PutImage presentation.
        let now = Instant::now();
        let dt_secs = now
            .duration_since(last_frame)
            .as_secs_f32()
            .clamp(0.0001, 0.25);
        last_frame = now;

        callbacks.on_frame(&mut fb, dt_secs, &mut handle);
        let _ = handle.wants_pointer_cursor();
        let _ = handle.take_redraw_requested();

        if let Some(title) = handle.take_pending_title() {
            let _ = x11.set_title(&title);
        }
        if let Some(state) = handle.take_pending_tray_state()
            && let Some(ref tray_handle) = tray
        {
            tray_handle.update(state);
        }
        if let Some(want_vis) = handle.take_pending_visibility() {
            if want_vis {
                let _ = x11.map_window();
                visible = true;
            } else {
                let _ = x11.unmap_window();
                visible = false;
            }
            handle.set_visible_actual(visible);
        }

        if handle.quit_requested() {
            break;
        }

        if visible {
            let _ = x11.present_framebuffer(&fb);
            thread::sleep(Duration::from_millis(16));
        } else {
            thread::sleep(Duration::from_millis(100));
        }
    }

    Ok(())
}
