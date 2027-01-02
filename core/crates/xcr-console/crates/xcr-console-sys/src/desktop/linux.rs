// SPDX-License-Identifier: AGPL-3.0-only
//! 100% safe (`#![forbid(unsafe_code)]`), zero-dependency Linux Desktop Application Container &
//! System Tray host:
//! - Pure-Rust X11 wire-protocol client over `UnixStream` (`$DISPLAY` + `~/.Xauthority`
//!   `MIT-MAGIC-COOKIE-1`) with built-in 8×16 bitmap font rasterization (`bitmap_font`),
//!   dirty-row `PutImage`, `_NET_WM_NAME`, `_NET_WM_ICON`, and `WM_DELETE_WINDOW` hide-to-tray.
//! - Per-user single-instance activation Unix socket (`${XDG_RUNTIME_DIR:-/tmp}/xcr-console-ui-<uid>.sock`).
//! - Pure-Rust D-Bus session bus client (`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` +
//!   `org.freedesktop.Notifications`) with graceful non-fatal fallback on tray-less window managers.
//!
//! Links zero external C libraries (`libX11`, `libdbus`) and compiles cleanly for static
//! `x86_64-unknown-linux-musl`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::desktop::bitmap_font::{GLYPH_H, GLYPH_W, rasterize_glyph};
use crate::desktop::icon::{render_credits_icon_argb_be, render_credits_icon_argb_u32};
use crate::desktop::{FrameCell, MouseButton, TrayCommand, TrayStatus};
use crate::{
    Event, EventRing, Key, MIN_COLS, MIN_ROWS, clamp_terminal_size, push_coalesced_resize,
    shutdown_requested,
};

// ── Public Availability & Single-Instance Activation ───────────────────────────────────────────

pub(crate) fn desktop_display_available() -> bool {
    std::env::var("DISPLAY")
        .ok()
        .is_some_and(|d| !d.trim().is_empty())
}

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

fn instance_socket_path() -> PathBuf {
    let base = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join(format!("xcr-console-ui-{}.sock", current_uid_string()))
}

pub(crate) fn try_activate_existing() -> bool {
    let path = instance_socket_path();
    if !path.exists() {
        return false;
    }
    match UnixStream::connect(&path) {
        Ok(mut stream) => {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
            stream.write_all(b"SHOW\n").is_ok() && stream.flush().is_ok()
        }
        Err(_) => {
            // Stale socket from an unclean exit — clean up so the new instance can bind.
            let _ = std::fs::remove_file(&path);
            false
        }
    }
}

// ── Pure-Rust X11 Stream & Auth ────────────────────────────────────────────────────────────────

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
    read_buf: Vec<u8>,
}

impl X11Client {
    fn connect() -> io::Result<Self> {
        let display = std::env::var("DISPLAY").map_err(|_| {
            io::Error::new(io::ErrorKind::NotFound, "DISPLAY environment variable is unset")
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
        setup.extend_from_slice(&11u16.to_le_bytes()); // major 11
        setup.extend_from_slice(&0u16.to_le_bytes()); // minor 0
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
            read_buf: Vec::with_capacity(4096),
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
                    let extra_words = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) as usize;
                    let mut out = Vec::with_capacity(32 + extra_words * 4);
                    out.extend_from_slice(&pkt);
                    if extra_words > 0 {
                        let start = out.len();
                        out.resize(start + extra_words * 4, 0);
                        self.stream.read_exact(&mut out[start..])?;
                    }
                    return Ok(out);
                }
                0 => {
                    return Err(io::Error::other(format!("X11 error code {}", pkt[1])));
                }
                _ => {
                    // Event received while awaiting reply; stash for event pump.
                    self.read_buf.extend_from_slice(&pkt);
                }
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
        let count = self.max_keycode.saturating_sub(self.min_keycode).saturating_add(1);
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

    fn change_property(&mut self, window: u32, prop: u32, ty: u32, format: u8, data: &[u8]) -> io::Result<()> {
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
        self.stream.write_all(&req)
    }

    fn create_window_and_map(&mut self, title: &str, width: u16, height: u16, mining: bool) -> io::Result<()> {
        let win = self.alloc_id();
        let gc = self.alloc_id();
        self.window = win;
        self.gc = gc;

        // Value mask: CWBackPixel (0x0002) | CWEventMask (0x0800)
        let event_mask: u32 = 0x0000_0001 // KeyPress
            | 0x0000_0004 // ButtonPress
            | 0x0000_8000 // Exposure
            | 0x0002_0000; // StructureNotify
        let value_mask: u32 = 0x0000_0002 | 0x0000_0800;
        let mut req = Vec::with_capacity(40);
        req.push(1); // CreateWindow
        req.push(self.root_depth);
        req.extend_from_slice(&10u16.to_le_bytes()); // 40 bytes = 10 words
        req.extend_from_slice(&win.to_le_bytes());
        req.extend_from_slice(&self.root.to_le_bytes());
        req.extend_from_slice(&80i16.to_le_bytes()); // x
        req.extend_from_slice(&60i16.to_le_bytes()); // y
        req.extend_from_slice(&width.to_le_bytes());
        req.extend_from_slice(&height.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes()); // border_width
        req.extend_from_slice(&1u16.to_le_bytes()); // InputOutput
        req.extend_from_slice(&self.root_visual.to_le_bytes());
        req.extend_from_slice(&value_mask.to_le_bytes());
        req.extend_from_slice(&0x000B_0F19u32.to_le_bytes()); // midnight bg pixel
        req.extend_from_slice(&event_mask.to_le_bytes());
        self.stream.write_all(&req)?;

        // CreateGC (opcode 55)
        let mut gc_req = [0u8; 16];
        gc_req[0] = 55;
        gc_req[2..4].copy_from_slice(&4u16.to_le_bytes());
        gc_req[4..8].copy_from_slice(&gc.to_le_bytes());
        gc_req[8..12].copy_from_slice(&win.to_le_bytes());
        self.stream.write_all(&gc_req)?;

        // Atoms & ICCCM/EWMH properties
        self.atom_wm_protocols = self.intern_atom("WM_PROTOCOLS")?;
        self.atom_wm_delete_window = self.intern_atom("WM_DELETE_WINDOW")?;
        let atom_net_wm_name = self.intern_atom("_NET_WM_NAME")?;
        let atom_utf8_string = self.intern_atom("UTF8_STRING")?;
        let atom_net_wm_icon = self.intern_atom("_NET_WM_ICON")?;

        // WM_NAME (atom 39, STRING=31) + _NET_WM_NAME (UTF8_STRING) + WM_CLASS (atom 67)
        self.change_property(win, 39, 31, 8, title.as_bytes())?;
        self.change_property(win, atom_net_wm_name, atom_utf8_string, 8, title.as_bytes())?;
        self.change_property(win, 67, 31, 8, b"xcr-console\0CreditsConsole\0")?;
        self.change_property(
            win,
            self.atom_wm_protocols,
            4, // ATOM
            32,
            &self.atom_wm_delete_window.to_le_bytes(),
        )?;

        self.set_window_icon(atom_net_wm_icon, mining)?;
        self.map_window()?;
        self.stream.flush()?;
        self.stream.set_nonblocking(true)?;
        Ok(())
    }

    fn set_window_icon(&mut self, atom_net_wm_icon: u32, mining: bool) -> io::Result<()> {
        let size = 32u32;
        let pixels = render_credits_icon_argb_u32(size, mining);
        let mut bytes = Vec::with_capacity((2 + pixels.len()) * 4);
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        for w in pixels {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        self.change_property(self.window, atom_net_wm_icon, 6 /* CARDINAL */, 32, &bytes)
    }

    fn map_window(&mut self) -> io::Result<()> {
        let mut req = [0u8; 8];
        req[0] = 8; // MapWindow
        req[2..4].copy_from_slice(&2u16.to_le_bytes());
        req[4..8].copy_from_slice(&self.window.to_le_bytes());
        self.stream.write_all(&req)?;
        // Raise to top (ConfigureWindow stack_mode = Above)
        let mut cfg = [0u8; 16];
        cfg[0] = 12; // ConfigureWindow
        cfg[2..4].copy_from_slice(&4u16.to_le_bytes());
        cfg[4..8].copy_from_slice(&self.window.to_le_bytes());
        cfg[8..10].copy_from_slice(&0x0040u16.to_le_bytes()); // StackMode
        cfg[12..16].copy_from_slice(&0u32.to_le_bytes()); // Above
        self.stream.write_all(&cfg)?;
        self.stream.flush()
    }

    fn unmap_window(&mut self) -> io::Result<()> {
        let mut req = [0u8; 8];
        req[0] = 10; // UnmapWindow
        req[2..4].copy_from_slice(&2u16.to_le_bytes());
        req[4..8].copy_from_slice(&self.window.to_le_bytes());
        self.stream.write_all(&req)?;
        self.stream.flush()
    }

    /// Sends a horizontal pixel strip (`width × strip_h` BGRX32) via X11 `PutImage` (ZPixmap),
    /// automatically chunking rows so every packet fits safely within `max_req_words`.
    fn put_image_strip(
        &mut self,
        y: u16,
        width: u16,
        strip_h: u16,
        bgrx: &[u8],
    ) -> io::Result<()> {
        if width == 0 || strip_h == 0 {
            return Ok(());
        }
        let row_bytes = usize::from(width) * 4;
        let max_payload = (self.max_req_words.saturating_sub(8) * 4).min(60_000);
        let max_rows_per_req = (max_payload / row_bytes.max(1)).max(1).min(usize::from(strip_h));

        let mut sent_rows = 0usize;
        while sent_rows < usize::from(strip_h) {
            let batch_rows = (usize::from(strip_h) - sent_rows).min(max_rows_per_req);
            let start = sent_rows * row_bytes;
            let end = start + batch_rows * row_bytes;
            if end > bgrx.len() {
                break;
            }
            let slice = &bgrx[start..end];
            let len_words = ((24 + slice.len()) / 4) as u16;
            let mut hdr = [0u8; 24];
            hdr[0] = 72; // PutImage
            hdr[1] = 2; // ZPixmap
            hdr[2..4].copy_from_slice(&len_words.to_le_bytes());
            hdr[4..8].copy_from_slice(&self.window.to_le_bytes());
            hdr[8..12].copy_from_slice(&self.gc.to_le_bytes());
            hdr[12..14].copy_from_slice(&width.to_le_bytes());
            hdr[14..16].copy_from_slice(&(batch_rows as u16).to_le_bytes());
            hdr[16..18].copy_from_slice(&0i16.to_le_bytes()); // dst_x
            hdr[18..20].copy_from_slice(&(y.saturating_add(sent_rows as u16) as i16).to_le_bytes());
            hdr[20] = 0; // left_pad
            hdr[21] = self.root_depth;
            self.write_all_nonblocking(&hdr)?;
            self.write_all_nonblocking(slice)?;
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
                    std::thread::sleep(Duration::from_millis(1));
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

    fn map_keycode(&self, keycode: u8, state: u16) -> Option<Key> {
        let shift = (state & 0x0001) != 0;
        let ctrl = (state & 0x0004) != 0;
        let pair = self.keymap.get(&keycode).copied().unwrap_or([0, 0]);
        let sym = if shift && pair[1] != 0 { pair[1] } else { pair[0] };
        let base = pair[0];

        if ctrl {
            let lower = if (0x41..=0x5A).contains(&base) {
                base + 32
            } else {
                base
            };
            return match lower {
                0x63 => Some(Key::CtrlC),
                0x71 => Some(Key::CtrlQ),
                0x72 => Some(Key::CtrlR),
                0x75 => Some(Key::CtrlU),
                0x76 => Some(Key::CtrlV),
                0x77 => Some(Key::CtrlW),
                _ => None,
            };
        }

        match sym {
            0xFF08 => Some(Key::Backspace),
            0xFF09 => Some(Key::Tab),
            0xFF0D | 0xFF8D => Some(Key::Enter),
            0xFF1B => Some(Key::Esc),
            0xFFFF => Some(Key::Delete),
            0xFF50 => Some(Key::Home),
            0xFF51 => Some(Key::Left),
            0xFF52 => Some(Key::Up),
            0xFF53 => Some(Key::Right),
            0xFF54 => Some(Key::Down),
            0xFF55 => Some(Key::PageUp),
            0xFF56 => Some(Key::PageDown),
            0xFF57 => Some(Key::End),
            0x0020..=0x007E => char::from_u32(sym).map(Key::Char),
            _ => None,
        }
    }
}

// ── Minimal Pure-Rust D-Bus Session Bus `StatusNotifierItem` Tray Client ───────────────────────

struct DbusTray {
    stream: UnixStream,
    serial: u32,
    read_buf: Vec<u8>,
    status: TrayStatus,
}

impl DbusTray {
    fn try_connect(status: &TrayStatus) -> Option<Self> {
        let addr_raw = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok()?;
        let stream = connect_dbus_address(&addr_raw)?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));

        let mut tray = Self {
            stream,
            serial: 1,
            read_buf: Vec::with_capacity(4096),
            status: status.clone(),
        };
        if !tray.authenticate_external() {
            return None;
        }
        // 1. org.freedesktop.DBus.Hello
        tray.send_method_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
        )
        .ok()?;
        // 2. RequestName("org.kde.StatusNotifierItem-<pid>-1")
        let bus_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        let mut req_body = Vec::new();
        dbus_write_string(&mut req_body, &bus_name);
        req_body.extend_from_slice(&0u32.to_le_bytes()); // flags
        tray.send_method_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            "su",
            &req_body,
        )
        .ok()?;
        // 3. RegisterStatusNotifierItem("/StatusNotifierItem")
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
        let msg = dbus_build_message(1, serial, Some(dest), Some(path), Some(iface), Some(member), None, sig, body);
        self.stream.write_all(&msg)?;
        self.stream.flush()
    }

    fn send_signal(&mut self, path: &str, iface: &str, member: &str) {
        let serial = self.next_serial();
        let msg = dbus_build_message(4, serial, None, Some(path), Some(iface), Some(member), None, "", &[]);
        let _ = self.stream.write_all(&msg);
        let _ = self.stream.flush();
    }

    fn send_method_return(&mut self, reply_serial: u32, dest: Option<&str>, sig: &str, body: &[u8]) {
        let serial = self.next_serial();
        let msg = dbus_build_message(2, serial, dest, None, None, None, Some(reply_serial), sig, body);
        let _ = self.stream.write_all(&msg);
        let _ = self.stream.flush();
    }

    fn update_status(&mut self, status: &TrayStatus) {
        if self.status == *status {
            return;
        }
        self.status = status.clone();
        self.send_signal("/StatusNotifierItem", "org.kde.StatusNotifierItem", "NewIcon");
        self.send_signal("/StatusNotifierItem", "org.kde.StatusNotifierItem", "NewToolTip");
    }

    fn show_notification(&mut self, title: &str, body: &str) {
        let mut payload = Vec::new();
        dbus_write_string(&mut payload, "Credits Console"); // app_name
        payload.extend_from_slice(&0u32.to_le_bytes()); // replaces_id
        dbus_write_string(&mut payload, "xcr-credits-console"); // app_icon
        dbus_write_string(&mut payload, title); // summary
        dbus_write_string(&mut payload, body); // body
        payload.extend_from_slice(&0u32.to_le_bytes()); // actions: as (empty)
        payload.extend_from_slice(&0u32.to_le_bytes()); // hints: a{sv} (empty)
        payload.extend_from_slice(&5000i32.to_le_bytes()); // expire_timeout (5s)
        let _ = self.send_method_call(
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            "Notify",
            "susssasa{sv}i",
            &payload,
        );
    }

    fn poll(&mut self, events: &mut EventRing) {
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
            self.handle_incoming_message(&msg, hdr_total, events);
        }
    }

    fn handle_incoming_message(&mut self, msg: &[u8], body_off: usize, events: &mut EventRing) {
        let msg_type = msg[1];
        if msg_type != 1 {
            // Only respond to METHOD_CALL messages.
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
                    let _ = events.push_back(Event::TrayCommand(TrayCommand::ShowWindow));
                    self.send_method_return(reply_serial, dest, "", &[]);
                }
                ("org.kde.StatusNotifierItem", "SecondaryActivate") => {
                    let _ = events.push_back(Event::TrayCommand(TrayCommand::ToggleMiner));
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
                    for name in ["Category", "Id", "Title", "Status", "IconPixmap", "ToolTip", "Menu", "ItemIsMenu"] {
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
                _ => {
                    self.send_method_return(reply_serial, dest, "", &[]);
                }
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
                                let _ = events.push_back(Event::TrayCommand(TrayCommand::ShowWindow));
                            }
                            3 => {
                                let _ = events.push_back(Event::TrayCommand(TrayCommand::ToggleMiner));
                            }
                            4 => {
                                let _ = events.push_back(Event::TrayCommand(
                                    TrayCommand::QuitAndStopMiner,
                                ));
                            }
                            _ => {}
                        }
                    }
                    self.send_method_return(reply_serial, dest, "", &[]);
                }
                _ => {
                    self.send_method_return(reply_serial, dest, "", &[]);
                }
            }
        }
    }

    fn write_sni_property_variant(&self, out: &mut Vec<u8>, name: &str) {
        match name {
            "Category" => dbus_write_variant_string(out, "ApplicationStatus"),
            "Id" => dbus_write_variant_string(out, "xcr-credits-console"),
            "Title" => dbus_write_variant_string(out, "Credits Console"),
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
                let pixels = render_credits_icon_argb_be(24, self.status.miner_running);
                let mut elem = Vec::with_capacity(16 + pixels.len());
                elem.extend_from_slice(&24i32.to_le_bytes());
                elem.extend_from_slice(&24i32.to_le_bytes());
                elem.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
                elem.extend_from_slice(&pixels);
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
                out.extend_from_slice(&0u32.to_le_bytes()); // empty pixmap array
                dbus_write_string(out, "Credits Console");
                dbus_write_string(out, &self.status.tooltip_text());
            }
            _ => dbus_write_variant_string(out, ""),
        }
    }

    fn build_dbusmenu_layout(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&1u32.to_le_bytes()); // revision
        dbus_align(&mut out, 8);
        out.extend_from_slice(&0i32.to_le_bytes()); // root id = 0
        // root props: children-display = submenu
        let mut root_props = Vec::new();
        dbus_write_string(&mut root_props, "children-display");
        dbus_write_variant_string(&mut root_props, "submenu");
        dbus_align(&mut out, 4);
        out.extend_from_slice(&(root_props.len() as u32).to_le_bytes());
        dbus_align(&mut out, 8);
        out.extend_from_slice(&root_props);

        // Children items: 1=Open, 2=Status (disabled), 3=Start/Stop Miner, 4=Quit
        let status_label = self.status.menu_status_label();
        let toggle_label = self.status.menu_toggle_label();
        let items: [(i32, &str, bool); 4] = [
            (1, "Open Credits Console", true),
            (2, &status_label, false),
            (3, toggle_label, true),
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
            children.extend_from_slice(&0u32.to_le_bytes()); // empty grandchildren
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
            if let Some(abs) = kv.strip_prefix("abstract=") {
                #[cfg(target_os = "linux")]
                {
                    use std::os::linux::net::SocketAddrExt as _;
                    if let Ok(addr) = SocketAddr::from_abstract_name(abs.as_bytes())
                        && let Ok(s) = UnixStream::connect_addr(&addr)
                    {
                        return Some(s);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (abs, SocketAddr::from_pathname);
                }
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
        let len = u32::from_le_bytes([body[*off], body[*off + 1], body[*off + 2], body[*off + 3]])
            as usize;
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
    msg.push(0); // flags
    msg.push(1); // protocol version
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    dbus_align(&mut msg, 8);
    msg.extend_from_slice(body);
    msg
}

// ── Public Linux Desktop Host ──────────────────────────────────────────────────────────────────

pub(crate) struct LinuxDesktopHost {
    x11: X11Client,
    tray: Option<DbusTray>,
    instance_listener: Option<UnixListener>,
    instance_sock_path: PathBuf,
    cols: usize,
    rows: usize,
    pixel_w: usize,
    pixel_h: usize,
    visible: bool,
    framebuffer: Vec<u8>,
    prev_cells: Vec<FrameCell>,
    prev_cols: usize,
    prev_rows: usize,
    prev_cursor: Option<(usize, usize)>,
    force_full_redraw: bool,
    events: EventRing,
}

impl LinuxDesktopHost {
    pub(crate) fn open(
        title: &str,
        initial_cols: usize,
        initial_rows: usize,
        initial_status: &TrayStatus,
    ) -> io::Result<Self> {
        let (cols, rows) = clamp_terminal_size(initial_cols, initial_rows);
        let pixel_w = cols * GLYPH_W;
        let pixel_h = rows * GLYPH_H;

        let mut x11 = X11Client::connect()?;
        x11.create_window_and_map(
            title,
            pixel_w.min(u16::MAX as usize) as u16,
            pixel_h.min(u16::MAX as usize) as u16,
            initial_status.miner_running,
        )?;

        let instance_sock_path = instance_socket_path();
        let _ = std::fs::remove_file(&instance_sock_path);
        let instance_listener = UnixListener::bind(&instance_sock_path)
            .ok()
            .and_then(|l| l.set_nonblocking(true).ok().map(|()| l));

        let tray = DbusTray::try_connect(initial_status);

        Ok(Self {
            x11,
            tray,
            instance_listener,
            instance_sock_path,
            cols,
            rows,
            pixel_w,
            pixel_h,
            visible: true,
            framebuffer: vec![0u8; pixel_w * pixel_h * 4],
            prev_cells: Vec::new(),
            prev_cols: 0,
            prev_rows: 0,
            prev_cursor: None,
            force_full_redraw: true,
            events: EventRing::new(),
        })
    }

    pub(crate) fn size(&self) -> (usize, usize) {
        (self.cols, self.rows)
    }

    pub(crate) fn is_visible(&self) -> bool {
        self.visible
    }

    pub(crate) fn hide_to_tray(&mut self) {
        let _ = self.x11.unmap_window();
        if self.visible {
            self.visible = false;
            let _ = self.events.push_back(Event::WindowHidden);
        }
    }

    pub(crate) fn show_window(&mut self) {
        let _ = self.x11.map_window();
        self.force_full_redraw = true;
        if !self.visible {
            self.visible = true;
            let _ = self.events.push_back(Event::WindowShown);
        }
    }

    pub(crate) fn wipe_framebuffer(&mut self) {
        xcr_secrets::zeroize_bytes(&mut self.framebuffer);
        xcr_secrets::zeroize_slice(&mut self.prev_cells);
        self.prev_cells.clear();
        self.prev_cols = 0;
        self.prev_rows = 0;
        self.prev_cursor = None;
        self.force_full_redraw = true;
        self.events.wipe();
    }

    pub(crate) fn update_tray_status(&mut self, status: &TrayStatus) {
        if let Some(ref mut tray) = self.tray {
            tray.update_status(status);
        }
    }

    pub(crate) fn show_tray_balloon(&mut self, title: &str, body: &str) {
        if let Some(ref mut tray) = self.tray {
            tray.show_notification(title, body);
        }
    }

    pub(crate) fn present_cells(
        &mut self,
        cols: usize,
        rows: usize,
        cells: &[FrameCell],
        cursor: Option<(usize, usize)>,
    ) {
        if !self.visible || cols == 0 || rows == 0 {
            return;
        }
        let needed = cols.saturating_mul(rows);
        if cells.len() < needed {
            return;
        }
        let fb_w = cols * GLYPH_W;
        let fb_h = rows * GLYPH_H;
        let fb_len = fb_w * fb_h * 4;
        if self.framebuffer.len() != fb_len {
            self.framebuffer.resize(fb_len, 0);
            self.force_full_redraw = true;
        }

        let full = self.force_full_redraw
            || self.prev_cols != cols
            || self.prev_rows != rows
            || self.prev_cells.len() != needed;

        let mut dirty_y_min = usize::MAX;
        let mut dirty_y_max = 0usize;

        for r in 0..rows {
            let row_off = r * cols;
            let mut row_dirty = full;
            if !row_dirty {
                for c in 0..cols {
                    let idx = row_off + c;
                    if self.prev_cells[idx] != cells[idx]
                        || cursor == Some((c, r))
                        || self.prev_cursor == Some((c, r))
                    {
                        row_dirty = true;
                        break;
                    }
                }
            }
            if !row_dirty {
                continue;
            }
            let py0 = r * GLYPH_H;
            dirty_y_min = dirty_y_min.min(py0);
            dirty_y_max = dirty_y_max.max(py0 + GLYPH_H);

            for c in 0..cols {
                let cell = cells[row_off + c];
                let glyph = rasterize_glyph(cell.ch, cell.bold);
                let is_cur = cursor == Some((c, r));
                let px0 = c * GLYPH_W;

                for (gy, &bits) in glyph.iter().enumerate() {
                    let row_pix = (py0 + gy) * fb_w + px0;
                    for gx in 0..GLYPH_W {
                        let on = (bits & (0x80 >> gx)) != 0;
                        let rgb = if is_cur && gx < 2 {
                            [56, 189, 248]
                        } else if on {
                            cell.fg
                        } else {
                            cell.bg
                        };
                        let off = (row_pix + gx) * 4;
                        self.framebuffer[off] = rgb[2]; // B
                        self.framebuffer[off + 1] = rgb[1]; // G
                        self.framebuffer[off + 2] = rgb[0]; // R
                        self.framebuffer[off + 3] = 0xFF;
                    }
                }
            }
        }

        if dirty_y_min < dirty_y_max {
            let strip_h = (dirty_y_max - dirty_y_min).min(u16::MAX as usize) as u16;
            let byte_start = dirty_y_min * fb_w * 4;
            let byte_end = dirty_y_max * fb_w * 4;
            let _ = self.x11.put_image_strip(
                dirty_y_min.min(u16::MAX as usize) as u16,
                fb_w.min(u16::MAX as usize) as u16,
                strip_h,
                &self.framebuffer[byte_start..byte_end],
            );
        }

        if self.prev_cells.len() != needed {
            self.prev_cells.resize(needed, FrameCell::default());
        }
        self.prev_cells.copy_from_slice(&cells[..needed]);
        self.prev_cols = cols;
        self.prev_rows = rows;
        self.prev_cursor = cursor;
        self.force_full_redraw = false;
    }

    fn pump_all(&mut self) {
        // 1. Single-instance activation socket
        if let Some(ref listener) = self.instance_listener {
            while let Ok((mut conn, _)) = listener.accept() {
                let mut cmd = [0u8; 16];
                let _ = conn.set_read_timeout(Some(Duration::from_millis(50)));
                if conn.read(&mut cmd).is_ok() {
                    let _ = self.x11.map_window();
                    self.force_full_redraw = true;
                    if !self.visible {
                        self.visible = true;
                        let _ = self.events.push_back(Event::WindowShown);
                    }
                }
            }
        }

        // 2. D-Bus StatusNotifierItem tray events
        if let Some(ref mut tray) = self.tray {
            tray.poll(&mut self.events);
        }

        // 3. X11 events
        let pkts = self.x11.read_available_packets();
        for pkt in pkts {
            let code = pkt[0] & 0x7F;
            match code {
                2 => {
                    // KeyPress
                    let keycode = pkt[1];
                    let state = u16::from_le_bytes([pkt[28], pkt[29]]);
                    if let Some(key) = self.x11.map_keycode(keycode, state) {
                        let _ = self.events.push_back(Event::Key(key));
                    }
                }
                4 => {
                    // ButtonPress
                    let btn = pkt[1];
                    let ex = i16::from_le_bytes([pkt[24], pkt[25]]).max(0) as usize;
                    let ey = i16::from_le_bytes([pkt[26], pkt[27]]).max(0) as usize;
                    match btn {
                        1 => {
                            let col = ex / GLYPH_W;
                            let row = ey / GLYPH_H;
                            if col < self.cols && row < self.rows {
                                let _ = self.events.push_back(Event::MouseClick {
                                    col,
                                    row,
                                    button: MouseButton::Left,
                                });
                            }
                        }
                        2 => {
                            let col = ex / GLYPH_W;
                            let row = ey / GLYPH_H;
                            if col < self.cols && row < self.rows {
                                let _ = self.events.push_back(Event::MouseClick {
                                    col,
                                    row,
                                    button: MouseButton::Middle,
                                });
                            }
                        }
                        3 => {
                            let col = ex / GLYPH_W;
                            let row = ey / GLYPH_H;
                            if col < self.cols && row < self.rows {
                                let _ = self.events.push_back(Event::MouseClick {
                                    col,
                                    row,
                                    button: MouseButton::Right,
                                });
                            }
                        }
                        4 => {
                            let _ = self.events.push_back(Event::MouseScroll { delta: 1 });
                        }
                        5 => {
                            let _ = self.events.push_back(Event::MouseScroll { delta: -1 });
                        }
                        _ => {}
                    }
                }
                12 => {
                    // Expose -> repaint full frame on next present
                    self.force_full_redraw = true;
                }
                22 => {
                    // ConfigureNotify
                    let w = u16::from_le_bytes([pkt[20], pkt[21]]) as usize;
                    let h = u16::from_le_bytes([pkt[22], pkt[23]]) as usize;
                    if w > 0 && h > 0 && (w != self.pixel_w || h != self.pixel_h) {
                        self.pixel_w = w;
                        self.pixel_h = h;
                        let (nc, nr) = clamp_terminal_size(
                            (w / GLYPH_W).max(MIN_COLS),
                            (h / GLYPH_H).max(MIN_ROWS),
                        );
                        if nc != self.cols || nr != self.rows {
                            self.cols = nc;
                            self.rows = nr;
                            self.force_full_redraw = true;
                            push_coalesced_resize(&mut self.events, nc, nr);
                        }
                    }
                }
                33 => {
                    // ClientMessage (WM_DELETE_WINDOW) -> hide to tray
                    let msg_type = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                    let data0 = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
                    if msg_type == self.x11.atom_wm_protocols
                        && data0 == self.x11.atom_wm_delete_window
                    {
                        self.hide_to_tray();
                    }
                }
                _ => {}
            }
        }
    }

    pub(crate) fn poll_event(&mut self, timeout: Duration) -> Option<Event> {
        if let Some(ev) = self.events.pop_front_wiping() {
            return Some(ev);
        }
        self.pump_all();
        if let Some(ev) = self.events.pop_front_wiping() {
            return Some(ev);
        }
        if timeout.is_zero() || shutdown_requested() {
            return None;
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline && !shutdown_requested() {
            let sleep_for = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(8));
            if !sleep_for.is_zero() {
                std::thread::sleep(sleep_for);
            }
            self.pump_all();
            if let Some(ev) = self.events.pop_front_wiping() {
                return Some(ev);
            }
        }
        None
    }
}

impl Drop for LinuxDesktopHost {
    fn drop(&mut self) {
        self.wipe_framebuffer();
        let _ = std::fs::remove_file(&self.instance_sock_path);
    }
}
