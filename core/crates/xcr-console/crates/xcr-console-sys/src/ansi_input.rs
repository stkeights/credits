// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-safe VT/CSI escape sequence and UTF-8 byte stream decoder for Unix raw TTY input,
//! with a small carry buffer so split escape or multi-byte UTF-8 reads decode losslessly.

use crate::{Event, EventRing, Key};

const CARRY_CAP: usize = 32;

/// Stateful byte-stream decoder holding incomplete trailing UTF-8 or escape bytes across reads,
/// plus bracketed-paste (`\x1b[200~` … `\x1b[201~`) framing state.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) struct UnixInputDecoder {
    carry: [u8; CARRY_CAP],
    len: usize,
    in_paste: bool,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
impl UnixInputDecoder {
    pub(crate) const fn new() -> Self {
        Self {
            carry: [0u8; CARRY_CAP],
            len: 0,
            in_paste: false,
        }
    }

    pub(crate) const fn has_pending(&self) -> bool {
        self.len > 0
    }

    /// Feeds newly read TTY bytes into the decoder, emitting complete events and retaining any
    /// incomplete trailing UTF-8 or escape sequence in the carry buffer.
    pub(crate) fn push_bytes(&mut self, incoming: &[u8], out: &mut EventRing) {
        let mut combined = Vec::with_capacity(self.len + incoming.len());
        combined.extend_from_slice(&self.carry[..self.len]);
        combined.extend_from_slice(incoming);
        xcr_secrets::zeroize_bytes(&mut self.carry);
        self.len = 0;

        let consumed = parse_stream(&combined, false, &mut self.in_paste, out);
        let rem = &combined[consumed..];
        if !rem.is_empty() {
            if rem.len() <= CARRY_CAP {
                self.carry[..rem.len()].copy_from_slice(rem);
                self.len = rem.len();
            } else {
                // Pathologically long incomplete sequence: flush immediately so input cannot stall.
                let _ = parse_stream(rem, true, &mut self.in_paste, out);
            }
        }
        xcr_secrets::zeroize_vec(&mut combined);
    }

    /// Flushes any buffered incomplete escape sequence (e.g., a standalone `Esc` keypress) after
    /// a poll timeout with no further bytes.
    pub(crate) fn flush_pending(&mut self, out: &mut EventRing) {
        if self.len == 0 {
            return;
        }
        let mut pending = [0u8; CARRY_CAP];
        let n = self.len;
        pending[..n].copy_from_slice(&self.carry[..n]);
        xcr_secrets::zeroize_bytes(&mut self.carry);
        self.len = 0;
        let _ = parse_stream(&pending[..n], true, &mut self.in_paste, out);
        xcr_secrets::zeroize_bytes(&mut pending);
    }

    /// Wipes any carried trailing input bytes immediately using volatile writes.
    pub(crate) fn wipe(&mut self) {
        xcr_secrets::zeroize_bytes(&mut self.carry);
        self.len = 0;
        self.in_paste = false;
    }
}

impl Drop for UnixInputDecoder {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Parses a complete byte slice (flushing any trailing partial sequence immediately).
#[cfg(test)]
pub(crate) fn parse_unix_input_bytes(bytes: &[u8], out: &mut EventRing) {
    let mut in_paste = false;
    let _ = parse_stream(bytes, true, &mut in_paste, out);
}

fn parse_stream(bytes: &[u8], flush: bool, in_paste: &mut bool, out: &mut EventRing) -> usize {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0x03 => {
                *in_paste = false;
                out.push_back(Event::Key(Key::CtrlC));
                i += 1;
            }
            0x11 if !*in_paste => {
                out.push_back(Event::Key(Key::CtrlQ));
                i += 1;
            }
            0x12 if !*in_paste => {
                out.push_back(Event::Key(Key::CtrlR));
                i += 1;
            }
            0x15 if !*in_paste => {
                out.push_back(Event::Key(Key::CtrlU));
                i += 1;
            }
            0x16 if !*in_paste => {
                out.push_back(Event::Key(Key::CtrlV));
                i += 1;
            }
            0x17 if !*in_paste => {
                out.push_back(Event::Key(Key::CtrlW));
                i += 1;
            }
            b'\r' => {
                if *in_paste {
                    out.push_back(Event::Key(Key::Char(' ')));
                } else {
                    out.push_back(Event::Key(Key::Enter));
                }
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                if *in_paste {
                    out.push_back(Event::Key(Key::Char(' ')));
                } else {
                    out.push_back(Event::Key(Key::Enter));
                }
                i += 1;
            }
            b'\t' => {
                if *in_paste {
                    out.push_back(Event::Key(Key::Char(' ')));
                } else {
                    out.push_back(Event::Key(Key::Tab));
                }
                i += 1;
            }
            0x7f | 0x08 if !*in_paste => {
                out.push_back(Event::Key(Key::Backspace));
                i += 1;
            }
            0x1b => match bytes.get(i + 1).copied() {
                None => {
                    if !flush {
                        return i;
                    }
                    if !*in_paste {
                        out.push_back(Event::Key(Key::Esc));
                    }
                    i += 1;
                }
                Some(b'[') => match bytes.get(i + 2).copied() {
                    Some(b'A') if !*in_paste => {
                        out.push_back(Event::Key(Key::Up));
                        i += 3;
                    }
                    Some(b'B') if !*in_paste => {
                        out.push_back(Event::Key(Key::Down));
                        i += 3;
                    }
                    Some(b'C') if !*in_paste => {
                        out.push_back(Event::Key(Key::Right));
                        i += 3;
                    }
                    Some(b'D') if !*in_paste => {
                        out.push_back(Event::Key(Key::Left));
                        i += 3;
                    }
                    Some(b'H') if !*in_paste => {
                        out.push_back(Event::Key(Key::Home));
                        i += 3;
                    }
                    Some(b'F') if !*in_paste => {
                        out.push_back(Event::Key(Key::End));
                        i += 3;
                    }
                    Some(b'Z') if !*in_paste => {
                        out.push_back(Event::Key(Key::Tab));
                        i += 3;
                    }
                    Some(_) => {
                        let mut j = i + 2;
                        let mut found_final = false;
                        while j < bytes.len() {
                            let b = bytes[j];
                            j += 1;
                            if (0x40..=0x7e).contains(&b) {
                                found_final = true;
                                break;
                            }
                        }
                        if !found_final && !flush && bytes.len() - i < 16 {
                            return i;
                        }
                        if found_final {
                            let seq = &bytes[i + 2..j];
                            match seq {
                                b"200~" => {
                                    *in_paste = true;
                                    out.push_back(Event::Key(Key::PasteStart));
                                }
                                b"201~" => {
                                    *in_paste = false;
                                    out.push_back(Event::Key(Key::PasteEnd));
                                }
                                b"3~" if !*in_paste => {
                                    out.push_back(Event::Key(Key::Delete));
                                }
                                b"1~" | b"7~" if !*in_paste => {
                                    out.push_back(Event::Key(Key::Home));
                                }
                                b"4~" | b"8~" if !*in_paste => {
                                    out.push_back(Event::Key(Key::End));
                                }
                                b"5~" if !*in_paste => {
                                    out.push_back(Event::Key(Key::PageUp));
                                }
                                b"6~" if !*in_paste => {
                                    out.push_back(Event::Key(Key::PageDown));
                                }
                                _ => {}
                            }
                        }
                        i = j;
                    }
                    None => {
                        if !flush {
                            return i;
                        }
                        if !*in_paste {
                            out.push_back(Event::Key(Key::Esc));
                        }
                        i += 2;
                    }
                },
                Some(b'O') => match bytes.get(i + 2).copied() {
                    Some(b'A') if !*in_paste => {
                        out.push_back(Event::Key(Key::Up));
                        i += 3;
                    }
                    Some(b'B') if !*in_paste => {
                        out.push_back(Event::Key(Key::Down));
                        i += 3;
                    }
                    Some(b'C') if !*in_paste => {
                        out.push_back(Event::Key(Key::Right));
                        i += 3;
                    }
                    Some(b'D') if !*in_paste => {
                        out.push_back(Event::Key(Key::Left));
                        i += 3;
                    }
                    Some(b'H') if !*in_paste => {
                        out.push_back(Event::Key(Key::Home));
                        i += 3;
                    }
                    Some(b'F') if !*in_paste => {
                        out.push_back(Event::Key(Key::End));
                        i += 3;
                    }
                    Some(_) => {
                        i += 3;
                    }
                    None => {
                        if !flush {
                            return i;
                        }
                        if !*in_paste {
                            out.push_back(Event::Key(Key::Esc));
                        }
                        i += 2;
                    }
                },
                Some(0x1b) => {
                    if !*in_paste {
                        out.push_back(Event::Key(Key::Esc));
                    }
                    i += 2;
                }
                Some(_) => {
                    if !*in_paste {
                        out.push_back(Event::Key(Key::Esc));
                    }
                    i += 1;
                }
            },
            b if b >= 0x20 => match std::str::from_utf8(&bytes[i..]) {
                Ok(valid) => {
                    if let Some(ch) = valid.chars().next() {
                        if ch >= ' ' && !ch.is_control() {
                            out.push_back(Event::Key(Key::Char(ch)));
                        }
                        i += ch.len_utf8();
                    } else {
                        i += 1;
                    }
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        // Consume ONLY the first UTF-8 scalar so subsequent control bytes
                        // (`Ctrl-C`, `\r`, `\n`, `\x08`, `\x7f`, `\x1b[...`) are dispatched
                        // properly by the outer loop (`18 M-03`).
                        if let Ok(valid) = std::str::from_utf8(&bytes[i..i + valid_len])
                            && let Some(ch) = valid.chars().next()
                        {
                            if ch >= ' ' && !ch.is_control() {
                                out.push_back(Event::Key(Key::Char(ch)));
                            }
                            i += ch.len_utf8();
                        } else {
                            i += 1;
                        }
                    } else if err.error_len().is_none() && !flush {
                        // Incomplete trailing multi-byte UTF-8 sequence: wait for next read.
                        return i;
                    } else {
                        i += err.error_len().unwrap_or(1);
                    }
                }
            },
            _ => {
                i += 1;
            }
        }
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_byte_parser_decodes_keys_and_utf8() {
        let mut q = EventRing::new();
        parse_unix_input_bytes(
            b"\x03\r\n\t\x7f\x1b[A\x1b[B\x1b[C\x1b[D\x1b[Z\x1b\xe2\x88\x80A",
            &mut q,
        );
        let got: Vec<Event> = q.drain_all();
        assert_eq!(
            got,
            vec![
                Event::Key(Key::CtrlC),
                Event::Key(Key::Enter),
                Event::Key(Key::Tab),
                Event::Key(Key::Backspace),
                Event::Key(Key::Up),
                Event::Key(Key::Down),
                Event::Key(Key::Right),
                Event::Key(Key::Left),
                Event::Key(Key::Tab),
                Event::Key(Key::Esc),
                Event::Key(Key::Char('∀')),
                Event::Key(Key::Char('A')),
            ]
        );
    }

    #[test]
    fn unix_input_decoder_handles_split_utf8_and_escape_reads() {
        let mut dec = UnixInputDecoder::new();
        let mut q = EventRing::new();

        // Split `∀` (`0xe2 0x88 0x80`) across two reads:
        dec.push_bytes(b"a\xe2\x88", &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('a'))));
        assert!(q.is_empty());
        assert!(dec.has_pending());

        dec.push_bytes(b"\x80\x1b", &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('∀'))));
        assert!(q.is_empty());
        assert!(dec.has_pending());

        // Split arrow key `\x1b[A`:
        dec.push_bytes(b"[", &mut q);
        assert!(q.is_empty());
        dec.push_bytes(b"A", &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Up)));
        assert!(!dec.has_pending());

        // Bare Esc flushed after timeout:
        dec.push_bytes(b"\x1b", &mut q);
        assert!(q.is_empty());
        assert!(dec.has_pending());
        dec.flush_pending(&mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Esc)));
        assert!(!dec.has_pending());
        assert_eq!(dec.carry, [0u8; CARRY_CAP]);
    }

    #[test]
    fn unix_input_decoder_wipes_carry_buffer_on_consume_and_drop() {
        let mut dec = UnixInputDecoder::new();
        let mut q = EventRing::new();

        // Partial 3-byte UTF-8 sequence populates carry buffer:
        dec.push_bytes(b"\xe2\x88", &mut q);
        assert_eq!(dec.len, 2);
        assert_eq!(&dec.carry[..2], b"\xe2\x88");

        // Completing the sequence wipes the carry buffer back to zero:
        dec.push_bytes(b"\x80", &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('∀'))));
        assert_eq!(dec.len, 0);
        assert_eq!(dec.carry, [0u8; CARRY_CAP]);

        // Explicit wipe clears pending carry bytes immediately:
        dec.push_bytes(b"\xe2\x88", &mut q);
        assert_eq!(dec.len, 2);
        dec.wipe();
        assert_eq!(dec.len, 0);
        assert_eq!(dec.carry, [0u8; CARRY_CAP]);

        // Drop runs wipe cleanly on remaining carry state:
        dec.push_bytes(b"\x1b", &mut q);
        assert!(dec.has_pending());
        drop(dec);
    }

    #[test]
    fn split_utf8_trailing_bytes_do_not_swallow_preceding_controls_or_ansi_escapes() {
        let mut dec = UnixInputDecoder::new();
        let mut q = EventRing::new();

        // Printable 'a', followed by Up-arrow escape, followed by incomplete UTF-8 lead bytes:
        dec.push_bytes(b"a\x1b[A\xe2\x88", &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('a'))));
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Up)));
        assert!(q.is_empty());
        assert!(dec.has_pending());

        // Complete the trailing UTF-8 char `∀`:
        dec.push_bytes(b"\x80", &mut q);
        assert_eq!(q.pop_front_wiping(), Some(Event::Key(Key::Char('∀'))));
        assert!(q.is_empty());

        // Printable chars + Backspace + Enter + Ctrl-C + incomplete UTF-8 sequence:
        dec.push_bytes(b"hi\x7f\r\x03\xe2\x88", &mut q);
        let got: Vec<Event> = q.drain_all();
        assert_eq!(
            got,
            vec![
                Event::Key(Key::Char('h')),
                Event::Key(Key::Char('i')),
                Event::Key(Key::Backspace),
                Event::Key(Key::Enter),
                Event::Key(Key::CtrlC),
            ]
        );
        assert!(dec.has_pending());
    }

    #[test]
    fn bracketed_paste_and_extended_editing_keys_decode_across_split_reads() {
        let mut dec = UnixInputDecoder::new();
        let mut q = EventRing::new();

        // Editing & scrolling keys:
        dec.push_bytes(
            b"\x1b[3~\x1b[H\x1b[F\x1b[5~\x1b[6~\x1bOH\x1bOF\x15\x17\x12\x11",
            &mut q,
        );
        let got: Vec<Event> = q.drain_all();
        assert_eq!(
            got,
            vec![
                Event::Key(Key::Delete),
                Event::Key(Key::Home),
                Event::Key(Key::End),
                Event::Key(Key::PageUp),
                Event::Key(Key::PageDown),
                Event::Key(Key::Home),
                Event::Key(Key::End),
                Event::Key(Key::CtrlU),
                Event::Key(Key::CtrlW),
                Event::Key(Key::CtrlR),
                Event::Key(Key::CtrlQ),
            ]
        );

        // Split bracketed paste containing newlines (e.g., 24-word recovery card):
        dec.push_bytes(b"\x1b[20", &mut q);
        assert!(q.is_empty());
        dec.push_bytes(b"0~word1\nword2\r\nword3\x1b[201~", &mut q);
        let pasted: Vec<Event> = q.drain_all();
        assert_eq!(pasted.first(), Some(&Event::Key(Key::PasteStart)));
        assert_eq!(pasted.last(), Some(&Event::Key(Key::PasteEnd)));
        let text: String = pasted
            .iter()
            .filter_map(|e| match e {
                Event::Key(Key::Char(c)) => Some(*c),
                _ => None,
            })
            .collect();
        assert_eq!(text, "word1 word2 word3");
        // No premature Enter fired during paste:
        assert!(!pasted.contains(&Event::Key(Key::Enter)));
    }
}
