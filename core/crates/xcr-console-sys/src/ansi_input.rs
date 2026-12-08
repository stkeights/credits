//! Pure-safe VT/CSI escape sequence and UTF-8 byte stream decoder for Unix raw TTY input.

use std::collections::VecDeque;

use crate::{Event, Key};

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn parse_unix_input_bytes(bytes: &[u8], out: &mut VecDeque<Event>) {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0x03 => {
                out.push_back(Event::Key(Key::CtrlC));
                i += 1;
            }
            b'\r' => {
                out.push_back(Event::Key(Key::Enter));
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                out.push_back(Event::Key(Key::Enter));
                i += 1;
            }
            b'\t' => {
                out.push_back(Event::Key(Key::Tab));
                i += 1;
            }
            0x7f | 0x08 => {
                out.push_back(Event::Key(Key::Backspace));
                i += 1;
            }
            0x1b => match bytes.get(i + 1).copied() {
                None => {
                    out.push_back(Event::Key(Key::Esc));
                    i += 1;
                }
                Some(b'[') => match bytes.get(i + 2).copied() {
                    Some(b'A') => {
                        out.push_back(Event::Key(Key::Up));
                        i += 3;
                    }
                    Some(b'B') => {
                        out.push_back(Event::Key(Key::Down));
                        i += 3;
                    }
                    Some(b'C') => {
                        out.push_back(Event::Key(Key::Right));
                        i += 3;
                    }
                    Some(b'D') => {
                        out.push_back(Event::Key(Key::Left));
                        i += 3;
                    }
                    Some(b'Z') => {
                        out.push_back(Event::Key(Key::Tab));
                        i += 3;
                    }
                    Some(_) => {
                        i += 2;
                        while i < bytes.len() {
                            let b = bytes[i];
                            i += 1;
                            if (0x40..=0x7e).contains(&b) {
                                break;
                            }
                        }
                    }
                    None => {
                        out.push_back(Event::Key(Key::Esc));
                        i += 2;
                    }
                },
                Some(b'O') => match bytes.get(i + 2).copied() {
                    Some(b'A') => {
                        out.push_back(Event::Key(Key::Up));
                        i += 3;
                    }
                    Some(b'B') => {
                        out.push_back(Event::Key(Key::Down));
                        i += 3;
                    }
                    Some(b'C') => {
                        out.push_back(Event::Key(Key::Right));
                        i += 3;
                    }
                    Some(b'D') => {
                        out.push_back(Event::Key(Key::Left));
                        i += 3;
                    }
                    Some(_) => {
                        i += 3;
                    }
                    None => {
                        out.push_back(Event::Key(Key::Esc));
                        i += 2;
                    }
                },
                Some(0x1b) => {
                    out.push_back(Event::Key(Key::Esc));
                    i += 2;
                }
                Some(_) => {
                    out.push_back(Event::Key(Key::Esc));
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
                        if let Ok(valid) = std::str::from_utf8(&bytes[i..i + valid_len]) {
                            for ch in valid.chars() {
                                if ch >= ' ' && !ch.is_control() {
                                    out.push_back(Event::Key(Key::Char(ch)));
                                }
                            }
                        }
                        i += valid_len;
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_byte_parser_decodes_keys_and_utf8() {
        let mut q = VecDeque::new();
        parse_unix_input_bytes(
            b"\x03\r\n\t\x7f\x1b[A\x1b[B\x1b[C\x1b[D\x1b[Z\x1b\xe2\x88\x80A",
            &mut q,
        );
        let got: Vec<Event> = q.into_iter().collect();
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
}
