// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Deterministic stream unit framing (`byte`, `line`, `sse-event`) shared by sellers and buyers.

/// Most upstream bytes buffered for one session: also the largest single `line` or `sse-event`.
pub const MAX_UNIT_BYTES: usize = 64 * 1024;

/// What the gateway counts and charges for in a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamUnit {
    /// Every byte of the body.
    Byte,
    /// Every line (ending in `\n`), for example one JSON object per line.
    Line,
    /// Every server-sent event (a block ending in a blank line).
    SseEvent,
}

impl StreamUnit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Byte => "byte",
            Self::Line => "line",
            Self::SseEvent => "sse-event",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "byte" => Some(Self::Byte),
            "line" => Some(Self::Line),
            "sse-event" => Some(Self::SseEvent),
            _ => None,
        }
    }
}

/// Splits a stream into the units it is charged by. The gateway and the buyer run the same code,
/// so they count the same units.
pub struct UnitFramer {
    unit: StreamUnit,
    buf: Vec<u8>,
}

impl UnitFramer {
    pub fn new(unit: StreamUnit) -> Self {
        Self {
            unit,
            buf: Vec::new(),
        }
    }

    /// Bytes held that don't yet make a whole unit.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn unit_end(&self) -> Option<usize> {
        match self.unit {
            StreamUnit::Byte => (!self.buf.is_empty()).then_some(1),
            StreamUnit::Line => self.buf.iter().position(|&b| b == b'\n').map(|i| i + 1),
            StreamUnit::SseEvent => {
                let mut i = 0;
                while let Some(rel) = self.buf[i..].iter().position(|&b| b == b'\n') {
                    let nl = i + rel;
                    match self.buf.get(nl + 1) {
                        Some(b'\n') => return Some(nl + 2),
                        Some(b'\r') if self.buf.get(nl + 2) == Some(&b'\n') => return Some(nl + 3),
                        _ => i = nl + 1,
                    }
                }
                None
            }
        }
    }

    /// Takes the next whole unit out of the buffer.
    pub fn next_unit(&mut self) -> Option<Vec<u8>> {
        let end = self.unit_end()?;
        Some(self.buf.drain(..end).collect())
    }

    /// At the end of the stream: what is left is one last unit (a final line with no newline).
    pub fn finish(&mut self) -> Option<Vec<u8>> {
        (!self.buf.is_empty()).then(|| std::mem::take(&mut self.buf))
    }

    /// How many units `data` completes, for a reader that only counts.
    pub fn count(&mut self, data: &[u8]) -> u64 {
        if self.unit == StreamUnit::Byte {
            return data.len() as u64;
        }
        self.push(data);
        let mut n = 0;
        while self.next_unit().is_some() {
            n += 1;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_framer_splits_sse_lines_and_bytes() {
        let mut f = UnitFramer::new(StreamUnit::SseEvent);
        f.push(b"data: a\n\ndata: b\r\n\r\ndata: c\n");
        assert_eq!(f.next_unit().unwrap(), b"data: a\n\n");
        assert_eq!(f.next_unit().unwrap(), b"data: b\r\n\r\n");
        assert!(f.next_unit().is_none());
        assert_eq!(f.finish().unwrap(), b"data: c\n");

        let mut f = UnitFramer::new(StreamUnit::Line);
        assert_eq!(f.count(b"one\ntwo\nthr"), 2);
        assert_eq!(f.count(b"ee\n"), 1);
        assert!(f.finish().is_none());
        assert_eq!(UnitFramer::new(StreamUnit::Byte).count(b"12345"), 5);
    }
}
