// SPDX-License-Identifier: AGPL-3.0-only
//! Ratatui-inspired styling primitives (`Modifier`, `Style`, `Alignment`) in pure zero-dep Rust.

use crate::palette::Rgb;

/// Horizontal text alignment inside paragraphs, titles, and gauges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Alignment {
    #[default]
    Left,
    Center,
    Right,
}

/// Bitflag text modifiers mirroring Ratatui's `Modifier`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Modifier(u8);

impl Modifier {
    pub const NONE: Self = Self(0);
    pub const BOLD: Self = Self(1 << 0);
    pub const DIM: Self = Self(1 << 1);
    pub const UNDERLINED: Self = Self(1 << 2);
    pub const REVERSED: Self = Self(1 << 3);

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn remove(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Immediate-mode cell style mirroring Ratatui's `Style` builder pattern.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Style {
    pub fg: Option<Rgb>,
    pub bg: Option<Rgb>,
    pub modifiers: Modifier,
}

impl Style {
    #[inline]
    pub const fn new() -> Self {
        Self {
            fg: None,
            bg: None,
            modifiers: Modifier::NONE,
        }
    }

    #[inline]
    pub const fn fg(mut self, color: Rgb) -> Self {
        self.fg = Some(color);
        self
    }

    #[inline]
    pub const fn bg(mut self, color: Rgb) -> Self {
        self.bg = Some(color);
        self
    }

    #[inline]
    pub const fn add_modifier(mut self, modifier: Modifier) -> Self {
        self.modifiers = self.modifiers.union(modifier);
        self
    }

    #[inline]
    pub const fn remove_modifier(mut self, modifier: Modifier) -> Self {
        self.modifiers = self.modifiers.remove(modifier);
        self
    }

    #[inline]
    pub const fn bold(self) -> Self {
        self.add_modifier(Modifier::BOLD)
    }

    #[inline]
    pub const fn dim(self) -> Self {
        self.add_modifier(Modifier::DIM)
    }

    #[inline]
    pub const fn underlined(self) -> Self {
        self.add_modifier(Modifier::UNDERLINED)
    }

    #[inline]
    pub const fn reversed(self) -> Self {
        self.add_modifier(Modifier::REVERSED)
    }

    /// Overlays `other` on top of `self`, replacing set fields and unioning modifiers.
    #[inline]
    pub const fn patch(self, other: Self) -> Self {
        Self {
            fg: match other.fg {
                Some(c) => Some(c),
                None => self.fg,
            },
            bg: match other.bg {
                Some(c) => Some(c),
                None => self.bg,
            },
            modifiers: self.modifiers.union(other.modifiers),
        }
    }
}
