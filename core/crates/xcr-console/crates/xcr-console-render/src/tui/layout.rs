// SPDX-License-Identifier: AGPL-3.0-only
//! Ratatui-inspired constraint layout solver (`Direction`, `Constraint`, `Margin`, `Layout`)
//! in pure `#![forbid(unsafe_code)]` zero-dependency Rust.

use crate::canvas::Rect;

/// Axis along which [`Layout`] partitions an area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Direction {
    Horizontal,
    #[default]
    Vertical,
}

/// Rectangular inset applied inside a [`Rect`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Margin {
    pub horizontal: usize,
    pub vertical: usize,
}

impl Margin {
    #[inline]
    pub const fn new(horizontal: usize, vertical: usize) -> Self {
        Self {
            horizontal,
            vertical,
        }
    }

    #[inline]
    pub const fn uniform(n: usize) -> Self {
        Self {
            horizontal: n,
            vertical: n,
        }
    }
}

/// Sizing constraint for a single layout slot, mirroring Ratatui's `Constraint`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Constraint {
    /// Exact number of cells (clamped to available space).
    Length(usize),
    /// At least `n` cells, expanding if spare space remains.
    Min(usize),
    /// At most `n` cells, shrinking to fit available space.
    Max(usize),
    /// Percentage (`0..=100`) of the total axis length.
    Percentage(u16),
    /// Exact rational fraction `num / den` of the total axis length.
    Ratio(u32, u32),
    /// Proportional share of remaining flexible space (weight `0` treated as `1`).
    Fill(u16),
}

impl Rect {
    /// Returns `true` when width or height is zero.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// Exclusive right column (`x + w`, saturating).
    #[inline]
    pub const fn right(self) -> usize {
        self.x.saturating_add(self.w)
    }

    /// Exclusive bottom row (`y + h`, saturating).
    #[inline]
    pub const fn bottom(self) -> usize {
        self.y.saturating_add(self.h)
    }

    /// Insets this rectangle by `margin`, clamping width and height to `0`.
    #[inline]
    pub const fn inner(self, margin: Margin) -> Self {
        let dh = margin.horizontal.saturating_mul(2);
        let dv = margin.vertical.saturating_mul(2);
        if dh >= self.w || dv >= self.h {
            return Self::new(
                self.x.saturating_add(self.w / 2),
                self.y.saturating_add(self.h / 2),
                0,
                0,
            );
        }
        Self::new(
            self.x.saturating_add(margin.horizontal),
            self.y.saturating_add(margin.vertical),
            self.w - dh,
            self.h - dv,
        )
    }

    /// Returns the overlapping region of `self` and `other`, or an empty `Rect`.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        let x1 = if self.x > other.x { self.x } else { other.x };
        let y1 = if self.y > other.y { self.y } else { other.y };
        let r1 = self.right();
        let r2 = other.right();
        let x2 = if r1 < r2 { r1 } else { r2 };
        let b1 = self.bottom();
        let b2 = other.bottom();
        let y2 = if b1 < b2 { b1 } else { b2 };
        if x2 <= x1 || y2 <= y1 {
            Self::new(x1, y1, 0, 0)
        } else {
            Self::new(x1, y1, x2 - x1, y2 - y1)
        }
    }

    /// Returns `true` iff `(col, row)` lies inside this rectangle.
    #[inline]
    pub const fn contains(self, col: usize, row: usize) -> bool {
        col >= self.x && col < self.right() && row >= self.y && row < self.bottom()
    }
}

/// Deterministic, overflow-safe Ratatui-style box layout engine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    direction: Direction,
    constraints: Vec<Constraint>,
    margin: Margin,
    spacing: usize,
}

impl Layout {
    pub fn new(direction: Direction, constraints: impl Into<Vec<Constraint>>) -> Self {
        Self {
            direction,
            constraints: constraints.into(),
            margin: Margin::default(),
            spacing: 0,
        }
    }

    pub fn horizontal(constraints: impl Into<Vec<Constraint>>) -> Self {
        Self::new(Direction::Horizontal, constraints)
    }

    pub fn vertical(constraints: impl Into<Vec<Constraint>>) -> Self {
        Self::new(Direction::Vertical, constraints)
    }

    pub fn direction(mut self, direction: Direction) -> Self {
        self.direction = direction;
        self
    }

    pub fn constraints(mut self, constraints: impl Into<Vec<Constraint>>) -> Self {
        self.constraints = constraints.into();
        self
    }

    pub fn margin(mut self, margin: usize) -> Self {
        self.margin = Margin::uniform(margin);
        self
    }

    pub fn horizontal_margin(mut self, horizontal: usize) -> Self {
        self.margin.horizontal = horizontal;
        self
    }

    pub fn vertical_margin(mut self, vertical: usize) -> Self {
        self.margin.vertical = vertical;
        self
    }

    pub fn spacing(mut self, spacing: usize) -> Self {
        self.spacing = spacing;
        self
    }

    /// Splits `area` into one [`Rect`] per constraint without ever overflowing `area`.
    pub fn split(&self, area: Rect) -> Vec<Rect> {
        let count = self.constraints.len();
        if count == 0 {
            return Vec::new();
        }
        let inner = area.inner(self.margin);
        if inner.is_empty() {
            return vec![Rect::new(inner.x, inner.y, 0, 0); count];
        }

        let total_axis = match self.direction {
            Direction::Horizontal => inner.w,
            Direction::Vertical => inner.h,
        };
        let total_spacing = self.spacing.saturating_mul(count.saturating_sub(1));
        let usable = total_axis.saturating_sub(total_spacing);

        let mut sizes = vec![0usize; count];
        let mut max_caps = vec![usable; count];
        let mut flex_weights = vec![0u64; count];
        let mut remaining = usable;

        // Pass 1: allocate deterministic fixed/percentage/ratio/min baselines.
        for (i, &c) in self.constraints.iter().enumerate() {
            let want = match c {
                Constraint::Length(n) => {
                    max_caps[i] = n;
                    n
                }
                Constraint::Percentage(p) => {
                    let pct = usize::from(p.min(100));
                    let v = usable.saturating_mul(pct) / 100;
                    max_caps[i] = v;
                    v
                }
                Constraint::Ratio(num, den) => {
                    let v = if den == 0 {
                        0
                    } else {
                        ((usable as u128).saturating_mul(u128::from(num)) / u128::from(den)) as usize
                    };
                    max_caps[i] = v;
                    v
                }
                Constraint::Min(n) => {
                    flex_weights[i] = 1;
                    n
                }
                Constraint::Max(n) => {
                    max_caps[i] = n;
                    flex_weights[i] = 1;
                    0
                }
                Constraint::Fill(w) => {
                    flex_weights[i] = u64::from(w.max(1));
                    0
                }
            };
            let take = want.min(remaining);
            sizes[i] = take;
            remaining = remaining.saturating_sub(take);
        }

        // Pass 2: distribute remaining space proportionally to flexible slots respecting `max_caps`.
        for _ in 0..count {
            if remaining == 0 {
                break;
            }
            let total_weight: u64 = (0..count)
                .filter(|&i| flex_weights[i] > 0 && sizes[i] < max_caps[i])
                .map(|i| flex_weights[i])
                .sum();
            if total_weight == 0 {
                break;
            }
            let mut distributed = 0usize;
            for i in 0..count {
                if flex_weights[i] == 0 || sizes[i] >= max_caps[i] {
                    continue;
                }
                let share =
                    ((remaining as u128) * u128::from(flex_weights[i]) / u128::from(total_weight))
                        as usize;
                let room = max_caps[i].saturating_sub(sizes[i]);
                let add = share.min(room).min(remaining.saturating_sub(distributed));
                sizes[i] = sizes[i].saturating_add(add);
                distributed = distributed.saturating_add(add);
            }
            remaining = remaining.saturating_sub(distributed);
            if distributed == 0 {
                // Distribute remaining rounding remainder 1 cell at a time to highest-weight slots.
                let mut any = false;
                for i in 0..count {
                    if remaining == 0 {
                        break;
                    }
                    if flex_weights[i] > 0 && sizes[i] < max_caps[i] {
                        sizes[i] += 1;
                        remaining -= 1;
                        any = true;
                    }
                }
                if !any {
                    break;
                }
            }
        }

        // Materialize rectangles along the chosen axis.
        let mut out = Vec::with_capacity(count);
        let mut cursor = match self.direction {
            Direction::Horizontal => inner.x,
            Direction::Vertical => inner.y,
        };
        let end_limit = match self.direction {
            Direction::Horizontal => inner.right(),
            Direction::Vertical => inner.bottom(),
        };

        for (i, &sz) in sizes.iter().enumerate() {
            let clamped = sz.min(end_limit.saturating_sub(cursor));
            let rect = match self.direction {
                Direction::Horizontal => Rect::new(cursor, inner.y, clamped, inner.h),
                Direction::Vertical => Rect::new(inner.x, cursor, inner.w, clamped),
            };
            out.push(rect);
            cursor = cursor.saturating_add(clamped);
            if i + 1 < count {
                cursor = cursor.saturating_add(self.spacing).min(end_limit);
            }
        }
        out
    }
}
