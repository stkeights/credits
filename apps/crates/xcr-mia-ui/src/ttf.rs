//! Pure-Rust TrueType (`.ttf`) outline parser (`head`, `hhea`, `maxp`, `cmap` format 4 & 12,
//! `hmtx`, `loca`, `glyf` simple + compound glyphs) and hybrid 4×-vertical / exact-analytic
//! horizontal anti-aliased scanline rasterizer.

/// Anti-aliased single-channel coverage bitmap and placement metrics for one rasterized glyph.
#[derive(Clone, Debug, PartialEq)]
pub struct RasterizedGlyph {
    /// Width of `bitmap` in pixels.
    pub width: u32,
    /// Height of `bitmap` in pixels.
    pub height: u32,
    /// Horizontal offset from the pen position to the left edge of `bitmap`, in pixels.
    pub bearing_x: i32,
    /// Vertical offset from the baseline UP to the top edge of `bitmap`, in pixels.
    ///
    /// Screen top coordinate is `baseline_y - bearing_y`.
    pub bearing_y: i32,
    /// Horizontal pen advance after drawing this glyph, in pixels.
    pub advance_x: f32,
    /// Row-major coverage alpha (`0..=255`), length `width * height`.
    pub bitmap: Vec<u8>,
}

impl RasterizedGlyph {
    /// Creates an empty (zero-area) glyph carrying only its horizontal advance.
    #[must_use]
    pub const fn empty(advance_x: f32) -> Self {
        Self {
            width: 0,
            height: 0,
            bearing_x: 0,
            bearing_y: 0,
            advance_x,
            bitmap: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TableRange {
    offset: usize,
    length: usize,
}

impl TableRange {
    #[must_use]
    fn slice(self, data: &[u8]) -> Option<&[u8]> {
        let end = self.offset.checked_add(self.length)?;
        data.get(self.offset..end)
    }
}

/// Pure-Rust zero-copy TrueType (`.ttf`) font handle over embedded static font bytes.
#[derive(Clone, Debug)]
pub struct TtfFont {
    data: &'static [u8],
    units_per_em: u16,
    ascent: i16,
    descent: i16,
    line_gap: i16,
    num_glyphs: u16,
    index_to_loc_format: i16,
    num_h_metrics: u16,
    cmap_fmt4_offset: Option<usize>,
    cmap_fmt12_offset: Option<usize>,
    hmtx: TableRange,
    loca: TableRange,
    glyf: TableRange,
}

impl TtfFont {
    /// Parses big-endian SFNT directory and TrueType outline tables from static bytes.
    ///
    /// Returns `None` if the binary is not a TrueType (`glyf`) font or lacks required tables.
    #[must_use]
    pub fn from_bytes(bytes: &'static [u8]) -> Option<Self> {
        let sfnt_ver = read_u32_be(bytes, 0)?;
        if sfnt_ver != 0x0001_0000 && sfnt_ver != 0x7472_7565 {
            return None;
        }
        let num_tables = usize::from(read_u16_be(bytes, 4)?);
        let dir = parse_sfnt_directory(bytes, num_tables)?;

        let head = dir.head.slice(bytes)?;
        let units_per_em = read_u16_be(head, 18)?;
        if units_per_em < 16 {
            return None;
        }
        let index_to_loc_format = read_i16_be(head, 50)?;
        if index_to_loc_format != 0 && index_to_loc_format != 1 {
            return None;
        }

        let maxp = dir.maxp.slice(bytes)?;
        let num_glyphs = read_u16_be(maxp, 4)?;
        if num_glyphs == 0 {
            return None;
        }

        let (ascent, descent, line_gap, num_h_metrics) =
            if let Some(hhea) = dir.hhea.slice(bytes)
                && hhea.len() >= 36
            {
                (
                    read_i16_be(hhea, 4)?,
                    read_i16_be(hhea, 6)?,
                    read_i16_be(hhea, 8)?,
                    read_u16_be(hhea, 34)?.max(1),
                )
            } else {
                let upm_i16 = i16::try_from(units_per_em).unwrap_or(1000);
                (upm_i16, -(upm_i16 / 4), 0, 1)
            };

        let (cmap_fmt4_offset, cmap_fmt12_offset) = find_cmap_subtables(bytes, dir.cmap)?;
        if cmap_fmt4_offset.is_none() && cmap_fmt12_offset.is_none() {
            return None;
        }

        Some(Self {
            data: bytes,
            units_per_em,
            ascent,
            descent,
            line_gap,
            num_glyphs,
            index_to_loc_format,
            num_h_metrics,
            cmap_fmt4_offset,
            cmap_fmt12_offset,
            hmtx: dir.hmtx,
            loca: dir.loca,
            glyf: dir.glyf,
        })
    }

    /// Design units per em (`head.unitsPerEm`).
    #[must_use]
    pub const fn units_per_em(&self) -> u16 {
        self.units_per_em
    }

    /// Total number of glyphs (`maxp.numGlyphs`).
    #[must_use]
    pub const fn num_glyphs(&self) -> u16 {
        self.num_glyphs
    }

    /// Maps a Unicode scalar `ch` to its glyph index using `cmap` format 12 or format 4 (`0` on miss).
    #[must_use]
    pub fn glyph_index(&self, ch: char) -> u16 {
        let code = u32::from(ch);
        if let Some(off12) = self.cmap_fmt12_offset {
            let gid = lookup_cmap_format12(self.data, off12, code).unwrap_or(0);
            if gid != 0 {
                return gid;
            }
        }
        if code <= 0xFFFF
            && let Some(off4) = self.cmap_fmt4_offset
        {
            return lookup_cmap_format4(self.data, off4, code as u16).unwrap_or(0);
        }
        0
    }

    /// Returns `(advance_width, left_side_bearing)` in font design units from `hmtx`.
    #[must_use]
    pub fn horizontal_metrics(&self, glyph_id: u16) -> (u16, i16) {
        let fallback_adv = self.units_per_em / 2;
        let Some(hmtx) = self.hmtx.slice(self.data) else {
            return (fallback_adv, 0);
        };
        let long_count = usize::from(self.num_h_metrics.max(1));
        let gid = usize::from(glyph_id);
        if gid < long_count {
            let adv = read_u16_be(hmtx, gid.saturating_mul(4)).unwrap_or(fallback_adv);
            let lsb = read_i16_be(hmtx, gid.saturating_mul(4).saturating_add(2)).unwrap_or(0);
            (adv, lsb)
        } else {
            let last_adv_off = (long_count - 1).saturating_mul(4);
            let adv = read_u16_be(hmtx, last_adv_off).unwrap_or(fallback_adv);
            let lsb_off = long_count
                .saturating_mul(4)
                .saturating_add((gid - long_count).saturating_mul(2));
            let lsb = read_i16_be(hmtx, lsb_off).unwrap_or(0);
            (adv, lsb)
        }
    }

    /// Returns the horizontal advance of `glyph_id` in pixels at `px_size`.
    #[must_use]
    pub fn advance_width(&self, glyph_id: u16, px_size: f32) -> f32 {
        if px_size <= 0.0 {
            return 0.0;
        }
        let scale = px_size / f32::from(self.units_per_em.max(1));
        let (adv_fu, _) = self.horizontal_metrics(glyph_id);
        f32::from(adv_fu) * scale
    }

    /// Returns `(ascent, descent, line_gap)` scaled to pixels at `px_size`.
    ///
    /// `ascent` is positive (above baseline), `descent` is typically negative (below baseline).
    #[must_use]
    pub fn line_metrics(&self, px_size: f32) -> (f32, f32, f32) {
        if px_size <= 0.0 {
            return (0.0, 0.0, 0.0);
        }
        let scale = px_size / f32::from(self.units_per_em.max(1));
        (
            f32::from(self.ascent) * scale,
            f32::from(self.descent) * scale,
            f32::from(self.line_gap) * scale,
        )
    }

    /// Decodes and rasterizes `glyph_id` at `px_size` into an anti-aliased coverage bitmap.
    #[must_use]
    pub fn rasterize_glyph(&self, glyph_id: u16, px_size: f32) -> RasterizedGlyph {
        let clamped_px = px_size.clamp(1.0, 256.0);
        let advance_x = self.advance_width(glyph_id, clamped_px);
        let scale = clamped_px / f32::from(self.units_per_em.max(1));

        let mut curves = Vec::with_capacity(64);
        let identity = [1.0f32, 0.0, 0.0, 1.0, 0.0, 0.0];
        if self
            .decode_glyf_recursive(glyph_id, identity, scale, 0, &mut curves)
            .is_none()
            || curves.is_empty()
        {
            return RasterizedGlyph::empty(advance_x);
        }

        // Flatten quadratic Bezier curves into screen-space line segments (Y-down, baseline at y=0).
        let mut edges = Vec::with_capacity(curves.len().saturating_mul(4));
        for c in &curves {
            flatten_quad_curve(c.p0, c.p1, c.p2, 0, &mut edges);
        }
        if edges.is_empty() {
            return RasterizedGlyph::empty(advance_x);
        }

        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for e in &edges {
            min_x = min_x.min(e.x0).min(e.x1);
            max_x = max_x.max(e.x0).max(e.x1);
            min_y = min_y.min(e.y0).min(e.y1);
            max_y = max_y.max(e.y0).max(e.y1);
        }
        if !min_x.is_finite() || !min_y.is_finite() || !max_x.is_finite() || !max_y.is_finite() {
            return RasterizedGlyph::empty(advance_x);
        }

        let x0 = min_x.floor() as i32;
        let y0 = min_y.floor() as i32;
        let x1 = max_x.ceil() as i32;
        let y1 = max_y.ceil() as i32;

        let raw_w = x1.saturating_sub(x0);
        let raw_h = y1.saturating_sub(y0);
        if raw_w <= 0 || raw_h <= 0 {
            return RasterizedGlyph::empty(advance_x);
        }
        let width = u32::try_from(raw_w).unwrap_or(0).min(512);
        let height = u32::try_from(raw_h).unwrap_or(0).min(512);
        if width == 0 || height == 0 {
            return RasterizedGlyph::empty(advance_x);
        }

        let ox = x0 as f32;
        let oy = y0 as f32;
        for e in &mut edges {
            e.x0 -= ox;
            e.y0 -= oy;
            e.x1 -= ox;
            e.y1 -= oy;
        }

        let bitmap = rasterize_edges_aa(&edges, width, height);
        RasterizedGlyph {
            width,
            height,
            bearing_x: x0,
            bearing_y: -y0,
            advance_x,
            bitmap,
        }
    }

    fn glyph_byte_range(&self, glyph_id: u16) -> Option<(usize, usize)> {
        if glyph_id >= self.num_glyphs {
            return None;
        }
        let loca = self.loca.slice(self.data)?;
        let idx = usize::from(glyph_id);
        let (start, end) = if self.index_to_loc_format == 0 {
            let a = usize::from(read_u16_be(loca, idx.checked_mul(2)?)?).checked_mul(2)?;
            let b = usize::from(read_u16_be(loca, idx.checked_add(1)?.checked_mul(2)?)?)
                .checked_mul(2)?;
            (a, b)
        } else {
            let a = read_u32_be(loca, idx.checked_mul(4)?)? as usize;
            let b = read_u32_be(loca, idx.checked_add(1)?.checked_mul(4)?)? as usize;
            (a, b)
        };
        if end < start || end > self.glyf.length {
            return None;
        }
        Some((
            self.glyf.offset.checked_add(start)?,
            self.glyf.offset.checked_add(end)?,
        ))
    }

    fn decode_glyf_recursive(
        &self,
        glyph_id: u16,
        font_xform: [f32; 6],
        scale: f32,
        depth: u8,
        out: &mut Vec<QuadSeg>,
    ) -> Option<()> {
        if depth > 8 {
            return None;
        }
        let (g0, g1) = self.glyph_byte_range(glyph_id)?;
        if g0 == g1 {
            return Some(());
        }
        let gbytes = self.data.get(g0..g1)?;
        let num_contours = read_i16_be(gbytes, 0)?;

        if num_contours >= 0 {
            decode_simple_glyph(gbytes, num_contours as usize, font_xform, scale, out)
        } else {
            self.decode_compound_glyph(gbytes, font_xform, scale, depth, out)
        }
    }

    fn decode_compound_glyph(
        &self,
        gbytes: &[u8],
        parent_xform: [f32; 6],
        scale: f32,
        depth: u8,
        out: &mut Vec<QuadSeg>,
    ) -> Option<()> {
        let mut cursor = 10usize;
        for _ in 0..64 {
            let flags = read_u16_be(gbytes, cursor)?;
            let child_gid = read_u16_be(gbytes, cursor.checked_add(2)?)?;
            cursor = cursor.checked_add(4)?;

            let (dx, dy) = if (flags & 0x0001) != 0 {
                let a = read_i16_be(gbytes, cursor)?;
                let b = read_i16_be(gbytes, cursor.checked_add(2)?)?;
                cursor = cursor.checked_add(4)?;
                (f32::from(a), f32::from(b))
            } else {
                let a = *gbytes.get(cursor)? as i8;
                let b = *gbytes.get(cursor.checked_add(1)?)? as i8;
                cursor = cursor.checked_add(2)?;
                (f32::from(a), f32::from(b))
            };
            let (ctx, cty) = if (flags & 0x0002) != 0 {
                (dx, dy)
            } else {
                (0.0, 0.0)
            };

            let (ca, cb, cc, cd) = if (flags & 0x0008) != 0 {
                let s = f32::from(read_i16_be(gbytes, cursor)?) / 16_384.0;
                cursor = cursor.checked_add(2)?;
                (s, 0.0, 0.0, s)
            } else if (flags & 0x0040) != 0 {
                let sx = f32::from(read_i16_be(gbytes, cursor)?) / 16_384.0;
                let sy = f32::from(read_i16_be(gbytes, cursor.checked_add(2)?)?) / 16_384.0;
                cursor = cursor.checked_add(4)?;
                (sx, 0.0, 0.0, sy)
            } else if (flags & 0x0080) != 0 {
                let xscale = f32::from(read_i16_be(gbytes, cursor)?) / 16_384.0;
                let scale01 = f32::from(read_i16_be(gbytes, cursor.checked_add(2)?)?) / 16_384.0;
                let scale10 = f32::from(read_i16_be(gbytes, cursor.checked_add(4)?)?) / 16_384.0;
                let yscale = f32::from(read_i16_be(gbytes, cursor.checked_add(6)?)?) / 16_384.0;
                cursor = cursor.checked_add(8)?;
                (xscale, scale01, scale10, yscale)
            } else {
                (1.0, 0.0, 0.0, 1.0)
            };

            // Compose font-space affine matrices: [a, b, c, d, tx, ty]
            // x' = a*x + c*y + tx, y' = b*x + d*y + ty
            let [pa, pb, pc, pd, ptx, pty] = parent_xform;
            let composed = [
                pa * ca + pc * cb,
                pb * ca + pd * cb,
                pa * cc + pc * cd,
                pb * cc + pd * cd,
                pa * ctx + pc * cty + ptx,
                pb * ctx + pd * cty + pty,
            ];

            let _ = self.decode_glyf_recursive(child_gid, composed, scale, depth + 1, out);

            if (flags & 0x0020) == 0 {
                break;
            }
        }
        Some(())
    }
}

#[derive(Clone, Copy, Debug)]
struct QuadSeg {
    p0: [f32; 2],
    p1: [f32; 2],
    p2: [f32; 2],
}

#[derive(Clone, Copy, Debug)]
struct LineEdge {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
}

#[derive(Default)]
struct SfntDir {
    head: TableRange,
    hhea: TableRange,
    maxp: TableRange,
    cmap: TableRange,
    hmtx: TableRange,
    loca: TableRange,
    glyf: TableRange,
}

fn parse_sfnt_directory(bytes: &[u8], num_tables: usize) -> Option<SfntDir> {
    let mut dir = SfntDir::default();
    for i in 0..num_tables {
        let rec = 12usize.checked_add(i.checked_mul(16)?)?;
        let tag_slice = bytes.get(rec..rec.checked_add(4)?)?;
        let offset = read_u32_be(bytes, rec.checked_add(8)?)? as usize;
        let length = read_u32_be(bytes, rec.checked_add(12)?)? as usize;
        let range = TableRange { offset, length };
        match tag_slice {
            b"head" => dir.head = range,
            b"hhea" => dir.hhea = range,
            b"maxp" => dir.maxp = range,
            b"cmap" => dir.cmap = range,
            b"hmtx" => dir.hmtx = range,
            b"loca" => dir.loca = range,
            b"glyf" => dir.glyf = range,
            _ => {}
        }
    }
    if dir.head.length == 0
        || dir.maxp.length == 0
        || dir.cmap.length == 0
        || dir.loca.length == 0
        || dir.glyf.length == 0
    {
        return None;
    }
    Some(dir)
}

fn find_cmap_subtables(bytes: &[u8], cmap_range: TableRange) -> Option<(Option<usize>, Option<usize>)> {
    let cmap = cmap_range.slice(bytes)?;
    let num_sub = usize::from(read_u16_be(cmap, 2)?);
    let mut fmt4: Option<usize> = None;
    let mut fmt12: Option<usize> = None;

    for i in 0..num_sub {
        let rec = 4usize.checked_add(i.checked_mul(8)?)?;
        let platform = read_u16_be(cmap, rec)?;
        let encoding = read_u16_be(cmap, rec.checked_add(2)?)?;
        let sub_rel = read_u32_be(cmap, rec.checked_add(4)?)? as usize;
        let is_unicode = platform == 0 || (platform == 3 && (encoding == 1 || encoding == 10));
        if !is_unicode {
            continue;
        }
        let abs_off = cmap_range.offset.checked_add(sub_rel)?;
        match read_u16_be(bytes, abs_off) {
            Some(4) if fmt4.is_none() => fmt4 = Some(abs_off),
            Some(12) if fmt12.is_none() => fmt12 = Some(abs_off),
            _ => {}
        }
    }
    Some((fmt4, fmt12))
}

fn lookup_cmap_format4(bytes: &[u8], sub_off: usize, code: u16) -> Option<u16> {
    let seg_count_x2 = usize::from(read_u16_be(bytes, sub_off.checked_add(6)?)?);
    let seg_count = seg_count_x2 / 2;
    if seg_count == 0 {
        return None;
    }
    let end_base = sub_off.checked_add(14)?;
    let start_base = end_base.checked_add(seg_count_x2)?.checked_add(2)?;
    let delta_base = start_base.checked_add(seg_count_x2)?;
    let range_base = delta_base.checked_add(seg_count_x2)?;

    let mut lo = 0usize;
    let mut hi = seg_count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let end_code = read_u16_be(bytes, end_base.checked_add(mid.checked_mul(2)?)?)?;
        if end_code < code {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo >= seg_count {
        return Some(0);
    }
    let seg = lo;
    let start_code = read_u16_be(bytes, start_base.checked_add(seg.checked_mul(2)?)?)?;
    if code < start_code {
        return Some(0);
    }
    let id_delta = read_i16_be(bytes, delta_base.checked_add(seg.checked_mul(2)?)?)?;
    let range_off_loc = range_base.checked_add(seg.checked_mul(2)?)?;
    let id_range_off = usize::from(read_u16_be(bytes, range_off_loc)?);
    if id_range_off == 0 {
        return Some(code.wrapping_add_signed(id_delta));
    }
    let glyph_off = range_off_loc
        .checked_add(id_range_off)?
        .checked_add(usize::from(code - start_code).checked_mul(2)?)?;
    let raw_gid = read_u16_be(bytes, glyph_off)?;
    if raw_gid == 0 {
        return Some(0);
    }
    Some(raw_gid.wrapping_add_signed(id_delta))
}

fn lookup_cmap_format12(bytes: &[u8], sub_off: usize, code: u32) -> Option<u16> {
    let num_groups = read_u32_be(bytes, sub_off.checked_add(12)?)? as usize;
    if num_groups == 0 {
        return Some(0);
    }
    let groups_base = sub_off.checked_add(16)?;
    let mut lo = 0usize;
    let mut hi = num_groups;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = groups_base.checked_add(mid.checked_mul(12)?)?;
        let start_char = read_u32_be(bytes, off)?;
        let end_char = read_u32_be(bytes, off.checked_add(4)?)?;
        if code < start_char {
            hi = mid;
        } else if code > end_char {
            lo = mid + 1;
        } else {
            let start_gid = read_u32_be(bytes, off.checked_add(8)?)?;
            let gid = start_gid.checked_add(code - start_char)?;
            return u16::try_from(gid).ok();
        }
    }
    Some(0)
}

fn decode_simple_glyph(
    gbytes: &[u8],
    num_contours: usize,
    font_xform: [f32; 6],
    scale: f32,
    out: &mut Vec<QuadSeg>,
) -> Option<()> {
    if num_contours == 0 {
        return Some(());
    }
    let mut end_pts = Vec::with_capacity(num_contours);
    for c in 0..num_contours {
        let off = 10usize.checked_add(c.checked_mul(2)?)?;
        end_pts.push(usize::from(read_u16_be(gbytes, off)?));
    }
    let total_pts = end_pts.last().copied()?.checked_add(1)?;
    let insn_off = 10usize.checked_add(num_contours.checked_mul(2)?)?;
    let insn_len = usize::from(read_u16_be(gbytes, insn_off)?);
    let mut cursor = insn_off.checked_add(2)?.checked_add(insn_len)?;

    let flags = decode_glyf_flags(gbytes, &mut cursor, total_pts)?;
    let xs = decode_glyf_coords(gbytes, &mut cursor, &flags, 0x02, 0x10)?;
    let ys = decode_glyf_coords(gbytes, &mut cursor, &flags, 0x04, 0x20)?;

    let mut start_pt = 0usize;
    for end_pt in end_pts {
        if end_pt >= start_pt && end_pt < total_pts {
            emit_contour_quads(
                &flags[start_pt..=end_pt],
                &xs[start_pt..=end_pt],
                &ys[start_pt..=end_pt],
                font_xform,
                scale,
                out,
            );
        }
        start_pt = end_pt.saturating_add(1);
    }
    Some(())
}

fn decode_glyf_flags(gbytes: &[u8], cursor: &mut usize, total_pts: usize) -> Option<Vec<u8>> {
    let mut flags = Vec::with_capacity(total_pts);
    while flags.len() < total_pts {
        let f = *gbytes.get(*cursor)?;
        *cursor = cursor.checked_add(1)?;
        flags.push(f);
        if (f & 0x08) != 0 {
            let repeat = usize::from(*gbytes.get(*cursor)?);
            *cursor = cursor.checked_add(1)?;
            let count = repeat.min(total_pts - flags.len());
            flags.resize(flags.len() + count, f);
        }
    }
    Some(flags)
}

fn decode_glyf_coords(
    gbytes: &[u8],
    cursor: &mut usize,
    flags: &[u8],
    short_bit: u8,
    same_or_pos_bit: u8,
) -> Option<Vec<i32>> {
    let mut coords = Vec::with_capacity(flags.len());
    let mut acc = 0i32;
    for &f in flags {
        if (f & short_bit) != 0 {
            let mag = i32::from(*gbytes.get(*cursor)?);
            *cursor = cursor.checked_add(1)?;
            acc = if (f & same_or_pos_bit) != 0 {
                acc.saturating_add(mag)
            } else {
                acc.saturating_sub(mag)
            };
        } else if (f & same_or_pos_bit) == 0 {
            let delta = i32::from(read_i16_be(gbytes, *cursor)?);
            *cursor = cursor.checked_add(2)?;
            acc = acc.saturating_add(delta);
        }
        coords.push(acc);
    }
    Some(coords)
}

#[must_use]
fn map_font_point(x: f32, y: f32, xform: [f32; 6], scale: f32) -> [f32; 2] {
    let fx = xform[0] * x + xform[2] * y + xform[4];
    let fy = xform[1] * x + xform[3] * y + xform[5];
    [fx * scale, -fy * scale]
}

fn emit_contour_quads(
    flags: &[u8],
    xs: &[i32],
    ys: &[i32],
    xform: [f32; 6],
    scale: f32,
    out: &mut Vec<QuadSeg>,
) {
    let n = flags.len();
    if n < 2 {
        return;
    }
    let start_pos = if (flags[0] & 0x01) != 0 {
        map_font_point(xs[0] as f32, ys[0] as f32, xform, scale)
    } else if (flags[n - 1] & 0x01) != 0 {
        map_font_point(xs[n - 1] as f32, ys[n - 1] as f32, xform, scale)
    } else {
        let a = map_font_point(xs[n - 1] as f32, ys[n - 1] as f32, xform, scale);
        let b = map_font_point(xs[0] as f32, ys[0] as f32, xform, scale);
        [(a[0] + b[0]) * 0.5, (a[1] + b[1]) * 0.5]
    };

    let mut cur_on = start_pos;
    let mut pending_off: Option<[f32; 2]> = None;
    let start_idx = usize::from((flags[0] & 0x01) != 0);

    for idx in start_idx..n {
        let p = map_font_point(xs[idx] as f32, ys[idx] as f32, xform, scale);
        if (flags[idx] & 0x01) != 0 {
            flush_step(&mut cur_on, &mut pending_off, p, out);
        } else if let Some(prev_off) = pending_off {
            let implied = [(prev_off[0] + p[0]) * 0.5, (prev_off[1] + p[1]) * 0.5];
            out.push(QuadSeg {
                p0: cur_on,
                p1: prev_off,
                p2: implied,
            });
            cur_on = implied;
            pending_off = Some(p);
        } else {
            pending_off = Some(p);
        }
    }
    flush_step(&mut cur_on, &mut pending_off, start_pos, out);
}

fn flush_step(
    cur_on: &mut [f32; 2],
    pending_off: &mut Option<[f32; 2]>,
    target: [f32; 2],
    out: &mut Vec<QuadSeg>,
) {
    if let Some(ctrl) = pending_off.take() {
        out.push(QuadSeg {
            p0: *cur_on,
            p1: ctrl,
            p2: target,
        });
    } else if (target[0] - cur_on[0]).abs() > 1e-5 || (target[1] - cur_on[1]).abs() > 1e-5 {
        let mid = [(cur_on[0] + target[0]) * 0.5, (cur_on[1] + target[1]) * 0.5];
        out.push(QuadSeg {
            p0: *cur_on,
            p1: mid,
            p2: target,
        });
    }
    *cur_on = target;
}

fn flatten_quad_curve(
    p0: [f32; 2],
    p1: [f32; 2],
    p2: [f32; 2],
    depth: u8,
    out: &mut Vec<LineEdge>,
) {
    // Distance of control point from chord midpoint; flatness threshold 0.15 px.
    let mx = (p0[0] + p2[0]) * 0.5;
    let my = (p0[1] + p2[1]) * 0.5;
    let dx = p1[0] - mx;
    let dy = p1[1] - my;
    if depth >= 6 || (dx * dx + dy * dy) <= 0.0225 {
        if (p2[1] - p0[1]).abs() > 1e-6 {
            out.push(LineEdge {
                x0: p0[0],
                y0: p0[1],
                x1: p2[0],
                y1: p2[1],
            });
        }
        return;
    }

    let q0 = [(p0[0] + p1[0]) * 0.5, (p0[1] + p1[1]) * 0.5];
    let q1 = [(p1[0] + p2[0]) * 0.5, (p1[1] + p2[1]) * 0.5];
    let mid = [(q0[0] + q1[0]) * 0.5, (q0[1] + q1[1]) * 0.5];
    flatten_quad_curve(p0, q0, mid, depth + 1, out);
    flatten_quad_curve(mid, q1, p2, depth + 1, out);
}

/// Hybrid 4×-vertical supersampled × exact-analytic horizontal scanline non-zero winding rasterizer.
fn rasterize_edges_aa(edges: &[LineEdge], width: u32, height: u32) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut bitmap = vec![0u8; w.saturating_mul(h)];
    let mut row_cov = vec![0.0f32; w];
    let mut crossings: Vec<(f32, i32)> = Vec::with_capacity(32);

    const SUB_SAMPLES: usize = 4;
    const INV_SUB: f32 = 1.0 / (SUB_SAMPLES as f32);

    for py in 0..h {
        row_cov.fill(0.0);
        for s in 0..SUB_SAMPLES {
            let sy = (py as f32) + ((s as f32) + 0.5) * INV_SUB;
            crossings.clear();
            for e in edges {
                if e.y0 <= sy && sy < e.y1 {
                    let t = (sy - e.y0) / (e.y1 - e.y0);
                    crossings.push((e.x0 + t * (e.x1 - e.x0), 1));
                } else if e.y1 <= sy && sy < e.y0 {
                    let t = (sy - e.y1) / (e.y0 - e.y1);
                    crossings.push((e.x1 + t * (e.x0 - e.x1), -1));
                }
            }
            if crossings.len() < 2 {
                continue;
            }
            crossings.sort_by(|a, b| a.0.total_cmp(&b.0));

            let mut winding = 0i32;
            for pair in crossings.windows(2) {
                winding = winding.saturating_add(pair[0].1);
                if winding == 0 {
                    continue;
                }
                let x_lo = pair[0].0.clamp(0.0, w as f32);
                let x_hi = pair[1].0.clamp(0.0, w as f32);
                if x_hi <= x_lo {
                    continue;
                }
                let px_start = (x_lo.floor() as usize).min(w);
                let px_end = (x_hi.ceil() as usize).min(w);
                for (px, slot) in row_cov
                    .iter_mut()
                    .enumerate()
                    .take(px_end)
                    .skip(px_start)
                {
                    let seg_lo = x_lo.max(px as f32);
                    let seg_hi = x_hi.min((px + 1) as f32);
                    let cov = (seg_hi - seg_lo).max(0.0);
                    *slot += cov * INV_SUB;
                }
            }
        }

        let row_off = py.saturating_mul(w);
        if let Some(dst_row) = bitmap.get_mut(row_off..row_off.saturating_add(w)) {
            for (dst, &cov) in dst_row.iter_mut().zip(row_cov.iter()) {
                *dst = (cov.clamp(0.0, 1.0) * 255.0).round() as u8;
            }
        }
    }

    bitmap
}

#[must_use]
fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

#[must_use]
fn read_i16_be(data: &[u8], off: usize) -> Option<i16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(i16::from_be_bytes(bytes))
}

#[must_use]
fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}
