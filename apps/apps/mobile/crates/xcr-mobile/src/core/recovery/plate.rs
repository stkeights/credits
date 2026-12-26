// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Reading a metal plate back (`xcr_sdk::reed_solomon_backup`): the 44 three-digit groups, typed one
//! by one, any of them marked as unreadable. The plate is the master seed with 8 spare groups,
//! so up to 8 groups can be lost, or up to 4 misread without anyone noticing, as long as
//! `2 * misread + unreadable <= 8`. Everything here runs on the device; nothing is saved.

use xcr_sdk::{
    CENTURY_BACKUP_PARITY_GROUPS, CENTURY_BACKUP_TOTAL_GROUPS, CENTURY_BACKUP_URI_PREFIX,
    CenturyBackupError, ZeroizingSeed, encode_century_rs_codeword, encode_mnemonic_24,
    recover_century_backup,
};

/// Groups on a plate.
pub const GROUPS: usize = CENTURY_BACKUP_TOTAL_GROUPS;
/// Groups per row, as the plate is laid out (`000-000-000-000`).
pub const PER_ROW: usize = 4;
/// Rows on a plate.
pub const ROWS: usize = GROUPS / PER_ROW;
/// How many groups can be unreadable and the wallet still rebuilt.
pub const SPARE: usize = CENTURY_BACKUP_PARITY_GROUPS;

/// One group as typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cell {
    /// Nothing typed yet.
    Empty,
    /// A number from 0 to 255.
    Value(u8),
    /// Marked "can't read".
    Unreadable,
    /// Typed, but not a number from 000 to 255.
    Invalid,
}

/// Reads what was typed into one group's box.
pub fn read_cell(text: &str, unreadable: bool) -> Cell {
    if unreadable {
        return Cell::Unreadable;
    }
    let t = text.trim();
    if t.is_empty() {
        return Cell::Empty;
    }
    if t.len() > 3 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Cell::Invalid;
    }
    match t.parse::<u16>() {
        Ok(v) if v <= 255 => Cell::Value(v as u8),
        _ => Cell::Invalid,
    }
}

/// Keeps only digits, at most three: what a group's box accepts (prevents the error rather
/// than reporting it, Nielsen 5).
pub fn clean_group(text: &mut String) {
    if text.bytes().all(|b| b.is_ascii_digit()) && text.len() <= 3 {
        return;
    }
    let kept: String = text.chars().filter(char::is_ascii_digit).take(3).collect();
    crate::core::recovery::scrub(text);
    *text = kept;
}

/// Where the typing stands: how many groups are filled, unreadable, empty or wrong.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub filled: usize,
    pub unreadable: usize,
    pub empty: usize,
    /// The first group (0-based) that isn't a number from 000 to 255.
    pub first_invalid: Option<usize>,
}

impl Tally {
    pub fn of(cells: &[Cell]) -> Self {
        let mut t = Self::default();
        for (i, c) in cells.iter().enumerate() {
            match c {
                Cell::Empty => t.empty += 1,
                Cell::Value(_) => t.filled += 1,
                Cell::Unreadable => t.unreadable += 1,
                Cell::Invalid => {
                    t.first_invalid.get_or_insert(i);
                }
            }
        }
        t
    }

    /// How many more groups could be marked unreadable and the wallet still rebuilt, or
    /// `None` when too many already are.
    pub fn spare_left(&self) -> Option<usize> {
        SPARE.checked_sub(self.unreadable)
    }

    /// Every group is filled in or marked, none is wrong, and few enough are unreadable.
    pub fn ready(&self) -> bool {
        self.empty == 0 && self.first_invalid.is_none() && self.unreadable <= SPARE
    }
}

/// Why a whole pasted code couldn't be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeProblem {
    /// It doesn't have 44 groups.
    Count(usize),
    /// This group (0-based) isn't a number from 000 to 255 or `???`.
    Group(usize),
}

/// Reads a whole code (`xcrcentury1_000-000-…`, or the 44 groups as on the plate) into cells,
/// the same way core does: `?` groups are unreadable.
pub fn parse_code(text: &str) -> Result<Vec<Cell>, CodeProblem> {
    let t = text.trim();
    let body = t.strip_prefix(CENTURY_BACKUP_URI_PREFIX).unwrap_or(t);
    let tokens: Vec<&str> = body
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '-' | '_' | ',' | '|'))
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.len() != GROUPS {
        return Err(CodeProblem::Count(tokens.len()));
    }
    tokens
        .iter()
        .enumerate()
        .map(|(i, tok)| {
            if tok.chars().all(|c| c == '?' || c == '*') {
                return Ok(Cell::Unreadable);
            }
            match read_cell(tok, false) {
                Cell::Value(v) => Ok(Cell::Value(v)),
                _ => Err(CodeProblem::Group(i)),
            }
        })
        .collect()
}

/// A plate that was read.
pub struct Rebuilt {
    /// The wallet's 24 words, for the normal restore.
    pub words: String,
    /// Groups (0-based) that were marked unreadable and were filled back in.
    pub filled_in: Vec<usize>,
    /// Groups (0-based) that were typed but didn't match, and were put right.
    pub corrected: Vec<usize>,
    /// The seed, for showing which wallet this is. Wiped when dropped.
    pub seed: ZeroizingSeed,
}

impl Drop for Rebuilt {
    fn drop(&mut self) {
        crate::core::recovery::scrub(&mut self.words);
    }
}

/// Why a plate couldn't be read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlateProblem {
    /// Not every group is filled in or marked, or one isn't a number from 000 to 255.
    Unfinished,
    /// More than [`SPARE`] groups are marked unreadable.
    TooManyUnreadable(usize),
    /// The groups don't fit together: more were misread than the spare groups can put right.
    DoesNotFit,
    /// They fit together, but not as a Credits plate (rows out of order, or another plate).
    NotAPlate,
}

/// Rebuilds the wallet from the typed groups.
pub fn rebuild(cells: &[Cell]) -> Result<Rebuilt, PlateProblem> {
    let tally = Tally::of(cells);
    if cells.len() != GROUPS || tally.empty > 0 || tally.first_invalid.is_some() {
        return Err(PlateProblem::Unfinished);
    }
    if tally.unreadable > SPARE {
        return Err(PlateProblem::TooManyUnreadable(tally.unreadable));
    }
    let mut text = String::with_capacity(GROUPS * 4);
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            text.push('-');
        }
        match c {
            Cell::Value(v) => text.push_str(&format!("{v:03}")),
            _ => text.push_str("???"),
        }
    }
    let res = recover_century_backup(&text);
    crate::core::recovery::scrub(&mut text);
    let seed = res.map_err(|e| match e {
        CenturyBackupError::TooManyErasures { erasures, .. } => {
            PlateProblem::TooManyUnreadable(erasures)
        }
        CenturyBackupError::IntegrityCheckFailed => PlateProblem::NotAPlate,
        CenturyBackupError::WrongGroupCount { .. }
        | CenturyBackupError::InvalidGroupToken { .. } => PlateProblem::Unfinished,
        CenturyBackupError::UncorrectableDamage => PlateProblem::DoesNotFit,
    })?;
    let mut truth = encode_century_rs_codeword(seed.as_bytes());
    let mut filled_in = Vec::new();
    let mut corrected = Vec::new();
    for (i, c) in cells.iter().enumerate() {
        match c {
            Cell::Unreadable => filled_in.push(i),
            Cell::Value(v) if *v != truth[i] => corrected.push(i),
            _ => {}
        }
    }
    truth.fill(0);
    std::hint::black_box(&truth);
    Ok(Rebuilt {
        words: encode_mnemonic_24(seed.as_bytes()),
        filled_in,
        corrected,
        seed,
    })
}

/// "Row 3, group 2" for a 0-based group: how the plate is read.
pub fn place(group: usize) -> (usize, usize) {
    (group / PER_ROW + 1, group % PER_ROW + 1)
}
