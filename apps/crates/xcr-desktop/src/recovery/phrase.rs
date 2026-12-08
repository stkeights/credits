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

//! A damaged 24-word phrase: what each word could be, from what the person can still read.
//! Every word is a root and an ending from one list of 2,048 (`xcr_sdk::word_at`), so the
//! start or the end of a word narrows it down a lot. The last 8 bits of the phrase are a
//! checksum, so of the 2,048 words that could fill one gap only about 8 fit.

use std::sync::OnceLock;

/// Words in a phrase.
pub const WORDS: usize = 24;
/// Words in the list.
pub const LIST: usize = 2048;
/// Up to this many possible phrases, the ones that fit are few enough to show (about 8 for
/// one missing word). More than this needs an address to compare with.
pub const SHOW_WITHOUT_ADDRESS: u64 = LIST as u64;
/// The most possible phrases the device searches: two missing words.
pub const MOST_TO_SEARCH: u64 = (LIST as u64) * (LIST as u64);

/// The 2,048 words, by index.
pub fn word_list() -> &'static [String] {
    static LIST_WORDS: OnceLock<Vec<String>> = OnceLock::new();
    LIST_WORDS.get_or_init(|| (0..LIST as u16).map(xcr_sdk::word_at).collect())
}

/// The word at `index`.
pub fn word(index: u16) -> &'static str {
    &word_list()[usize::from(index)]
}

/// What the person can read of one word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Read {
    /// The whole word.
    #[default]
    Whole,
    /// The first letters.
    Start,
    /// The last letters.
    End,
    /// Nothing.
    Missing,
}

/// What one word could be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Options {
    /// Exactly this word.
    Known(u16),
    /// One of these (sorted, at least two).
    Some(Vec<u16>),
    /// Any word in the list.
    Any,
    /// The whole word was typed but isn't in the list.
    NotInList,
    /// No word starts (or ends) with what was typed.
    NoMatch,
    /// Nothing typed yet for a whole word.
    Blank,
}

impl Options {
    /// How many words this could be.
    pub fn count(&self) -> u64 {
        match self {
            Self::Known(_) => 1,
            Self::Some(v) => v.len() as u64,
            Self::Any => LIST as u64,
            Self::NotInList | Self::NoMatch | Self::Blank => 0,
        }
    }

    /// The candidates as indices.
    pub fn indices(&self) -> Vec<u16> {
        match self {
            Self::Known(i) => vec![*i],
            Self::Some(v) => v.clone(),
            Self::Any => (0..LIST as u16).collect(),
            _ => Vec::new(),
        }
    }
}

/// Lower-case letters only: the list has nothing else.
pub fn letters(text: &str) -> String {
    text.chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// What one word could be, from what was typed and how much of it could be read.
pub fn options(text: &str, read: Read) -> Options {
    let t = letters(text);
    match read {
        Read::Missing => Options::Any,
        Read::Whole if t.is_empty() => Options::Blank,
        Read::Whole => match xcr_sdk::lookup_word(&t) {
            Some(i) => Options::Known(i),
            None => Options::NotInList,
        },
        Read::Start | Read::End if t.is_empty() => Options::Any,
        Read::Start | Read::End => {
            let found: Vec<u16> = word_list()
                .iter()
                .enumerate()
                .filter(|(_, w)| {
                    if read == Read::Start {
                        w.starts_with(&t)
                    } else {
                        w.ends_with(&t)
                    }
                })
                .map(|(i, _)| i as u16)
                .collect();
            match found.len() {
                0 => Options::NoMatch,
                1 => Options::Known(found[0]),
                _ => Options::Some(found),
            }
        }
    }
}

/// Words to suggest for what was typed, best first: words that start with it, then words
/// that share its first three letters (a misspelt word still shows its neighbours).
pub fn suggestions(text: &str, read: Read, most: usize) -> Vec<&'static str> {
    let t = letters(text);
    if t.is_empty() || read == Read::Missing {
        return Vec::new();
    }
    let list = word_list();
    let mut out: Vec<&'static str> = match read {
        Read::End => list
            .iter()
            .filter(|w| w.ends_with(&t))
            .map(String::as_str)
            .collect(),
        _ => list
            .iter()
            .filter(|w| w.starts_with(&t) && **w != t)
            .map(String::as_str)
            .collect(),
    };
    if out.is_empty() && read == Read::Whole {
        let stem: String = t.chars().take(3).collect();
        out = list
            .iter()
            .filter(|w| w.starts_with(&stem))
            .map(String::as_str)
            .collect();
    }
    out.truncate(most);
    out
}

/// What a search over the whole phrase would take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    /// A word can't be used yet (0-based), and why.
    Fix(usize, Fix),
    /// Every word is known: only the checksum to check.
    Check,
    /// This many possible phrases; the ones that fit are few enough to show.
    Show(u64),
    /// This many possible phrases: too many fit to show, so an address is needed.
    NeedsAddress(u64),
    /// More than the device searches.
    TooMany(u64),
}

/// Why a word stops the search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    NotInList,
    NoMatch,
    Blank,
}

/// What searching these words would take.
pub fn plan(slots: &[Options]) -> Plan {
    let mut combos: u64 = 1;
    for (i, o) in slots.iter().enumerate() {
        match o {
            Options::NotInList => return Plan::Fix(i, Fix::NotInList),
            Options::NoMatch => return Plan::Fix(i, Fix::NoMatch),
            Options::Blank => return Plan::Fix(i, Fix::Blank),
            _ => combos = combos.saturating_mul(o.count()),
        }
    }
    if combos == 1 {
        Plan::Check
    } else if combos <= SHOW_WITHOUT_ADDRESS {
        Plan::Show(combos)
    } else if combos <= MOST_TO_SEARCH {
        Plan::NeedsAddress(combos)
    } else {
        Plan::TooMany(combos)
    }
}

/// Packs 24 word indices into the 33 bytes they stand for (32 seed bytes and the checksum).
pub fn pack(indices: &[u16; WORDS], out: &mut [u8; 33]) {
    out.fill(0);
    for (w, &val) in indices.iter().enumerate() {
        put(out, w, val);
    }
}

/// Writes one word's 11 bits at its place; the place must be all zeros.
pub fn put(out: &mut [u8; 33], position: usize, val: u16) {
    let bit_pos = position * 11;
    for b in 0..11usize {
        let bit = ((val >> (10 - b)) & 1) as u8;
        let cur = bit_pos + b;
        out[cur >> 3] |= bit << (7 - (cur & 7));
    }
}

/// True when the 33 bytes' last byte is the checksum of the first 32, as core checks it
/// (`xcr_sdk::decode_mnemonic_24`).
pub fn checksum_fits(bytes33: &[u8; 33]) -> bool {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes33[..32]);
    let ok = xcr_crypto::sha256(&seed)[0] == bytes33[32];
    seed.fill(0);
    std::hint::black_box(&seed);
    ok
}

/// An address the person knows, as the bytes to compare: `address:` and the 12 characters the
/// app shows, or the full address, with or without spaces. `None` when it isn't one.
pub fn parse_address(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(addr) = xcr_crypto::parse_payable_address(&compact) {
        return Some(addr.as_bytes().to_vec());
    }
    let lower = compact.to_ascii_lowercase();
    let hex = lower.strip_prefix("address:").unwrap_or(&lower);
    if hex.len() < 12 || hex.len() > 64 || !hex.len().is_multiple_of(2) {
        return None;
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}
