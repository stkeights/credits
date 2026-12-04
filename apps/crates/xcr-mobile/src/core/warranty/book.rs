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

//! The warranty book: the cards a wallet holds and issued, sealed for that wallet only, and
//! the view the screens show.

use std::io;
use std::path::{Path, PathBuf};

use xcr_cli::deeds_and_endorsements::DeedView;
use xcr_sdk::payment_receipts::{open_for_wallet, seal_for_wallet};
use xcr_types::{Address, Hash32};

use super::{Here, MAX_TEXT_BYTES, Verdict, WarrantyCard, read_card};
use crate::core::untrusted;

/// Most cards a book keeps on each side.
pub const MAX_CARDS: usize = 1_000;
/// What the book's key is made for (`seal_for_wallet`).
const BOOK_PURPOSE: &str = "XCR.APP.WARRANTY_BOOK.V1";
const BOOK_MAGIC: &[u8; 4] = b"XWB1";

// ---------------------------------------------------------------------------------------------
// The book
// ---------------------------------------------------------------------------------------------

/// A card this wallet holds, with the deed it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldCard {
    pub deed_id: Hash32,
    /// Who issued the deed, as the network said when the card was kept.
    pub issuer: Address,
    pub card: WarrantyCard,
    pub saved_unix: u64,
}

/// The shop's own note that it no longer honours a card. Only on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoidNote {
    pub at_unix: u64,
    pub note: String,
}

/// A card this wallet issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedCard {
    pub deed_id: Hash32,
    /// The customer as the shop typed them.
    pub customer: String,
    pub card: WarrantyCard,
    pub issued_unix: u64,
    pub void: Option<VoidNote>,
}

/// Longest void note, in characters.
pub const VOID_NOTE_CHARS: usize = 80;

/// Both sides' cards, for one wallet on one network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WarrantyBook {
    pub held: Vec<HeldCard>,
    pub issued: Vec<IssuedCard>,
}

/// The book's file for one wallet on one network.
pub fn book_file(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("warranties-{}-{net}.dat", wallet.short_hex()))
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

struct Reader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn bytes(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.raw.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }
    fn id(&mut self) -> Option<[u8; 32]> {
        self.bytes(32)?.try_into().ok()
    }
    fn str(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        if n > MAX_TEXT_BYTES {
            return None;
        }
        String::from_utf8(self.bytes(n)?.to_vec()).ok()
    }
    fn card(&mut self) -> Option<WarrantyCard> {
        read_card(&self.str()?).ok().map(|r| r.card)
    }
}

impl WarrantyBook {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = BOOK_MAGIC.to_vec();
        out.extend_from_slice(&(self.held.len() as u32).to_le_bytes());
        for h in &self.held {
            out.extend_from_slice(h.deed_id.as_bytes());
            out.extend_from_slice(h.issuer.as_bytes());
            out.extend_from_slice(&h.saved_unix.to_le_bytes());
            put_str(&mut out, &h.card.to_text());
        }
        out.extend_from_slice(&(self.issued.len() as u32).to_le_bytes());
        for i in &self.issued {
            out.extend_from_slice(i.deed_id.as_bytes());
            put_str(&mut out, &i.customer);
            out.extend_from_slice(&i.issued_unix.to_le_bytes());
            let (at, note) = i
                .void
                .as_ref()
                .map_or((0, ""), |v| (v.at_unix, v.note.as_str()));
            out.extend_from_slice(&at.to_le_bytes());
            put_str(&mut out, note);
            put_str(&mut out, &i.card.to_text());
        }
        out
    }

    fn from_bytes(raw: &[u8]) -> Option<Self> {
        let mut r = Reader { raw, pos: 0 };
        if r.bytes(4)? != BOOK_MAGIC {
            return None;
        }
        let mut book = Self::default();
        for _ in 0..r.u32()?.min(MAX_CARDS as u32) {
            book.held.push(HeldCard {
                deed_id: Hash32::from_bytes(r.id()?),
                issuer: Address::from_bytes(r.id()?),
                saved_unix: r.u64()?,
                card: r.card()?,
            });
        }
        for _ in 0..r.u32()?.min(MAX_CARDS as u32) {
            let deed_id = Hash32::from_bytes(r.id()?);
            let customer = r.str()?;
            let issued_unix = r.u64()?;
            let at = r.u64()?;
            let note = r.str()?;
            book.issued.push(IssuedCard {
                deed_id,
                customer,
                issued_unix,
                void: (at > 0).then_some(VoidNote { at_unix: at, note }),
                card: r.card()?,
            });
        }
        (r.pos == raw.len()).then_some(book)
    }

    /// Reads the book. A wallet without one has an empty book; `Err` when the file is there but
    /// can't be opened, so nothing overwrites it.
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        let sealed = match std::fs::read(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        open_for_wallet(seed, BOOK_PURPOSE, &sealed)
            .and_then(|plain| Self::from_bytes(&plain))
            .ok_or_else(|| io::Error::other("the warranty book can't be read"))
    }

    /// Writes the book, sealed for this wallet only, replacing the file in one step.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let sealed = seal_for_wallet(
            seed,
            BOOK_PURPOSE,
            &self.to_bytes(),
            xcr_crypto::os_random_32(),
        );
        let tmp = path.with_extension("dat.tmp");
        std::fs::write(&tmp, sealed)?;
        std::fs::rename(&tmp, path)
    }

    /// Keeps a held card, replacing the one for the same deed.
    pub fn keep(&mut self, card: HeldCard) {
        self.held.retain(|h| h.deed_id != card.deed_id);
        self.held.push(card);
        if self.held.len() > MAX_CARDS {
            self.held.remove(0);
        }
    }

    /// Notes a card this wallet issued.
    pub fn add_issued(&mut self, card: IssuedCard) {
        self.issued.retain(|i| i.deed_id != card.deed_id);
        self.issued.push(card);
        if self.issued.len() > MAX_CARDS {
            self.issued.remove(0);
        }
    }

    /// Marks an issued card void here, with the shop's note. `false` if this wallet didn't
    /// issue it.
    pub fn void(&mut self, deed_id: &Hash32, note: &str, now_unix: u64) -> bool {
        let Some(i) = self.issued.iter_mut().find(|i| i.deed_id == *deed_id) else {
            return false;
        };
        i.void = Some(VoidNote {
            at_unix: now_unix.max(1),
            note: untrusted::shown(note, VOID_NOTE_CHARS),
        });
        true
    }

    /// The deed of a card this wallet knows, found by its text.
    pub fn deed_for(&self, card: &WarrantyCard) -> Option<Hash32> {
        let text = card.to_text();
        self.held
            .iter()
            .find(|h| h.card.to_text() == text)
            .map(|h| h.deed_id)
            .or_else(|| {
                self.issued
                    .iter()
                    .find(|i| i.card.to_text() == text)
                    .map(|i| i.deed_id)
            })
    }

    /// The shop's void note on a card this wallet issued.
    pub fn void_note(&self, deed_id: &Hash32) -> Option<&VoidNote> {
        self.issued
            .iter()
            .find(|i| i.deed_id == *deed_id)
            .and_then(|i| i.void.as_ref())
    }
}

// ---------------------------------------------------------------------------------------------
// What the screens show
// ---------------------------------------------------------------------------------------------

/// A held card on the list, with whether the wallet still holds its deed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRow {
    pub held: HeldCard,
    /// `Some(false)` once the network says the deed has gone to another wallet; `None` while
    /// it couldn't be asked.
    pub still_held: Option<bool>,
}

/// A card checked for someone: the card, its deed when found, and the verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub card: WarrantyCard,
    pub deed_id: Option<Hash32>,
    pub deed: Option<DeedView>,
    pub verdict: Verdict,
    /// This wallet issued it and marked it void.
    pub void: Option<VoidNote>,
}

/// The warranty screens' view, for the wallet and network it was read for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WarrantyView {
    pub loaded_for: Option<Here>,
    /// Cards this wallet holds with their text, newest first.
    pub held: Vec<HeldRow>,
    /// Warranty deeds this wallet holds whose text it hasn't been given yet.
    pub waiting: Vec<DeedView>,
    /// Cards this wallet issued, newest first.
    pub issued: Vec<IssuedCard>,
    /// The network answered on the last read.
    pub online: bool,
    /// The last card checked.
    pub check: Option<Checked>,
    /// The card just issued, to hand to the customer (shown even if the book couldn't keep it).
    pub just_issued: Option<IssuedCard>,
}
