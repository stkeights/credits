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

//! What this wallet keeps: the locks it made or checked, where each stands, and the
//! encrypted file they live in.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::payment_receipts::{open_for_wallet, seal_for_wallet};
use xcr_sdk::{hex_decode_array, hex_encode};
use xcr_wallet::atomic_swaps::HtlcView;

use super::{LockCode, encode_code};
use crate::backend::ActiveNetworkMode as Network;

/// What the file's key is for, so it can't be read as any other wallet file.
const PURPOSE: &str = "xcr-desktop lightning v1";
/// The first line of the file's plain text.
const HEADER: &str = "lightning1";

/// Which side of a Lightning payment this wallet is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// This wallet locked XCR for an invoice.
    Payer,
    /// This wallet checked someone's lock and pays their invoice.
    Maker,
}

/// One lock this wallet made or checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LnItem {
    pub role: Role,
    pub escrow_id: Hash32,
    /// The person with Lightning (for a payer), or the payer (for them).
    pub other: Address,
    pub xcr: Amount,
    pub expiry_unix: u64,
    pub kept_unix: u64,
    /// The invoice, lower case.
    pub invoice: String,
}

impl LnItem {
    /// The code to send to the person with Lightning.
    pub fn code(&self) -> String {
        encode_code(&LockCode {
            escrow_id: self.escrow_id,
            xcr: self.xcr,
            invoice: self.invoice.clone(),
        })
    }
}

/// Where a lock stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LnState {
    /// Not on the network this phone reads (yet).
    NotSeen,
    /// Open, before its time limit.
    Waiting { until: u64 },
    /// Claimed: the payment proof is on chain, so the invoice was paid.
    Paid,
    /// Past its time limit and not claimed: the payer's app takes it back.
    ComingBack,
    /// Back with the payer.
    Returned,
}

/// Where `item` stands in the network's list of locks.
pub fn state_of(item: &LnItem, htlcs: &[HtlcView], now: u64) -> LnState {
    let Some(h) = htlcs.iter().find(|h| h.escrow_id == item.escrow_id) else {
        return LnState::NotSeen;
    };
    match h.status {
        HtlcView::CLAIMED => LnState::Paid,
        HtlcView::REFUNDED => LnState::Returned,
        _ if now >= h.expiry_unix => LnState::ComingBack,
        _ => LnState::Waiting {
            until: h.expiry_unix,
        },
    }
}

/// The locks this wallet made that passed their time limit unclaimed: the poller takes them
/// back.
pub fn due_back<'a>(
    items: &'a [LnItem],
    htlcs: &[HtlcView],
    me: &Address,
    now: u64,
) -> Vec<&'a LnItem> {
    items
        .iter()
        .filter(|i| i.role == Role::Payer)
        .filter(|i| {
            htlcs
                .iter()
                .any(|h| h.escrow_id == i.escrow_id && h.refundable_by(me, now))
        })
        .collect()
}

/// The locks as the screens show them: only for the wallet and network they were read for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LightningView {
    pub scope: Option<(Address, Network)>,
    /// Newest first.
    pub items: Vec<LnItem>,
    /// The file exists but can't be read with this wallet's key: nothing new is kept in it.
    pub unreadable: bool,
}

impl LightningView {
    /// The items for the wallet and network open now.
    pub fn items_for(&self, owner: Address, network: Network) -> &[LnItem] {
        if self.scope == Some((owner, network)) {
            &self.items
        } else {
            &[]
        }
    }
}

/// The file of one wallet on one network, under `dir` (the open wallet's data folder).
pub fn book_path(dir: &Path, wallet: &Address, network: Network) -> PathBuf {
    let net = match network {
        Network::PracticeTestnet => "practice",
        Network::MainnetLiveOrStandby => "mainnet",
    };
    dir.join(format!("lightning-{}-{net}.dat", wallet.short_hex()))
}

/// The file exists but isn't this wallet's, or was damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// Reads the file. A missing or empty file is an empty list.
pub fn load(path: &Path, seed: &[u8; 32]) -> Result<Vec<LnItem>, Unreadable> {
    let raw = match fs::read(path) {
        Ok(r) if r.is_empty() => return Ok(Vec::new()),
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Unreadable),
    };
    let plain = open_for_wallet(seed, PURPOSE, &raw).ok_or(Unreadable)?;
    decode(&String::from_utf8(plain).map_err(|_| Unreadable)?).ok_or(Unreadable)
}

/// Writes the file to a temporary one and renames it over the old, so a crash never leaves
/// half a file.
pub fn save(path: &Path, seed: &[u8; 32], items: &[LnItem]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent)?;
    }
    let sealed = seal_for_wallet(
        seed,
        PURPOSE,
        encode(items).as_bytes(),
        xcr_crypto::os_random_32(),
    );
    let tmp = path.with_extension("dat.tmp");
    fs::write(&tmp, sealed)?;
    fs::rename(&tmp, path)
}

/// One line per item, fields separated by tabs. Invoices are letters and digits only.
pub fn encode(items: &[LnItem]) -> String {
    let mut out = String::from(HEADER);
    for i in items {
        out.push('\n');
        out.push_str(
            &[
                match i.role {
                    Role::Payer => "payer",
                    Role::Maker => "maker",
                },
                &i.escrow_id.to_hex(),
                &hex_encode(i.other.as_bytes()),
                &i.xcr.bits().to_string(),
                &i.expiry_unix.to_string(),
                &i.kept_unix.to_string(),
                &i.invoice,
            ]
            .join("\t"),
        );
    }
    out
}

/// Reads what [`encode`] wrote.
pub fn decode(text: &str) -> Option<Vec<LnItem>> {
    let mut lines = text.lines();
    if lines.next()? != HEADER {
        return None;
    }
    lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [role, id, other, bits, expiry, kept, invoice] = f.as_slice() else {
                return None;
            };
            Some(LnItem {
                role: match *role {
                    "payer" => Role::Payer,
                    "maker" => Role::Maker,
                    _ => return None,
                },
                escrow_id: Hash32(hex_decode_array::<32>(id)?),
                other: Address::from_bytes(hex_decode_array::<32>(other)?),
                xcr: Amount::from_bits(bits.parse().ok()?),
                expiry_unix: expiry.parse().ok()?,
                kept_unix: kept.parse().ok()?,
                invoice: invoice
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric())
                    .then(|| (*invoice).to_owned())?,
            })
        })
        .collect()
}

/// Adds `item`, or replaces the one with its lock. Newest first.
pub fn upsert(items: &mut Vec<LnItem>, item: LnItem) {
    items.retain(|i| i.escrow_id != item.escrow_id);
    items.insert(0, item);
}
