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

//! Encrypted local journal (`CommunityBook`) and screen snapshot refresh (`CommunitySnapshot`)
//! for held payments, group pledges, polls and burn receipts in Credits Desktop and Mobile.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::community::{
    BurnCheck, BurnReceipt, GroupPledgeView, HeldPaymentRecord, HeldStatus, PollView,
    held_payment_status, list_group_pledges, list_polls, polls_allowed,
};
use xcr_consensus::NetworkProfile;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{EncryptedActivityLog, hex_decode_array, hex_encode};

const KIND_HELD: &str = "held_payment";
const KIND_PLEDGE: &str = "group_pledge";
const KIND_BURN: &str = "burn_receipt";

/// What this wallet created or joined, kept encrypted with the wallet's seed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommunityBook {
    pub held: Vec<HeldPaymentRecord>,
    /// Group pledges this wallet opened or backed.
    pub pledges: Vec<Hash32>,
    pub burns: Vec<BurnReceipt>,
}

/// The book's file for one wallet on one network (`net` is e.g. `"practice"` or `"mainnet"`).
pub fn community_book_path(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("together-{}-{net}.dat", wallet.short_hex()))
}

impl CommunityBook {
    pub fn load(path: &Path, seed: &[u8; 32]) -> Self {
        let mut book = Self::default();
        for e in EncryptedActivityLog::load(path, seed).entries() {
            match e.kind.as_str() {
                KIND_HELD => {
                    let mut it = e.reference.split(':');
                    if let (Some(c), Some(r), Some(x)) = (it.next(), it.next(), it.next())
                        && let (Some(c), Some(r), Ok(x)) = (
                            hex_decode_array::<32>(c),
                            hex_decode_array::<32>(r),
                            x.parse(),
                        )
                    {
                        book.held.push(HeldPaymentRecord {
                            claim_id: Hash32::from_bytes(c),
                            recipient: Address::from_bytes(r),
                            amount: e.amount,
                            expiry_unix: x,
                        });
                    }
                }
                KIND_PLEDGE => {
                    if let Some(id) = hex_decode_array::<32>(&e.reference).map(Hash32::from_bytes)
                        && !book.pledges.contains(&id)
                    {
                        book.pledges.push(id);
                    }
                }
                KIND_BURN => {
                    if let Some(r) = BurnReceipt::from_uri(&e.reference) {
                        book.burns.push(r);
                    }
                }
                _ => {}
            }
        }
        book
    }

    pub fn remember_held(path: &Path, seed: &[u8; 32], rec: &HeldPaymentRecord) {
        let reference = format!(
            "{}:{}:{}",
            rec.claim_id.to_hex(),
            hex_encode(rec.recipient.as_bytes()),
            rec.expiry_unix
        );
        EncryptedActivityLog::append_and_persist(path, seed, KIND_HELD, rec.amount, reference, "");
    }

    pub fn remember_pledge(path: &Path, seed: &[u8; 32], id: &Hash32) {
        EncryptedActivityLog::append_and_persist(
            path,
            seed,
            KIND_PLEDGE,
            Amount::ZERO,
            id.to_hex(),
            "",
        );
    }

    pub fn remember_burn(path: &Path, seed: &[u8; 32], r: &BurnReceipt) {
        EncryptedActivityLog::append_and_persist(
            path,
            seed,
            KIND_BURN,
            Amount::ZERO,
            r.to_uri(),
            "",
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldPaymentView {
    pub record: HeldPaymentRecord,
    pub status: HeldStatus,
}

impl HeldPaymentView {
    /// The sender can take it back now.
    pub fn can_take_back(&self, now_unix: u64) -> bool {
        self.status == HeldStatus::Waiting && now_unix >= self.record.expiry_unix
    }
}

/// Everything the apps show on their "Together" screens.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommunitySnapshot {
    /// A refresh has finished at least once.
    pub loaded: bool,
    pub pledges: Vec<GroupPledgeView>,
    pub my_pledges: Vec<Hash32>,
    /// This network's rules accept polls. When false the apps show no polls at all.
    pub polls_allowed: bool,
    pub polls: Vec<PollView>,
    pub poll_delegates: u32,
    pub held: Vec<HeldPaymentView>,
    pub burns: Vec<BurnReceipt>,
    /// The last burn lookup.
    pub burn_check: Option<Result<BurnCheck, String>>,
    /// The last group pledge this wallet opened, to share.
    pub latest_pledge: Option<Hash32>,
    /// The last held payment this wallet made, to share its claim id.
    pub latest_held: Option<Hash32>,
    /// The last burn receipt this wallet made, to share.
    pub latest_burn: Option<String>,
    /// The last refresh failed: why.
    pub error: Option<String>,
}

impl CommunitySnapshot {
    pub fn is_mine(&self, pledge: &Hash32) -> bool {
        self.my_pledges.contains(pledge)
    }
}

/// Re-reads everything for the "Together" screens. Keeps the last lookups and shares from
/// `prev`. Network errors are reported in `error`; what could be read is still shown.
pub fn refresh_community(
    prev: &CommunitySnapshot,
    seed: &[u8; 32],
    book_path: &Path,
    network: NetworkProfile,
    epoch: u64,
    node_addr: SocketAddr,
) -> CommunitySnapshot {
    let (me, _) = crate::helpers::active_account_for_seed(seed);
    let book = CommunityBook::load(book_path, seed);
    let mut errors = Vec::new();
    let pledges = list_group_pledges(node_addr).unwrap_or_else(|e| {
        errors.push(e.to_string());
        prev.pledges.clone()
    });
    let allowed = polls_allowed(network, epoch);
    let (polls, poll_delegates) = if allowed {
        list_polls(node_addr).unwrap_or_else(|e| {
            errors.push(e.to_string());
            (prev.polls.clone(), prev.poll_delegates)
        })
    } else {
        (Vec::new(), 0)
    };
    let mut held: Vec<_> = book
        .held
        .into_iter()
        .map(|record| HeldPaymentView {
            status: held_payment_status(&record, &me, node_addr),
            record,
        })
        .collect();
    held.reverse();
    let mut burns = book.burns;
    burns.reverse();
    CommunitySnapshot {
        loaded: true,
        pledges,
        my_pledges: book.pledges,
        polls_allowed: allowed,
        polls,
        poll_delegates,
        held,
        burns,
        burn_check: prev.burn_check.clone(),
        latest_pledge: prev.latest_pledge,
        latest_held: prev.latest_held,
        latest_burn: prev.latest_burn.clone(),
        error: errors.into_iter().next(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_book_keeps_what_this_wallet_made_and_only_opens_with_its_seed() {
        let dir = std::env::temp_dir().join(format!("xcr_together_book_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = [0x21; 32];
        let me = xcr_sdk::account_keypair(&seed).address();
        let path = community_book_path(&dir, &me, "practice");
        let rec = HeldPaymentRecord {
            claim_id: Hash32([1; 32]),
            recipient: Address::from_bytes([2; 32]),
            amount: Amount::from_credits(3).unwrap(),
            expiry_unix: 1_900_000_000,
        };
        CommunityBook::remember_held(&path, &seed, &rec);
        CommunityBook::remember_pledge(&path, &seed, &Hash32([3; 32]));
        CommunityBook::remember_pledge(&path, &seed, &Hash32([3; 32]));
        let burn = BurnReceipt {
            burner: me,
            asset_id: None,
            amount: 7,
            memo: "gone".into(),
            salt: [4; 16],
        };
        CommunityBook::remember_burn(&path, &seed, &burn);

        let book = CommunityBook::load(&path, &seed);
        assert_eq!(book.held, vec![rec]);
        assert_eq!(book.pledges, vec![Hash32([3; 32])]);
        assert_eq!(book.burns, vec![burn]);
        assert_eq!(
            CommunityBook::load(&path, &[0x22; 32]),
            CommunityBook::default()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
