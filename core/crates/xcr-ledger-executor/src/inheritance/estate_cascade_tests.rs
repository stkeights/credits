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

//! Heirs' claim windows at the seal (`docs/LONG_TERM_SUSTAINABILITY.md` #19): estate shares paid
//! where only each heir can take them, taken with the node's own stealth-claim and held-payment
//! handlers, and the window closed by `advance_legacy_policies_at_epoch`, the seal's own step.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use xcr_consensus::NetworkProfile;
use xcr_contracts::held_payments::sign_held_payment_claim;
use xcr_contracts::inheritance::{
    build_direct_legacy_allocation, build_stealth_legacy_allocation,
    scan_finalized_legacy_allocation,
};
use xcr_contracts::keys::account_keypair;
use xcr_crypto::{Keypair, SignatureScheme, StealthKeypair};
use xcr_primitives::{AccountState, LegacySplitPolicy, MIN_BASE_FEE_BITS};

const WINDOW: u64 = 10;

fn credits(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn rules_with_window(window: u64) -> ProtocolRules {
    ProtocolRules {
        heir_claim_window_epochs: window,
        ..crate::test_genesis_rules()
    }
}

/// An estate of 700 XCR left 50% to the spouse and 30% to a friend (each at a one-time stealth
/// address) and 20% to a charity's address, whose Account already exists.
struct Estate {
    dir: std::path::PathBuf,
    ledger: PersistentLedger,
    anns: BTreeMap<Address, StealthAnnouncement>,
    owner: Keypair,
    spouse: StealthKeypair,
    friend: StealthKeypair,
    charity_seed: [u8; 32],
    policy: LegacySplitPolicy,
}

impl Estate {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("xcr_estate_cascade_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: credits(10_000),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        let owner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
        let spouse = StealthKeypair::from_seed(&[0x62; 32]);
        let friend = StealthKeypair::from_seed(&[0x63; 32]);
        let charity_seed = [0x64; 32];
        let charity = account_keypair(&charity_seed);
        for (kp, balance) in [(&owner, credits(700)), (&charity, Amount::ZERO)] {
            ledger
                .append(WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(balance, credits(50)),
                })
                .unwrap();
        }
        let policy = LegacySplitPolicy {
            version: xcr_primitives::LEGACY_POLICY_VERSION_V1,
            owner: owner.address(),
            allocations: vec![
                build_stealth_legacy_allocation(&spouse.meta_address(), 5_000, "", &[0x71; 32])
                    .unwrap(),
                build_stealth_legacy_allocation(&friend.meta_address(), 3_000, "", &[0x72; 32])
                    .unwrap(),
                build_direct_legacy_allocation(charity.address(), 2_000).unwrap(),
            ],
            inactivity_epochs: 5,
            grace_epochs: 3,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32([0xAC; 32]),
        };
        ledger
            .append(WalRecord::UpsertLegacyState {
                owner: owner.address(),
                state: StoredLegacyState::new(Some(policy.clone()), 0),
            })
            .unwrap();
        Self {
            dir,
            ledger,
            anns: BTreeMap::new(),
            owner,
            spouse,
            friend,
            charity_seed,
            policy,
        }
    }

    /// The seal of `epoch - 1` advancing legacy plans to `epoch`.
    fn seal(&mut self, rules: &ProtocolRules, epoch: u64) {
        advance_legacy_policies_at_epoch(
            &crate::test_chain(),
            rules,
            &mut self.ledger,
            &mut self.anns,
            Some(&self.dir),
            EpochId(epoch),
            &BTreeSet::from([self.owner.address()]),
        )
        .unwrap();
        self.ledger.flush_wal().unwrap();
    }

    fn stealth_dest(&self, heir: &StealthKeypair, idx: usize) -> (Address, [u8; 32]) {
        let (dest, _, stealth_tweak, _) =
            scan_finalized_legacy_allocation(heir, &self.policy.allocations[idx]).unwrap();
        (dest, stealth_tweak)
    }

    fn utxo(&self, dest: &Address) -> Amount {
        self.ledger
            .stealth_utxos
            .get(dest)
            .copied()
            .unwrap_or(Amount::ZERO)
    }

    /// The heir claims their stealth output into an Account of their own, through the node's
    /// handler, at a seal that reserved what the output holds.
    fn stealth_claim_with_fee(
        &mut self,
        heir: &StealthKeypair,
        idx: usize,
        account_seed: u8,
    ) -> (bool, Amount) {
        let (dest, stealth_tweak) = self.stealth_dest(heir, idx);
        let claimant = Keypair::from_seed(
            SignatureScheme::HybridSchnorr25519MlDsa65,
            [account_seed; 32],
        );
        let req = NodeRpcRequest::ClaimStealthUtxo {
            one_time_address: dest,
            claimant_account: claimant.address(),
            claimant_pubkey: claimant.public_key(),
            spend_pub: heir.meta_address().spend_pub,
            stealth_tweak,
            claim_signature: heir
                .sign_claim(
                    &crate::test_chain(),
                    &dest,
                    &claimant.address(),
                    &stealth_tweak,
                )
                .to_bytes(),
        };
        let rules = crate::test_genesis_rules();
        let expected_fee =
            xcr_state_transition::weight_min_fee(&req, &xcr_state_transition::Ctx::new(&rules, 0));
        let mut reserved = BTreeMap::from([(dest, self.utxo(&dest))]);
        let mut fees = 0i128;
        let (_, mutated, _) = crate::account_ops::execute_account_rpc(
            &crate::test_chain(),
            &req,
            &mut self.ledger,
            &mut self.anns,
            &mut fees,
            &rules,
            NetworkProfile::LocalDevnet,
            Some(&mut reserved),
            0,
        )
        .unwrap()
        .unwrap();
        (mutated, expected_fee)
    }

    fn stealth_claim(&mut self, heir: &StealthKeypair, idx: usize, account_seed: u8) -> bool {
        self.stealth_claim_with_fee(heir, idx, account_seed).0
    }

    /// The charity claims a held payment through the node's handler.
    fn held_claim(&mut self, claim_id: Hash32) -> bool {
        let (actor, actor_pubkey, _, signature_bytes) =
            sign_held_payment_claim(&crate::test_chain(), &self.charity_seed, &claim_id);
        let mut fees = 0i128;
        let (_, mutated) = crate::execute_pools_rpc_at(
            &crate::test_chain(),
            &NodeRpcRequest::ClaimOrReclaimHeldPayment {
                claim_id,
                actor,
                actor_pubkey,
                signature_bytes,
            },
            &mut self.ledger,
            &mut fees,
            &crate::test_genesis_rules(),
            2_000_000_000,
        )
        .unwrap();
        mutated
    }

    fn charity(&self) -> Address {
        account_keypair(&self.charity_seed).address()
    }

    fn charity_balance(&self) -> Amount {
        self.ledger.accounts[&self.charity()].state.balance
    }

    fn fund_owner(&mut self, amount: Amount) {
        let mut state = self.ledger.accounts[&self.owner.address()].state.clone();
        state.balance = amount;
        self.ledger
            .append(WalRecord::UpsertAccount {
                address: self.owner.address(),
                public_key: self.owner.public_key(),
                state,
            })
            .unwrap();
    }

    fn open_held_to(&self, recipient: Address) -> Vec<(Hash32, Amount)> {
        self.ledger
            .held_payments
            .values()
            .filter(|h| !h.closed && h.recipient == recipient)
            .map(|h| (h.claim_id, h.amount))
            .collect()
    }
}

impl Drop for Estate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Proves CLAIM-SAFE-19b.
#[test]
fn unclaimed_estate_shares_go_to_the_heirs_who_claimed_when_the_window_closes() {
    let rules = rules_with_window(WINDOW);
    let mut e = Estate::new("cascade");
    let owner = e.owner.address();
    let (spouse_dest, _) = e.stealth_dest(&e.spouse.clone(), 0);
    let (friend_dest, _) = e.stealth_dest(&e.friend.clone(), 1);
    let escrow_id = heir_escrow_claim_id(&owner, 2, 0);

    // The owner falls silent: the claim starts at 5 and the estate is distributed at 8.
    e.seal(&rules, 5);
    e.seal(&rules, 8);
    assert!(e.ledger.legacy_states[&owner].is_finalized());
    let escrow = &e.ledger.estate_escrows[&owner];
    assert_eq!(
        (escrow.finalized_epoch, escrow.claim_window_epochs),
        (8, WINDOW)
    );
    assert!(!escrow.cascaded);
    assert_eq!(e.utxo(&spouse_dest), credits(350));
    assert_eq!(e.utxo(&friend_dest), credits(210));
    // The charity's share waits for it to claim, although it has an Account: claiming is its
    // proof of life.
    assert!(e.charity_balance().is_zero());
    assert_eq!(e.open_held_to(e.charity()), vec![(escrow_id, credits(140))]);

    // 70 XCR reaches the estate inside the window: it is shared as before, and the charity's
    // part joins its waiting share.
    e.fund_owner(credits(70));
    e.seal(&rules, 10);
    assert_eq!(e.utxo(&spouse_dest), credits(385));
    assert_eq!(e.utxo(&friend_dest), credits(231));
    assert_eq!(e.open_held_to(e.charity()), vec![(escrow_id, credits(154))]);
    assert_eq!(
        e.ledger.estate_escrows[&owner].stealth_paid_bits[1],
        credits(231).bits()
    );

    // The spouse and the charity claim; the friend, who died first, never does. A stranger
    // pays 5 XCR into the friend's output.
    let spouse = e.spouse.clone();
    assert!(e.stealth_claim(&spouse, 0, 0x91));
    assert!(e.held_claim(escrow_id));
    assert_eq!(e.charity_balance(), credits(154));
    e.ledger
        .append(WalRecord::RecordFastFinality {
            tx_id: Hash32([0x99; 32]),
            sender: Address::from_bytes([0u8; 32]),
            new_nonce: 0,
            new_balance: Amount::ZERO,
            new_daily_spent: Amount::ZERO,
            day_index: 0,
            recipient_stealth: friend_dest,
            stealth_amount: credits(5),
            fee_worker: Amount::ZERO,
            fee_burned: Amount::ZERO,
            nullifier: None,
            epoch: EpochId(0),
        })
        .unwrap();

    // Refused: before the window closes (8 + 10 = 18), the friend's share stays theirs.
    e.seal(&rules, 17);
    assert_eq!(e.utxo(&friend_dest), credits(236));
    assert!(!e.ledger.estate_escrows[&owner].cascaded);

    // At 18 the seal takes back what the estate paid the friend (not the stranger's 5 XCR) and
    // splits it 50 : 20 between the spouse and the charity, whose part waits in its next wave.
    // Nothing is made or lost, and no Account's balance is written.
    let supply = e.ledger.total_live_accounted_bits();
    e.seal(&rules, 18);
    assert_eq!(e.ledger.total_live_accounted_bits(), supply);
    assert_eq!(e.utxo(&friend_dest), credits(5));
    assert_eq!(e.utxo(&spouse_dest), credits(165));
    let next_wave = heir_escrow_claim_id(&owner, 2, 1);
    assert_eq!(e.open_held_to(e.charity()), vec![(next_wave, credits(66))]);
    assert_eq!(e.charity_balance(), credits(154));
    let escrow = &e.ledger.estate_escrows[&owner];
    assert!(escrow.cascaded);
    assert_eq!(escrow.claimed, vec![true, false, true]);

    // The close happens once.
    let records = e.ledger.record_count();
    e.seal(&rules, 19);
    assert_eq!(e.ledger.record_count(), records);

    // Later money reaching the estate goes to the heirs who claimed, and none to the friend.
    e.fund_owner(credits(14));
    e.seal(&rules, 20);
    assert_eq!(e.utxo(&spouse_dest), credits(175));
    assert_eq!(e.utxo(&friend_dest), credits(5));
    assert_eq!(e.open_held_to(e.charity()), vec![(next_wave, credits(70))]);
    assert!(e.held_claim(next_wave));
    assert_eq!(e.charity_balance(), credits(224));

    // The friend's keys, if found, still take what the stranger sent, under the claim's own
    // nullifier.
    let friend = e.friend.clone();
    let (claimed, claim_fee) = e.stealth_claim_with_fee(&friend, 1, 0x92);
    assert!(claimed);
    assert!(claim_fee >= Amount::from_bits(MIN_BASE_FEE_BITS));
    assert!(e.utxo(&friend_dest).is_zero());
    let friend_account =
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x92; 32]).address();
    assert_eq!(
        e.ledger.accounts[&friend_account].state.balance,
        credits(5).checked_sub(claim_fee).unwrap()
    );

    // The escrow survives a restart: release the exclusive WAL lock without running `Estate::drop`.
    let root = e.ledger.state_merkle_root();
    let expected_escrows = e.ledger.estate_escrows.clone();
    let wal_path = e.dir.join("ledger.wal");
    let swap_path = e.dir.join("_reopen_swap.wal");
    e.ledger = PersistentLedger::open(&swap_path).unwrap();
    let reopened = PersistentLedger::open(wal_path).unwrap();
    assert_eq!(reopened.estate_escrows, expected_escrows);
    assert_eq!(reopened.state_merkle_root(), root);
}

/// Proves CLAIM-SAFE-19b.
#[test]
fn shares_stay_where_they_were_paid_when_nobody_claims_or_the_rules_have_no_window() {
    // Nobody claims: the window closes and nothing moves; every share stays claimable.
    let rules = rules_with_window(WINDOW);
    let mut e = Estate::new("nobody");
    let owner = e.owner.address();
    let (friend_dest, _) = e.stealth_dest(&e.friend.clone(), 1);
    e.seal(&rules, 5);
    e.seal(&rules, 8);
    let supply = e.ledger.total_live_accounted_bits();
    e.seal(&rules, 18);
    assert_eq!(e.ledger.total_live_accounted_bits(), supply);
    let escrow = &e.ledger.estate_escrows[&owner];
    assert!(escrow.cascaded);
    assert_eq!(escrow.claimed, vec![false, false, false]);
    assert_eq!(e.utxo(&friend_dest), credits(210));
    assert!(e.held_claim(heir_escrow_claim_id(&owner, 2, 0)));
    assert_eq!(e.charity_balance(), credits(140));

    // Without a window in the rules the estate opens none, an heir with an Account is paid into
    // it at once, and nothing is ever taken back.
    let rules = rules_with_window(0);
    let mut e = Estate::new("no_window");
    let owner = e.owner.address();
    let (friend_dest, _) = e.stealth_dest(&e.friend.clone(), 1);
    e.seal(&rules, 5);
    e.seal(&rules, 8);
    assert!(e.ledger.legacy_states[&owner].is_finalized());
    assert!(!e.ledger.estate_escrows.contains_key(&owner));
    assert_eq!(e.charity_balance(), credits(140));
    let spouse = e.spouse.clone();
    assert!(e.stealth_claim(&spouse, 0, 0x93));
    e.seal(&rules, 8 + 2 * WINDOW);
    assert_eq!(e.utxo(&friend_dest), credits(210));
}

/// The two-year window in the rule table is the escrow's own default.
#[test]
fn the_rule_tables_heir_window_is_two_years() {
    assert_eq!(
        xcr_consensus::HEIR_CLAIM_WINDOW_EPOCHS,
        xcr_wal_store::DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS
    );
    for net in [NetworkProfile::Mainnet, NetworkProfile::LocalDevnet] {
        let rules = xcr_consensus::RuleSchedule::for_network(net);
        assert_eq!(
            rules.rules_at(EpochId(0)).heir_claim_window_epochs,
            xcr_wal_store::DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS
        );
    }
}
