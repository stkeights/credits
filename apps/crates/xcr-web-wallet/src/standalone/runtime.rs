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

//! The standalone gateway's own chain: opening its ledger, bootstrapping four validators, and
//! the wallet actions the page can ask for (pay, mine an epoch, faucet, light-client check).

use std::io;
use std::path::Path;

use xcr_bulletproofs::{BulletproofRange64, Iso20022Memo};
use xcr_consensus::{
    EpochLifecycleEngine, FastPathEngine, MAINNET_GENESIS_UNIX, NetworkProfile,
    VerifiableGenesisBeacon,
};
use xcr_crypto::{Keypair, Scalar, SignatureScheme, domain_hash};
use xcr_ponc::{ComputeShare, EpochShareDag, PoncVmConfig};
use xcr_primitives::{Address, Amount, EpochId, Hash32, MonetaryPhase};
use xcr_sdk::CreditWallet;
use xcr_state::{AuthenticatedStateTree, StateLeaf};
use xcr_wal_store::{PersistentLedger, WalRecord};

use super::GatewayRuntime;
use crate::json_escape;

impl GatewayRuntime {
    pub(super) fn open(data_dir: &Path) -> io::Result<Self> {
        let mut ledger = PersistentLedger::open(data_dir.join("gateway.wal"))?;

        let beacon = VerifiableGenesisBeacon {
            external_randomness_hex:
                "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054".to_owned(),
            public_headline: "Credits (XCR) 1 January 2027 Fair Genesis — Money For All".to_owned(),
            launch_timestamp_unix: MAINNET_GENESIS_UNIX,
        };
        let mut lifecycle = EpochLifecycleEngine::from_fair_genesis(beacon);

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x11; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x22; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [0x33; 32]);
        let v4 = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]);
        let validators = vec![
            (v1.address(), v1),
            (v2.address(), v2),
            (v3.address(), v3),
            (v4.address(), v4),
        ];

        // Run Epoch 0 PoNC bootstrap so supply is 100% earned from Block 0:
        let dir: Vec<(Address, xcr_crypto::PublicKey, u16)> = validators
            .iter()
            .enumerate()
            .map(|(i, (a, kp))| (*a, kp.public_key(), 150 + (i as u16) * 15))
            .collect();
        let vm_cfg = PoncVmConfig::devnet_profile();
        let mut dag0 = EpochShareDag::new(EpochId(0), lifecycle.current_epoch_seed, 3, vm_cfg);
        for (i, (addr, _)) in validators.iter().enumerate() {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(0),
                &lifecycle.current_epoch_seed,
                *addr,
                None,
                dag0.tip_ids(2),
                (i as u64) * 60,
                3,
                &vm_cfg,
            );
            dag0.submit_share(sh).map_err(|e| {
                io::Error::other(format!("genesis PoNC share rejected: {e:?}"))
            })?;
        }
        let r0 = lifecycle.advance_epoch(&dag0, Amount::ZERO, 5_000, &dir);

        // The demo wallet holds the largest epoch-0 PoNC reward (at least a quarter of the
        // emission with four miners). Which miner earns most is hash luck, so the largest is
        // taken rather than the first.
        let earned_account = r0
            .settlement
            .payouts
            .iter()
            .map(|&(_, amt, _)| amt)
            .max()
            .unwrap_or(Amount::ZERO);
        let mut wallet = CreditWallet::from_master_seed(
            [0x51; 32],
            earned_account,
            Amount::from_credits(50).unwrap_or(Amount::ZERO),
            Amount::from_credits(500).unwrap_or(Amount::ZERO),
            86_400_000,
        );
        let merchant = CreditWallet::from_master_seed_with_pq_root(
            [0x62; 32],
            Amount::ZERO,
            Amount::from_credits(100).unwrap_or(Amount::ZERO),
            Amount::ZERO,
            86_400_000,
            Hash32::ZERO,
        );

        if ledger.circulating_supply.is_zero() && ledger.finalized_txs.is_empty() {
            let payouts = r0
                .settlement
                .payouts
                .iter()
                .map(|&(a, amt, _)| (a, amt))
                .collect();
            ledger.append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                minted_emission: r0.settlement.minted_emission,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts,
            })?;
            ledger.append(WalRecord::UpsertAccount {
                address: wallet.account_address(),
                public_key: wallet.account_public_key(),
                state: wallet.account.clone(),
            })?;
        } else if let Some(stored) = ledger.accounts.get(&wallet.account_address()) {
            wallet.account = stored.state.clone();
        }

        Ok(Self {
            ledger,
            lifecycle,
            validators,
            wallet,
            merchant,
            // The chain this process runs is a local development chain: its signatures are
            // made for, and checked against, the local devnet's domain.
            chain: NetworkProfile::LocalDevnet.chain_domain(),
        })
    }

    pub(super) fn state_json(&self) -> String {
        let phase_label = match self.lifecycle.phase {
            MonetaryPhase::Phase1Bootstrap { .. } => "Phase 1 Sound Money",
        };
        let mut pending_items = String::new();
        for (idx, w) in self.wallet.vault.pending.iter().enumerate() {
            if idx > 0 {
                pending_items.push(',');
            }
            pending_items.push_str(&format!(
                r#"{{"id":{},"amount":"{}"}}"#,
                w.id,
                w.amount.format_symbolic()
            ));
        }
        format!(
            r#"{{"locked":false,"encrypted_on_disk":false,"live_mode":false,"network":"standalone","epoch":{},"phase":"{}","circulating_supply":"{}","total_burned":"{}","state_root":"{}","pocket_address":"{}","stealth_uri":"{}","pocket_balance":"{}","pocket_daily_spent":"{}","pocket_daily_limit":"{}","pocket_nonce":{},"vault_balance":"{}","vault_pending":[{}]}}"#,
            self.lifecycle.current_epoch.0,
            phase_label,
            self.ledger.circulating_supply.format_symbolic(),
            self.ledger.total_burned.format_symbolic(),
            self.ledger.state_merkle_root(),
            self.wallet.account_address(),
            self.wallet.stealth_meta_address().to_uri(),
            self.wallet.account.balance.format_symbolic(),
            self.wallet.account.daily_spent.format_symbolic(),
            self.wallet.account.daily_limit.format_symbolic(),
            self.wallet.account.nonce,
            self.wallet.vault.balance.format_symbolic(),
            pending_items
        )
    }

    pub(super) fn handle_pay(
        &mut self,
        chips: u64,
        invoice: &str,
        regulated: bool,
    ) -> io::Result<String> {
        let Some(amount) = Amount::from_chips(chips).filter(|a| !a.is_zero()) else {
            return Ok(r#"{"accepted":false,"error":"invalid chip amount"}"#.to_owned());
        };
        let fee = Amount::from_bits(500);

        // 1. Generate real 672-byte 64-bit Logarithmic Bulletproof (`BulletproofRange64`):
        let bp_gamma = Scalar::hash_from_parts(
            "XCR.GW.BP_GAMMA.V1",
            &[&self.wallet.account.nonce.to_le_bytes(), invoice.as_bytes()],
        );
        let bp_seed = domain_hash(
            "XCR.GW.BP_SEED.V1",
            &[&self.wallet.account.nonce.to_le_bytes(), invoice.as_bytes()],
        )
        .0;
        let Some((bp_commit, bp_proof)) = BulletproofRange64::prove(amount, bp_gamma, 64, &bp_seed)
        else {
            return Ok(r#"{"accepted":false,"error":"Bulletproof generation failed"}"#.to_owned());
        };
        let bp_wire = bp_proof.to_bytes();
        if !bp_proof.verify(&bp_commit, 64) {
            return Ok(r#"{"accepted":false,"error":"Bulletproof self-check failed"}"#.to_owned());
        }

        // 2. Attach the optional encrypted ISO-20022 commercial memo:
        let memo = if regulated {
            Some(Iso20022Memo {
                message_id: format!("PACS-{}", self.wallet.account.nonce + 1),
                purpose_code: *b"GDDS",
                jurisdiction: "GLOBAL".to_owned(),
                invoice_ref: invoice.to_owned(),
                tax_amount: Amount::from_bits(amount.bits() / 11),
            })
        } else {
            None
        };

        // Snapshot pre-transfer account state before `build_fast_payment` advances the local nonce.
        let pre_account = self.wallet.account.clone();
        let prepared = self.wallet.build_fast_payment(
            &self.chain,
            &self.merchant.stealth_meta_address(),
            amount,
            fee,
            memo,
        );

        let Some(committee) = self.lifecycle.active_committee.clone() else {
            self.wallet.account = pre_account;
            return Ok(r#"{"accepted":false,"error":"no active validator committee"}"#.to_owned());
        };
        let mut engine = FastPathEngine::new(committee, self.chain);
        engine.register_account(self.wallet.account_public_key(), pre_account.clone());

        match engine.execute_1rtt_transfer(&prepared.transaction, &mut self.validators, 1) {
            Ok(cert) => {
                let Some(updated) = engine
                    .account_state(&self.wallet.account_address())
                    .cloned()
                else {
                    self.wallet.account = pre_account;
                    return Ok(
                        r#"{"accepted":false,"error":"account missing after transfer execution"}"#
                            .to_owned(),
                    );
                };
                self.wallet.account = updated.clone();

                self.ledger.append(WalRecord::RecordFastFinality {
                    tx_id: prepared.transaction.id,
                    sender: self.wallet.account_address(),
                    new_nonce: updated.nonce,
                    new_balance: updated.balance,
                    new_daily_spent: updated.daily_spent,
                    day_index: updated.current_day,
                    recipient_stealth: prepared.stealth_output.one_time_address,
                    stealth_amount: amount,
                    fee_worker: cert.fee_split.worker_reward,
                    fee_burned: cert.fee_split.burned,
                    nullifier: None,
                    epoch: self.lifecycle.current_epoch,
                })?;

                Ok(format!(
                    r#"{{"accepted":true,"tx_id":"{}","latency_ms":{},"estimated_latency_ms":{},"bulletproof_bytes":{},"fee_worker":"{}","fee_endurance":"{}","fee_burned":"{}","decrypted_invoice":"{}","state_root":"{}","announce_ok":true}}"#,
                    prepared.transaction.id,
                    cert.estimated_latency_ms,
                    cert.estimated_latency_ms,
                    bp_wire.len(),
                    cert.fee_split.worker_reward,
                    cert.fee_split.endurance_deposit,
                    cert.fee_split.burned,
                    json_escape(invoice),
                    self.ledger.state_merkle_root()
                ))
            }
            Err(err) => {
                self.wallet.account = pre_account;
                Ok(format!(
                    r#"{{"accepted":false,"error":"{}"}}"#,
                    json_escape(&format!("{err:?}"))
                ))
            }
        }
    }

    pub(super) fn handle_mine_epoch(&mut self) -> io::Result<String> {
        let epoch = self.lifecycle.current_epoch;
        let seed = self.lifecycle.current_epoch_seed;
        let vm_cfg = PoncVmConfig::devnet_profile();
        let mut dag = EpochShareDag::new(epoch, seed, 3, vm_cfg);
        for (i, (addr, _)) in self.validators.iter().enumerate() {
            let sh = ComputeShare::mine_cpu_share(
                epoch,
                &seed,
                *addr,
                None,
                dag.tip_ids(2),
                (i as u64) * 55 + epoch.0,
                3,
                &vm_cfg,
            );
            dag.submit_share(sh)
                .map_err(|e| io::Error::other(format!("mined share rejected: {e:?}")))?;
        }
        let dir: Vec<(Address, xcr_crypto::PublicKey, u16)> = self
            .validators
            .iter()
            .enumerate()
            .map(|(i, (a, kp))| (*a, kp.public_key(), 150 + (i as u16) * 15))
            .collect();
        let rep = self
            .lifecycle
            .advance_epoch(&dag, Amount::ZERO, 5_000, &dir);

        let user_cut = rep
            .settlement
            .payouts
            .first()
            .map(|p| p.1)
            .unwrap_or(Amount::ZERO);
        let _ = self.wallet.account.credit(user_cut);
        let payouts = rep
            .settlement
            .payouts
            .iter()
            .map(|&(a, amt, _)| (a, amt))
            .collect();
        self.ledger.append(WalRecord::RecordEpochSettlement {
            epoch: rep.closed_epoch,
            minted_emission: rep.settlement.minted_emission,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts,
        })?;
        self.ledger.append(WalRecord::UpsertAccount {
            address: self.wallet.account_address(),
            public_key: self.wallet.account_public_key(),
            state: self.wallet.account.clone(),
        })?;

        Ok(format!(
            r#"{{"epoch":{},"credited":"{}"}}"#,
            self.lifecycle.current_epoch.0,
            user_cut.format_symbolic()
        ))
    }

    pub(super) fn handle_faucet(&mut self) -> io::Result<String> {
        let Some(drip) = Amount::from_credits(10) else {
            return Ok(r#"{"faucet":false,"error":"invalid faucet drip amount"}"#.to_owned());
        };
        let _ = self.wallet.account.credit(drip);
        self.ledger.append(WalRecord::RecordEpochSettlement {
            epoch: self.lifecycle.current_epoch,
            minted_emission: drip,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(self.wallet.account_address(), drip)],
        })?;
        self.ledger.append(WalRecord::UpsertAccount {
            address: self.wallet.account_address(),
            public_key: self.wallet.account_public_key(),
            state: self.wallet.account.clone(),
        })?;
        Ok(format!(
            r#"{{"faucet":true,"drip":"{}","pocket_balance":"{}"}}"#,
            drip.format_symbolic(),
            self.wallet.account.balance.format_symbolic()
        ))
    }

    pub(super) fn handle_light_verify(&self) -> String {
        let leaves: Vec<StateLeaf> = self
            .ledger
            .accounts
            .iter()
            .map(|(&address, sp)| StateLeaf::of_account(address, &sp.state))
            .collect();
        let tree = AuthenticatedStateTree::build(leaves);
        let root = tree.root();
        let Some((leaf, branch)) = tree.prove(&self.wallet.account_address()) else {
            return format!(
                r#"{{"verified":false,"proof_bytes":0,"root":"{}"}}"#,
                root
            );
        };
        let ok = branch.verify(&leaf, &root);
        let bytes = branch.to_bytes().len();
        format!(
            r#"{{"verified":{},"proof_bytes":{},"root":"{}"}}"#,
            ok, bytes, root
        )
    }
}
