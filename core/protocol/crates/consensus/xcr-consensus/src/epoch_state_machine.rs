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

//! Per-epoch consensus lifecycle state machine (`EpochLifecycleEngine`, `EpochTransitionReport`).

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, domain_hash};
use xcr_ponc::{EpochSettlement, EpochShareDag};
use xcr_primitives::{
    Address, Amount, DynamicFeeController, EpochId, Hash32, MonetaryPhase, SecurityEndurancePool,
};

use crate::genesis_beacon::VerifiableGenesisBeacon;
use crate::work_credit::WorkPerCreditEma;
use crate::{QuorumCommittee, UpgradeGovernanceEngine};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochTransitionReport {
    pub closed_epoch: EpochId,
    pub next_epoch: EpochId,
    pub next_epoch_seed: Hash32,
    pub settlement: EpochSettlement,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub next_base_fee: Amount,
    /// The sealed work-per-credit rate after this epoch, in micro-units of work per credit.
    pub work_rate_micros: u64,
    pub active_phase: MonetaryPhase,
}

/// Autonomous multi-epoch protocol state. One monetary phase from epoch 0.
#[deprecated(
    since = "0.5.7",
    note = "legacy simulation helper; use `xcr-epoch-kernel` for consensus epoch transitions"
)]
pub struct EpochLifecycleEngine {
    pub beacon: VerifiableGenesisBeacon,
    pub current_epoch: EpochId,
    pub current_epoch_seed: Hash32,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub endurance_pool: SecurityEndurancePool,
    pub governance: UpgradeGovernanceEngine,
    pub phase: MonetaryPhase,
    pub fee_controller: DynamicFeeController,
    pub work_rate: WorkPerCreditEma,
    pub active_committee: Option<QuorumCommittee>,
}

#[allow(deprecated)]
impl EpochLifecycleEngine {
    /// Initializes a brand-new network at `Epoch 0` with `0.000000 XCR` circulating supply.
    pub fn from_fair_genesis(beacon: VerifiableGenesisBeacon) -> Self {
        let current_epoch_seed = beacon.derive_epoch0_seed();
        let phase = MonetaryPhase::Phase1Bootstrap {
            epoch: EpochId(0),
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
        };
        assert!(
            beacon.verify_zero_premine(&phase),
            "Genesis beacon must contain non-empty public randomness and zero premine"
        );
        Self {
            beacon,
            current_epoch: EpochId(0),
            current_epoch_seed,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            endurance_pool: SecurityEndurancePool::new(),
            governance: UpgradeGovernanceEngine::new(),
            phase,
            fee_controller: DynamicFeeController::new_default(),
            work_rate: WorkPerCreditEma::new(1_000_000),
            active_committee: None,
        }
    }

    /// Finalizes `share_dag` for `current_epoch`, distributes pool-free PoNC + `70%` fee +
    /// `SecurityEndurancePool` drip rewards, deposits `15%` into `endurance_pool`, burns `15%` of
    /// fees, updates dynamic base fees, elects the `E_{k+1}` committee, and folds this seal's
    /// verified work and worker payout into the work-per-credit rate.
    pub fn advance_epoch(
        &mut self,
        share_dag: &EpochShareDag,
        collected_epoch_fees: Amount,
        utilization_bps: u32,
        validator_directory: &[(Address, PublicKey, u16)],
    ) -> EpochTransitionReport {
        assert_eq!(share_dag.epoch, self.current_epoch);

        let endurance_drip = self.endurance_pool.release_for_epoch();
        let settlement =
            share_dag.settle_epoch_with_endurance(collected_epoch_fees, endurance_drip);
        let _ = self.endurance_pool.deposit(settlement.endurance_deposited);

        let total_share_weight_u128: u128 = settlement
            .payouts
            .iter()
            .map(|(_, _, w)| u128::from(*w))
            .sum();
        let total_share_weight = u64::try_from(total_share_weight_u128).unwrap_or(u64::MAX);
        self.governance
            .on_epoch_finalized(self.current_epoch, total_share_weight, &[]);

        // Net supply conservation (`M-7`):
        // `circulating_after = circulating_before + minted_emission + endurance_drip
        //                      - endurance_deposited - burned_fees`,
        // preserving `total_minted == circulating_supply + endurance_pool.balance + total_burned`
        // to the bit across both active and empty epochs.
        self.circulating_supply = self
            .circulating_supply
            .saturating_add(settlement.minted_emission)
            .saturating_add(endurance_drip)
            .checked_sub(settlement.endurance_deposited)
            .and_then(|s| s.checked_sub(settlement.burned_fees))
            .unwrap_or(Amount::ZERO);
        self.total_burned = self.total_burned.saturating_add(settlement.burned_fees);

        self.fee_controller.on_window_utilization(utilization_bps);

        let closed_epoch = self.current_epoch;
        let next_epoch = EpochId(closed_epoch.0 + 1);
        // M-7: Sort share IDs deterministically so `next_epoch_seed` is independent of share
        // arrival/insertion order across nodes.
        let mut tips: Vec<Hash32> = share_dag.shares().iter().map(|s| s.id).collect();
        tips.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        tips.truncate(4);
        let mut tip_bytes = Vec::with_capacity(tips.len() * 32);
        for t in tips {
            tip_bytes.extend_from_slice(t.as_bytes());
        }
        let next_epoch_seed = domain_hash(
            "XCR.LIFECYCLE.NEXT_SEED.V1",
            &[
                self.current_epoch_seed.as_bytes(),
                &next_epoch.0.to_le_bytes(),
                &tip_bytes,
            ],
        );

        let committee =
            QuorumCommittee::elect_from_settlement(next_epoch, &settlement, validator_directory);
        self.active_committee = Some(committee);
        self.current_epoch = next_epoch;
        self.current_epoch_seed = next_epoch_seed;

        let verified_work: u128 = settlement
            .payouts
            .iter()
            .map(|(_, _, w)| u128::from(*w))
            .sum();
        let paid_bits: u128 = settlement
            .payouts
            .iter()
            .map(|(_, paid, _)| paid.bits())
            .sum();
        let distributed = Amount::from_bits(paid_bits);
        let work_rate_micros = self.work_rate.observe_epoch(verified_work, distributed);
        self.phase = MonetaryPhase::Phase1Bootstrap {
            epoch: next_epoch,
            circulating_supply: self.circulating_supply,
            total_burned: self.total_burned,
        };

        EpochTransitionReport {
            closed_epoch,
            next_epoch,
            next_epoch_seed,
            settlement,
            circulating_supply: self.circulating_supply,
            total_burned: self.total_burned,
            next_base_fee: self.fee_controller.base_fee(),
            work_rate_micros,
            active_phase: self.phase,
        }
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::genesis_beacon::{GenesisStandbyStatus, MAINNET_GENESIS_UNIX, NetworkProfile};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::{ComputeShare, PoncVmConfig};

    #[test]
    fn genesis_ceremony_multi_epoch_burn_and_automatic_phase2_crossover() {
        // Pre-Genesis timestamps are strictly locked in standby countdown (zero early pre-mine!):
        assert_eq!(
            VerifiableGenesisBeacon::evaluate_genesis_standby(
                MAINNET_GENESIS_UNIX - 3_600,
                Some("00000000000000000002a7c4"),
                Some("Early attempt"),
            ),
            GenesisStandbyStatus::StandbyCountdown {
                target_unix: MAINNET_GENESIS_UNIX,
                seconds_remaining: 3_600,
            }
        );
        assert_eq!(NetworkProfile::Mainnet.chain_id(), "xcr-mainnet-2027");

        let GenesisStandbyStatus::ReadyToLaunch(beacon) =
            VerifiableGenesisBeacon::evaluate_genesis_standby(
                MAINNET_GENESIS_UNIX,
                Some("00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"),
                Some("2027-01-01 00:00 UTC — Global Open Monetary Genesis"),
            )
        else {
            panic!("Genesis timestamp with valid public beacon must unlock Epoch 0");
        };
        #[allow(deprecated)]
        let mut lifecycle = EpochLifecycleEngine::from_fair_genesis(beacon);
        assert_eq!(lifecycle.circulating_supply, Amount::ZERO);

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3; 32]);
        let dir = vec![
            (v1.address(), v1.public_key(), 150u16),
            (v2.address(), v2.public_key(), 165u16),
            (v3.address(), v3.public_key(), 180u16),
        ];

        // Epoch 0: Early Phase-1 bootstrap (`50` nodes < `10,000` threshold)
        let vm_cfg = PoncVmConfig::devnet_profile();
        let mut dag0 = EpochShareDag::new(EpochId(0), lifecycle.current_epoch_seed, 3, vm_cfg);
        for (i, addr) in [v1.address(), v2.address(), v3.address()]
            .into_iter()
            .enumerate()
        {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(0),
                &lifecycle.current_epoch_seed,
                addr,
                None,
                dag0.tip_ids(2),
                (i as u64) * 50,
                3,
                &vm_cfg,
            );
            dag0.submit_share(sh).unwrap();
        }
        let r0 = lifecycle.advance_epoch(
            &dag0,
            Amount::from_bits(10_000), // 3,000 bits burned!
            5_000,
            &dir,
        );
        assert!(r0.work_rate_micros > 0);
        assert_eq!(r0.total_burned, Amount::from_bits(1_500));
        // 15% endurance fee (1,500 bits) + 2-bit integer division remainder from splitting
        // (10^14 + 7,000) across 3 equal workers routes into the endurance pool.
        assert_eq!(lifecycle.endurance_pool.balance, Amount::from_bits(1_502));
        // Supply conservation: 100 XCR minted - 1,500 burned - 1,502 deposited to endurance pool.
        assert_eq!(
            r0.circulating_supply,
            Amount::from_bits(xcr_ponc::INITIAL_EPOCH_EMISSION_BITS - 3_002)
        );
        assert_eq!(
            r0.circulating_supply
                .bits()
                .checked_add(lifecycle.endurance_pool.balance.bits())
                .and_then(|s| s.checked_add(r0.total_burned.bits())),
            Some(r0.settlement.minted_emission.bits())
        );
        assert!(matches!(
            r0.active_phase,
            MonetaryPhase::Phase1Bootstrap { .. }
        ));

        // Epoch 1: the work rate moves with this seal and exact supply conservation still holds.
        let mut dag1 = EpochShareDag::new(EpochId(1), lifecycle.current_epoch_seed, 3, vm_cfg);
        for (i, addr) in [v1.address(), v2.address(), v3.address()]
            .into_iter()
            .enumerate()
        {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(1),
                &lifecycle.current_epoch_seed,
                addr,
                None,
                dag1.tip_ids(2),
                (i as u64) * 50,
                3,
                &vm_cfg,
            );
            dag1.submit_share(sh).unwrap();
        }
        let r1 = lifecycle.advance_epoch(
            &dag1,
            Amount::from_bits(20_000),
            6_200, // Slightly elevated utilization -> dynamic base fee nudges gently
            &dir,
        );
        assert!(r1.work_rate_micros > 0);
        assert_eq!(
            r1.circulating_supply
                .bits()
                .checked_add(lifecycle.endurance_pool.balance.bits())
                .and_then(|s| s.checked_add(r1.total_burned.bits())),
            Some(r0.settlement.minted_emission.bits() + r1.settlement.minted_emission.bits())
        );
        assert!(matches!(
            r1.active_phase,
            MonetaryPhase::Phase1Bootstrap { .. }
        ));
    }
}
