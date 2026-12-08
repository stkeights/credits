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

//! The rules of an epoch's work: its seed and difficulty, which shares a node takes and where
//! their rewards may go.

use std::collections::BTreeMap;

use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_ponc::{
    ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EpochShareDag, WorkProof,
    digest_difficulty_q8,
};
use xcr_primitives::{Address, EpochId, Hash32};

/// The seed of `epoch`: fixed for Epoch 0, and otherwise drawn from the state root the previous
/// seal left.
pub fn derive_epoch_seed(
    network: NetworkProfile,
    epoch: EpochId,
    prev_state_root: &Hash32,
) -> Hash32 {
    if epoch == EpochId(0) {
        domain_hash(
            "XCR.MESH.EPOCH0_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                b"Credits-Fair-Genesis-Epoch-0",
            ],
        )
    } else {
        domain_hash(
            "XCR.MESH.NEXT_EPOCH_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                &epoch.0.to_le_bytes(),
                prev_state_root.as_bytes(),
            ],
        )
    }
}

/// The reward address this node's own shares commit to under `rules`: its reward key's, once
/// shares are reward-bound ([`ProtocolRules::reward_bound_shares`]).
pub fn own_share_reward(rules: &ProtocolRules, reward_pk: &PublicKey) -> Option<Address> {
    rules.reward_bound_shares.then(|| reward_pk.to_address())
}

/// Whether `share`'s rewards may be paid to `reward_pk` under `rules`. With reward-bound shares
/// ([`ProtocolRules::reward_bound_shares`]) only the miner chooses: a share whose work commits to
/// a reward address pays only the key with that address, and a share committing to none pays
/// only its author's own key. So no node that relays, syncs or seals a share can redirect it.
pub fn share_reward_key_allowed(
    rules: &ProtocolRules,
    share: &ComputeShare,
    author_pk: &PublicKey,
    reward_pk: &PublicKey,
) -> bool {
    match (rules.reward_bound_shares, share.reward) {
        (true, Some(reward)) => reward_pk.to_address() == reward,
        (true, None) => reward_pk == author_pk,
        // Before the rule, work committing to a reward address is a kind no node takes yet.
        (false, Some(_)) => false,
        (false, None) => true,
    }
}

/// Takes a share heard from a peer (gossip or catch-up sync) into the epoch's Share-DAG, and its
/// author and reward keys into `share_meta`, when: it's for `active_epoch`; `author_pk` is its
/// author's; its reward key is one its miner chose ([`share_reward_key_allowed`]); the keys match
/// those of the author's other shares this epoch; and its work verifies and improves the author's
/// best shares. Returns whether it was taken. A copy naming another reward key is refused without
/// touching the miner's entry, so the miner is still paid.
pub fn take_peer_share(
    rules: &RuleSchedule,
    active_epoch: EpochId,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    share: &ComputeShare,
    author_pk: PublicKey,
    reward_pk: PublicKey,
) -> bool {
    if share.epoch != active_epoch
        || author_pk.to_address() != share.author
        || !share_reward_key_allowed(rules.rules_at(share.epoch), share, &author_pk, &reward_pk)
        || share_meta
            .get(&share.author)
            .is_some_and(|keys| *keys != (author_pk, reward_pk))
        || share_dag.upsert_best_cpu_share(share.clone()) != Ok(true)
    {
        return false;
    }
    share_meta.insert(share.author, (author_pk, reward_pk));
    true
}

/// Emergency floor (`3` leading zero bits in `Q8.8`) during bootstrap or `>99%` miner blackouts.
pub const EMERGENCY_DIFFICULTY_FLOOR_Q8: u32 = 3 * DIFFICULTY_Q8_ONE_BIT;

/// Low-miner band threshold: below 16 sealed CPU shares, difficulty may stay below the normal
/// `10-bit` floor down to [`EMERGENCY_DIFFICULTY_FLOOR_Q8`] so small meshes seal without halting.
pub const LOW_MINER_SHARE_BAND: usize = 16;

/// Maximum downward `Q8.8` difficulty step (`1.00` zero bit) allowed across a single sparse epoch
/// so a brief dip below `DEFAULT_TARGET_EPOCH_SHARES` clamps relative to the parent epoch rather
/// than collapsing immediately to the genesis floor (`CONS-10`).
pub const MAX_SPARSE_EPOCH_DROP_Q8: u32 = DIFFICULTY_Q8_ONE_BIT;

/// Maximum upward `Q8.8` difficulty step (`+1.00` zero bit per 60-second epoch, `2x/min` or
/// `1,024x` across 10 minutes) so a single-epoch compute burst cannot strand honest miners
/// after the burst departs (`SR-16`).
pub const MAX_UPWARD_EPOCH_STEP_Q8: u32 = DIFFICULTY_Q8_ONE_BIT;

/// Stateless catch-up-safe `Q8.8` PoNC admission difficulty derived deterministically from
/// `rules` and the prior epoch's `prev_sealed` shares (`docs/LONG_TERM_SUSTAINABILITY.md` §3,
/// `docs/SELF_REGULATION.md` §2.1 `SR-02`).
pub fn derive_epoch_difficulty_q8(
    rules: &ProtocolRules,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> u32 {
    let floor_q8 = rules
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    if !rules.dynamic_ponc_difficulty || prev_sealed.is_empty() {
        return floor_q8;
    }
    let mut cpu_q8s: Vec<u32> = prev_sealed
        .iter()
        .filter_map(|(sh, _, _)| match &sh.work {
            WorkProof::CpuVm { digest, .. } => Some(digest_difficulty_q8(digest)),
            _ => None,
        })
        .collect();
    if cpu_q8s.is_empty() {
        return floor_q8;
    }
    cpu_q8s.sort_unstable_by(|a, b| b.cmp(a));
    if cpu_q8s.len() >= DEFAULT_TARGET_EPOCH_SHARES {
        // Target `DEFAULT_TARGET_EPOCH_SHARES` (`192`) directly (`-0.25 bits` margin so mean stays ~192
        // instead of blending halfway back to `floor_q8`, which admitted ~427 shares at 10k nodes).
        let cutoff_q8 = cpu_q8s[DEFAULT_TARGET_EPOCH_SHARES - 1];
        return cutoff_q8
            .saturating_sub(DIFFICULTY_Q8_ONE_BIT / 4)
            .max(floor_q8);
    }
    let weakest_sealed = *cpu_q8s.last().unwrap_or(&floor_q8);
    if cpu_q8s.len() < LOW_MINER_SHARE_BAND && weakest_sealed < floor_q8 {
        // Post-blackout / tiny-bootstrap mesh: if the previous seal already needed silence decay
        // below `floor_q8`, preserve that emergency level (`-0.25 bits`, floored at `3 bits`) so
        // surviving laptops continue sealing every minute without repeated stalls.
        return weakest_sealed
            .saturating_sub(DIFFICULTY_Q8_ONE_BIT / 4)
            .max(EMERGENCY_DIFFICULTY_FLOOR_Q8);
    }
    // CONS-10: Sparse window (`1 <= cpu_q8s.len() < DEFAULT_TARGET_EPOCH_SHARES` with parent
    // shares above `floor_q8`): step down smoothly by at most `MAX_SPARSE_EPOCH_DROP_Q8` (`1.0` bit)
    // relative to the parent epoch's observed floor `weakest_sealed` rather than collapsing to genesis.
    weakest_sealed
        .saturating_sub(MAX_SPARSE_EPOCH_DROP_Q8)
        .max(floor_q8)
}

/// Derives the epoch's `Q8.8` PoNC admission difficulty with an upward difficulty step cap
/// ([`MAX_UPWARD_EPOCH_STEP_Q8`]) relative to `prev_difficulty_q8` (`SR-16`).
pub fn derive_epoch_difficulty_bounded_q8(
    rules: &ProtocolRules,
    prev_difficulty_q8: Option<u32>,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> u32 {
    let raw = derive_epoch_difficulty_q8(rules, prev_sealed);
    if !rules.dynamic_ponc_difficulty {
        return raw;
    }
    let Some(prev_q8) = prev_difficulty_q8 else {
        return raw;
    };
    let floor_q8 = rules
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    let ceiling_q8 = prev_q8
        .max(floor_q8)
        .saturating_add(MAX_UPWARD_EPOCH_STEP_Q8);
    raw.min(ceiling_q8)
}

/// Applies consensus-verifiable Dead-Man silence decay (`-1.0 bit` per silent interval, down to
/// [`EMERGENCY_DIFFICULTY_FLOOR_Q8`]) on networks with `dynamic_ponc_difficulty` enabled
/// (`docs/SELF_REGULATION.md` §2.1 `SR-02`).
pub fn derive_decayed_difficulty_q8(
    rules: &ProtocolRules,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
    extra_silent_intervals: u64,
) -> u32 {
    let base_q8 = derive_epoch_difficulty_q8(rules, prev_sealed);
    if !rules.dynamic_ponc_difficulty || extra_silent_intervals == 0 {
        return base_q8;
    }
    let decay_q8 = (extra_silent_intervals.min(64) as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    base_q8
        .saturating_sub(decay_q8)
        .max(EMERGENCY_DIFFICULTY_FLOOR_Q8.min(base_q8))
}

/// [`derive_decayed_difficulty_q8`] starting from [`derive_epoch_difficulty_bounded_q8`] so
/// upward bursts stay bounded by [`MAX_UPWARD_EPOCH_STEP_Q8`] before any silence decay (`SR-16`).
pub fn derive_decayed_difficulty_bounded_q8(
    rules: &ProtocolRules,
    prev_difficulty_q8: Option<u32>,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
    extra_silent_intervals: u64,
) -> u32 {
    let base_q8 = derive_epoch_difficulty_bounded_q8(rules, prev_difficulty_q8, prev_sealed);
    if !rules.dynamic_ponc_difficulty || extra_silent_intervals == 0 {
        return base_q8;
    }
    let decay_q8 = (extra_silent_intervals.min(64) as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    base_q8
        .saturating_sub(decay_q8)
        .max(EMERGENCY_DIFFICULTY_FLOOR_Q8.min(base_q8))
}

/// Computes how many extra silent intervals elapsed between `last_seal_time_unix` and
/// `seal_time_unix` (plus any BFT timeout rounds `proposal_round / 4`), used identically by miners
/// and seal verifiers so blackout-decayed shares pass `verify_seal_shares_with_decay`.
pub const fn consensus_silence_intervals(
    last_seal_time_unix: u64,
    seal_time_unix: u64,
    epoch_interval_secs: u64,
    proposal_round: u32,
) -> u64 {
    let by_time = if last_seal_time_unix > 0
        && epoch_interval_secs > 0
        && seal_time_unix > last_seal_time_unix
    {
        let elapsed = seal_time_unix - last_seal_time_unix;
        elapsed.saturating_sub(epoch_interval_secs) / epoch_interval_secs
    } else {
        0
    };
    let by_rounds = (proposal_round / 4) as u64;
    if by_time > by_rounds {
        by_time
    } else {
        by_rounds
    }
}

/// An empty Share-DAG for `epoch`, checking shares with the PoNC difficulty, work-class cap, and
/// VM profile in force at that epoch given the prior epoch's `prev_sealed` shares.
pub fn new_share_dag_with_history(
    rules: &RuleSchedule,
    epoch: EpochId,
    seed: Hash32,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> EpochShareDag {
    let r = rules.rules_at(epoch);
    let min_q8 = derive_epoch_difficulty_q8(r, prev_sealed);
    EpochShareDag::new(epoch, seed, r.min_cpu_zero_bits, r.ponc_vm)
        .with_recursive_zk(r.recursive_zk_fold_enabled)
        .with_min_difficulty_q8(min_q8)
        .with_max_zk_share_bps(r.max_zk_work_share_bps)
}

/// An empty Share-DAG for `epoch`, checking shares with the base PoNC difficulty and VM profile in
/// force at that epoch.
pub fn new_share_dag(rules: &RuleSchedule, epoch: EpochId, seed: Hash32) -> EpochShareDag {
    new_share_dag_with_history(rules, epoch, seed, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};

    #[test]
    fn upward_difficulty_step_cap_bounds_256x_single_epoch_compute_burst() {
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let rules = *schedule.rules_at(EpochId(0));
        assert!(rules.dynamic_ponc_difficulty);
        let floor_q8 = rules
            .min_cpu_zero_bits
            .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        assert_eq!(
            floor_q8,
            xcr_consensus::MAINNET_GENESIS_CPU_ZERO_BITS * DIFFICULTY_Q8_ONE_BIT
        );

        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x21; 32]);
        let pk = kp.public_key();
        // Construct >= 192 CPU shares at >= 21.25 leading zero bits (>= 256x above 13.0-bit floor):
        // bytes 0..2 are zero (16 bits) and byte 2 = 0x03 (`0b0000_0011`, 6 more zero bits = 22 bits).
        let mut burst_digest = [0xffu8; 32];
        burst_digest[0] = 0;
        burst_digest[1] = 0;
        burst_digest[2] = 0x03;
        let burst_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0
            ..DEFAULT_TARGET_EPOCH_SHARES)
            .map(|i| {
                let sh = ComputeShare {
                    id: Hash32([(i & 0xff) as u8; 32]),
                    epoch: EpochId(0),
                    author: kp.address(),
                    parents: vec![],
                    work: WorkProof::CpuVm {
                        nonce: i as u64,
                        digest: Hash32(burst_digest),
                    },
                    verified_weight: 1 << 9,
                    signal_bits: 0,
                    reward: None,
                };
                (sh, pk, pk)
            })
            .collect();

        // Unbounded difficulty jumps >= +8.0 bits in a single epoch (`>= 18.0` zero bits).
        let raw_q8 = derive_epoch_difficulty_q8(&rules, &burst_shares);
        assert!(
            raw_q8 >= floor_q8 + 8 * DIFFICULTY_Q8_ONE_BIT,
            "unbounded burst difficulty expected >= +8.0 bits above floor, got {raw_q8}"
        );

        // Bounded difficulty steps upward by at most +1.00 bit (`MAX_UPWARD_EPOCH_STEP_Q8`).
        let bounded_q8 = derive_epoch_difficulty_bounded_q8(&rules, Some(floor_q8), &burst_shares);
        assert_eq!(bounded_q8, floor_q8 + MAX_UPWARD_EPOCH_STEP_Q8);

        // Sustained compute across consecutive epochs climbs smoothly at +1.00 bit per epoch.
        let mut cur_q8 = floor_q8;
        for step in 1..=8u32 {
            cur_q8 = derive_epoch_difficulty_bounded_q8(&rules, Some(cur_q8), &burst_shares);
            assert_eq!(cur_q8, floor_q8 + step * MAX_UPWARD_EPOCH_STEP_Q8);
        }

        // Without prior difficulty context (`None`), matches `derive_epoch_difficulty_q8`.
        assert_eq!(
            derive_epoch_difficulty_bounded_q8(&rules, None, &burst_shares),
            raw_q8
        );
    }
}
