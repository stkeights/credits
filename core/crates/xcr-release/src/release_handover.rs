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

//! The handover of updated versions from the keyholders to the network (`docs/UPGRADES.md` §11,
//! Phase 2).
//!
//! Frozen pure logic lives in `xcr_wire_protocol::release_wire`; this module re-exports it for
//! `xcr-core` callers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: `ReleaseBuildSignal` signing format, `SealedComputeWindow` tally
//!   rules, and Phase-2 activation thresholds are evaluated by deployed updaters; breaking edits stall upgrades.

pub use xcr_wire_protocol::release_wire::{
    COMPACT_COMPUTE_WINDOW_AUTHOR_MAGIC, COMPACT_COMPUTE_WINDOW_MAGIC,
    COMPACT_COMPUTE_WINDOW_TEXT_FORMAT, COMPUTE_VOTE_MAX_AUTHOR_BPS,
    COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF, CompactSealedComputeWindow, ComputeVote,
    EpochReleaseWorkTally, MAX_AUTHOR_BUCKET_ENTRIES, MAX_COMPACT_AUTHOR_BUCKETS,
    MAX_COMPACT_COMPUTE_WINDOW_BUCKETS, MAX_COMPACT_COMPUTE_WINDOW_BYTES, MAX_RELEASE_SIGNAL_BYTES,
    MAX_TRACKED_RELEASE_BUILDS, MAX_TRACKED_RELEASE_DIGESTS, MAX_WINDOW_AUTHORS,
    RELEASE_SIGNAL_FORMAT, ReleaseAuthorityPhase, ReleaseBuildSignal, ReleaseHandoverRules,
    ReleaseSignalTally, SealedComputeWindow, SignalRefused,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_primitives::{Address, Hash32};

    fn miner(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
    }

    #[test]
    fn the_window_counts_only_seals_seen_one_after_another_and_forgets_old_ones() {
        let (a, b) = (Address([1; 32]), Address([2; 32]));
        let mut w = SealedComputeWindow::new(60);
        for e in 10..70 {
            assert!(w.observe_seal(e, [(a, 1), (b, if e < 12 { 5 } else { 0 })]));
        }
        assert!(w.covers_full_window());
        assert!(!w.observe_seal(69, [(b, 100)]), "a seal is counted once");
        assert_eq!(w.weights().len(), 2);
        // Bucket granularity is two epochs: after 60 more seals `b`'s old work is gone.
        for e in 70..130 {
            w.observe_seal(e, [(a, 1)]);
        }
        assert_eq!(w.weights().len(), 1);
        assert_eq!(SealedComputeWindow::from_text(&w.to_text(), 60), w);
        assert_eq!(
            SealedComputeWindow::from_text(&(w.closed_buckets_text() + &w.open_bucket_text()), 60),
            w
        );
        // A gap longer than the window drops the old seals. Buckets kept from before it are
        // not read back. A one-epoch hole does not.
        let mut stayed = SealedComputeWindow::new(60);
        for e in 70..130 {
            stayed.observe_seal(e, [(a, 1)]);
        }
        let before_hole = stayed.total_weight();
        stayed.observe_seal(131, [(a, 1)]);
        assert!(stayed.covers_full_window());
        assert!(stayed.total_weight() > before_hole - 60);
        let closed_before_gap = w.closed_buckets_text();
        w.observe_seal(200, [(a, 1)]);
        assert_eq!(
            SealedComputeWindow::from_text(&(closed_before_gap + &w.open_bucket_text()), 60),
            w
        );
        assert!(!w.covers_full_window());
        assert_eq!(w.total_weight(), 1);
    }

    #[test]
    fn backing_counts_signers_at_their_sealed_weight_and_ignores_strangers() {
        let (mut m1, mut m2, mut stranger) = (miner(1), miner(2), miner(3));
        let weights = BTreeMap::from([(m1.address(), 80u64), (m2.address(), 20u64)]);
        let build = Hash32([9; 32]);
        let source = Hash32([4; 32]);
        let toolchain = Hash32([5; 32]);
        let s1 = ReleaseBuildSignal::sign(&mut m1, build, source, toolchain).unwrap();
        let parsed = ReleaseBuildSignal::from_text(&s1.to_text()).unwrap();
        assert_eq!(parsed, s1);
        let mut tally = ReleaseSignalTally::default();
        let ev = &mut None;
        assert_eq!(tally.add(&parsed, &weights, ev), Ok(true));
        assert_eq!(tally.add(&s1, &weights, ev), Ok(false));
        assert!(!tally.is_backed(&build, &weights, 100));
        let s3 = ReleaseBuildSignal::sign(&mut stranger, build, source, toolchain).unwrap();
        assert_eq!(
            tally.add(&s3, &weights, ev),
            Err(SignalRefused::NotAComputeNode)
        );
        let mut forged =
            ReleaseBuildSignal::sign(&mut m2, Hash32([8; 32]), source, toolchain).unwrap();
        forged.build_hash = build;
        assert_eq!(
            tally.add(&forged, &weights, ev),
            Err(SignalRefused::BadSignature)
        );
        let blank = ReleaseBuildSignal::sign(&mut m2, build, Hash32::ZERO, toolchain).unwrap();
        assert_eq!(
            tally.add(&blank, &weights, ev),
            Err(SignalRefused::NotARebuild)
        );
        let s2 = ReleaseBuildSignal::sign(&mut m2, build, source, toolchain).unwrap();
        assert_eq!(tally.add(&s2, &weights, ev), Ok(true));
        assert!(tally.is_backed(&build, &weights, 100));
        assert_eq!(tally.backing_bps(&build, &weights, 100), 10_000);
    }

    #[test]
    fn a_compute_vote_counts_only_when_one_author_cannot_block_it() {
        let mut wide = SealedComputeWindow::new(10);
        let shares: Vec<(Address, u64)> = (0..20u8).map(|i| (Address([i + 1; 32]), 5)).collect();
        for e in 0..10 {
            wide.observe_seal(e, shares.iter().copied());
        }
        let vote = wide.compute_vote();
        assert!(vote.is_meaningful(), "{vote:?}");
        assert!(wide.requires_supermajority());

        let mut narrow = SealedComputeWindow::new(10);
        let whale = [
            (Address([1; 32]), 50u64),
            (Address([2; 32]), 30),
            (Address([3; 32]), 10),
            (Address([4; 32]), 10),
        ];
        for e in 0..10 {
            narrow.observe_seal(e, whale);
        }
        assert!(!narrow.compute_vote().is_meaningful());
        assert!(!narrow.requires_supermajority());
        assert!(!SealedComputeWindow::new(10).requires_supermajority());
    }

    #[test]
    fn compact_compute_window_tracks_author_decentralization_and_roundtrips_binary() {
        let build = Hash32([0x5C; 32]);
        let mut wide = CompactSealedComputeWindow::new(10);
        for ep in 1..=10u64 {
            let shares = (0..20u8).map(|i| (Address([i + 1; 32]), 5u64, Some(build)));
            assert!(wide.observe_epoch(EpochReleaseWorkTally::from_epoch_shares(ep, shares)));
        }
        assert!(wide.covers_full_window());
        assert!(wide.compute_vote().is_meaningful());
        assert!(wide.is_backed(&build));

        let bytes = wide.to_bytes();
        assert!(bytes.len() <= MAX_COMPACT_COMPUTE_WINDOW_BYTES);
        let decoded =
            CompactSealedComputeWindow::from_bytes(&bytes).expect("decode compact window");
        assert_eq!(decoded, wide);
        assert!(decoded.compute_vote().is_meaningful());
        assert!(decoded.is_backed(&build));

        let mut whale = CompactSealedComputeWindow::new(10);
        for ep in 1..=10u64 {
            let shares = [
                (Address([1; 32]), 50u64, Some(build)),
                (Address([2; 32]), 30, Some(build)),
                (Address([3; 32]), 20, Some(build)),
            ];
            whale.observe_epoch(EpochReleaseWorkTally::from_epoch_shares(ep, shares));
        }
        assert!(!whale.compute_vote().is_meaningful());
        assert!(!whale.requires_supermajority());
    }
}
