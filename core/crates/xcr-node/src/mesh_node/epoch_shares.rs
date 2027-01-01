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

//! The saved shares of the last seal. The rules of an epoch's work (its seed and difficulty,
//! which shares a node takes and where their rewards go) are in `xcr_epoch_kernel::epoch`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `XCRLSS02` `last_seal_shares.bin` envelope framing
//!   delegates to `xcr_state::disk_formats`; this module retains local file persistence.

use super::*;

#[cfg(test)]
pub(super) use xcr_epoch_kernel::epoch::derive_epoch_difficulty_q8;
#[cfg(test)]
pub(super) use xcr_epoch_kernel::epoch::share_reward_key_allowed;
pub(super) use xcr_epoch_kernel::epoch::{
    consensus_silence_intervals, derive_epoch_seed, new_share_dag, new_share_dag_with_history,
    own_share_reward, take_peer_share,
};

#[cfg(test)]
pub(super) fn collect_ordered_shares(
    share_dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Vec<(ComputeShare, PublicKey, PublicKey)> {
    // Preserve exact Share-DAG topological order and parent links (`sh.parents` is NEVER mutated,
    // so `sh.check_share_id()` always holds!), bounded by `MAX_EPOCH_SEAL_SHARES` (`512`).
    let mut out = Vec::with_capacity(share_dag.shares().len().min(MAX_EPOCH_SEAL_SHARES));
    for sh in share_dag.shares() {
        if out.len() >= MAX_EPOCH_SEAL_SHARES {
            break;
        }
        if let Some(&(val_pk, rew_pk)) = share_meta.get(&sh.author) {
            out.push((sh.clone(), val_pk, rew_pk));
        }
    }
    out
}

pub(super) use xcr_state::disk_formats::LAST_SEAL_SHARES_FILE;
use xcr_state::disk_formats::{decode_last_seal_shares_envelope, encode_last_seal_shares_envelope};

/// Keeps the last applied seal's time and shares across restarts: the next epoch's difficulty
/// is derived from the shares, and the next seal's time may not be earlier than this one's.
/// `magic (8) ‖ epoch (8) ‖ seal contents`, the contents in the genesis-seal wire form.
pub(super) fn save_last_seal_shares(
    data_dir: &Path,
    epoch: EpochId,
    seal_time_unix: u64,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) {
    if shares.is_empty() {
        return;
    }
    let contents = P2pMessage::GenesisSeal {
        time_unix: seal_time_unix,
        shares: shares.to_vec(),
    };
    let out = encode_last_seal_shares_envelope(epoch, &contents.encode());
    if let Err(e) =
        xcr_durable_fs::replace_file_durably(&data_dir.join(LAST_SEAL_SHARES_FILE), &out)
    {
        crate::logging::log_event(
            crate::logging::LogLevel::Error,
            "seal",
            &format!(
                "failed to durably persist {LAST_SEAL_SHARES_FILE} for epoch {}: {e}",
                epoch.0
            ),
        );
    }
}

/// The last applied seal's time and shares, or nothing if none was saved by this release.
pub(super) fn load_last_seal_shares(
    data_dir: &Path,
) -> (u64, Vec<(ComputeShare, PublicKey, PublicKey)>) {
    let Ok(bytes) = fs::read(data_dir.join(LAST_SEAL_SHARES_FILE)) else {
        return (0, Vec::new());
    };
    let Some((_epoch, contents)) = decode_last_seal_shares_envelope(&bytes) else {
        return (0, Vec::new());
    };
    match P2pMessage::decode(contents) {
        Some(P2pMessage::GenesisSeal { time_unix, shares }) => (time_unix, shares),
        _ => (0, Vec::new()),
    }
}
