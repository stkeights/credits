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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Whether the person checked their written copy of the recovery phrase against the wallet, as
//! the security checkup and Home show it.
//!
//! The check itself (`screens/phrase_check.rs`) follows "I've saved my words" at setup and is
//! on Security and recovery any time after, which is where a wallet set up before it existed
//! does it: the person picks each asked-for word from a few, by recognition rather than recall
//! (WCAG 2.2, 3.3.8). It is recorded only once every word asked for was right, never on a
//! click alone. Only the fact that it was done is kept, one small file per wallet in the data folder: no words,
//! no positions. In the duress PIN's decoy the data folder is a throwaway one, so the decoy
//! reads as a wallet whose phrase has not been checked yet, as any new wallet does.

use std::path::{Path, PathBuf};

use xcr_primitives::Hash32;

use super::dispatch::CommandCtx;
use super::snapshot::{UiSnapshot, mutate_state, set_toast};

/// The marker for the wallet whose mainnet key is `st.mainnet_pubkey` (the same on every
/// network), or `None` before a wallet is open.
fn marker(dir: &Path, st: &UiSnapshot) -> Option<PathBuf> {
    let id = st.mainnet_pubkey.as_ref()?.to_address();
    Some(dir.join(format!("phrase_checked_{}.txt", Hash32(id.0).to_hex())))
}

/// Reads whether the wallet now open had its phrase checked, from the data folder `dir` of
/// the session now open.
pub(super) fn load(dir: &Path, st: &mut UiSnapshot) {
    st.phrase_checked = marker(dir, st).is_some_and(|p| p.exists());
}

/// The person picked every word asked for: remembers it and says so.
pub(super) fn confirm(ctx: &CommandCtx<'_>) {
    record(
        ctx,
        "Recovery phrase checked: your written copy is right. Keep it offline; it restores this wallet anywhere.",
    );
}

/// The person read back every group asked for from their metal plate. A checked plate is a
/// checked copy of the same secret, so it counts for the checkup too, but it is told as the
/// plate it is.
pub(super) fn confirm_plate(ctx: &CommandCtx<'_>) {
    record(
        ctx,
        "Metal plate checked: the groups you read match this wallet. Keep the plate as safe as your words; it restores this wallet anywhere.",
    );
}

/// Remembers the check for the wallet now open and shows `done`.
fn record(ctx: &CommandCtx<'_>, done: &str) {
    if ctx.unlocked_seed.lock().unwrap().is_none() {
        return;
    }
    let dir = ctx.data_dir();
    mutate_state(ctx.state, |st| {
        let Some(path) = marker(&dir, st) else { return };
        if std::fs::write(&path, b"checked\n").is_err() {
            set_toast(
                st,
                "Your words were right, but this computer couldn't note it. The checkup will ask again.",
                false,
            );
            return;
        }
        st.phrase_checked = true;
        set_toast(st, done, true);
    });
}

#[cfg(test)]
mod tests {
    use super::super::test_app::App;
    use super::super::{UserCommand, guards_test_lock};

    /// The metal plate check counts for the checkup like the written copy, and says it was the
    /// plate that was checked.
    #[test]
    fn a_checked_plate_is_told_as_the_plate() {
        let _guards = guards_test_lock();
        let app = App::new("plate-checked");
        app.run(UserCommand::CreateOrSetupWallet {
            password: None,
            recovery_words: None,
        });
        let _ = app.toast();
        assert!(!app.snap().phrase_checked);
        app.run(UserCommand::ConfirmPlateChecked);
        let said = app.toast();
        assert!(said.starts_with("Metal plate checked"), "{said}");
        assert!(!said.contains("written copy"), "{said}");
        assert!(app.snap().phrase_checked, "the checkup step is done");
        app.run(UserCommand::LockWallet);
    }
}
