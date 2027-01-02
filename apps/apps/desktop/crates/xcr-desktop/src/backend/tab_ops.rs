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

//! Commands the tabs carry out themselves: each goes to its tab's own handler with the wallet's
//! data folder and the node its requests go to.

use std::net::SocketAddr;

use xcr_wallet::family::FamilyAction;
use xcr_wallet::guardian::GuardianAction;
use xcr_wallet::merchant::MerchantAction;
use xcr_wallet::offline::OfflineAction;
use xcr_wallet::payments::PaymentsAction;

use crate::safety_tab::SafetyCommand;

use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::snapshot::read_state;

/// The node the active network's wallet requests go to.
fn wallet_node(ctx: &CommandCtx<'_>) -> SocketAddr {
    ctx.wallet_rpc_endpoint(read_state(ctx.state).active_mode)
}

pub(super) fn payments(action: PaymentsAction, ctx: &CommandCtx<'_>) {
    let node = wallet_node(ctx);
    crate::payments_tab::handle(action, &ctx.data_dir(), ctx.state, ctx.unlocked_seed, node);
}

pub(super) fn family(action: FamilyAction, ctx: &CommandCtx<'_>) {
    let node = wallet_node(ctx);
    crate::family_tab::handle(action, &ctx.data_dir(), ctx.state, ctx.unlocked_seed, node);
}

pub(super) fn guardian(action: GuardianAction, ctx: &CommandCtx<'_>) {
    let node = wallet_node(ctx);
    crate::family_tab::handle_guardian(action, &ctx.data_dir(), ctx.state, ctx.unlocked_seed, node);
}

pub(super) fn offline(action: OfflineAction, ctx: &CommandCtx<'_>) {
    let node = wallet_node(ctx);
    crate::offline_tab::handle(action, &ctx.data_dir(), ctx.state, ctx.unlocked_seed, node);
}

pub(super) fn outbox(cmd: super::outbox::OutboxCommand, ctx: &CommandCtx<'_>) {
    let node = wallet_node(ctx);
    super::outbox::handle(cmd, &ctx.data_dir(), ctx.state, ctx.unlocked_seed, node);
}

pub(super) fn merchant(action: MerchantAction, ctx: &CommandCtx<'_>) {
    let node = wallet_node(ctx);
    crate::merchant_tab::handle(action, &ctx.data_dir(), ctx.state, ctx.unlocked_seed, node);
}

/// Safeguards gets the app's own folder and works out the decoy session's folder itself.
pub(super) fn safety(cmd: SafetyCommand, ctx: &CommandCtx<'_>) {
    let mode = read_state(ctx.state).active_mode;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);
    crate::safety_tab::handle(
        cmd,
        ctx.real_app_dir,
        ctx.wallet_file,
        ctx.state,
        ctx.unlocked_seed,
        primary,
        fallback,
    );
}
