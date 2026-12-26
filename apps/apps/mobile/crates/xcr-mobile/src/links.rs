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

//! The one way into the app from outside it: a link the phone was asked to open.
//!
//! The iOS and Android shells call [`open_link`] with whatever URL the system handed them (a
//! tapped NFC tag, the camera app, another app), from whichever thread the system used. The
//! link is read at once (see [`crate::core::pay_link`]), so a cash link's secret is never kept,
//! and the result waits here until the next frame. A link that arrives while the wallet is
//! locked, or before it is set up, waits in the app until it is unlocked.

use std::sync::{Mutex, PoisonError};

use winit::event_loop::EventLoopProxy;
use xcr_sdk::PaymentRequestUri;

use crate::core::pay_link::{self, LinkError};
use crate::runner::Wake;

/// What a link turned out to be, waiting for the next frame.
pub(crate) type Incoming = Result<PaymentRequestUri, LinkError>;

/// The latest link not yet shown. A newer one replaces it: the person tapped again.
static INBOX: Mutex<Option<Incoming>> = Mutex::new(None);

/// Wakes the event loop so the link shows without waiting for a touch.
static WAKER: Mutex<Option<EventLoopProxy<Wake>>> = Mutex::new(None);

/// Opens a payment link in the app: `xcr:…` or `https://xcr-credits.com/pay#…`.
///
/// Safe to call from any thread, before the app has started or while it is in the background.
/// A payment request opens Pay, Send, filled in, for the person to check and review; anything
/// else shows there in plain words why it wasn't opened. Nothing is ever paid without the
/// review sheet.
pub fn open_link(url: &str) {
    let incoming = pay_link::parse_link(url);
    *INBOX.lock().unwrap_or_else(PoisonError::into_inner) = Some(incoming);
    if let Some(proxy) = WAKER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        let _ = proxy.send_event(Wake::NOW);
    }
}

/// The link waiting for the app, if any.
pub(crate) fn take() -> Option<Incoming> {
    INBOX.lock().unwrap_or_else(PoisonError::into_inner).take()
}

/// Called by the runner once its event loop exists.
pub(crate) fn set_waker(proxy: EventLoopProxy<Wake>) {
    *WAKER.lock().unwrap_or_else(PoisonError::into_inner) = Some(proxy);
}
