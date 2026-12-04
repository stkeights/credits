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

//! The one way into the app from outside it: a payment link the system asked Credits to open
//! (the website's "Open in Credits" button, a link in an email or a chat).
//!
//! The system starts the app with the link as its argument: on Linux through the `.desktop`
//! entry's `x-scheme-handler/xcr` (`Exec=xcr-desktop %u`), on Windows through the `xcr` URL
//! protocol the installer registers under `HKCU\Software\Classes\xcr` (`"xcr-desktop.exe"
//! "%1"`). The link is read at once ([`crate::pay_link`]), so a cash link's secret is never
//! kept. If Credits is already open, the new copy hands the link to it ([`instance`]) and
//! exits, and the open window comes to the front; otherwise the link waits in the [`Inbox`]
//! until the window exists.
//!
//! A link only ever fills in Pay, Send: the payment still needs Review payment and the review's
//! confirm. A link that arrives while the wallet is locked or not set up waits until it is
//! unlocked, and is shown the same whichever password opened it (`screens::pay::link`).

pub mod instance;

use std::sync::{Arc, Mutex, PoisonError};

use eframe::egui::{self, UserAttentionType, ViewportCommand};
use xcr_sdk::PaymentRequestUri;

use crate::pay_link::LinkError;

/// What a link turned out to be.
pub type Incoming = Result<PaymentRequestUri, LinkError>;

/// What this start of the app does, from its command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Launch<'a> {
    /// `--version`: print it and exit.
    Version,
    /// `--install-cli [--replace]`: put the bundled `xcr-cli` beside the app and exit.
    InstallCli { replace: bool },
    /// Open the app, with the payment link it was asked to open, if any.
    App { link: Option<&'a str> },
}

/// Reads the command line (without the program's own name).
///
/// A link wins over everything else: the system passes it as one argument, but a link crafted
/// to break out of the quotes on Windows' command line would turn the rest of itself into more
/// arguments. With a link present, the app opens and nothing else on the line is acted on, so
/// a link can never install anything or pick a screen.
pub fn launch(args: &[String]) -> Launch<'_> {
    if let Some(link) = link_argument(args) {
        return Launch::App { link: Some(link) };
    }
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--version" | "-V" | "version"))
    {
        return Launch::Version;
    }
    if args.iter().any(|a| a == "--install-cli") {
        return Launch::InstallCli {
            replace: args.iter().any(|a| a == "--replace"),
        };
    }
    Launch::App { link: None }
}

/// The first argument that is not an option or an option's value: the link to open. The app
/// takes no other plain arguments (`version` aside), so anything there is read as a link and,
/// if it isn't a payment request, refused in plain words.
fn link_argument(args: &[String]) -> Option<&str> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--tab" {
            it.next();
        } else if !a.starts_with('-') && a != "version" {
            return Some(a.as_str());
        }
    }
    None
}

/// Who a Send box's text pays, as the person would have typed it: the recipient a payment
/// request names (`xcr:@maya.xcr?chips=5` pays `@maya.xcr`), or the text itself. The review
/// shows it and the safeguards (first payment, look-alikes, cancel window) look it up, so a
/// request from a link is checked exactly as the typed recipient would be.
pub fn named_recipient(to: &str) -> String {
    let t = to.trim();
    PaymentRequestUri::parse(t)
        .map(|r| r.recipient.trim().to_owned())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| t.to_owned())
}

/// The link waiting for the window, shared with the thread that receives links from later
/// starts of the app.
#[derive(Clone, Default)]
pub struct Inbox(Arc<Mutex<Waiting>>);

#[derive(Default)]
struct Waiting {
    link: Option<Incoming>,
    ctx: Option<egui::Context>,
}

impl Inbox {
    /// Keeps `link` for the window (a newer one replaces it: the person clicked again) and
    /// brings the window to the front.
    pub fn put(&self, link: Incoming) {
        let mut w = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        w.link = Some(link);
        if let Some(ctx) = &w.ctx {
            raise(ctx);
        }
    }

    /// The link waiting for the window, if any.
    pub fn take(&self) -> Option<Incoming> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .link
            .take()
    }

    /// Called once the window exists, so later links wake it.
    pub fn attach(&self, ctx: &egui::Context) {
        let mut w = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        w.ctx = Some(ctx.clone());
        if w.link.is_some() {
            ctx.request_repaint();
        }
    }
}

/// Brings the window to the front, or, where the system doesn't let an app take the focus by
/// itself (Windows unless the app was just clicked; most Wayland desktops), marks it as
/// wanting attention in the taskbar.
fn raise(ctx: &egui::Context) {
    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(ViewportCommand::Focus);
    ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(
        UserAttentionType::Informational,
    ));
    ctx.request_repaint();
}

/// The short word a later start sends for a link it refused, so a cash link's secret never
/// leaves the process that read it. The same words as the website's pay page.
fn refusal_code(e: LinkError) -> &'static str {
    match e {
        LinkError::CashLink => "cash",
        LinkError::NotPaymentRequest => "none",
        LinkError::TooLong => "long",
        LinkError::Damaged => "damaged",
        LinkError::HiddenCharacters => "hidden",
        LinkError::UnknownRecipient => "recipient",
    }
}

fn refusal_from_code(code: &str) -> LinkError {
    match code {
        "cash" => LinkError::CashLink,
        "long" => LinkError::TooLong,
        "damaged" => LinkError::Damaged,
        "hidden" => LinkError::HiddenCharacters,
        "recipient" => LinkError::UnknownRecipient,
        _ => LinkError::NotPaymentRequest,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod registration_tests;
