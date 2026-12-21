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

//! Pay (`docs/DESIGN.md` §7): Send (XCR, other tokens, drops, pending payments), Receive (QR,
//! address, @handle, claiming), Request (invoices priced in dollars or euros, pay buttons) and
//! More (pre-signed transfers on their payment lanes, limited keys, covered fees).

use eframe::egui;
use xcr_primitives::Amount;
use xcr_ui::{AmountInput, Avatar, Icon, ListRow, TextField, TextRole, space};

use crate::backend::UserCommand;
use crate::backend::cancellable::CancellableCommand;
use crate::cancellable_ui::{self, CancellableUi};
use crate::kit;
use crate::nav::{self, PAY_SEGMENTS, Screen};
use crate::payments_tab::{self, PaymentsUi};
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::wallet_tab::WalletTabUiState;

/// Payment links opened from outside the app fill in Send (`link.rs`).
pub(crate) mod link;

pub struct PayUi {
    pub segment: usize,
    send_to: String,
    send_amount: String,
    send_memo: String,
    /// Tracks the last `xcr:` payment URI whose embedded memo was copied into `send_memo`, so
    /// pasting a URI populates the memo box once while still letting the user edit it.
    last_uri_memo_source: Option<String>,
    handle_input: String,
    gift_amount: String,
    gift_claims: u16,
    claims_text: String,
    redeem_input: String,
    qr_cache: Option<(String, xcr_sdk::QrCode)>,
    pub payments: PaymentsUi,
    pub cancellable: CancellableUi,
    pub token: WalletTabUiState,
    /// Offline payments: codes pasted here open them on Node.
    pub offline: crate::offline_tab::OfflineUi,
    pub merchant: crate::merchant_tab::MerchantUi,
    /// Tills: labelled requests, payments in and refunds (`tills_tab`).
    pub tills: crate::tills_tab::TillsUi,
    /// A group code pasted into the Send box, on its way to Together, Split costs.
    pub group_code: Option<String>,
    /// Lightning invoices on More: an invoice or a payer's code pasted into Send opens it.
    pub lightning: crate::lightning_tab::LightningUi,
    /// The payment link that filled in Send, or why one wasn't opened.
    pub link: Option<link::Notice>,
    /// Warranty cards a shop issues, on Request (`warranty_tab`).
    pub warranty: crate::warranty_tab::IssueUi,
    /// Post-quantum shielded pool (Pay, Private pool).
    pub shielded: crate::shielded_pool_tab::ShieldedPoolUi,
    /// Subscriptions and recurring mandates (Pay, More).
    pub subscriptions: crate::subscriptions_tab::SubscriptionsUi,
}

impl Default for PayUi {
    fn default() -> Self {
        Self {
            segment: 0,
            send_to: String::new(),
            send_amount: String::new(),
            send_memo: String::new(),
            last_uri_memo_source: None,
            handle_input: String::from("@"),
            gift_amount: String::from("1.00"),
            gift_claims: 1,
            claims_text: String::from("1"),
            redeem_input: String::new(),
            qr_cache: None,
            payments: PaymentsUi::default(),
            cancellable: CancellableUi::default(),
            token: WalletTabUiState::default(),
            offline: Default::default(),
            merchant: Default::default(),
            tills: Default::default(),
            group_code: None,
            lightning: Default::default(),
            link: None,
            warranty: Default::default(),
            shielded: Default::default(),
            subscriptions: Default::default(),
        }
    }
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Pay", Screen::Pay.blurb(), |_| {});
    // The website's payment link pasted into To opens as if it had been clicked.
    st.take_web_link_from_send_box();
    // A code pasted into the Send box (a pre-signed transfer, an invoice, a pay button…) goes
    // to the place that handles it.
    if crate::split_tab::is_group_code(&st.send_to) {
        // A group's invitation or what its members send: Together, Split costs.
        st.group_code = Some(std::mem::take(&mut st.send_to).trim().to_owned());
        cx.go = Some(crate::nav::Target::segment(Screen::Together, 1));
    }
    if let Some(seg) = payments_tab::take_code_from_send_box(&mut st.payments, &mut st.send_to) {
        st.segment = seg;
    }
    if !st.send_to.is_empty() {
        crate::merchant_tab::take_code_from_send_box(&mut st.merchant, &mut st.send_to);
        if st.send_to.is_empty() {
            st.segment = nav::pay::REQUEST;
        }
    }
    if !st.send_to.is_empty() {
        crate::offline_tab::take_code_from_send_box(&mut st.offline, &mut st.send_to);
        if st.send_to.is_empty() {
            cx.go = Some(crate::nav::Target::segment(Screen::Node, nav::node::NODE));
        }
    }
    if !st.send_to.is_empty() && st.lightning.take_code_from_send_box(&mut st.send_to) {
        // A Lightning invoice, or a code from someone paying one: More, Lightning invoices.
        cx.go = Some(
            crate::nav::Target::segment(Screen::Pay, nav::pay::MORE)
                .card(crate::lightning_tab::TITLE),
        );
    }
    st.segment = st.segment.min(PAY_SEGMENTS.len() - 1);
    kit::segments(ui, &th, &mut st.segment, &PAY_SEGMENTS);
    ui.add_space(space::MD);
    match st.segment {
        nav::pay::SEND => kit::split_ratio(
            ui,
            0.58,
            &mut (&mut *cx, &mut *st),
            |ui, (cx, st)| {
                send_card(ui, cx, st);
                crate::wallet_tab::token_send_card(ui, cx, &mut st.token);
            },
            |ui, (cx, st)| {
                cancellable_ui::render(ui, cx, &mut st.cancellable);
                drop_card(ui, cx, st);
            },
        ),
        nav::pay::RECEIVE => kit::split(
            ui,
            &mut (&mut *cx, &mut *st),
            |ui, (cx, st)| receive_card(ui, cx, st),
            |ui, (cx, st)| {
                handle_card(ui, cx, st);
                claim_card(ui, cx, st);
            },
        ),
        nav::pay::REQUEST => {
            payments_tab::render_requests(ui, cx, &mut st.payments);
            crate::tills_tab::render(ui, cx, &mut st.tills);
            if std::mem::take(&mut st.tills.go_receipts) {
                crate::merchant_tab::open_receipts(&mut st.merchant);
            }
            crate::merchant_tab::render(ui, cx.snap, &cx.th.pal, &mut st.merchant, cx.host.cmd_tx);
            crate::warranty_tab::render_issue(ui, cx, &mut st.warranty);
        }
        nav::pay::PRIVATE_POOL => {
            crate::shielded_pool_tab::show(ui, cx, &mut st.shielded);
        }
        _ => {
            payments_tab::render_more(ui, cx, &mut st.payments);
            crate::subscriptions_tab::render(ui, cx, &mut st.subscriptions);
            crate::lightning_tab::render(ui, cx, &mut st.lightning);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Send
// ---------------------------------------------------------------------------------------------

fn send_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let snap = cx.snap;
    link::notice(ui, &th, st);
    kit::card(ui, &th, "Send XCR", |ui| {
        kit::form(ui, |ui| {
            // The recipient is checked as it's typed; the button says what's missing.
            let parsed = xcr_sdk::parse_recipient(&st.send_to);
            let kind = match &parsed {
                Ok(p) => Some(match p.recipient {
                    xcr_sdk::Recipient::Account(_) => "Public address",
                    xcr_sdk::Recipient::Handle(_) => "Handle",
                    _ => "Private address",
                }),
                Err(_) => None,
            };
            let err = match &parsed {
                Err(e) if !st.send_to.trim().is_empty() => Some(e.to_string()),
                _ => None,
            };
            let helper = match kind {
                Some("Handle") => {
                    "An @handle: free if it's one of today's first 3 sends, private otherwise."
                }
                Some("Public address") => "A public address.",
                Some(_) => "A private address: nobody else sees who you paid.",
                None => "An @handle, an address: string or a payment request. Paste, or type it.",
            };
            let to_resp = TextField::new("To", &mut st.send_to)
                .hint("@handle, address: string or payment request")
                .helper(helper)
                .error(err.as_deref())
                .mono()
                .show(ui, &th);
            // Checked contacts and look-alike warnings (wallet safeguards).
            crate::safety_tab::send_extras(ui, snap, &th.pal, cx.host.cmd_tx, &mut st.send_to);
            ui.add_space(space::SM);

            let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
            let avail = snap.available_wallet_balance();
            // A payment request's amount and note win on paste, matching the backend.
            let requested = parsed.as_ref().ok().and_then(|p| p.amount);
            if let Some(a) = requested {
                st.send_amount = kit::input_amount(a);
            }
            if let Ok(p) = &parsed {
                if let Some(uri_memo) = &p.memo {
                    let trimmed = st.send_to.trim();
                    if st.last_uri_memo_source.as_deref() != Some(trimmed) {
                        st.send_memo = uri_memo.clone();
                        st.last_uri_memo_source = Some(trimmed.to_owned());
                    }
                } else {
                    st.last_uri_memo_source = None;
                }
            } else {
                st.last_uri_memo_source = None;
            }
            let amount = requested
                .or_else(|| xcr_sdk::parse_decimal_xcr(st.send_amount.trim()))
                .filter(|a| !a.is_zero());
            let too_much = amount.is_some_and(|a| a.saturating_add(fee) > avail);
            let available = format!("Available: {}", snap.display_amount(avail));
            let over = format!(
                "That's more than the {} you have",
                snap.display_amount(avail)
            );
            let amt = AmountInput::new("Amount", &mut st.send_amount, "XCR")
                .max()
                .available(&available)
                .error(too_much.then_some(over.as_str()))
                .show(ui, &th);
            if amt.max_clicked {
                st.send_amount = kit::input_amount(avail.checked_sub(fee).unwrap_or(Amount::ZERO));
            }
            ui.add_space(space::SM);
            let memo_resp = TextField::new("Note (optional)", &mut st.send_memo)
                .hint("Only the recipient can read it")
                .show(ui, &th);
            ui.add_space(space::MD);

            // The scam shield would refuse this payment: say so before the review, not after
            // signing (Nielsen 5, error prevention).
            let shield_says = amount.filter(|_| kind.is_some()).and_then(|a| {
                let named = crate::links::named_recipient(&st.send_to);
                crate::safety_tab::shield_blocks(cx.snap, &named, a)
            });
            if let Some(why) = shield_says.as_deref() {
                kit::note(ui, &th, why);
                ui.add_space(space::XS);
            }
            let blocked = if st.send_to.trim().is_empty() {
                Some("Enter a recipient")
            } else if kind.is_none() {
                Some("Check the address")
            } else if amount.is_none() {
                Some("Enter an amount")
            } else if too_much {
                Some("Not enough XCR available")
            } else if shield_says.is_some() {
                Some("Ask for their @handle")
            } else {
                None
            };
            let clicked = xcr_ui::Button::primary("Review payment")
                .blocked(blocked)
                .full_width()
                .show(ui, &th)
                .clicked();
            let enter =
                (to_resp.lost_focus() || amt.response.lost_focus() || memo_resp.lost_focus())
                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (clicked || enter)
                && blocked.is_none()
                && let (Some(kind), Some(amount)) = (kind, amount)
            {
                request_send_review(ui.ctx(), cx, st, kind, amount);
            }
            ui.add_space(space::XS);
            kit::note(
                ui,
                &th,
                "Your first 3 sends each day (UTC) have no fee, while you keep at least 1 XCR that isn't locked.",
            );
        });
    });
}

fn request_send_review(ctx: &egui::Context, cx: &Cx, st: &PayUi, kind: &str, amount: Amount) {
    let snap = cx.snap;
    let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
    let to = st.send_to.trim().to_owned();
    // A payment request (pasted, or opened from a link) is shown and checked by the recipient
    // it names: the review shows "@maya.xcr" or the address, not the request's own text in
    // groups of four, and the safeguards look that recipient up. The send still gets the whole
    // request, which it reads the same way.
    let named = crate::links::named_recipient(&to);
    let memo = st.send_memo.trim().to_owned();
    let shown = amount.format_display();
    let is_handle = named.starts_with('@');
    let who = if is_handle {
        named.clone()
    } else {
        String::from("this address")
    };
    let first = !snap
        .cancellable
        .known_recipients
        .contains(&xcr_wallet::cancellable::recipient_key(&named));
    let mut r = Review::new(
        "You're sending",
        format!("Send {shown}"),
        UserCommand::SendSimplePayment {
            to: to.clone(),
            amount_str: amount.to_decimal_string(),
            memo: memo.clone(),
        },
    )
    .summary(format!("You send {shown} to {who}."))
    .detail(format!("They receive {shown}."))
    .hero(shown.clone())
    .address("To", named.clone())
    .first_time(first)
    .line("Type", kind)
    .line("Network fee (at most)", fee.format_display())
    .line(
        "Total (at most)",
        amount.saturating_add(fee).format_display(),
    );
    if is_handle {
        r = r.recipient(named.clone());
    }
    // Look-alike and first-payment checks from the wallet safeguards.
    r = crate::safety_tab::annotate_review(r, snap, &named, amount);
    let is_self_send = match xcr_sdk::parse_recipient(&named) {
        Ok(parsed) => match parsed.recipient {
            xcr_sdk::Recipient::Account(ref s) => {
                let s = s.trim();
                s.eq_ignore_ascii_case(&snap.account_address.to_string())
                    || s.eq_ignore_ascii_case(&snap.account_address.to_hex())
            }
            xcr_sdk::Recipient::Handle(ref h) => {
                !snap.claimed_handle.is_empty()
                    && snap
                        .claimed_handle
                        .trim_start_matches('@')
                        .eq_ignore_ascii_case(h.trim_start_matches('@'))
            }
            _ => false,
        },
        Err(_) => false,
    };
    if is_self_send {
        r = r
            .warn_first("This is your own address. You are sending to yourself.")
            .require_hold();
    }
    if !memo.is_empty() {
        r = r.line("Note", memo);
    }
    let held = crate::safety_tab::shield_held(snap, &named, amount);
    let r = match cancellable_ui::window_option(snap, &named, amount) {
        // Public addresses and @handles can take a cancel window.
        Some((on, why)) => r.cancel_window(on, why, move |window_secs| {
            UserCommand::Cancellable(CancellableCommand::Send {
                to: named.clone(),
                amount_str: amount.to_decimal_string(),
                window_secs,
            })
        }),
        None => r.warn("Payments to a private address can't be undone."),
    };
    let r = match (held, r.has_cancel_window()) {
        // The scam shield holds this payment: its window is on and can't be switched off.
        (Some((min, why)), true) => {
            let told = snap
                .shield
                .co_pilot
                .as_ref()
                .map(|(name, _)| {
                    format!(
                        " {}, your co-pilot, is told.",
                        crate::untrusted::shown_or(name, 40, "Your co-pilot")
                    )
                })
                .unwrap_or_default();
            r.shield_window(
                min,
                format!("Your scam shield keeps this on because {why}.{told}"),
            )
        }
        _ => r,
    };
    review::request(ctx, r);
}

fn drop_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Send a drop", |ui| {
        kit::para(
            ui,
            &th,
            "A link anyone can claim XCR from, even before they install Credits. It expires in 7 days.",
        );
        ui.add_space(space::SM);
        kit::columns(ui, 2, |c| {
            TextField::new("Amount each", &mut st.gift_amount)
                .hint("1.00")
                .show(&mut c[0], &th);
            let bad = !matches!(st.claims_text.trim().parse::<u16>(), Ok(1..=50));
            TextField::new("Number of claims", &mut st.claims_text)
                .hint("1")
                .error(bad.then_some("From 1 to 50"))
                .show(&mut c[1], &th);
        });
        ui.add_space(space::SM);
        let each = xcr_sdk::parse_decimal_xcr(st.gift_amount.trim()).filter(|a| !a.is_zero());
        st.gift_claims = st.claims_text.trim().parse::<u16>().unwrap_or(0);
        let n = u128::from(st.gift_claims);
        let total = each.map(|e| Amount::from_bits(e.bits().saturating_mul(n)));
        let blocked = match total {
            _ if !(1..=50).contains(&st.gift_claims) => Some("Enter how many can claim"),
            None => Some("Enter an amount"),
            Some(t) if t > snap.available_wallet_balance() => Some("Not enough XCR available"),
            _ => None,
        };
        let label = match total {
            Some(t) => format!("Create link for {}", t.format_display()),
            None => String::from("Create link"),
        };
        if xcr_ui::Button::secondary(&label)
            .icon(Icon::Link)
            .blocked(blocked)
            .full_width()
            .show(ui, &th)
            .clicked()
            && let (Some(each), Some(total)) = (each, total)
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're creating a drop",
                    format!("Create link for {}", total.format_display()),
                    UserCommand::CreateDrop {
                        each_amount_str: st.gift_amount.clone(),
                        claims: st.gift_claims,
                    },
                )
                .summary(format!(
                    "You put {} into a link that {n} {} can claim.",
                    total.format_display(),
                    if n == 1 { "person" } else { "people" }
                ))
                .hero(total.format_display())
                .line("Each claim", each.format_display())
                .line("Number of claims", n.to_string())
                .line("Link expires", "In 7 days")
                .warn(
                    "Anyone who has the link can claim it. Share it only with the people it's for.",
                ),
            );
        }
        if !snap.latest_drop.is_empty() {
            ui.add_space(space::SM);
            kit::copy_field(ui, &th, "Your latest drop", &snap.latest_drop, true);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Receive
// ---------------------------------------------------------------------------------------------

/// The address people pay: the full `address:` address.
pub fn full_address(snap: &crate::backend::UiSnapshot) -> String {
    if snap.full_address_hex.is_empty() {
        snap.short_address.clone()
    } else {
        snap.full_address_hex.clone()
    }
}

fn receive_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let pal = th.pal;
    let snap = cx.snap;
    let address = full_address(snap);
    let target = if snap.claimed_handle.is_empty() {
        address.clone()
    } else {
        snap.claimed_handle.clone()
    };
    let qr_text = format!("xcr:{target}");
    if st.qr_cache.as_ref().map(|(s, _)| s) != Some(&qr_text) {
        st.qr_cache = xcr_sdk::QrCode::encode_str(&qr_text)
            .ok()
            .map(|c| (qr_text.clone(), c));
    }
    kit::card(ui, &th, "Receive XCR", |ui| {
        ui.vertical_centered(|ui| {
            xcr_ui::qr_with_mark(
                ui,
                st.qr_cache.as_ref().map(|(_, c)| c),
                200.0,
                pal.border,
                xcr_ui::radius::CARD,
            );
            ui.add_space(space::XS);
            if !snap.claimed_handle.is_empty() {
                ui.label(
                    TextRole::Headline
                        .text(&snap.claimed_handle)
                        .color(pal.text),
                );
            }
        });
        ui.add_space(space::SM);
        ui.label(TextRole::Caption.text("Your address").color(pal.text_muted));
        xcr_ui::address_groups(ui, &pal, &address, 14.0, xcr_ui::radius::CONTROL);
        ui.add_space(space::SM);
        kit::button_row(ui, |ui| {
            if xcr_ui::Button::primary("Copy address")
                .icon(Icon::Copy)
                .compact()
                .show(ui, &th)
                .clicked()
            {
                ui.ctx().copy_text(address.clone());
            }
            if !snap.claimed_handle.is_empty()
                && kit::secondary(ui, &th, Icon::Copy, "Copy @handle").clicked()
            {
                ui.ctx().copy_text(snap.claimed_handle.clone());
            }
            if !snap.stealth_uri.is_empty()
                && kit::secondary(ui, &th, Icon::Hide, "Copy private link")
                    .on_hover_text("A link that hides who paid you from everyone else")
                    .clicked()
            {
                ui.ctx().copy_text(snap.stealth_uri.clone());
            }
        });
    });
}

/// Live registration fee for `name`, using the active network's Dutch-decay schedule. When the
/// node is offline, falls back to the launch-hour upper bound (`0`) so scarce 3–4 character names
/// never surprise the user with a higher charge on submission (`IFR-21`).
pub(crate) fn live_handle_registration_fee(
    name: &str,
    snap: &crate::backend::UiSnapshot,
) -> Option<Amount> {
    let live_step = if snap.node_online { snap.epoch } else { 0 };
    xcr_contracts::handles::handle_registration_fee_at(
        name,
        live_step,
        xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
        0,
    )
}

fn handle_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Your @handle", |ui| {
        if !snap.claimed_handle.is_empty() {
            ListRow::new(&snap.claimed_handle)
                .avatar(Avatar::Person(snap.claimed_handle.clone()))
                .subtitle("People can pay you at this name")
                .static_row()
                .show(ui, &th);
            return;
        }
        kit::para(
            ui,
            &th,
            "A name like @alice.xcr that people can pay instead of a long address.",
        );
        ui.add_space(space::SM);
        let normal = xcr_sdk::normalize_xcr_handle(&st.handle_input);
        let err = (st.handle_input.trim().len() > 1 && normal.is_none())
            .then_some("Use letters, numbers and dashes, like @alice.xcr");
        let resp = TextField::new("Handle", &mut st.handle_input)
            .hint("@alice.xcr")
            .error(err)
            .show(ui, &th);
        ui.add_space(space::SM);
        let fee = normal
            .as_ref()
            .and_then(|n| live_handle_registration_fee(n, snap));
        if let (Some(name), Some(f)) = (&normal, fee) {
            let short_launch = name.len() <= 4
                && (!snap.node_online
                    || snap.epoch < xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS);
            let note = if short_launch {
                format!(
                    "Current fee: {} (short 3–4 character names start at 50.00 XCR at launch and step down to 1.00 XCR over 30 days).",
                    f.format_display()
                )
            } else {
                format!("Registration fee: {}", f.format_display())
            };
            kit::note(ui, &th, &note);
            ui.add_space(space::XS);
        }
        let blocked = if normal.is_none() {
            Some("Enter a handle")
        } else if fee.is_some_and(|f| f > snap.available_wallet_balance()) {
            Some("Not enough XCR for the fee")
        } else {
            None
        };
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let clicked = xcr_ui::Button::secondary("Claim handle")
            .blocked(blocked)
            .show(ui, &th)
            .clicked();
        if (clicked || enter)
            && blocked.is_none()
            && let (Some(name), Some(fee)) = (normal, fee)
        {
            let shown = xcr_sdk::format_xcr_handle(&name);
            review::request(
                ui.ctx(),
                Review::new(
                    "You're registering a handle",
                    "Register handle",
                    UserCommand::ClaimHandle {
                        handle: st.handle_input.clone(),
                    },
                )
                .summary(format!("You register {shown}."))
                .hero(shown)
                .line("Total (registration fee)", fee.format_display())
                .warn("The fee goes to the network and isn't refunded."),
            );
        }
    });
}

fn claim_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    kit::card(ui, &th, "Claim a drop or held payment", |ui| {
        kit::para(
            ui,
            &th,
            "Paste the link or claim id someone gave you. The XCR lands in this wallet.",
        );
        ui.add_space(space::SM);
        let resp = TextField::new("Link or claim id", &mut st.redeem_input)
            .hint("xcrdrop1_… or a 64-character id")
            .mono()
            .show(ui, &th);
        ui.add_space(space::SM);
        let blocked = st
            .redeem_input
            .trim()
            .is_empty()
            .then_some("Paste a link or id");
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if (xcr_ui::Button::secondary("Claim")
            .icon(Icon::Download)
            .blocked(blocked)
            .show(ui, &th)
            .clicked()
            || enter)
            && blocked.is_none()
        {
            cx.send(UserCommand::RedeemGiftOrHeldPayment {
                code_or_id: st.redeem_input.trim().to_owned(),
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_fee_tracks_launch_dutch_decay_and_falls_back_safely_when_offline() {
        let mut snap = crate::backend::UiSnapshot {
            node_online: false,
            epoch: 50_000,
            ..Default::default()
        };
        // Offline MUST fall back to launch-hour 50x upper bound for scarce 3-4 char names!
        assert_eq!(
            live_handle_registration_fee("bob", &snap),
            Some(Amount::from_credits(50).unwrap())
        );
        assert_eq!(
            live_handle_registration_fee("alice", &snap),
            Some(Amount::from_chips(10).unwrap())
        );

        // Online at epoch 0: 50.00 XCR for scarce name.
        snap.node_online = true;
        snap.epoch = 0;
        assert_eq!(
            live_handle_registration_fee("bob", &snap),
            Some(Amount::from_credits(50).unwrap())
        );

        // Online halfway through launch month: strictly between 1.00 XCR and 50.00 XCR.
        snap.epoch = xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS / 2;
        let mid = live_handle_registration_fee("bob", &snap).unwrap();
        assert!(mid > Amount::from_credits(1).unwrap());
        assert!(mid < Amount::from_credits(50).unwrap());

        // Online after launch month: settles to 1.00 XCR.
        snap.epoch = xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS;
        assert_eq!(
            live_handle_registration_fee("bob", &snap),
            Some(Amount::from_credits(1).unwrap())
        );
    }
}
