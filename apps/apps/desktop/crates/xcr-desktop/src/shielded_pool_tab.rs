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

//! Post-quantum shielded pool UI (`Pay > Private pool`): shielded balance, Shield (deposit),
//! Private spend & Unshield (all through `Review`), Viewing Keys (`FVK` / `IVK`), and Proof of
//! Innocence.

use eframe::egui;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_ui::{AmountInput, Banner, Button, Icon, StatTile, TextField, TextRole, Tone, space};

use crate::backend::UserCommand;
use crate::backend::shielded_pool::ShieldedPoolCommand;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

pub const TITLE: &str = "Private pool";

#[derive(Default)]
pub struct ShieldedPoolUi {
    shield_amount: String,
    spend_mode: usize, // 0 = Private spend, 1 = Unshield
    spend_to: String,
    spend_amount: String,
    spend_memo: String,
    show_viewing_keys: bool,
    poi_to: String,
    poi_amount: String,
    poi_memo: String,
    poi_clean_set_hex: String,
    poi_accept_hex: String,
    poi_accept_roots: String,
    requested_initial: bool,
}

impl ShieldedPoolUi {
    pub fn scrub_secrets(&mut self) {
        self.show_viewing_keys = false;
    }
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ShieldedPoolUi) {
    let snap = cx.snap;
    let pool = &snap.shielded_pool;

    if !pool.loaded && !st.requested_initial {
        st.requested_initial = true;
        cx.send(UserCommand::ShieldedPool(ShieldedPoolCommand::Refresh));
    }

    kit::split_ratio(
        ui,
        0.55,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| {
            overview_and_shield_card(ui, cx, st);
            spend_and_unshield_card(ui, cx, st);
        },
        |ui, (cx, st)| {
            viewing_keys_card(ui, cx, st);
            proof_of_innocence_card(ui, cx, st);
        },
    );
}

fn overview_and_shield_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ShieldedPoolUi) {
    let th = cx.th;
    let snap = cx.snap;
    let pool = &snap.shielded_pool;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    let (_, refresh) = kit::card_with_action(ui, &th, TITLE, "Refresh", |ui| {
        kit::para(
            ui,
            &th,
            "Zero-knowledge shielded balance protected with post-quantum proofs. Amounts, senders, \
             and recipients stay hidden from the public ledger.",
        );
        ui.add_space(space::SM);
        let (bal_num, unit, exact_tip) =
            crate::screens::compact_number_and_unit(snap, pool.shielded_balance);
        let notes_str = kit::count(pool.note_count as u64);
        kit::columns(ui, 2, |c| {
            let r = StatTile::new("Shielded balance", &bal_num)
                .unit(unit)
                .icon(Icon::Hide, Tone::Info)
                .show(&mut c[0], &th);
            if let Some(tip) = exact_tip {
                let _ = r.on_hover_text(tip);
            }
            StatTile::new("Unspent notes", &notes_str)
                .icon(Icon::Coins, Tone::Neutral)
                .show(&mut c[1], &th);
        });

        if let Some(err) = &pool.last_error {
            ui.add_space(space::XS);
            let _ = Banner::warning(err).show(ui, &th);
        }

        if !pool.shielded_address_uri.is_empty() {
            ui.add_space(space::SM);
            kit::copy_field(
                ui,
                &th,
                "Your shielded receiving address",
                &pool.shielded_address_uri,
                true,
            );
        }

        ui.add_space(space::MD);
        kit::subheading(ui, &th, "Shield XCR (deposit to private pool)");
        ui.add_space(space::XS);
        kit::form(ui, |ui| {
            let avail = snap.available_wallet_balance();
            let amt = xcr_sdk::parse_decimal_xcr(st.shield_amount.trim()).filter(|a| !a.is_zero());
            let too_much = amt.is_some_and(|a| a.saturating_add(fee) > avail);
            let avail_line = format!("Available: {}", snap.display_amount(avail));
            let resp = AmountInput::new("Amount to shield", &mut st.shield_amount, "XCR")
                .max()
                .available(&avail_line)
                .error(too_much.then_some("More than your available balance"))
                .show(ui, &th);
            if resp.max_clicked {
                st.shield_amount =
                    kit::input_amount(avail.checked_sub(fee).unwrap_or(Amount::ZERO));
            }
            ui.add_space(space::SM);
            let blocked = match amt {
                None => Some("Enter an amount"),
                Some(_) if too_much => Some("Not enough XCR available"),
                _ => None,
            };
            kit::button_row(ui, |ui| {
                if Button::primary("Review shield deposit")
                    .icon(Icon::Hide)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amt
                {
                    let shown = a.format_display();
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're shielding XCR",
                            format!("Shield {shown}"),
                            UserCommand::ShieldedPool(ShieldedPoolCommand::Shield {
                                amount_str: a.to_decimal_string(),
                            }),
                        )
                        .summary(format!("You move {shown} into your private shielded pool."))
                        .detail("Generating the zero-knowledge proof takes a few seconds.")
                        .hero(shown)
                        .line("From", "Your available balance")
                        .line("To", "Your shielded pool")
                        .line("Base fee (at least)", fee.format_display()),
                    );
                }
                if pool.note_count > 2
                    && Button::secondary("Consolidate notes")
                        .icon(Icon::Refresh)
                        .compact()
                        .show(ui, &th)
                        .clicked()
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're consolidating shielded notes",
                            "Consolidate notes",
                            UserCommand::ShieldedPool(ShieldedPoolCommand::Consolidate),
                        )
                        .summary(format!(
                            "Combine {} shielded notes into fewer notes for faster private spends.",
                            pool.note_count
                        ))
                        .line("Current unspent notes", pool.note_count.to_string())
                        .line("Base fee", fee.format_display()),
                    );
                }
            });
        });
    });

    if refresh {
        cx.send(UserCommand::ShieldedPool(ShieldedPoolCommand::Refresh));
    }
}

fn spend_and_unshield_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ShieldedPoolUi) {
    let th = cx.th;
    let snap = cx.snap;
    let pool = &snap.shielded_pool;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    kit::card(ui, &th, "Private spend and unshield", |ui| {
        kit::segments(ui, &th, &mut st.spend_mode, &["Private spend", "Unshield"]);
        ui.add_space(space::SM);
        kit::form(ui, |ui| {
            let is_private = st.spend_mode == 0;
            let to_label = if is_private {
                "Recipient shielded address"
            } else {
                "Destination address or @handle (blank = this wallet)"
            };
            let to_hint = if is_private {
                "address/shielded:…"
            } else {
                "@handle, address:… or leave blank for your own wallet"
            };
            let bad_private = is_private
                && !st.spend_to.trim().is_empty()
                && !st.spend_to.trim().starts_with("address/shielded:");
            TextField::new(to_label, &mut st.spend_to)
                .hint(to_hint)
                .error(bad_private.then_some("Private spends need an address/shielded: address"))
                .mono()
                .show(ui, &th);
            ui.add_space(space::SM);

            let amt = xcr_sdk::parse_decimal_xcr(st.spend_amount.trim()).filter(|a| !a.is_zero());
            let over = amt.is_some_and(|a| a > pool.shielded_balance);
            let avail_line = format!("Shielded: {}", snap.display_amount(pool.shielded_balance));
            let resp = AmountInput::new("Amount", &mut st.spend_amount, "XCR")
                .available(&avail_line)
                .error(over.then_some("More than your shielded balance"))
                .show(ui, &th);
            let _ = resp;
            if is_private {
                ui.add_space(space::SM);
                TextField::new("Private note (optional)", &mut st.spend_memo)
                    .hint("Encrypted inside the shielded note")
                    .show(ui, &th);
            }
            ui.add_space(space::SM);
            let blocked = if is_private && st.spend_to.trim().is_empty() {
                Some("Enter a shielded address")
            } else if bad_private {
                Some("Check the shielded address")
            } else if amt.is_none() {
                Some("Enter an amount")
            } else if over {
                Some("Not enough shielded XCR")
            } else {
                None
            };
            let cta = if is_private {
                "Review private spend"
            } else {
                "Review unshield"
            };
            if Button::secondary(cta)
                .icon(if is_private {
                    Icon::Send
                } else {
                    Icon::Receive
                })
                .blocked(blocked)
                .full_width()
                .show(ui, &th)
                .clicked()
                && let Some(a) = amt
            {
                let shown = a.format_display();
                if is_private {
                    let to = st.spend_to.trim().to_owned();
                    let memo = st.spend_memo.trim().to_owned();
                    let mut r = Review::new(
                        "You're sending privately",
                        format!("Send {shown} privately"),
                        UserCommand::ShieldedPool(ShieldedPoolCommand::PrivateSend {
                            to: to.clone(),
                            amount_str: a.to_decimal_string(),
                            memo: memo.clone(),
                        }),
                    )
                    .summary(format!(
                        "You send {shown} inside the shielded pool with a zero-knowledge proof."
                    ))
                    .hero(shown)
                    .address("To", to)
                    .line("Pool base fee", fee.format_display())
                    .warn("Private pool spends are final and cannot be undone.");
                    if !memo.is_empty() {
                        r = r.line("Note", memo);
                    }
                    review::request(ui.ctx(), r);
                } else {
                    let to = st.spend_to.trim().to_owned();
                    let target_label = if to.is_empty() {
                        String::from("Your own public balance")
                    } else {
                        to.clone()
                    };
                    let mut r = Review::new(
                        "You're unshielding XCR",
                        format!("Unshield {shown}"),
                        UserCommand::ShieldedPool(ShieldedPoolCommand::Unshield {
                            to: to.clone(),
                            amount_str: a.to_decimal_string(),
                        }),
                    )
                    .summary(format!(
                        "You move {shown} out of the shielded pool to {target_label}."
                    ))
                    .hero(shown)
                    .line("Destination", target_label)
                    .line("Pool base fee", fee.format_display())
                    .warn("The unshielded amount and destination address become visible publicly.");
                    if !to.is_empty() {
                        r = r.address("Destination", to);
                    }
                    review::request(ui.ctx(), r);
                }
            }
        });
    });
}

fn viewing_keys_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ShieldedPoolUi) {
    let th = cx.th;
    let pool = &cx.snap.shielded_pool;

    kit::card(ui, &th, "Viewing keys", |ui| {
        kit::para(
            ui,
            &th,
            "Share an incoming viewing key (IVK) or full viewing key (FVK) with an auditor or \
             read-only device. Viewing keys can see shielded activity but can never spend funds.",
        );
        ui.add_space(space::SM);
        if pool.ivk_uri.is_empty() && pool.fvk_uri.is_empty() {
            kit::note(ui, &th, "Select Refresh to derive your viewing keys.");
            return;
        }
        let label = if st.show_viewing_keys {
            "Hide viewing keys"
        } else {
            "Reveal viewing keys"
        };
        if Button::secondary(label)
            .icon(if st.show_viewing_keys {
                Icon::Hide
            } else {
                Icon::Show
            })
            .compact()
            .show(ui, &th)
            .clicked()
        {
            st.show_viewing_keys = !st.show_viewing_keys;
        }
        if st.show_viewing_keys {
            ui.add_space(space::SM);
            kit::copy_secret_field(
                ui,
                &th,
                "Incoming viewing key (IVK — incoming notes only)",
                &pool.ivk_uri,
                true,
            );
            ui.add_space(space::XS);
            kit::copy_secret_field(
                ui,
                &th,
                "Full viewing key (FVK — incoming & spent notes)",
                &pool.fvk_uri,
                true,
            );
        }
    });
}

fn proof_of_innocence_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ShieldedPoolUi) {
    let th = cx.th;
    let pool = &cx.snap.shielded_pool;

    kit::card(ui, &th, "Proof of Innocence", |ui| {
        kit::para(
            ui,
            &th,
            "Prove in zero knowledge that a private payment comes from an approved clean-deposit \
             set, without revealing which deposit is yours.",
        );
        if let Some(status) = &pool.last_innocent_status {
            ui.add_space(space::XS);
            let _ = Banner::info(status).show(ui, &th);
        }
        if let Some(hex) = &pool.last_innocent_payment_hex {
            ui.add_space(space::XS);
            kit::copy_field(ui, &th, "Prepared Proof of Innocence payment", hex, true);
        }
        ui.add_space(space::SM);
        egui::CollapsingHeader::new("Build Proof of Innocence payment")
            .id_salt("poi-build")
            .show(ui, |ui| {
                TextField::new("Recipient shielded address", &mut st.poi_to)
                    .hint("address/shielded:…")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                AmountInput::new("Amount", &mut st.poi_amount, "XCR").show(ui, &th);
                ui.add_space(space::XS);
                TextField::new("Note (optional)", &mut st.poi_memo).show(ui, &th);
                ui.add_space(space::XS);
                ui.label(
                    TextRole::Caption
                        .text("Clean-deposit set bytes (hex)")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.poi_clean_set_hex)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste hex-encoded clean-deposit set"),
                );
                ui.add_space(space::XS);
                let amt = xcr_sdk::parse_decimal_xcr(st.poi_amount.trim()).filter(|a| !a.is_zero());
                let blocked = if st.poi_to.trim().is_empty() {
                    Some("Enter a shielded recipient")
                } else if amt.is_none() {
                    Some("Enter an amount")
                } else if st.poi_clean_set_hex.trim().is_empty() {
                    Some("Paste the clean-deposit set")
                } else {
                    None
                };
                if Button::secondary("Review Proof of Innocence")
                    .icon(Icon::Check)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amt
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're building a Proof of Innocence payment",
                            "Build Proof of Innocence",
                            UserCommand::ShieldedPool(ShieldedPoolCommand::BuildInnocentPayment {
                                to: st.poi_to.trim().to_owned(),
                                amount_str: a.to_decimal_string(),
                                memo: st.poi_memo.trim().to_owned(),
                                clean_set_hex: st.poi_clean_set_hex.trim().to_owned(),
                            }),
                        )
                        .summary(format!(
                            "Build a private {} payment with a zero-knowledge Proof of Innocence.",
                            a.format_display()
                        ))
                        .address("To", st.poi_to.trim())
                        .warn(
                            "Building the proof spends the selected shielded note once submitted.",
                        ),
                    );
                }
            });

        ui.add_space(space::XS);
        egui::CollapsingHeader::new("Verify and accept incoming proof")
            .id_salt("poi-accept")
            .show(ui, |ui| {
                ui.label(
                    TextRole::Caption
                        .text("Incoming Proof of Innocence payment (hex)")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.poi_accept_hex)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste hex-encoded XPP1 payment"),
                );
                ui.add_space(space::XS);
                TextField::new("Accepted clean-set root hashes", &mut st.poi_accept_roots)
                    .hint("One or more 64-character hex roots, comma-separated")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                let blocked = if st.poi_accept_hex.trim().is_empty() {
                    Some("Paste a payment proof")
                } else if st.poi_accept_roots.trim().is_empty() {
                    Some("Enter accepted root hash")
                } else {
                    None
                };
                if Button::secondary("Verify and submit payment")
                    .icon(Icon::Check)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're verifying and accepting a Proof of Innocence",
                            "Verify and accept",
                            UserCommand::ShieldedPool(ShieldedPoolCommand::AcceptInnocentPayment {
                                payment_hex: st.poi_accept_hex.trim().to_owned(),
                                accepted_roots_csv: st.poi_accept_roots.trim().to_owned(),
                            }),
                        )
                        .summary(
                            "Verify the sender's Proof of Innocence against your accepted clean-set \
                             roots and submit the payment to the network.",
                        ),
                    );
                }
            });
    });
}
