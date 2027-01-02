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

//! The cash trade panel (peer-to-peer, for a bank transfer). The escrow logic (2-of-3 vaults, tickets, co-signatures, reputation)
//! is shared with the mobile app in [`xcr_wallet::fiat_escrow`]; this file only draws it.

use std::collections::BTreeMap;

use eframe::egui::{self, RichText};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_wallet::fiat_escrow::{
    decode_pubkey_hex66, default_community_mediator_pubkey, fiat_lock_total, seller_bond,
};

pub use xcr_wallet::atomic_swaps::FIAT_OFFER_PREFIX;
pub use xcr_wallet::fiat_escrow::{FIAT_RAILS, encode_fiat_escrow_ticket, encode_pubkey_hex66};

use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::ThemePalette;

pub struct P2pFiatUiState {
    pub rail_idx: usize,
    pub offer_xcr_str: String,
    pub offer_fiat_amount_str: String,
    pub lock_buyer_pubkey_hex66: String,
    pub lock_mediator_pubkey_hex66: String,
    pub lock_trade_xcr_str: String,
    pub lock_bond_pct: u64,
    pub lock_fiat_memo: String,
    pub import_escrow_ticket: String,
    /// Per-escrow pasted buyer co-signature keyed by `vault_id` so one trade's input cannot
    /// accidentally bleed into another open trade.
    pub paste_buyer_cosig: BTreeMap<Hash32, String>,
}

impl Default for P2pFiatUiState {
    fn default() -> Self {
        Self {
            rail_idx: 0,
            offer_xcr_str: String::from("50.00"),
            offer_fiat_amount_str: String::from("75.00"),
            lock_buyer_pubkey_hex66: String::new(),
            lock_mediator_pubkey_hex66: String::new(),
            lock_trade_xcr_str: String::from("50.00"),
            lock_bond_pct: 15, // 15% Bisq-style anti-fraud security deposit
            lock_fiat_memo: String::from("AUD PayID, ref XCR"),
            import_escrow_ticket: String::new(),
            paste_buyer_cosig: BTreeMap::new(),
        }
    }
}

pub fn render_p2p_fiat_subtab(ui: &mut egui::Ui, cx: &Cx, f_ui: &mut P2pFiatUiState) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    cash_steps(ui, cx);
    let my_pk_hex = snap
        .account_pubkey
        .as_ref()
        .map(encode_pubkey_hex66)
        .unwrap_or_default();

    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_p2p_fiat_left_card(&mut cols[0], snap, f_ui, cmd_tx, pal, &my_pk_hex);
            render_p2p_fiat_right_card(&mut cols[1], snap, f_ui, pal);
        });
    } else {
        render_p2p_fiat_left_card(ui, snap, f_ui, cmd_tx, pal, &my_pk_hex);
        render_p2p_fiat_right_card(ui, snap, f_ui, pal);
    }
}

fn render_p2p_fiat_left_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    f_ui: &mut P2pFiatUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
    my_pk_hex: &str,
) {
    let pf = &snap.p2p_fiat;
    kit::card(ui, &kit::theme(pal), "Buy or sell for cash", |ui| {
        ui.horizontal_wrapped(|ui| {
            // A limit that grows with finished trades, said as a fact (`xcr_wallet::fiat_escrow`
            // trade_limit_xcr): 250, then 2,500, then 50,000 XCR.
            ui.label(
                RichText::new(format!(
                    "You've finished {} cash trades, so each trade can be up to {} XCR. The limit \
                     rises as you finish more.",
                    pf.my_completed_trades,
                    pf.max_trade_limit_xcr()
                ))
                .small()
                .color(pal.text_muted),
            );
        });
        ui.label(
            RichText::new(
                "Trade XCR for a bank transfer (PayID, Zelle, SEPA, Faster Payments, Revolut) directly with another person. The XCR waits in a shared lock until the seller confirms the money arrived.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.add_space(6.0);

        let rail = FIAT_RAILS[f_ui.rail_idx.min(FIAT_RAILS.len() - 1)];
        egui::ComboBox::from_id_salt("p2p_fiat_rail_combo")
            .width(ui.available_width())
            .selected_text(rail.1)
            .show_ui(ui, |ui| {
                for (idx, (_, label)) in FIAT_RAILS.iter().enumerate() {
                    ui.selectable_value(&mut f_ui.rail_idx, idx, *label);
                }
            });

        ui.add_space(4.0);
        ui.columns(2, |cols| {
            cols[0].label("XCR to sell");
            cols[0].add(kit::input(&mut f_ui.offer_xcr_str).desired_width(f32::INFINITY));
            cols[1].label("Price in cash");
            cols[1].add(kit::input(&mut f_ui.offer_fiat_amount_str).desired_width(f32::INFINITY));
        });
        ui.add_space(4.0);
        if xcr_ui::Button::primary("Post offer")
            .full_width()
            .show(ui, &kit::theme(pal))
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're posting a cash offer",
                    "Post offer",
                    UserCommand::PostP2pFiatOffer {
                        fiat_rail_code: format!("{FIAT_OFFER_PREFIX}{}", rail.0),
                        fiat_amount_str: f_ui.offer_fiat_amount_str.trim().to_owned(),
                        xcr_amount_str: f_ui.offer_xcr_str.clone(),
                    },
                )
                .hero(kit::typed_xcr(&f_ui.offer_xcr_str))
                .line("You sell", kit::typed_xcr(&f_ui.offer_xcr_str))
                .line(
                    "You're paid",
                    format!("{} via {}", f_ui.offer_fiat_amount_str.trim(), rail.1),
                )
                .warn("Anyone can respond to this offer. Make sure the price is right before posting."),
            );
        }

        ui.add_space(8.0);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Sell to someone: lock the XCR").strong());
            if !my_pk_hex.is_empty()
                && ui
                    .button("Copy my key for trades")
                    .on_hover_text(
                        "Your public key. The other person needs it to set up a trade with you; it can't spend anything.",
                    )
                    .clicked()
            {
                ui.ctx().copy_text(my_pk_hex.to_owned());
            }
        });
        // How the lock works stays folded away: the main path is who, how much, and the button
        // (progressive disclosure, Nielsen 8).
        egui::CollapsingHeader::new("Details")
            .id_salt("cash-lock-details")
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "The XCR and your bond go into a lock that needs two of three signatures: \
                         yours, the buyer's and a community mediator's. When the buyer has signed \
                         and you confirm the money arrived, the XCR goes to the buyer and your bond \
                         comes back. If you disagree, the mediator signs with the side that's right. \
                         Technically, a 2-of-3 CredScript vault.",
                    )
                    .small()
                    .color(pal.text_muted),
                );
            });
        ui.label("The buyer's key");
        ui.add(
            kit::input(&mut f_ui.lock_buyer_pubkey_hex66)
                .hint_text("Paste the key the buyer sent you")
                .desired_width(ui.available_width() - 16.0),
        );
        ui.add_space(4.0);
        let on_mainnet = snap.active_mode == ActiveNetworkMode::MainnetLiveOrStandby;
        ui.label(if on_mainnet {
            "Verified mediator's PQ Hybrid key (required on Mainnet)"
        } else {
            "Mediator's key (optional on practice network)"
        });
        ui.add(
            kit::input(&mut f_ui.lock_mediator_pubkey_hex66)
                .hint_text(if on_mainnet {
                    "Paste an agreed quantum-safe mediator key"
                } else {
                    "Leave blank for the practice demo mediator, or paste a PQ key"
                })
                .desired_width(ui.available_width() - 16.0),
        );
        ui.add_space(4.0);
        ui.columns(2, |cols| {
            cols[0].label("XCR to sell");
            cols[0].add(kit::input(&mut f_ui.lock_trade_xcr_str).desired_width(f32::INFINITY));
            cols[1].label("Payment reference");
            cols[1].add(kit::input(&mut f_ui.lock_fiat_memo).desired_width(f32::INFINITY));
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("Your bond").on_hover_text(
                "Extra XCR you add to the lock as a promise to finish the trade. It comes back to you when the trade completes.",
            );
            ui.add(
                egui::DragValue::new(&mut f_ui.lock_bond_pct)
                    .range(10..=50)
                    .suffix("%"),
            );
        });
        ui.add_space(4.0);
        let trade_amt =
            xcr_sdk::parse_decimal_xcr(f_ui.lock_trade_xcr_str.trim()).filter(|a| !a.is_zero());
        let mediator_trimmed = f_ui.lock_mediator_pubkey_hex66.trim();
        let mediator_blocked = if on_mainnet {
            if mediator_trimmed.is_empty() {
                Some("Mainnet requires an explicit verified PQ Hybrid mediator key")
            } else {
                match decode_pubkey_hex66(mediator_trimmed) {
                    None => Some("Enter a valid mediator PublicKey"),
                    Some(pk) if pk == default_community_mediator_pubkey() => {
                        Some("The practice demo mediator is disabled on Mainnet")
                    }
                    Some(pk) if !pk.scheme.is_quantum_safe_account() => {
                        Some("Mainnet mediator key must be a quantum-safe Hybrid key")
                    }
                    Some(_) => None,
                }
            }
        } else if !mediator_trimmed.is_empty() && decode_pubkey_hex66(mediator_trimmed).is_none() {
            Some("Enter a valid mediator PublicKey")
        } else {
            None
        };
        let lock_blocked = if f_ui.lock_buyer_pubkey_hex66.trim().is_empty() {
            Some("Enter the buyer's key")
        } else if let Some(msg) = mediator_blocked {
            Some(msg)
        } else if trade_amt.is_none() {
            Some("Enter a valid XCR amount")
        } else {
            None
        };
        if xcr_ui::Button::secondary("Lock the XCR")
            .full_width()
            .blocked(lock_blocked)
            .show(ui, &kit::theme(pal))
            .clicked()
            && let Some(trade_xcr) = trade_amt
        {
            let bond_xcr = seller_bond(trade_xcr, f_ui.lock_bond_pct);
            let total_xcr = fiat_lock_total(trade_xcr, bond_xcr);
            let fee_xcr = Amount::from_bits(MIN_BASE_FEE_BITS);
            let mut rev = Review::new(
                "You're locking XCR for a cash trade",
                format!("Lock {}", total_xcr.format_display()),
                UserCommand::LockP2pFiatEscrow {
                    buyer_pubkey_hex66: f_ui.lock_buyer_pubkey_hex66.clone(),
                    mediator_pubkey_hex66: mediator_trimmed.to_owned(),
                    trade_xcr_str: trade_xcr.to_decimal_string(),
                    bond_pct: f_ui.lock_bond_pct,
                    fiat_label: f_ui.lock_fiat_memo.clone(),
                },
            )
            .hero(total_xcr.format_display())
            .address(
                "Buyer's key",
                f_ui.lock_buyer_pubkey_hex66.trim().to_owned(),
            );
            if !mediator_trimmed.is_empty() {
                rev = rev.address("Mediator's key", mediator_trimmed.to_owned());
            }
            review::request(
                ui.ctx(),
                rev.line("Trade amount", trade_xcr.format_display())
                    .line(
                        "Your bond",
                        format!("{} ({}%)", bond_xcr.format_display(), f_ui.lock_bond_pct),
                    )
                    .line("Network fee", fee_xcr.format_display())
                    .line("Total leaving wallet", total_xcr.format_display())
                    .line("For", f_ui.lock_fiat_memo.trim().to_owned())
                    .warn(
                        "Only release the XCR once the payment has really arrived in your account.",
                    ),
            );
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Buying: add the seller's trade code").strong());
        ui.add(
            kit::input(&mut f_ui.import_escrow_ticket)
                .hint_text("Paste the code that starts with xcrfiat1_")
                .desired_width(ui.available_width() - 16.0),
        );
        ui.add_space(4.0);
        let empty = f_ui.import_escrow_ticket.trim().is_empty();
        if xcr_ui::Button::secondary("Add the trade")
            .compact()
            .blocked(empty.then_some("Paste a trade code first"))
            .show(ui, &kit::theme(pal))
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::ImportP2pFiatTicket {
                ticket: f_ui.import_escrow_ticket.clone(),
            });
            f_ui.import_escrow_ticket.clear();
        }
    });
}

fn render_p2p_fiat_right_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    f_ui: &mut P2pFiatUiState,
    pal: &ThemePalette,
) {
    let pf = &snap.p2p_fiat;
    let title = format!(
        "Offers ({}) and trades in progress ({})",
        pf.fiat_offers.len(),
        pf.escrows.len()
    );
    kit::card(ui, &kit::theme(pal), &title, |ui| {
        if pf.fiat_offers.is_empty() {
            ui.label(
                RichText::new("No cash offers yet. Offers you or others post show here.")
                    .small()
                    .color(pal.text_muted),
            );
        } else {
            for off in pf.fiat_offers.iter().take(4) {
                let rail_clean = off
                    .counter_asset
                    .strip_prefix(FIAT_OFFER_PREFIX)
                    .unwrap_or(&off.counter_asset);
                let rep = pf.reputation_for(&off.maker_address);
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{}  for  {} ({rail_clean})",
                            snap.display_amount(off.xcr_amount),
                            if snap.hide_figures {
                                "••••"
                            } else {
                                &off.counter_amount
                            }
                        ))
                        .strong()
                        .color(pal.text),
                    );
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "From {} · {rep} finished trades",
                                off.maker_address.short_hex()
                            ))
                            .small()
                            .color(pal.text_muted),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .button("Use this person's key")
                                .on_hover_text(
                                    "Fills in their key and the amount under Sell to someone: lock the XCR.",
                                )
                                .clicked()
                            {
                                f_ui.lock_buyer_pubkey_hex66 =
                                    encode_pubkey_hex66(&off.maker_pubkey);
                                f_ui.lock_trade_xcr_str = crate::kit::input_amount(off.xcr_amount);
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Your cash trades in progress").strong());

        if pf.escrows.is_empty() {
            ui.label(
                RichText::new("No cash trades in progress on this computer.")
                    .small()
                    .color(pal.text_muted),
            );
        } else {
            for esc in pf.escrows.iter().rev().take(4) {
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} locked ({} for the trade, {} bond) · {}",
                                snap.display_amount(esc.total_locked()),
                                snap.display_amount(esc.trade_xcr),
                                snap.display_amount(esc.seller_bond_xcr),
                                if esc.settled { "Finished" } else { "Locked" }
                            ))
                            .small()
                            .strong(),
                        );
                        if ui
                            .button("Copy trade code")
                            .on_hover_text(
                                "Send this to the other person so their app can follow the trade.",
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(encode_fiat_escrow_ticket(esc));
                        }
                    });

                    if !esc.settled {
                        if esc.buyer_address == snap.account_address {
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if xcr_ui::Button::secondary("I sent the cash: sign the release")
                                    .compact()
                                    .show(ui, &kit::theme(pal))
                                    .clicked()
                                {
                                    review::request(
                                        ui.ctx(),
                                        Review::new(
                                            "You're confirming you've paid",
                                            "I've sent the payment",
                                            UserCommand::BuyerSignFiatSent {
                                                vault_id: esc.vault_id,
                                            },
                                        )
                                        .hero(esc.fiat_label.clone())
                                        .line("For", esc.trade_xcr.format_display())
                                        .warn("Only confirm once the payment has actually left your account. The seller relies on this."),
                                    );
                                }
                                if !esc.buyer_cosig_hex.is_empty()
                                    && ui
                                        .button("Copy my signature")
                                        .on_hover_text(
                                            "Send it to the seller if their app hasn't picked it up by itself.",
                                        )
                                        .clicked()
                                {
                                    ui.ctx().copy_text(esc.buyer_cosig_hex.clone());
                                }
                            });
                        }

                        if esc.seller_address == snap.account_address {
                            ui.add_space(4.0);
                            let pasted = f_ui.paste_buyer_cosig.entry(esc.vault_id).or_default();
                            ui.push_id(esc.vault_id, |ui| {
                                ui.add(
                                    kit::input(pasted)
                                        .hint_text("The buyer's signature, only if it hasn't arrived by itself")
                                        .desired_width(ui.available_width() - 16.0),
                                );
                            });
                            ui.add_space(4.0);
                            if xcr_ui::Button::secondary("Release the XCR and get your bond back")
                                .compact()
                                .full_width()
                                .show(ui, &kit::theme(pal))
                                .clicked()
                            {
                                let sig_in = if !pasted.trim().is_empty() {
                                    pasted.clone()
                                } else {
                                    esc.buyer_cosig_hex.clone()
                                };
                                review::request(
                                    ui.ctx(),
                                    Review::new(
                                        "You're releasing the XCR to the buyer",
                                        format!("Release {}", esc.trade_xcr.format_display()),
                                        UserCommand::SellerReleaseFiatEscrow {
                                            vault_id: esc.vault_id,
                                            buyer_cosig_hex: sig_in,
                                        },
                                    )
                                    .hero(esc.trade_xcr.format_display())
                                    .address("Buyer", Hash32(esc.buyer_address.0).to_hex())
                                    .line("Payment expected", esc.fiat_label.clone())
                                    .warn("Check your bank or payment app first: the money must have arrived. Releasing can't be undone."),
                                );
                            }
                        }
                    }
                });
                ui.add_space(4.0);
            }
        }
    });
}

/// How a cash trade goes, step by step, with where the user's open trade stands (§6 Steps).
fn cash_steps(ui: &mut egui::Ui, cx: &Cx) {
    use xcr_ui::Step;
    use xcr_wallet::fiat_escrow::FiatStep;
    const STEPS: [Step<'static>; 4] = [
        Step {
            title: "Agree a trade",
            detail: "Take an offer, or post one for someone else to take.",
            actor: "You",
        },
        Step {
            title: "The XCR goes into a lock",
            detail: "The seller's XCR and a bond wait in a shared lock nobody can take alone.",
            actor: "The seller",
        },
        Step {
            title: "Send the bank transfer",
            detail: "The buyer pays the seller's account, then confirms in Credits.",
            actor: "The buyer",
        },
        Step {
            title: "The seller releases the XCR",
            detail: "Once the money has arrived, the seller releases the XCR to the buyer.",
            actor: "The seller",
        },
    ];
    let me = cx.snap.account_address;
    let current = cx
        .snap
        .p2p_fiat
        .escrows
        .iter()
        .filter(|e| !e.settled && (e.buyer_address == me || e.seller_address == me))
        .map(|e| match e.step_for(&me) {
            FiatStep::BuyerPays | FiatStep::SellerWaits => 2,
            FiatStep::BuyerWaits | FiatStep::SellerReleases => 3,
            FiatStep::Done => 4,
        })
        .min()
        .unwrap_or(0);
    let th = cx.th;
    let title = if current == 0 {
        "How a cash trade works"
    } else {
        "Your cash trade"
    };
    kit::card(ui, &th, title, |ui| {
        xcr_ui::Stepper::new(&STEPS, current).show(ui, &th);
    });
}
