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

#![forbid(unsafe_code)]

//! **Credits Desktop (`xcr-desktop`)**: the Credits wallet, exchange and one-click node for
//! Windows, macOS and Linux, in `egui`.
//!
//! The look and layout follow `docs/DESIGN.md` (§9 for desktop) and are drawn with the shared
//! design kit `xcr-ui`: a grouped left sidebar, a top bar with search and the command palette,
//! and screens built from the kit's cards, rows, buttons and chips. `shell` is the frame,
//! `screens` the destinations, `kit` the desktop-only building blocks and `review` the
//! dialog every signing action goes through.

mod atomic_swap;
mod backend;
mod bundled_cli;
mod bundles;
mod cancellable_ui;
mod cold_sign_tab;
mod converting_pay;
mod daily_limit_card;
mod exchange;
mod family_tab;
mod gpu_wgpu;
mod key_rotation_tab;
mod kit;
mod lightning;
mod lightning_tab;
/// Payment links the system asks the app to open, and one window per person.
mod links;
mod merchant_tab;
mod multisig_tab;
mod nav;
mod offline_tab;
mod outbox;
mod outbox_tab;
mod ownership_ui;
mod p2p_fiat;
/// Payment links read as strictly as Credits Mobile reads them.
mod pay_link;
mod payments_tab;
mod phone_link_tab;
mod qr_sequence;
mod recovery;
mod review;
mod safety_tab;
mod screens;
mod shell;
mod shielded_pool_tab;
mod split_tab;
mod staged_tab;
pub mod state;
mod subscriptions_tab;
mod theme_qr;
/// Tills: labelled payment requests, and refunds on a device's own payment lane.
mod tills;
mod tills_tab;
mod together_tab;
mod untrusted;
mod updater;
mod wallet_move;
mod wallet_tab;
/// Warranty cards: a shop's warranty for a sale, carried by a deed the customer holds.
mod warranty;
mod warranty_tab;

#[cfg(test)]
mod screenshots;

use std::time::Duration;

use backend::DesktopController;
use eframe::egui::{self, Vec2};
use shell::{DesktopUi, Host};
use theme_qr::{apply_credits_theme_with, build_app_icon, install_fonts};
use updater::APP_FULL_VERSION;

struct CreditsDesktopApp {
    ctrl: DesktopController,
    ui: DesktopUi,
    applied_theme: Option<(bool, bool, bool)>,
    /// Payment links from the command line and from later starts of the app.
    links: links::Inbox,
}

impl CreditsDesktopApp {
    fn new(cc: &eframe::CreationContext<'_>, links: links::Inbox) -> Self {
        let ctrl = DesktopController::start(cc.egui_ctx.clone());
        let snap = backend::read_state(&ctrl.state);
        let os_dark = cc
            .egui_ctx
            .system_theme()
            .map_or(snap.dark_mode, |t| t == egui::Theme::Dark);
        let initial_dark = snap.theme_preference.resolves_dark(os_dark);
        let initial_hc = snap.high_contrast;
        let initial_rm = shell::reduce_motion(&cc.egui_ctx, snap.reduce_motion);
        install_fonts(&cc.egui_ctx);
        apply_credits_theme_with(&cc.egui_ctx, initial_dark, initial_hc, initial_rm);
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        // A start with a link opens Pay, Send once unlocked; nothing else on its line counts.
        if matches!(links::launch(&args), links::Launch::App { link: Some(_) }) {
            args.clear();
        }
        let env = std::env::var("XCR_DESKTOP_TAB").ok();
        let mut ui = DesktopUi::new(nav::initial_target(&args, env.as_deref()));
        ui.remember_update_answers_in(ctrl.app_dir.join("update-later"));
        links.attach(&cc.egui_ctx);
        Self {
            ctrl,
            ui,
            applied_theme: Some((initial_dark, initial_hc, initial_rm)),
            links,
        }
    }
}

impl eframe::App for CreditsDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_secs(1));
        let snap = backend::read_state(&self.ctrl.state);
        let os_dark = ctx
            .system_theme()
            .map_or(snap.dark_mode, |t| t == egui::Theme::Dark);
        let eff_dark = snap.theme_preference.resolves_dark(os_dark);
        let eff_hc = snap.high_contrast;
        let eff_rm = shell::reduce_motion(ctx, snap.reduce_motion);
        if self.applied_theme != Some((eff_dark, eff_hc, eff_rm)) {
            apply_credits_theme_with(ctx, eff_dark, eff_hc, eff_rm);
            self.applied_theme = Some((eff_dark, eff_hc, eff_rm));
        }
        let host = Host {
            cmd_tx: &self.ctrl.cmd_tx,
            app_dir: &self.ctrl.app_dir,
            secrets: &self.ctrl,
        };
        if let Some(link) = self.links.take() {
            self.ui.accept_link(link);
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            kit::clear_secret_clipboard_if_needed(ctx);
        }
        self.ui.show(ctx, &snap, &host);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.ctrl.shutdown_and_join();
    }
}

/// Runs the native `eframe` Credits Desktop application, or one of its window-less commands:
/// `--version`, and `--install-cli [--replace]`, which puts the command line tool `xcr-cli` this
/// release carries beside the app (`bundled_cli`) and exits with its status.
pub fn run_desktop_main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let link = match links::launch(&args) {
        links::Launch::Version => {
            println!("xcr-desktop {APP_FULL_VERSION}");
            return Ok(());
        }
        links::Launch::InstallCli { replace } => {
            std::process::exit(bundled_cli::install_command(
                &backend::default_app_data_dir(),
                replace,
            ));
        }
        // Read at once: a cash link's secret is dropped here, before anything else runs.
        links::Launch::App { link } => link.map(pay_link::parse_link),
    };
    let inbox = match links::instance::start(&backend::default_app_data_dir(), link) {
        // The window that is already open has the link and comes to the front.
        links::instance::Start::HandedOff => return Ok(()),
        links::instance::Start::Here(inbox) => inbox,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("Credits ({APP_FULL_VERSION})"))
            .with_inner_size(Vec2::new(1440.0, 900.0))
            .with_min_inner_size(Vec2::new(960.0, 600.0))
            .with_icon(build_app_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "Credits (XCR)",
        options,
        Box::new(|cc| Ok(Box::new(CreditsDesktopApp::new(cc, inbox)))),
    )
}

#[cfg(test)]
mod glyph_tests {
    /// Every desktop source file the UI text comes from, by name.
    const SOURCES: [(&str, &str); 204] = [
        ("main.rs", include_str!("main.rs")),
        ("lib.rs", include_str!("lib.rs")),
        ("daily_limit_card.rs", include_str!("daily_limit_card.rs")),
        ("state.rs", include_str!("state.rs")),
        ("backend.rs", include_str!("backend.rs")),
        ("backend/command.rs", include_str!("backend/command.rs")),
        (
            "backend/shielded_pool.rs",
            include_str!("backend/shielded_pool.rs"),
        ),
        (
            "backend/key_rotation.rs",
            include_str!("backend/key_rotation.rs"),
        ),
        ("backend/multisig.rs", include_str!("backend/multisig.rs")),
        ("backend/cold_sign.rs", include_str!("backend/cold_sign.rs")),
        (
            "backend/subscriptions.rs",
            include_str!("backend/subscriptions.rs"),
        ),
        ("shielded_pool_tab.rs", include_str!("shielded_pool_tab.rs")),
        ("key_rotation_tab.rs", include_str!("key_rotation_tab.rs")),
        ("multisig_tab.rs", include_str!("multisig_tab.rs")),
        ("cold_sign_tab.rs", include_str!("cold_sign_tab.rs")),
        ("subscriptions_tab.rs", include_str!("subscriptions_tab.rs")),
        ("backend/display.rs", include_str!("backend/display.rs")),
        ("backend/snapshot.rs", include_str!("backend/snapshot.rs")),
        (
            "backend/controller.rs",
            include_str!("backend/controller.rs"),
        ),
        ("backend/dispatch.rs", include_str!("backend/dispatch.rs")),
        (
            "backend/password_ops.rs",
            include_str!("backend/password_ops.rs"),
        ),
        (
            "backend/node_supervisor.rs",
            include_str!("backend/node_supervisor.rs"),
        ),
        ("backend/poller.rs", include_str!("backend/poller.rs")),
        ("backend/rpc_pool.rs", include_str!("backend/rpc_pool.rs")),
        ("backend/updates.rs", include_str!("backend/updates.rs")),
        ("backend/history.rs", include_str!("backend/history.rs")),
        ("backend/persist.rs", include_str!("backend/persist.rs")),
        ("backend/session.rs", include_str!("backend/session.rs")),
        ("backend/dex_ops.rs", include_str!("backend/dex_ops.rs")),
        (
            "backend/trade_words.rs",
            include_str!("backend/trade_words.rs"),
        ),
        ("backend/fiat_ops.rs", include_str!("backend/fiat_ops.rs")),
        (
            "backend/keystore_ops.rs",
            include_str!("backend/keystore_ops.rs"),
        ),
        ("backend/pay_ops.rs", include_str!("backend/pay_ops.rs")),
        (
            "backend/settings_ops.rs",
            include_str!("backend/settings_ops.rs"),
        ),
        ("backend/tab_ops.rs", include_str!("backend/tab_ops.rs")),
        (
            "backend/spread_bot.rs",
            include_str!("backend/spread_bot.rs"),
        ),
        ("backend/swap_ops.rs", include_str!("backend/swap_ops.rs")),
        ("backend/vault_ops.rs", include_str!("backend/vault_ops.rs")),
        (
            "backend/wallet_move_ops.rs",
            include_str!("backend/wallet_move_ops.rs"),
        ),
        (
            "backend/mask_tests.rs",
            include_str!("backend/mask_tests.rs"),
        ),
        (
            "backend/trade_plans.rs",
            include_str!("backend/trade_plans.rs"),
        ),
        ("backend/together.rs", include_str!("backend/together.rs")),
        (
            "exchange/bot_limits.rs",
            include_str!("exchange/bot_limits.rs"),
        ),
        (
            "exchange/bot_tests.rs",
            include_str!("exchange/bot_tests.rs"),
        ),
        ("exchange.rs", include_str!("exchange.rs")),
        (
            "exchange/launch_card.rs",
            include_str!("exchange/launch_card.rs"),
        ),
        ("exchange/model.rs", include_str!("exchange/model.rs")),
        ("exchange/network.rs", include_str!("exchange/network.rs")),
        (
            "exchange/orderbook_cards.rs",
            include_str!("exchange/orderbook_cards.rs"),
        ),
        (
            "exchange/pool_cards.rs",
            include_str!("exchange/pool_cards.rs"),
        ),
        (
            "exchange/spread_bot_card.rs",
            include_str!("exchange/spread_bot_card.rs"),
        ),
        (
            "exchange/swap_cards.rs",
            include_str!("exchange/swap_cards.rs"),
        ),
        ("exchange/tests.rs", include_str!("exchange/tests.rs")),
        (
            "exchange/trade_key.rs",
            include_str!("exchange/trade_key.rs"),
        ),
        ("exchange/view.rs", include_str!("exchange/view.rs")),
        ("wallet_tab.rs", include_str!("wallet_tab.rs")),
        ("atomic_swap.rs", include_str!("atomic_swap.rs")),
        ("p2p_fiat.rs", include_str!("p2p_fiat.rs")),
        ("theme_qr.rs", include_str!("theme_qr.rs")),
        ("converting_pay.rs", include_str!("converting_pay.rs")),
        ("bundles.rs", include_str!("bundles.rs")),
        ("together_tab.rs", include_str!("together_tab.rs")),
        ("payments_tab.rs", include_str!("payments_tab.rs")),
        (
            "payments_tab/covered_fees.rs",
            include_str!("payments_tab/covered_fees.rs"),
        ),
        (
            "payments_tab/limited_keys.rs",
            include_str!("payments_tab/limited_keys.rs"),
        ),
        (
            "payments_tab/local_invoices.rs",
            include_str!("payments_tab/local_invoices.rs"),
        ),
        (
            "payments_tab/pay_buttons.rs",
            include_str!("payments_tab/pay_buttons.rs"),
        ),
        (
            "payments_tab/presigned.rs",
            include_str!("payments_tab/presigned.rs"),
        ),
        (
            "payments_tab/tests.rs",
            include_str!("payments_tab/tests.rs"),
        ),
        ("payments_tab/view.rs", include_str!("payments_tab/view.rs")),
        ("ownership_ui.rs", include_str!("ownership_ui.rs")),
        ("cancellable_ui.rs", include_str!("cancellable_ui.rs")),
        ("wallet_move.rs", include_str!("wallet_move.rs")),
        ("review.rs", include_str!("review.rs")),
        ("kit.rs", include_str!("kit.rs")),
        ("nav.rs", include_str!("nav.rs")),
        ("shell.rs", include_str!("shell.rs")),
        ("screens.rs", include_str!("screens.rs")),
        ("screens/home.rs", include_str!("screens/home.rs")),
        ("screens/activity.rs", include_str!("screens/activity.rs")),
        ("screens/pay.rs", include_str!("screens/pay.rs")),
        ("screens/trade.rs", include_str!("screens/trade.rs")),
        ("screens/grow.rs", include_str!("screens/grow.rs")),
        ("screens/together.rs", include_str!("screens/together.rs")),
        ("screens/ownership.rs", include_str!("screens/ownership.rs")),
        ("screens/mining.rs", include_str!("screens/mining.rs")),
        ("screens/node.rs", include_str!("screens/node.rs")),
        ("screens/security.rs", include_str!("screens/security.rs")),
        ("screens/password.rs", include_str!("screens/password.rs")),
        ("screens/settings.rs", include_str!("screens/settings.rs")),
        ("family_tab.rs", include_str!("family_tab.rs")),
        ("merchant_tab.rs", include_str!("merchant_tab.rs")),
        ("offline_tab.rs", include_str!("offline_tab.rs")),
        ("outbox.rs", include_str!("outbox.rs")),
        ("outbox_tab.rs", include_str!("outbox_tab.rs")),
        ("backend/outbox.rs", include_str!("backend/outbox.rs")),
        ("lightning.rs", include_str!("lightning.rs")),
        ("lightning/code.rs", include_str!("lightning/code.rs")),
        ("lightning/book.rs", include_str!("lightning/book.rs")),
        ("lightning_tab.rs", include_str!("lightning_tab.rs")),
        (
            "lightning_tab/payer.rs",
            include_str!("lightning_tab/payer.rs"),
        ),
        (
            "lightning_tab/maker.rs",
            include_str!("lightning_tab/maker.rs"),
        ),
        ("backend/lightning.rs", include_str!("backend/lightning.rs")),
        (
            "backend/lightning/maker.rs",
            include_str!("backend/lightning/maker.rs"),
        ),
        ("phone_link_tab.rs", include_str!("phone_link_tab.rs")),
        ("backend/home_node.rs", include_str!("backend/home_node.rs")),
        ("safety_tab.rs", include_str!("safety_tab.rs")),
        (
            "safety_tab/command.rs",
            include_str!("safety_tab/command.rs"),
        ),
        (
            "safety_tab/duress_card.rs",
            include_str!("safety_tab/duress_card.rs"),
        ),
        (
            "safety_tab/handler.rs",
            include_str!("safety_tab/handler.rs"),
        ),
        (
            "safety_tab/duress_ops.rs",
            include_str!("safety_tab/duress_ops.rs"),
        ),
        (
            "safety_tab/legacy_ops.rs",
            include_str!("safety_tab/legacy_ops.rs"),
        ),
        (
            "safety_tab/shamir_ops.rs",
            include_str!("safety_tab/shamir_ops.rs"),
        ),
        (
            "safety_tab/vault_ops.rs",
            include_str!("safety_tab/vault_ops.rs"),
        ),
        (
            "safety_tab/legacy_card.rs",
            include_str!("safety_tab/legacy_card.rs"),
        ),
        (
            "safety_tab/notebook_cards.rs",
            include_str!("safety_tab/notebook_cards.rs"),
        ),
        (
            "safety_tab/send_review.rs",
            include_str!("safety_tab/send_review.rs"),
        ),
        (
            "safety_tab/session.rs",
            include_str!("safety_tab/session.rs"),
        ),
        (
            "safety_tab/shamir_card.rs",
            include_str!("safety_tab/shamir_card.rs"),
        ),
        ("safety_tab/tests.rs", include_str!("safety_tab/tests.rs")),
        ("safety_tab/view.rs", include_str!("safety_tab/view.rs")),
        (
            "screens/onboarding.rs",
            include_str!("screens/onboarding.rs"),
        ),
        ("backend/app_wide.rs", include_str!("backend/app_wide.rs")),
        (
            "backend/cancellable.rs",
            include_str!("backend/cancellable.rs"),
        ),
        (
            "backend/cash_links.rs",
            include_str!("backend/cash_links.rs"),
        ),
        ("backend/estate.rs", include_str!("backend/estate.rs")),
        ("backend/external.rs", include_str!("backend/external.rs")),
        (
            "backend/group_tabs.rs",
            include_str!("backend/group_tabs.rs"),
        ),
        (
            "backend/group_tabs/codes.rs",
            include_str!("backend/group_tabs/codes.rs"),
        ),
        (
            "backend/group_tabs/settle.rs",
            include_str!("backend/group_tabs/settle.rs"),
        ),
        (
            "backend/group_tabs/view.rs",
            include_str!("backend/group_tabs/view.rs"),
        ),
        ("backend/metered.rs", include_str!("backend/metered.rs")),
        (
            "backend/metered/book.rs",
            include_str!("backend/metered/book.rs"),
        ),
        (
            "backend/milestones.rs",
            include_str!("backend/milestones.rs"),
        ),
        ("backend/ownership.rs", include_str!("backend/ownership.rs")),
        (
            "backend/phrase_check.rs",
            include_str!("backend/phrase_check.rs"),
        ),
        (
            "backend/presigned_later.rs",
            include_str!("backend/presigned_later.rs"),
        ),
        ("backend/shield.rs", include_str!("backend/shield.rs")),
        (
            "backend/shield/view.rs",
            include_str!("backend/shield/view.rs"),
        ),
        ("backend/sos.rs", include_str!("backend/sos.rs")),
        ("backend/sos/guard.rs", include_str!("backend/sos/guard.rs")),
        ("backend/tax.rs", include_str!("backend/tax.rs")),
        ("backend/tax/csv.rs", include_str!("backend/tax/csv.rs")),
        (
            "backend/tax/prices.rs",
            include_str!("backend/tax/prices.rs"),
        ),
        (
            "backend/tax/report.rs",
            include_str!("backend/tax/report.rs"),
        ),
        (
            "backend/tick_wallet.rs",
            include_str!("backend/tick_wallet.rs"),
        ),
        ("backend/tills.rs", include_str!("backend/tills.rs")),
        (
            "backend/trade_keys.rs",
            include_str!("backend/trade_keys.rs"),
        ),
        (
            "backend/wallet_route.rs",
            include_str!("backend/wallet_route.rs"),
        ),
        ("backend/warranty.rs", include_str!("backend/warranty.rs")),
        ("backend/worker.rs", include_str!("backend/worker.rs")),
        ("bundled_cli.rs", include_str!("bundled_cli.rs")),
        ("gpu_wgpu.rs", include_str!("gpu_wgpu.rs")),
        ("links.rs", include_str!("links.rs")),
        ("links/instance.rs", include_str!("links/instance.rs")),
        ("pay_link.rs", include_str!("pay_link.rs")),
        (
            "payments_tab/cash_claim.rs",
            include_str!("payments_tab/cash_claim.rs"),
        ),
        (
            "payments_tab/cash_links.rs",
            include_str!("payments_tab/cash_links.rs"),
        ),
        (
            "payments_tab/metered.rs",
            include_str!("payments_tab/metered.rs"),
        ),
        (
            "payments_tab/metered_cash.rs",
            include_str!("payments_tab/metered_cash.rs"),
        ),
        (
            "payments_tab/presigned_later.rs",
            include_str!("payments_tab/presigned_later.rs"),
        ),
        (
            "payments_tab/trade_keys.rs",
            include_str!("payments_tab/trade_keys.rs"),
        ),
        ("qr_sequence.rs", include_str!("qr_sequence.rs")),
        ("recovery.rs", include_str!("recovery.rs")),
        ("recovery/phrase.rs", include_str!("recovery/phrase.rs")),
        ("recovery/plate.rs", include_str!("recovery/plate.rs")),
        ("recovery/search.rs", include_str!("recovery/search.rs")),
        (
            "safety_tab/estate_card.rs",
            include_str!("safety_tab/estate_card.rs"),
        ),
        (
            "safety_tab/looked_after.rs",
            include_str!("safety_tab/looked_after.rs"),
        ),
        (
            "safety_tab/shield_card.rs",
            include_str!("safety_tab/shield_card.rs"),
        ),
        (
            "safety_tab/shield_sends.rs",
            include_str!("safety_tab/shield_sends.rs"),
        ),
        (
            "safety_tab/sos_card.rs",
            include_str!("safety_tab/sos_card.rs"),
        ),
        (
            "safety_tab/sos_guard_card.rs",
            include_str!("safety_tab/sos_guard_card.rs"),
        ),
        ("screens/advanced.rs", include_str!("screens/advanced.rs")),
        ("screens/checkup.rs", include_str!("screens/checkup.rs")),
        ("screens/external.rs", include_str!("screens/external.rs")),
        (
            "screens/external_amounts.rs",
            include_str!("screens/external_amounts.rs"),
        ),
        ("screens/needs_you.rs", include_str!("screens/needs_you.rs")),
        ("screens/pay/link.rs", include_str!("screens/pay/link.rs")),
        (
            "screens/phrase_check.rs",
            include_str!("screens/phrase_check.rs"),
        ),
        ("screens/plate.rs", include_str!("screens/plate.rs")),
        ("screens/recover.rs", include_str!("screens/recover.rs")),
        (
            "screens/recover/phrase_fix.rs",
            include_str!("screens/recover/phrase_fix.rs"),
        ),
        (
            "screens/recover/phrase_found.rs",
            include_str!("screens/recover/phrase_found.rs"),
        ),
        (
            "screens/recover/plate_entry.rs",
            include_str!("screens/recover/plate_entry.rs"),
        ),
        (
            "screens/recover/plate_found.rs",
            include_str!("screens/recover/plate_found.rs"),
        ),
        ("screens/tax.rs", include_str!("screens/tax.rs")),
        ("split_tab/expense.rs", include_str!("split_tab/expense.rs")),
        ("split_tab/group.rs", include_str!("split_tab/group.rs")),
        ("split_tab.rs", include_str!("split_tab.rs")),
        ("staged_tab.rs", include_str!("staged_tab.rs")),
        (
            "staged_tab/stages_form.rs",
            include_str!("staged_tab/stages_form.rs"),
        ),
        ("tills.rs", include_str!("tills.rs")),
        ("tills_tab.rs", include_str!("tills_tab.rs")),
        ("tills_tab/refund.rs", include_str!("tills_tab/refund.rs")),
        ("untrusted.rs", include_str!("untrusted.rs")),
        ("updater.rs", include_str!("updater.rs")),
        ("updater/install.rs", include_str!("updater/install.rs")),
        ("updater/prompt.rs", include_str!("updater/prompt.rs")),
        ("warranty.rs", include_str!("warranty.rs")),
        ("warranty/book.rs", include_str!("warranty/book.rs")),
        ("warranty/issue.rs", include_str!("warranty/issue.rs")),
        ("warranty_tab.rs", include_str!("warranty_tab.rs")),
        ("warranty_tab/held.rs", include_str!("warranty_tab/held.rs")),
    ];

    fn drawn_lines(src: &str) -> impl Iterator<Item = (usize, &str)> {
        src.lines()
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with("//"))
    }

    /// Every non-ASCII character the desktop UI draws must exist in the installed fonts, or it
    /// renders as an empty box.
    #[test]
    fn every_ui_glyph_is_in_the_installed_fonts() {
        let ctx = eframe::egui::Context::default();
        crate::theme_qr::install_fonts(&ctx);
        let _ = ctx.run(Default::default(), |_| {});
        let font = eframe::egui::FontId::proportional(14.0);
        let mut missing: Vec<char> = SOURCES
            .iter()
            .chain(xcr_sdk::SDK_UI_MESSAGE_SOURCES.iter())
            .chain(xcr_wallet::CLI_UI_MESSAGE_SOURCES.iter())
            .flat_map(|(_, s)| drawn_lines(s).flat_map(|(_, l)| l.chars()))
            .filter(|c| !c.is_ascii() && *c != '\u{200d}' && *c != '\u{fe0f}')
            .filter(|c| !ctx.fonts(|f| f.has_glyph(&font, *c)))
            .collect();
        missing.sort_unstable();
        missing.dedup();
        assert!(
            missing.is_empty(),
            "glyphs missing from the fonts: {missing:?}"
        );
    }

    /// Icons come from `xcr_ui::Icon`, not emoji: emoji render differently on every OS and
    /// look blurry next to text (`docs/DESIGN.md` §5). Typographic marks are fine.
    /// No speed claims in what the app says: a time in milliseconds ("settles in about 200 ms",
    /// "(<250ms)") is a promise the network can't always keep, so screens and messages say
    /// what happens, not how fast.
    #[test]
    fn nothing_claims_a_speed_in_milliseconds() {
        let mut found = Vec::new();
        for (name, src) in SOURCES.iter().filter(|(name, _)| *name != "lib.rs") {
            for (n, line) in drawn_lines(src) {
                // Only text inside string literals.
                for (i, part) in line.split('"').enumerate() {
                    if i % 2 == 0 {
                        continue;
                    }
                    let b = part.as_bytes();
                    let hit = part.match_indices("ms").any(|(at, _)| {
                        let before = part[..at].trim_end();
                        let after = b.get(at + 2).copied();
                        (before.ends_with(|c: char| c.is_ascii_digit()) || before.ends_with('}'))
                            && !after.is_some_and(|c| c.is_ascii_alphanumeric())
                    });
                    if hit {
                        found.push(format!("{name}:{}: {part}", n + 1));
                    }
                }
            }
        }
        assert!(found.is_empty(), "speed claims: {found:#?}");
    }

    /// Screens colour text and fills with the theme's tokens (`success`, `warning`, `danger`,
    /// `info`, `text_muted` and the rest) or the kit's buttons, never the palette's earlier
    /// names (`red`, `green`, `gold`, `btn_green`...) or a fixed colour such as white text on a
    /// hand-filled button: one set of tokens keeps contrast checked in both themes.
    #[test]
    fn screens_use_theme_tokens_not_raw_colours() {
        let old = [
            "pal.red",
            "pal.green",
            "pal.gold",
            "pal.blue",
            "pal.muted",
            "pal.hero",
            "pal.input",
            "pal.btn",
            "pal.progress_",
            "Color32::WHITE",
            "Color32::from_rgb",
        ];
        let mut found = Vec::new();
        // This file lists the names it looks for.
        for (name, src) in SOURCES.iter().filter(|(name, _)| *name != "lib.rs") {
            for (n, line) in src.lines().enumerate() {
                for o in old {
                    let hit = line.match_indices(o).any(|(i, _)| {
                        // `pal.red` but not `pal.red_soft`-style longer token names.
                        !line[i + o.len()..]
                            .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                            || o.ends_with('_')
                    });
                    if hit {
                        found.push(format!("{name}:{}: {o}", n + 1));
                    }
                }
            }
        }
        assert!(found.is_empty(), "raw colours: {found:#?}");
    }

    /// One primary button per screen (`docs/DESIGN.md` §6). Each Trade segment and Grow's
    /// pools are drawn from these files; the count is of the calls that draw a primary. The
    /// launch card's one is the empty market's "Make a practice USDX market", shown only when
    /// there is no market and so no swap or order form beside it.
    #[test]
    fn trade_screens_have_one_primary_button() {
        let screens: [(&str, &[&str]); 5] = [
            ("Trade > Swap", &["exchange/swap_cards.rs", "bundles.rs"]),
            (
                "Trade > Orders",
                &["exchange/orderbook_cards.rs", "exchange/spread_bot_card.rs"],
            ),
            ("Trade > BTC & LTC", &["atomic_swap.rs"]),
            ("Trade > Cash", &["p2p_fiat.rs"]),
            ("Grow > Pools", &["exchange/pool_cards.rs"]),
        ];
        let primaries = |name: &str| {
            let (_, src) = SOURCES
                .iter()
                .find(|(n, _)| *n == name)
                .unwrap_or_else(|| panic!("{name} is not in SOURCES"));
            drawn_lines(src)
                .filter(|(_, l)| l.contains("Button::primary(") || l.contains("primary_button("))
                .count()
        };
        for (screen, files) in screens {
            let n: usize = files.iter().map(|f| primaries(f)).sum();
            assert_eq!(n, 1, "{screen} draws {n} primary buttons");
        }
        assert_eq!(primaries("exchange/launch_card.rs"), 1);
    }

    /// "Loading…", never "Loading...": what the app is still doing ends in the one ellipsis
    /// character, which reads as one mark and doesn't break across lines.
    #[test]
    fn waiting_words_end_in_one_ellipsis_character() {
        let mut found = Vec::new();
        for (name, src) in SOURCES.iter().filter(|(name, _)| *name != "lib.rs") {
            for (n, line) in drawn_lines(src) {
                // Only text inside string literals.
                if line
                    .split('"')
                    .skip(1)
                    .step_by(2)
                    .any(|t| t.contains("..."))
                {
                    found.push(format!("{name}:{}", n + 1));
                }
            }
        }
        assert!(found.is_empty(), "three dots for an ellipsis: {found:#?}");
    }

    /// The text inside a source file's string literals, line by line, including the lines a
    /// long string continues on.
    fn literal_text(src: &str) -> Vec<(usize, String)> {
        let mut out: Vec<(usize, String)> = Vec::new();
        let mut inside = false;
        for (n, line) in src.lines().enumerate() {
            if !inside && line.trim_start().starts_with("//") {
                continue;
            }
            let mut text = String::new();
            let mut prev = ' ';
            let mut chars = line.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '"' && prev != '\\' && !(prev == '\'' && chars.peek() == Some(&'\'')) {
                    inside = !inside;
                } else if inside {
                    text.push(c);
                }
                // An escaped backslash doesn't escape the quote after it.
                prev = if prev == '\\' && c == '\\' { ' ' } else { c };
            }
            if !text.is_empty() {
                out.push((n, text));
            }
        }
        out
    }

    /// The main path speaks plainly (`docs/DESIGN.md` §1.5): no network epochs (people read
    /// time), no protocol or library names. A technical name may appear only where it is
    /// explained, behind Details or in a tooltip, and those places are listed here with why.
    #[test]
    fn screens_say_no_protocol_words() {
        // (word, matched without regard to case)
        let words = [
            ("epoch", true),
            ("HTLC", false),
            ("travel-rule", true),
            ("travel rule", true),
            ("1-RTT", true),
            ("wgpu", true),
            ("escrow refunded", true),
            ("on-chain", true),
            ("on chain", true),
            ("onchain", true),
            ("escrow", true),
        ];
        let allowed: [(&str, &str, &str); 10] = [
            ("state.rs", "epoch", "its test checks the word is gone"),
            ("backend/mask_tests.rs", "epoch", "a test line"),
            (
                "atomic_swap.rs",
                "HTLC",
                "under Details, after what it means",
            ),
            (
                "merchant_tab.rs",
                "travel rule",
                "the checkbox's tooltip names the rule it explains",
            ),
            (
                "backend/trade_words.rs",
                "1-RTT",
                "the node's receipts its tests read",
            ),
            (
                "backend/trade_words.rs",
                "escrow refunded",
                "the node's receipts its tests read",
            ),
            (
                "backend/trade_words.rs",
                "escrow",
                "the node's receipts and reasons it reads and its tests check, never shown",
            ),
            (
                "nav.rs",
                "escrow",
                "a search keyword, matched and never drawn: someone who types the word they \
                 know finds Held payments",
            ),
            (
                "gpu_wgpu.rs",
                "wgpu",
                "a device label for the graphics driver",
            ),
            ("screenshots.rs", "wgpu", "a test's ignore reason"),
        ];
        let mut found = Vec::new();
        for (name, src) in SOURCES.iter().filter(|(name, _)| *name != "lib.rs") {
            for (n, text) in literal_text(src) {
                let lower = text.to_lowercase();
                for (word, any_case) in words {
                    let hit = if any_case {
                        lower.contains(&word.to_lowercase())
                    } else {
                        text.contains(word)
                    };
                    let ok = allowed
                        .iter()
                        .any(|(f, w, _)| f == name && w.eq_ignore_ascii_case(word));
                    if hit && !ok {
                        found.push(format!("{name}:{}: {word:?} in {text:?}", n + 1));
                    }
                }
            }
        }
        assert!(found.is_empty(), "protocol words on screen: {found:#?}");
    }

    /// Text boxes come from `kit::input` and `kit::input_multiline`, which make them a full
    /// 32-pixel desktop target (`docs/DESIGN.md` §4). egui's own text edit is about 20 pixels
    /// tall, so a card that builds one directly would be a small target again.
    #[test]
    fn text_inputs_come_from_the_kit() {
        let direct = [
            "TextEdit::singleline(",
            "TextEdit::multiline(",
            "text_edit_singleline(",
            "text_edit_multiline(",
        ];
        let mut found = Vec::new();
        for (name, src) in SOURCES
            .iter()
            .filter(|(name, _)| *name != "lib.rs" && *name != "kit.rs")
        {
            for (n, line) in drawn_lines(src) {
                if direct.iter().any(|d| line.contains(d)) {
                    found.push(format!("{name}:{}", n + 1));
                }
            }
        }
        assert!(found.is_empty(), "text boxes not from the kit: {found:#?}");
    }

    #[test]
    fn screens_draw_no_emoji() {
        let allowed = "·…—–•≈→←“”‘’×±€£≥≤⇄∀↑↓−⌘";
        let mut found = Vec::new();
        // Backend messages too: a toast or feed line starts with words, not an emoji.
        for (name, src) in SOURCES {
            for (n, line) in drawn_lines(src) {
                for c in line.chars() {
                    if !c.is_ascii() && !allowed.contains(c) {
                        found.push(format!("{name}:{}: {c:?}", n + 1));
                    }
                }
            }
        }
        assert!(found.is_empty(), "emoji or stray symbols: {found:#?}");
    }
}
