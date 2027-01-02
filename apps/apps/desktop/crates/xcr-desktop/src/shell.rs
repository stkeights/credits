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

//! The Credits Desktop shell (`docs/DESIGN.md` §9): a grouped left sidebar (240 px, or 72 px
//! of icons when collapsed), a top bar with search and the command palette (Ctrl+K), the
//! network and sync pill, hide balances and lock, and the screen in the middle.
//!
//! [`DesktopUi`] holds everything the screens remember between frames and draws a whole frame
//! from a [`UiSnapshot`]. It never talks to the node itself: commands go to the backend through
//! [`Host::cmd_tx`], and the two things that need the unlocked seed go through [`Secrets`]. That
//! keeps the whole UI drawable in tests.

use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::Duration;

use eframe::egui::{
    self, Align, Align2, CornerRadius, Id, Key, KeyboardShortcut, Layout, Modifiers, Pos2, Rect,
    Sense, Stroke, StrokeKind, Ui, Vec2, WidgetInfo, WidgetType,
};
use xcr_ui::{Icon, IconStyle, Palette, StatusChip, TextRole, Theme, Tone, Weight, radius, space};

use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand, mask_figures_in_line};
use crate::kit;
use crate::nav::{self, Action, GROUPS, Screen, Target};
use crate::review;
use crate::screens;
use crate::updater::{APP_FULL_VERSION, AutoUpdateStatus, UpdateChoice, UpdatePrompt};

/// Sidebar widths (§9).
pub const SIDEBAR_WIDTH: f32 = 240.0;
pub const SIDEBAR_COLLAPSED: f32 = 72.0;
/// The top bar's height.
const TOP_BAR: f32 = 64.0;

/// How the sidebar's rows are spaced. The roomiest one that fits the window is used, so every
/// destination stays in view without a hidden scroll (recognition over recall, Nielsen 6: a
/// place you can't see is a place you have to remember). Rows never go below the 32 px pointer
/// target of DESIGN.md §4.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct SidebarRows {
    /// A destination's height.
    item: f32,
    /// Space under each destination.
    gap: f32,
    /// A group title's height and the space above each title after the first, or `None` for a
    /// divider between groups instead (always so when the sidebar is collapsed to icons).
    title: Option<(f32, f32)>,
    /// Space either side of a divider between groups.
    divider_pad: f32,
}

impl SidebarRows {
    const ROOMY: Self = Self {
        item: 36.0,
        gap: 2.0,
        title: Some((24.0, space::SM)),
        divider_pad: space::XS,
    };
    /// Shorter windows, such as 1024 × 700.
    const COMPACT: Self = Self {
        item: 32.0,
        gap: 0.0,
        title: Some((20.0, space::XXS)),
        divider_pad: space::XXS,
    };
    /// The shortest windows the app allows (600 px tall): hairlines stand in for the group
    /// titles, as when the sidebar is collapsed.
    const TIGHT: Self = Self {
        item: 32.0,
        gap: 0.0,
        title: None,
        divider_pad: 1.0,
    };

    /// The height of every group and destination, laid out this way.
    pub(crate) fn height(self, collapsed: bool) -> f32 {
        let items: usize = GROUPS.iter().map(|g| g.screens.len()).sum();
        let between = GROUPS.len().saturating_sub(1) as f32;
        let groups = match self.title {
            Some((title, above)) if !collapsed => GROUPS.len() as f32 * title + between * above,
            _ => between * (2.0 * self.divider_pad + 1.0),
        };
        items as f32 * (self.item + self.gap) + groups
    }

    /// The roomiest spacing whose rows fit in `height`; the tightest when none does (the list
    /// then scrolls, and a destination reached by keyboard scrolls into view).
    pub(crate) fn fitting(height: f32, collapsed: bool) -> Self {
        [Self::ROOMY, Self::COMPACT, Self::TIGHT]
            .into_iter()
            .find(|r| r.height(collapsed) <= height)
            .unwrap_or(Self::TIGHT)
    }
}

/// Content wider than this is centred, so lines and cards don't stretch across huge windows.
const CONTENT_MAX: f32 = 1440.0;

/// What needs the unlocked seed. The real app answers from the backend; tests answer `None`.
pub trait Secrets {
    /// The 24 words and the printable backup card, while unlocked.
    fn recovery_words(&self) -> Option<(String, String)>;
    /// The same secret as rows of numbers for a metal plate, while unlocked.
    fn recovery_plate(&self) -> Option<String>;
    /// A proof that this wallet owns its address, for an exchange's `challenge`.
    fn prove_ownership(&self, challenge: &str) -> Option<Result<String, String>>;
    /// Re-verifies the wallet password before revealing sensitive secrets on screen.
    fn verify_passphrase(&self, _password: &str) -> bool {
        true
    }
}

impl Secrets for crate::backend::DesktopController {
    fn recovery_words(&self) -> Option<(String, String)> {
        self.export_mnemonic_if_unlocked()
    }

    fn recovery_plate(&self) -> Option<String> {
        self.export_plate_if_unlocked()
    }

    fn prove_ownership(&self, challenge: &str) -> Option<Result<String, String>> {
        self.prove_ownership_if_unlocked(challenge)
            .map(|r| r.map_err(|e| e.to_string()))
    }

    fn verify_passphrase(&self, password: &str) -> bool {
        self.verify_passphrase_if_unlocked(password)
    }
}

/// No seed to hand: tests and screenshots.
#[cfg(test)]
pub struct NoSecrets;

#[cfg(test)]
impl Secrets for NoSecrets {
    fn recovery_words(&self) -> Option<(String, String)> {
        None
    }

    fn recovery_plate(&self) -> Option<String> {
        None
    }

    fn prove_ownership(&self, _challenge: &str) -> Option<Result<String, String>> {
        None
    }
}

/// What the UI talks to.
pub struct Host<'a> {
    pub cmd_tx: &'a Sender<UserCommand>,
    pub app_dir: &'a Path,
    pub secrets: &'a dyn Secrets,
}

impl Host<'_> {
    pub fn send(&self, cmd: UserCommand) {
        let _ = self.cmd_tx.send(cmd);
    }
}

/// What every screen gets: the theme, the snapshot, the host, and a way to ask to go somewhere.
pub struct Cx<'a> {
    pub th: Theme,
    pub snap: &'a UiSnapshot,
    pub host: &'a Host<'a>,
    /// Set by a screen to move to another screen after this frame.
    pub go: Option<Target>,
    /// Set by a screen to show the update dialog again, as the top bar's button does.
    pub ask_update: bool,
}

impl Cx<'_> {
    pub fn send(&self, cmd: UserCommand) {
        self.host.send(cmd);
    }
}

#[derive(Default)]
struct CommandPalette {
    open: bool,
    query: String,
    selected: usize,
    just_opened: bool,
}

/// Everything the UI remembers between frames.
pub struct DesktopUi {
    pub screen: Screen,
    pub sidebar_collapsed: bool,
    palette: CommandPalette,
    pub onboarding: screens::onboarding::OnboardingUi,
    pub home: screens::home::HomeUi,
    pub activity: screens::activity::ActivityUi,
    pub external: screens::external::ExternalUi,
    pub pay: screens::pay::PayUi,
    pub trade: crate::exchange::ExchangeUiState,
    pub trade_segment: usize,
    pub grow: screens::grow::GrowUi,
    pub together: crate::together_tab::TogetherUi,
    pub ownership: screens::ownership::OwnershipScreenUi,
    pub node_segment: usize,
    pub security: screens::security::SecurityUi,
    pub settings: screens::settings::SettingsUi,
    pub advanced: screens::advanced::AdvancedUi,
    /// Family accounts and recovery contacts (Security).
    pub family: crate::family_tab::FamilyUi,
    /// Global Help dialog (WCAG 3.2.6 Consistent Help).
    pub help_open: bool,
    /// The "A new update is available." dialog: when it may show (see [`UpdatePrompt`]).
    update_prompt: UpdatePrompt,
    /// The card the last [`Target`] named, and how many more frames to wait for it to be drawn.
    focus: Option<(&'static str, u8)>,
    /// A payment link waiting for the wallet to be unlocked (`screens::pay::link`).
    pub(crate) held_link: Option<crate::links::Incoming>,
}

impl DesktopUi {
    /// Keeps the update dialog's *Later* in `store`, so the reminder stays once a day across
    /// restarts.
    pub fn remember_update_answers_in(&mut self, store: std::path::PathBuf) {
        self.update_prompt = UpdatePrompt::load(store);
    }

    pub fn new(start: Target) -> Self {
        let mut ui = Self {
            screen: Screen::Home,
            sidebar_collapsed: false,
            palette: CommandPalette::default(),
            onboarding: Default::default(),
            home: Default::default(),
            activity: Default::default(),
            external: Default::default(),
            pay: Default::default(),
            trade: Default::default(),
            trade_segment: 0,
            grow: Default::default(),
            together: Default::default(),
            ownership: Default::default(),
            node_segment: 0,
            security: Default::default(),
            settings: Default::default(),
            advanced: Default::default(),
            family: Default::default(),
            help_open: false,
            update_prompt: UpdatePrompt::default(),
            focus: None,
            held_link: None,
        };
        ui.go(start);
        ui
    }

    /// Opens `t`'s screen and segment.
    pub fn go(&mut self, t: Target) {
        self.screen = t.screen;
        if let Some(seg) = t.segment {
            match t.screen {
                Screen::Pay => self.pay.segment = seg,
                Screen::Activity => {
                    self.activity.segment = seg;
                    self.activity.tax.reopen();
                }
                Screen::Trade => self.trade_segment = seg,
                Screen::Together => self.together.segment = seg,
                Screen::Node => self.node_segment = seg,
                Screen::Security => self.security.segment = seg,
                Screen::Settings => self.settings.segment = seg,
                _ => {}
            }
        }
        // A few frames: a card below a segment switch or a scroll is drawn a frame later.
        self.focus = t.card.map(|c| (c, 4));
    }

    /// Draws one frame.
    pub fn show(&mut self, ctx: &egui::Context, snap: &UiSnapshot, host: &Host) {
        let os_dark = ctx
            .system_theme()
            .map_or(snap.dark_mode, |t| t == egui::Theme::Dark);
        let dark = snap.theme_preference.resolves_dark(os_dark);
        let pal = if snap.high_contrast {
            Palette::high_contrast(dark)
        } else {
            Palette::for_mode(dark)
        };
        let th = kit::theme(&pal).with_reduce_motion(reduce_motion(ctx, snap.reduce_motion));
        let ready = snap.initialized && snap.onboarding_done && !snap.locked;
        let mut cx = Cx {
            th,
            snap,
            host,
            go: None,
            ask_update: false,
        };

        self.external.forward_notice(&cx);
        if !ready {
            review::dismiss(ctx);
            self.palette.open = false;
            self.palette.query.clear();
            kit::clear_secret_clipboard_if_needed(ctx);
            self.external.scrub_secrets();
            self.pay.payments.scrub_secrets();
            self.pay.lightning.scrub_secrets();
            self.pay.shielded.scrub_secrets();
            self.security.scrub_secrets();
            self.help_open = false;
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(pal.bg))
                .show(ctx, |ui| {
                    screens::onboarding::show(ui, &mut cx, &mut self.onboarding);
                });
            let _ = show_toast(ctx, &th, snap, false);
            return;
        }

        // A link that came while locked opens now, whichever password unlocked the wallet.
        self.show_held_link(ctx);
        self.shortcuts(ctx, &cx);
        self.sidebar(ctx, &mut cx);
        self.top_bar(ctx, &mut cx);

        match self.focus {
            Some((card, n)) if n > 0 => {
                kit::ask_focus(ctx, card);
                self.focus = Some((card, n - 1));
            }
            Some(_) => {
                kit::drop_focus(ctx);
                self.focus = None;
            }
            None => {}
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(pal.bg))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(("content", self.screen))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let gutter = if ui.available_width() > 1100.0 {
                            space::DESKTOP_GUTTER_WIDE
                        } else {
                            space::DESKTOP_GUTTER
                        };
                        let full = ui.available_width();
                        let w = (full - 2.0 * gutter).min(CONTENT_MAX);
                        let side = ((full - w) / 2.0).max(gutter);
                        ui.add_space(space::XL);
                        ui.horizontal_top(|ui| {
                            ui.add_space(side);
                            ui.vertical(|ui| {
                                ui.set_width(w);
                                self.screen_body(ui, &mut cx);
                                ui.add_space(space::HUGE);
                            });
                        });
                    });
            });

        if self.focus.is_some() && kit::focus_asked(ctx).is_none() {
            // The card was drawn and brought into view.
            self.focus = None;
        }
        review::show(ctx, &th.pal, host.cmd_tx);
        if std::mem::take(&mut cx.ask_update) {
            self.update_prompt.reopen();
        }
        if !review::is_open(ctx) && !self.palette.open && !self.help_open {
            self.update_dialog(ctx, &cx);
        }
        self.help_dialog(ctx, &mut cx);
        self.command_palette(ctx, &mut cx);
        if let Some(t) = show_toast(ctx, &th, snap, true) {
            cx.go = Some(t);
        }

        if let Some(t) = cx.go.take() {
            self.go(t);
        }
        if self.screen != Screen::OtherAssets {
            self.external.scrub_secrets();
        }
        // The metal plate is shown only while its card is on screen.
        if (self.screen != Screen::Security || self.security.segment != nav::security::CHECKUP)
            && self.security.plate.holds_secrets()
        {
            self.security.plate.scrub();
        }
        // So is the recovery phrase, and any check of it.
        if (self.screen != Screen::Security || self.security.segment != nav::security::CHECKUP)
            && self.security.holds_phrase()
        {
            self.security.forget_phrase();
        }
        // Estate cards live only while Security and recovery shows them.
        crate::safety_tab::forget_estate_unless_shown(
            snap,
            self.screen == Screen::Security && self.security.segment == nav::security::SAVINGS,
            host.cmd_tx,
            &mut self.security.safety.estate,
        );
        if let Some(code) = self.pay.group_code.take() {
            self.together.accept_code(&code);
        }
        if self.screen != Screen::Pay || self.pay.segment != nav::pay::PRIVATE_POOL {
            self.pay.shielded.scrub_secrets();
        }
        // A Lightning invoice pasted into Other assets is paid on Pay, More.
        if let Some(invoice) = self.external.take_lightning() {
            self.pay.lightning.open_invoice(&invoice);
            self.go(Target::segment(Screen::Pay, nav::pay::MORE).card(crate::lightning_tab::TITLE));
        }
    }

    fn screen_body(&mut self, ui: &mut Ui, cx: &mut Cx) {
        use screens::*;
        match self.screen {
            Screen::Home => home::show(ui, cx, &mut self.home),
            Screen::Activity => activity::show(ui, cx, &mut self.activity),
            Screen::Pay => pay::show(ui, cx, &mut self.pay),
            Screen::Trade => trade::show(ui, cx, &mut self.trade, &mut self.trade_segment),
            Screen::Grow => grow::show(ui, cx, &mut self.grow, &mut self.trade),
            Screen::Together => together::show(ui, cx, &mut self.together, &mut self.ownership),
            Screen::Node => {
                node::show_combined(ui, cx, &mut self.node_segment, &mut self.pay.offline);
            }
            Screen::Security => {
                security::show(ui, cx, &mut self.security, &mut self.grow, &mut self.family)
            }
            Screen::OtherAssets => external::show(ui, cx, &mut self.external),
            Screen::Settings => settings::show(ui, cx, &mut self.settings, &mut self.advanced),
        }
    }

    /// Ctrl+K, Ctrl+B, Ctrl+Shift+H, Ctrl+L and Ctrl+1 … Ctrl+9, Ctrl+0 (⌘ on a Mac).
    fn shortcuts(&mut self, ctx: &egui::Context, cx: &Cx) {
        let cmd = Modifiers::COMMAND;
        let shift = Modifiers::COMMAND | Modifiers::SHIFT;
        let consume = |m: Modifiers, k: Key| {
            ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(m, k)))
        };
        if consume(cmd, Key::K) {
            self.palette.open = !self.palette.open;
            self.palette.just_opened = self.palette.open;
            self.palette.query.clear();
            self.palette.selected = 0;
        }
        if review::is_open(ctx) || self.palette.open || self.help_open {
            return;
        }
        if consume(cmd, Key::B) {
            self.run(Action::ToggleSidebar, cx);
        }
        if consume(shift, Key::H) {
            self.run(Action::ToggleHideBalances, cx);
        }
        if consume(cmd, Key::L) {
            self.run(Action::Lock, cx);
        }
        let digits = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
            Key::Num9,
            Key::Num0,
        ];
        for (i, k) in digits.into_iter().enumerate() {
            if consume(cmd, k)
                && let Some(&screen) = Screen::ALL.get(i)
            {
                self.go(Target::screen(screen));
            }
        }
    }

    fn run(&mut self, action: Action, cx: &Cx) {
        let snap = cx.snap;
        match action {
            Action::Go(t) => self.go(t),
            Action::ToggleHideBalances => cx.send(UserCommand::SetHideFigures(!snap.hide_figures)),
            Action::Lock => {
                if snap.encrypted_on_disk {
                    cx.send(UserCommand::LockWallet);
                } else {
                    self.go(Target::screen(Screen::Security));
                }
            }
            Action::ToggleTheme => cx.send(UserCommand::SetDarkMode(!snap.dark_mode)),
            Action::ToggleEarning => cx.send(UserCommand::SetEarningEnabled(!snap.earning_enabled)),
            Action::ToggleSidebar => self.sidebar_collapsed = !self.sidebar_collapsed,
            Action::CheckForUpdates => cx.send(UserCommand::CheckForUpdatesNow),
            Action::ShowHelp => self.help_open = true,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Sidebar
    // -----------------------------------------------------------------------------------------

    fn sidebar(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        let th = cx.th;
        let pal = th.pal;
        let collapsed = self.sidebar_collapsed;
        let width = if collapsed {
            SIDEBAR_COLLAPSED
        } else {
            SIDEBAR_WIDTH
        };
        egui::SidePanel::left("sidebar")
            .exact_width(width)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(pal.surface)
                    .inner_margin(egui::Margin::symmetric(space::SM as i8, 0)),
            )
            .show(ctx, |ui| {
                // The hairline on the right edge, not a box around the panel.
                let full = ui.max_rect().expand2(Vec2::new(space::SM, 0.0));
                ui.painter().line_segment(
                    [full.right_top(), full.right_bottom()],
                    Stroke::new(1.0_f32, pal.border),
                );

                // Brand
                let (r, _) = ui
                    .allocate_exact_size(Vec2::new(ui.available_width(), TOP_BAR), Sense::hover());
                let mark = Rect::from_center_size(
                    Pos2::new(
                        if collapsed {
                            r.center().x
                        } else {
                            r.left() + 20.0
                        },
                        r.center().y,
                    ),
                    Vec2::splat(32.0),
                );
                xcr_ui::paint_mark(ui.painter(), mark);
                if !collapsed {
                    ui.painter().text(
                        Pos2::new(mark.right() + space::SM, r.center().y),
                        Align2::LEFT_CENTER,
                        "Credits",
                        TextRole::Headline.font(),
                        pal.text,
                    );
                }

                let footer_h = if collapsed { 100.0 } else { 60.0 };
                let list_h = (ui.available_height() - footer_h).max(120.0);
                let rows = SidebarRows::fitting(list_h, collapsed);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar_list")
                    .max_height(list_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (gi, g) in GROUPS.iter().enumerate() {
                            if let (Some((title_h, above)), false) = (rows.title, collapsed) {
                                ui.add_space(if gi == 0 { 0.0 } else { above });
                                let (r, _) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width(), title_h),
                                    Sense::hover(),
                                );
                                ui.painter().text(
                                    Pos2::new(r.left() + space::SM, r.center().y),
                                    Align2::LEFT_CENTER,
                                    g.title,
                                    TextRole::Caption.font(),
                                    pal.text_faint,
                                );
                            } else if gi > 0 {
                                ui.add_space(rows.divider_pad);
                                let (r, _) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width(), 1.0),
                                    Sense::hover(),
                                );
                                ui.painter().line_segment(
                                    [r.left_center(), r.right_center()],
                                    Stroke::new(1.0_f32, pal.border),
                                );
                                ui.add_space(rows.divider_pad);
                            }
                            for s in g.screens {
                                if nav_item(ui, &th, *s, self.screen == *s, collapsed, rows)
                                    .clicked()
                                {
                                    cx.go = Some(Target::screen(*s));
                                }
                            }
                        }
                    });

                // Footer: earning state and the collapse switch.
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.add_space(space::XS);
                    let snap = cx.snap;
                    let (tone, icon, words) = if snap.earning_enabled {
                        (Tone::Success, Icon::Earn, "Earning")
                    } else {
                        (Tone::Neutral, Icon::Held, "Earning paused")
                    };
                    let (fold_icon, fold_tip) = if collapsed {
                        (Icon::Forward, "Expand the sidebar (Ctrl+B)")
                    } else {
                        (Icon::Back, "Collapse the sidebar (Ctrl+B)")
                    };
                    let mut open_mining = false;
                    let mut fold = false;
                    if collapsed {
                        ui.vertical_centered(|ui| {
                            fold = kit::icon_action(ui, &th, fold_icon, fold_tip).clicked();
                            open_mining = kit::icon_action(ui, &th, icon, words).clicked();
                        });
                    } else {
                        ui.horizontal(|ui| {
                            ui.add_space(space::XS);
                            let r = StatusChip::new(tone, icon, words).show(ui, &th);
                            let r = ui.interact(r.rect, Id::new("sidebar_earning"), Sense::click());
                            if r.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            if r.has_focus() {
                                ui.painter().rect_stroke(
                                    r.rect.expand(2.0),
                                    CornerRadius::same(radius::PILL),
                                    Stroke::new(2.0_f32, pal.primary),
                                    StrokeKind::Outside,
                                );
                            }
                            let ear_label = format!("{words}. Open Mining and proving");
                            r.widget_info(|| {
                                WidgetInfo::labeled(WidgetType::Button, true, &ear_label)
                            });
                            open_mining = r.on_hover_text("Open Mining and proving").clicked();
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                fold = kit::icon_action(ui, &th, fold_icon, fold_tip).clicked();
                            });
                        });
                    }
                    if open_mining {
                        cx.go = Some(Target::segment(Screen::Node, nav::node::MINING));
                    }
                    if fold {
                        self.sidebar_collapsed = !collapsed;
                    }
                    kit::divider(ui, &th);
                });
            });
    }

    // -----------------------------------------------------------------------------------------
    // Top bar
    // -----------------------------------------------------------------------------------------

    fn top_bar(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        let th = cx.th;
        let pal = th.pal;
        let snap = cx.snap;
        egui::TopBottomPanel::top("top_bar")
            .exact_height(TOP_BAR)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(pal.bg)
                    .inner_margin(egui::Margin::symmetric(space::XL as i8, 0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    let search_w = (ui.available_width() * 0.36).clamp(140.0, 440.0);
                    if search_box(ui, &th, search_w).clicked() {
                        self.palette.open = true;
                        self.palette.just_opened = true;
                        self.palette.query.clear();
                        self.palette.selected = 0;
                    }
                    // In-flight signing / proving spinner so the UI never appears frozen.
                    if let Some(busy) = &snap.busy_label {
                        egui::Frame::NONE
                            .fill(pal.primary_soft)
                            .corner_radius(CornerRadius::same(radius::PILL))
                            .inner_margin(egui::Margin::symmetric(space::SM as i8, 6))
                            .show(ui, |ui| {
                                let _ = xcr_ui::Spinner::new(busy)
                                    .size(16.0)
                                    .tone(Tone::Info)
                                    .show(ui, &th);
                            });
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = space::XS;
                        // Lock
                        let lock_tip = if snap.encrypted_on_disk {
                            format!("Lock ({})", nav::shortcut_label("L"))
                        } else {
                            String::from("Set a password in Security and recovery to lock")
                        };
                        if kit::icon_action(ui, &th, Icon::Lock, &lock_tip).clicked() {
                            self.run(Action::Lock, cx);
                        }
                        // Hide balances
                        let (icon, tip) = if snap.hide_figures {
                            (
                                Icon::Show,
                                format!("Show balances ({})", nav::shift_shortcut_label("H")),
                            )
                        } else {
                            (
                                Icon::Hide,
                                format!("Hide balances ({})", nav::shift_shortcut_label("H")),
                            )
                        };
                        if kit::icon_action(ui, &th, icon, &tip).clicked() {
                            self.run(Action::ToggleHideBalances, cx);
                        }
                        // Consistent global Help entry (WCAG 3.2.6).
                        if kit::icon_action(ui, &th, Icon::Support, "Help and keyboard shortcuts")
                            .clicked()
                        {
                            self.help_open = true;
                        }
                        ui.add_space(space::XXS);
                        // Network and sync
                        let r = network_pill(ui, &th, snap);
                        if r.clicked() {
                            cx.go = Some(Target::segment(Screen::Node, nav::node::NODE));
                        }
                        // Update
                        update_control(ui, &th, snap, cx, &mut self.update_prompt);
                    });
                });
            });
    }

    // -----------------------------------------------------------------------------------------
    // Update dialog
    // -----------------------------------------------------------------------------------------

    /// Shows "A new update is available." when a newer signed release has been found, unless the
    /// user chose *Later* less than 24 hours ago. Nothing is installed unless the user picks
    /// *Update now*.
    fn update_dialog(&mut self, ctx: &egui::Context, cx: &Cx) {
        let Some(manifest) = self.update_prompt.pending(&cx.snap.update_status).cloned() else {
            return;
        };
        let th = cx.th;
        let pal = th.pal;
        let mut choice = None;
        let width = 460.0_f32.min(ctx.screen_rect().width() - 2.0 * space::XXL);
        let modal = egui::Modal::new(Id::new("update_prompt_modal"))
            .frame(
                pal.sheet()
                    .inner_margin(egui::Margin::same(space::XL as i8)),
            )
            .backdrop_color(pal.scrim)
            .show(ctx, |ui| {
                ui.set_width(width);
                ui.label(
                    TextRole::Title2
                        .text("A new update is available.")
                        .color(pal.text),
                );
                ui.add_space(space::XS);
                ui.label(
                    TextRole::Body
                        .text(format!(
                            "Credits {} is available. You have {APP_FULL_VERSION}.",
                            manifest.display_version()
                        ))
                        .color(pal.text),
                );
                if !manifest.notes.is_empty() {
                    ui.add_space(space::XXS);
                    ui.label(TextRole::Body.text(&manifest.notes).color(pal.text_muted));
                }
                ui.add_space(space::XS);
                ui.label(
                    TextRole::Caption
                        .text(
                            "The update is signed with the Credits release key and checked \
                             before it is installed. Credits restarts to finish; your wallet \
                             and settings stay as they are.",
                        )
                        .color(pal.text_muted),
                );
                required_notice(ui, &th, manifest.required_by_epoch, cx.snap.epoch);
                ui.add_space(space::MD);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    if xcr_ui::Button::primary("Update now")
                        .icon(Icon::Download)
                        .show(ui, &th)
                        .clicked()
                    {
                        choice = Some(UpdateChoice::UpdateNow);
                    }
                    if xcr_ui::Button::tertiary("Later").show(ui, &th).clicked() {
                        choice = Some(UpdateChoice::Later);
                    }
                });
            });
        if choice.is_none() && modal.should_close() {
            choice = Some(UpdateChoice::Later);
        }
        if let Some(choice) = choice
            && let Some(cmd) = self.update_prompt.answer(&manifest, choice)
        {
            cx.send(cmd);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Global Help dialog (WCAG 3.2.6 Consistent Help)
    // -----------------------------------------------------------------------------------------

    fn help_dialog(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        if !self.help_open {
            return;
        }
        let th = cx.th;
        let pal = th.pal;
        let mut close = false;
        let width = 520.0_f32.min(ctx.screen_rect().width() - 2.0 * space::XXL);
        let modal = egui::Modal::new(Id::new("global_help_modal"))
            .frame(
                pal.sheet()
                    .inner_margin(egui::Margin::same(space::XL as i8)),
            )
            .backdrop_color(pal.scrim)
            .show(ctx, |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    ui.label(
                        TextRole::Title2
                            .text("Help and shortcuts")
                            .color(pal.text),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if xcr_ui::icon_button(ui, &th, Icon::Close).clicked() {
                            close = true;
                        }
                    });
                });
                ui.add_space(space::XS);
                kit::para(
                    ui,
                    &th,
                    "Every signing action opens a Review dialog before anything leaves your wallet. \
                     Use the command palette to jump to any screen or feature from anywhere.",
                );
                ui.add_space(space::SM);
                kit::kv(ui, &th, "Search screens and actions", nav::search_keycap());
                kit::kv(
                    ui,
                    &th,
                    "Jump to Home … Settings",
                    &format!(
                        "{} … {}, {}",
                        nav::shortcut_label("1"),
                        nav::shortcut_label("9"),
                        nav::shortcut_label("0")
                    ),
                );
                kit::kv(ui, &th, "Hide or show balances", &nav::shift_shortcut_label("H"));
                kit::kv(ui, &th, "Lock wallet", &nav::shortcut_label("L"));
                kit::kv(ui, &th, "Toggle sidebar", &nav::shortcut_label("B"));
                kit::divider(ui, &th);
                kit::button_row(ui, |ui| {
                    if kit::secondary(ui, &th, Icon::Security, "Open Security checkup").clicked() {
                        cx.go = Some(Target::segment(Screen::Security, nav::security::CHECKUP));
                        close = true;
                    }
                    if kit::secondary(ui, &th, Icon::Settings, "Open Settings").clicked() {
                        cx.go = Some(Target::screen(Screen::Settings));
                        close = true;
                    }
                    if xcr_ui::Button::tertiary("Close").compact().show(ui, &th).clicked() {
                        close = true;
                    }
                });
            });
        if close || modal.should_close() {
            self.help_open = false;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Command palette
    // -----------------------------------------------------------------------------------------

    fn command_palette(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        if !self.palette.open {
            return;
        }
        let th = cx.th;
        let pal = th.pal;

        // Entries: every screen, then every action, filtered by the query, with breadcrumb subtitles.
        // Title matches are ranked above blurb/keyword-only matches so typing e.g. "vault"
        // jumps straight to "Move money into the Safety Vault" rather than a broader screen blurb.
        let q = self.palette.query.trim().to_owned();
        let mut ranked: Vec<(u8, String, String, Icon, Action, Option<String>)> = Vec::new();
        for s in Screen::ALL {
            let title = format!("Go to {}", s.label());
            let action = Action::Go(Target::screen(s));
            if q.is_empty() || nav::matches(&q, &format!("{title} {}", s.blurb())) {
                let rank = if q.is_empty() || nav::matches(&q, &title) {
                    0
                } else {
                    1
                };
                ranked.push((
                    rank,
                    title,
                    String::from("Screen"),
                    s.icon(),
                    action,
                    nav::screen_shortcut(s),
                ));
            }
        }
        for c in nav::COMMANDS {
            let crumb = c.action.breadcrumb();
            if q.is_empty() || nav::matches(&q, &format!("{} {} {}", c.title, c.keywords, crumb)) {
                let rank = if q.is_empty() || nav::matches(&q, c.title) {
                    0
                } else {
                    1
                };
                ranked.push((
                    rank,
                    c.title.to_owned(),
                    crumb,
                    c.icon,
                    c.action,
                    c.shortcut.map(nav::format_command_shortcut),
                ));
            }
        }
        if !q.is_empty() {
            ranked.sort_by_key(|(rank, ..)| *rank);
        }
        let entries: Vec<(String, String, Icon, Action, Option<String>)> = ranked
            .into_iter()
            .map(|(_, title, crumb, icon, action, shortcut)| (title, crumb, icon, action, shortcut))
            .collect();
        let n = entries.len();
        if n > 0 {
            self.palette.selected = self.palette.selected.min(n - 1);
        }
        let (down, up, enter) = ctx.input(|i| {
            (
                i.key_pressed(Key::ArrowDown),
                i.key_pressed(Key::ArrowUp),
                i.key_pressed(Key::Enter),
            )
        });
        if down && n > 0 {
            self.palette.selected = (self.palette.selected + 1) % n;
        }
        if up && n > 0 {
            self.palette.selected = (self.palette.selected + n - 1) % n;
        }

        let mut chosen: Option<Action> = None;
        let width = 560.0_f32.min(ctx.screen_rect().width() - 2.0 * space::XXL);
        let area = egui::Modal::default_area(Id::new("command_palette_area"))
            .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 88.0));
        let modal = egui::Modal::new(Id::new("command_palette"))
            .area(area)
            .backdrop_color(pal.scrim)
            .frame(pal.sheet().inner_margin(egui::Margin::same(space::XS as i8)))
            .show(ctx, |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    ui.add_space(space::XS);
                    Icon::Search.show(ui, 20.0, pal.text_muted, IconStyle::Regular);
                    let edit = ui.add(
                        kit::input(&mut self.palette.query)
                            .id(Id::new("command_palette_query"))
                            .frame(false)
                            .font(TextRole::Body.font())
                            .desired_width(f32::INFINITY)
                            .margin(egui::Margin::symmetric(space::XS as i8, space::SM as i8))
                            .hint_text(
                                TextRole::Body
                                    .text("Search screens and actions")
                                    .color(pal.text_faint),
                            ),
                    );
                    if edit.changed() {
                        self.palette.selected = 0;
                    }
                    if self.palette.just_opened || !edit.has_focus() {
                        edit.request_focus();
                        self.palette.just_opened = false;
                    }
                });
                kit::divider(ui, &th);
                egui::ScrollArea::vertical()
                    .max_height(360.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if entries.is_empty() {
                            ui.add_space(space::MD);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    TextRole::Subhead
                                        .text(format!("Nothing matches \u{201c}{q}\u{201d}"))
                                        .color(pal.text_muted),
                                );
                            });
                            ui.add_space(space::MD);
                        }
                        for (i, (title, crumb, icon, action, shortcut)) in entries.iter().enumerate()
                        {
                            let r = palette_row(
                                ui,
                                &th,
                                *icon,
                                title,
                                crumb,
                                shortcut.as_deref(),
                                i == self.palette.selected,
                            );
                            if i == self.palette.selected && (down || up) {
                                r.scroll_to_me(None);
                            }
                            if r.hovered() && ui.input(|i| i.pointer.delta() != Vec2::ZERO) {
                                self.palette.selected = i;
                            }
                            if r.clicked() {
                                chosen = Some(*action);
                            }
                        }
                    });
                kit::divider(ui, &th);
                ui.horizontal(|ui| {
                    ui.add_space(space::XS);
                    kit::note(
                        ui,
                        &th,
                        &format!(
                            "Arrow keys move, Enter opens, Esc closes. {} opens this from anywhere.",
                            nav::search_keycap()
                        ),
                    );
                });
            });
        if enter && chosen.is_none() {
            chosen = entries.get(self.palette.selected).map(|e| e.3);
        }
        if let Some(a) = chosen {
            self.palette.open = false;
            self.run(a, cx);
        } else if modal.should_close() {
            self.palette.open = false;
        }
    }
}

/// Whether reduced motion is active: honors the Settings toggle and OS/environment reduced-motion
/// signals (`XCR_REDUCE_MOTION`, `PREFERS_REDUCED_MOTION`, `GTK_ENABLE_ANIMATIONS=0`).
pub(crate) fn reduce_motion(ctx: &egui::Context, user_pref: bool) -> bool {
    let _ = ctx;
    user_pref
        || std::env::var_os("XCR_REDUCE_MOTION").is_some()
        || std::env::var("PREFERS_REDUCED_MOTION")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        || std::env::var("GTK_ENABLE_ANIMATIONS")
            .ok()
            .is_some_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
}

/// A sidebar destination: icon and label, selected with a tint and the filled icon.
fn nav_item(
    ui: &mut Ui,
    th: &Theme,
    screen: Screen,
    selected: bool,
    collapsed: bool,
    rows: SidebarRows,
) -> egui::Response {
    let pal = &th.pal;
    let h = rows.item;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
    let painter = ui.painter();
    let cr = CornerRadius::same(radius::CONTROL);
    if selected {
        painter.rect_filled(rect, cr, pal.primary_soft);
    } else if resp.hovered() {
        painter.rect_filled(rect, cr, pal.surface_sunken);
    }
    let fg = if selected {
        pal.primary
    } else {
        pal.text_muted
    };
    let style = if selected {
        IconStyle::Fill
    } else {
        IconStyle::Regular
    };
    let icon_c = if collapsed {
        rect.center()
    } else {
        Pos2::new(rect.left() + 22.0, rect.center().y)
    };
    screen.icon().paint(painter, icon_c, 20.0, fg, style);
    if !collapsed {
        let font = TextRole::Subhead.font_weighted(if selected {
            Weight::Semibold
        } else {
            Weight::Medium
        });
        let text = if selected { pal.primary } else { pal.text };
        painter.text(
            Pos2::new(rect.left() + 44.0, rect.center().y),
            Align2::LEFT_CENTER,
            screen.label(),
            font,
            text,
        );
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() {
        painter.rect_stroke(
            rect.shrink(1.0),
            cr,
            Stroke::new(2.0_f32, pal.primary),
            StrokeKind::Inside,
        );
    }
    let label = screen.label();
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, label));
    // What is inside, on hover: the sidebar names eleven places, and the line under each title
    // lets a person recognise which one holds a feature without opening them in turn
    // (recognition over recall, Nielsen 6). Collapsed, the name comes first.
    let resp = if collapsed {
        resp.on_hover_text(format!("{label}\n{}", screen.blurb()))
    } else {
        resp.on_hover_text(screen.blurb())
    };
    // Tab reaches every destination even when a very short window makes the list scroll.
    if resp.gained_focus() {
        resp.scroll_to_me(None);
    }
    ui.add_space(rows.gap);
    resp
}

/// The search box in the top bar: opens the command palette.
fn search_box(ui: &mut Ui, th: &Theme, width: f32) -> egui::Response {
    let pal = &th.pal;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 40.0), Sense::click());
    let p = ui.painter();
    let cr = CornerRadius::same(radius::CONTROL);
    p.rect_filled(rect, cr, pal.surface);
    p.rect_stroke(
        rect,
        cr,
        Stroke::new(
            1.0_f32,
            if resp.hovered() {
                pal.primary
            } else {
                pal.border
            },
        ),
        StrokeKind::Inside,
    );
    Icon::Search.paint(
        p,
        Pos2::new(rect.left() + 20.0, rect.center().y),
        18.0,
        pal.text_muted,
        IconStyle::Regular,
    );
    p.text(
        Pos2::new(rect.left() + 38.0, rect.center().y),
        Align2::LEFT_CENTER,
        "Search or jump to",
        TextRole::Subhead.font(),
        pal.text_faint,
    );
    // The shortcut, as a key cap (`⌘K` on macOS, `Ctrl+K` elsewhere).
    let kbd = nav::search_keycap();
    let g = ui
        .painter()
        .layout_no_wrap(kbd.to_owned(), TextRole::Caption.font(), pal.text_muted);
    let cap = Rect::from_min_size(
        Pos2::new(rect.right() - g.size().x - 22.0, rect.center().y - 11.0),
        Vec2::new(g.size().x + 12.0, 22.0),
    );
    p.rect_filled(cap, CornerRadius::same(6), pal.surface_sunken);
    p.rect_stroke(
        cap,
        CornerRadius::same(6),
        Stroke::new(1.0_f32, pal.border),
        StrokeKind::Inside,
    );
    p.galley(cap.center() - g.size() / 2.0, g, pal.text_muted);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() {
        p.rect_stroke(
            rect.expand(2.0),
            CornerRadius::same(10),
            Stroke::new(2.0_f32, pal.primary),
            StrokeKind::Outside,
        );
    }
    let acc_label = format!("Search or jump to ({kbd})");
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &acc_label));
    resp.on_hover_text(format!("Search screens and actions ({kbd})"))
}

/// The network and sync pill: which network, and whether it's connected.
fn network_pill(ui: &mut Ui, th: &Theme, snap: &UiSnapshot) -> egui::Response {
    let net = match snap.active_mode {
        ActiveNetworkMode::PracticeTestnet => "Practice network",
        ActiveNetworkMode::MainnetLiveOrStandby => "Mainnet",
    };
    let status_text = if snap.node_online {
        format!("{net} \u{00b7} Synced")
    } else {
        format!("{net} \u{00b7} Connecting")
    };
    let chip = if snap.node_online {
        StatusChip::new(Tone::Success, Icon::Online, &status_text)
    } else {
        StatusChip::new(Tone::Warning, Icon::Syncing, &status_text)
    };
    let r = chip.show(ui, th);
    let tip = if snap.node_online {
        format!(
            "{} peers \u{00b7} {} computers earning. Open Node.",
            snap.connected_peers,
            snap.active_miners.max(1)
        )
    } else {
        String::from("Looking for other computers on the network. Open Node.")
    };
    let r = ui.interact(r.rect, Id::new("network_pill"), Sense::click());
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if r.has_focus() {
        ui.painter().rect_stroke(
            r.rect.expand(2.0),
            CornerRadius::same(radius::PILL),
            Stroke::new(2.0_f32, th.pal.primary),
            StrokeKind::Outside,
        );
    }
    let acc = format!("{status_text}. {tip}");
    r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &acc));
    r.on_hover_text(tip)
}

/// The update button or status, when there's an update. The buttons only ask: they open the
/// update dialog again, or install after the user chose to.
fn update_control(ui: &mut Ui, th: &Theme, snap: &UiSnapshot, cx: &Cx, prompt: &mut UpdatePrompt) {
    match &snap.update_status {
        AutoUpdateStatus::StagedReady { manifest } => {
            let r = xcr_ui::Button::primary("Restart to update")
                .icon(Icon::Download)
                .compact()
                .show(ui, th)
                .on_hover_text(format!(
                    "Credits {} is ready. {}",
                    manifest.display_version(),
                    manifest.notes
                ));
            if r.clicked() {
                cx.send(UserCommand::ApplyUpdateAndRestart);
            }
            required_notice(ui, th, manifest.required_by_epoch, snap.epoch);
        }
        AutoUpdateStatus::Available { manifest } => {
            let r = xcr_ui::Button::secondary(format!("Update to {}", manifest.display_version()))
                .icon(Icon::Download)
                .compact()
                .show(ui, th);
            if r.clicked() {
                prompt.reopen();
            }
            required_notice(ui, th, manifest.required_by_epoch, snap.epoch);
        }
        AutoUpdateStatus::Downloading {
            display_version,
            required_by_epoch,
        } => {
            StatusChip::new(
                Tone::Info,
                Icon::Download,
                format!("Downloading {display_version}"),
            )
            .show(ui, th);
            required_notice(ui, th, *required_by_epoch, snap.epoch);
        }
        _ => {}
    }
}

/// "Required within 3 days" beside the update control, when the signed manifest says the
/// update must be installed by a set time; the tooltip gives the moment.
fn required_notice(ui: &mut Ui, th: &Theme, required_by_epoch: Option<u64>, current_epoch: u64) {
    let notice = crate::updater::required_update_notice(
        required_by_epoch,
        current_epoch,
        crate::kit::now_unix(),
    );
    if let Some((chip, hint)) = notice {
        StatusChip::new(Tone::Warning, Icon::Timer, chip)
            .show(ui, th)
            .on_hover_text(hint);
    }
}

/// A command palette row with a section breadcrumb subtitle.
fn palette_row(
    ui: &mut Ui,
    th: &Theme,
    icon: Icon,
    title: &str,
    breadcrumb: &str,
    shortcut: Option<&str>,
    selected: bool,
) -> egui::Response {
    let pal = &th.pal;
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.0), Sense::click());
    let p = ui.painter();
    if selected || resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(radius::CONTROL), pal.primary_soft);
    }
    let fg = if selected {
        pal.primary
    } else {
        pal.text_muted
    };
    icon.paint(
        p,
        Pos2::new(rect.left() + 22.0, rect.center().y),
        18.0,
        fg,
        IconStyle::Regular,
    );
    p.text(
        Pos2::new(rect.left() + 44.0, rect.center().y - 8.0),
        Align2::LEFT_CENTER,
        title,
        TextRole::Subhead.font_weighted(Weight::Medium),
        pal.text,
    );
    p.text(
        Pos2::new(rect.left() + 44.0, rect.center().y + 10.0),
        Align2::LEFT_CENTER,
        breadcrumb,
        TextRole::Caption.font(),
        pal.text_muted,
    );
    if let Some(s) = shortcut {
        p.text(
            Pos2::new(rect.right() - space::SM, rect.center().y),
            Align2::RIGHT_CENTER,
            s,
            TextRole::Caption.font(),
            pal.text_muted,
        );
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let label = format!("{title} ({breadcrumb})");
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, &label));
    resp
}

/// How long a toast stays: long enough to read at an unhurried pace (about 180 words a minute,
/// plus a second to notice it), at least 6 s, and at least 10 s when it offers Undo, which also
/// needs time to decide and reach (WCAG 2.2.1, enough time). Capped, so a toast never outstays
/// the screen.
pub(crate) fn toast_duration(text: &str, undo: bool) -> Duration {
    let words = text.split_whitespace().count() as f32;
    let reading = words / 3.0 + 1.0;
    let floor = if undo { 10.0 } else { 6.0 };
    Duration::from_secs_f32(reading.clamp(floor, 15.0))
}

/// The Undo the toast now showing offers, if it offers one: the undo belongs to its own toast,
/// so a later toast never carries an earlier one's Undo.
fn toast_undo(snap: &UiSnapshot) -> Option<crate::backend::Undo> {
    let (_, ok, at) = snap.toast.as_ref()?;
    let (when, undo) = snap.undo?;
    (*ok && when == *at).then_some(undo)
}

/// Offers the way back for `undo`: the same review its card offers (everything that signs is
/// reviewed first, DESIGN.md §1.1), or, if the row isn't in view yet, the place it is listed.
fn run_undo(ctx: &egui::Context, snap: &UiSnapshot, undo: crate::backend::Undo) -> Option<Target> {
    use crate::backend::Undo;
    match undo {
        Undo::CancelSend(id) => match snap.cancellable.pending.iter().find(|p| p.send_id == id) {
            Some(p) => review::request(ctx, crate::cancellable_ui::cancel_review(p)),
            None => {
                return Some(Target::segment(Screen::Pay, 0).card("Pending payments"));
            }
        },
        Undo::CancelCheque(id) => match snap.metered.written.iter().find(|c| c.check_id == id) {
            Some(c) => review::request(ctx, crate::payments_tab::metered::cancel_review(snap, c)),
            None => {
                return Some(Target::segment(Screen::Pay, nav::pay::MORE).card("Metered cheques"));
            }
        },
    }
    None
}

/// The result of the last action: the toast, with Undo where an undo exists (also Ctrl+Z while
/// no text field has the keyboard), or a danger banner when it failed. `ready` is false on the
/// lock and setup screens, where no Undo is offered. Returns where Undo asked to go.
fn show_toast(ctx: &egui::Context, th: &Theme, snap: &UiSnapshot, ready: bool) -> Option<Target> {
    let (msg, ok, ts) = snap.toast.as_ref()?;
    let undo = toast_undo(snap).filter(|_| ready);
    let text = kit::clean(&mask_figures_in_line(msg, snap.hide_figures));
    let shown_for = toast_duration(&text, undo.is_some());
    if ts.elapsed() >= shown_for {
        return None;
    }
    let mut undone = false;
    if undo.is_some() && !review::is_open(ctx) && !ctx.wants_keyboard_input() {
        undone = ctx
            .input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::Z)));
    }
    let width = 520.0_f32.min(ctx.screen_rect().width() - 2.0 * space::XL);
    egui::Area::new(Id::new("bottom_toast_overlay"))
        .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -space::XL))
        .order(egui::Order::Foreground)
        .interactable(undo.is_some())
        .show(ctx, |ui| {
            ui.set_width(width);
            if *ok {
                // The kit's toast colours (an inverted surface) with the text wrapped, so a
                // longer result is read whole, and a real button for Undo.
                let pal = &th.pal;
                let action = Palette::for_mode(!snap.dark_mode).primary;
                egui::Frame::NONE
                    .fill(pal.text)
                    .corner_radius(CornerRadius::same(radius::CONTROL))
                    .shadow(pal.sheet_shadow())
                    .inner_margin(egui::Margin::symmetric(space::MD as i8, space::XS as i8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let undo_w = if undo.is_some() { 96.0 } else { 0.0 };
                            ui.scope(|ui| {
                                ui.set_max_width(ui.available_width() - undo_w);
                                ui.add(
                                    egui::Label::new(TextRole::Body.text(&text).color(pal.surface))
                                        .wrap(),
                                );
                            });
                            if undo.is_some() {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let r = ui
                                        .add(
                                            egui::Button::new(
                                                TextRole::Subhead
                                                    .text("Undo")
                                                    .font(
                                                        TextRole::Subhead
                                                            .font_weighted(Weight::Semibold),
                                                    )
                                                    .color(action),
                                            )
                                            .frame(false)
                                            .min_size(Vec2::new(64.0, 32.0)),
                                        )
                                        .on_hover_text("Undo (Ctrl+Z). You review it first.");
                                    if r.hovered() {
                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    if r.clicked() {
                                        undone = true;
                                    }
                                });
                            }
                        });
                    });
            } else {
                egui::Frame::NONE
                    .fill(th.pal.surface_raised)
                    .corner_radius(CornerRadius::same(radius::CARD))
                    .shadow(th.pal.sheet_shadow())
                    .show(ui, |ui| {
                        let _ = xcr_ui::Banner::danger(&text).show(ui, th);
                    });
            }
        });
    ctx.request_repaint_after(Duration::from_millis(500));
    match undo {
        Some(u) if undone => run_undo(ctx, snap, u),
        _ => None,
    }
}

/// For tests: a [`Cx`] over `snap` that sends to `tx`, with no secrets.
#[cfg(test)]
pub fn with_cx<R>(snap: &UiSnapshot, tx: &Sender<UserCommand>, f: impl FnOnce(&mut Cx) -> R) -> R {
    let pal = Palette::for_mode(snap.dark_mode);
    let host = Host {
        cmd_tx: tx,
        app_dir: Path::new("."),
        secrets: &NoSecrets,
    };
    let mut cx = Cx {
        th: kit::theme(&pal),
        snap,
        host: &host,
        go: None,
        ask_update: false,
    };
    f(&mut cx)
}
