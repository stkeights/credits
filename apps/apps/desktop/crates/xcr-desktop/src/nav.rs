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

//! Where things live in Credits Desktop (`docs/DESIGN.md` §7 and §9): 10 streamlined sidebar
//! destinations (`Ctrl+1` … `Ctrl+9`, `Ctrl+0`), each screen's sections, deep-link aliases,
//! and every destination and action the command palette can jump to with breadcrumb subtitles.

use xcr_ui::Icon;

/// A streamlined sidebar destination (10 total, matching `Ctrl+1` … `Ctrl+9`, `Ctrl+0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Screen {
    Home,
    Activity,
    Pay,
    Trade,
    Grow,
    OtherAssets,
    Together,
    Node,
    Security,
    Settings,
}

impl Screen {
    /// Every sidebar destination, in top-to-bottom order.
    pub const ALL: [Screen; 10] = [
        Screen::Home,
        Screen::Activity,
        Screen::Pay,
        Screen::Trade,
        Screen::Grow,
        Screen::OtherAssets,
        Screen::Together,
        Screen::Node,
        Screen::Security,
        Screen::Settings,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Screen::Home => "Home",
            Screen::Activity => "Activity",
            Screen::Pay => "Pay",
            Screen::Trade => "Trade",
            Screen::Grow => "Grow",
            Screen::OtherAssets => "Other assets",
            Screen::Together => "Together",
            Screen::Node => "Mining and node",
            Screen::Security => "Security and recovery",
            Screen::Settings => "Settings",
        }
    }

    pub const fn icon(self) -> Icon {
        match self {
            Screen::Home => Icon::Home,
            Screen::Activity => Icon::Activity,
            Screen::Pay => Icon::Pay,
            Screen::Trade => Icon::Trade,
            Screen::Grow => Icon::Grow,
            Screen::OtherAssets => Icon::Coins,
            Screen::Together => Icon::Together,
            Screen::Node => Icon::Node,
            Screen::Security => Icon::Security,
            Screen::Settings => Icon::Settings,
        }
    }

    /// One line under the screen title: what this screen is for.
    pub const fn blurb(self) -> &'static str {
        match self {
            Screen::Home => "Your money at a glance, and anything that needs you.",
            Screen::Activity => "Your encrypted payment history, search, and tax report.",
            Screen::Pay => {
                "Send, receive, request, private shielded pool, subscriptions, cash links, cheques, and limited keys."
            }
            Screen::Trade => {
                "Swap tokens at the best price, place orders, trade Bitcoin or Litecoin, or buy for cash."
            }
            Screen::Grow => {
                "Liquidity pools that earn from trades, plus what this computer earned."
            }
            Screen::OtherAssets => {
                "Bitcoin and Litecoin, held by the same recovery phrase. Other coins are not available yet."
            }
            Screen::Together => {
                "Held payments, group pledges, split costs, deeds, endorsements, and proof of ownership."
            }
            Screen::Node => {
                "Earn XCR every 60 seconds, manage network connection, phone link, and offline outbox."
            }
            Screen::Security => {
                "Checkup, recovery phrase, Safety Vault, post-quantum keys, multisig, cold signing, and family safeguards."
            }
            Screen::Settings => {
                "Appearance, accessibility, privacy of figures, updates, shortcuts, licences, and advanced wallet details."
            }
        }
    }

    /// The name used by `--tab NAME` and `XCR_DESKTOP_TAB`.
    pub const fn link(self) -> &'static str {
        match self {
            Screen::Home => "home",
            Screen::Activity => "activity",
            Screen::Pay => "pay",
            Screen::Trade => "trade",
            Screen::Grow => "grow",
            Screen::OtherAssets => "other-assets",
            Screen::Together => "together",
            Screen::Node => "node",
            Screen::Security => "security",
            Screen::Settings => "settings",
        }
    }

    /// The segment labels for screens that use a top segmented control.
    pub const fn segment_labels(self) -> &'static [&'static str] {
        match self {
            Screen::Activity => &ACTIVITY_SEGMENTS,
            Screen::Pay => &PAY_SEGMENTS,
            Screen::Trade => &TRADE_SEGMENTS,
            Screen::Together => &TOGETHER_SEGMENTS,
            Screen::Node => &NODE_SEGMENTS,
            Screen::Security => &SECURITY_SEGMENTS,
            Screen::Settings => &SETTINGS_SEGMENTS,
            _ => &[],
        }
    }
}

/// A sidebar group and its screens.
pub struct Group {
    pub title: &'static str,
    pub screens: &'static [Screen],
}

/// The streamlined 10-destination sidebar, top to bottom.
pub const GROUPS: [Group; 5] = [
    Group {
        title: "Overview",
        screens: &[Screen::Home, Screen::Activity],
    },
    Group {
        title: "Money",
        screens: &[
            Screen::Pay,
            Screen::Trade,
            Screen::Grow,
            Screen::OtherAssets,
        ],
    },
    Group {
        title: "Community",
        screens: &[Screen::Together],
    },
    Group {
        title: "Earn",
        screens: &[Screen::Node],
    },
    Group {
        title: "Account",
        screens: &[Screen::Security, Screen::Settings],
    },
];

/// Pay's segments (including Private shielded pool).
pub const PAY_SEGMENTS: [&str; 5] = ["Send", "Receive", "Request", "Private pool", "More"];
/// Trade's segments.
pub const TRADE_SEGMENTS: [&str; 4] = ["Swap", "Orders", "BTC & LTC", "Cash"];
/// Together's segments (Ownership folded cleanly as the third segment).
pub const TOGETHER_SEGMENTS: [&str; 3] = ["Hold, pledge, burn", "Split costs", "Ownership"];
/// Activity's segments: persistent searchable history and the year's tax report.
pub const ACTIVITY_SEGMENTS: [&str; 2] = ["History", "Tax report"];
/// Mining & Node's segments.
pub const NODE_SEGMENTS: [&str; 2] = ["Mining and proving", "Node"];
/// Settings' segments (Advanced folded cleanly into Settings).
pub const SETTINGS_SEGMENTS: [&str; 2] = ["General", "Advanced"];
/// Security and recovery's segments.
pub const SECURITY_SEGMENTS: [&str; 5] = [
    "Checkup",
    "Payments",
    "Vault & heirs",
    "Keys & cold sign",
    "Family & SOS",
];

/// Pay's segments, by name.
pub mod pay {
    pub const SEND: usize = 0;
    pub const RECEIVE: usize = 1;
    pub const REQUEST: usize = 2;
    pub const PRIVATE_POOL: usize = 3;
    pub const MORE: usize = 4;
}

/// Node & Mining's segments, by name.
pub mod node {
    pub const MINING: usize = 0;
    pub const NODE: usize = 1;
}

/// Settings' segments, by name.
pub mod settings {
    pub const GENERAL: usize = 0;
    pub const ADVANCED: usize = 1;
}

/// Security's segments, by name, so links and tests don't count positions.
pub mod security {
    pub const CHECKUP: usize = 0;
    pub const PAYMENTS: usize = 1;
    pub const SAVINGS: usize = 2;
    pub const KEYS: usize = 3;
    pub const FAMILY: usize = 4;
}

/// A place to go: a screen, for screens with segments which one, and the card to bring into
/// view there (by its title).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub screen: Screen,
    pub segment: Option<usize>,
    /// The title of the card to scroll to, so a search result or a "needs you" row lands on the
    /// card itself rather than the top of a long page.
    pub card: Option<&'static str>,
}

impl Target {
    pub const fn screen(screen: Screen) -> Self {
        Self {
            screen,
            segment: None,
            card: None,
        }
    }

    pub const fn segment(screen: Screen, segment: usize) -> Self {
        Self {
            screen,
            segment: Some(segment),
            card: None,
        }
    }

    /// The same place, with the card titled `title` brought into view.
    pub const fn card(self, title: &'static str) -> Self {
        Self {
            card: Some(title),
            ..self
        }
    }

    /// Section breadcrumb shown as a subtitle in the command palette (e.g. `"Security · Keys & cold sign"`).
    pub fn breadcrumb(self) -> String {
        let base = self.screen.label();
        let seg_name = self
            .segment
            .and_then(|i| self.screen.segment_labels().get(i).copied());
        match seg_name {
            Some(seg) => format!("{base} \u{00b7} {seg}"),
            None => base.to_owned(),
        }
    }
}

/// Platform-appropriate command shortcut label (`⌘K` on macOS, `Ctrl+K` elsewhere).
pub fn shortcut_label(key: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("\u{2318}{key}")
    } else {
        format!("Ctrl+{key}")
    }
}

/// Keycap displayed inside the top-bar search box (`⌘K` on macOS, `Ctrl+K` elsewhere).
pub const fn search_keycap() -> &'static str {
    if cfg!(target_os = "macos") {
        "\u{2318}K"
    } else {
        "Ctrl+K"
    }
}

/// Platform-aware shortcut for `Shift + command + key`.
pub fn shift_shortcut_label(key: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("\u{2318}Shift+{key}")
    } else {
        format!("Ctrl+Shift+{key}")
    }
}

/// Where a deep-link name (`--tab NAME`, `XCR_DESKTOP_TAB`) opens. Earlier tab names keep
/// working seamlessly after IA streamlining.
pub fn from_link(name: &str) -> Option<Target> {
    let name = name.trim().to_ascii_lowercase();
    let t = match name.as_str() {
        "wallet" | "home" | "earnings" => Target::screen(Screen::Home),
        "send" => Target::segment(Screen::Pay, pay::SEND),
        "receive" => Target::segment(Screen::Pay, pay::RECEIVE),
        "request" | "invoices" => Target::segment(Screen::Pay, pay::REQUEST),
        "shielded" | "private" | "private-pool" => Target::segment(Screen::Pay, pay::PRIVATE_POOL),
        "subscriptions" | "mandates" => {
            Target::segment(Screen::Pay, pay::MORE).card(crate::subscriptions_tab::TITLE)
        }
        "exchange" | "swap" => Target::segment(Screen::Trade, 0),
        "orders" => Target::segment(Screen::Trade, 1),
        "coins" | "cross-chain" => Target::segment(Screen::Trade, 2),
        "cash" => Target::segment(Screen::Trade, 3),
        "vault" => Target::segment(Screen::Security, security::SAVINGS).card("Safety Vault"),
        "pools" => Target::screen(Screen::Grow),
        "split" => Target::segment(Screen::Together, 1),
        "ownership" | "deeds" => Target::segment(Screen::Together, 2),
        "tax" | "tax-report" => Target::segment(Screen::Activity, 1),
        "mining" => Target::segment(Screen::Node, node::MINING),
        "node" => Target::segment(Screen::Node, node::NODE),
        "recovery" | "checkup" => Target::segment(Screen::Security, security::CHECKUP),
        "daily-limit" => Target::segment(Screen::Security, security::PAYMENTS)
            .card(crate::daily_limit_card::TITLE),
        "safeguards" | "shield" => Target::segment(Screen::Security, security::PAYMENTS),
        "heirs" | "estate" | "legacy" => Target::segment(Screen::Security, security::SAVINGS),
        "keys" | "key-rotation" | "pq-keys" => {
            Target::segment(Screen::Security, security::KEYS).card(crate::key_rotation_tab::TITLE)
        }
        "multisig" => {
            Target::segment(Screen::Security, security::KEYS).card(crate::multisig_tab::TITLE)
        }
        "cold-sign" | "watch-only" => {
            Target::segment(Screen::Security, security::KEYS).card(crate::cold_sign_tab::TITLE)
        }
        "family" => Target::segment(Screen::Security, security::FAMILY),
        "advanced" => Target::segment(Screen::Settings, settings::ADVANCED),
        other => {
            return Screen::ALL
                .into_iter()
                .find(|s| s.link() == other)
                .map(Target::screen);
        }
    };
    Some(t)
}

/// The screen to open at start: `--tab NAME` (or `--tab=NAME`) on the command line, else
/// `XCR_DESKTOP_TAB`, else Home.
pub fn initial_target(args: &[String], env: Option<&str>) -> Target {
    let mut it = args.iter();
    let mut from_args = None;
    while let Some(a) = it.next() {
        if let Some(v) = a.strip_prefix("--tab=") {
            from_args = Some(v.to_owned());
        } else if a == "--tab" {
            from_args = it.next().cloned();
        }
    }
    from_args
        .as_deref()
        .or(env)
        .and_then(from_link)
        .unwrap_or(Target::screen(Screen::Home))
}

/// Something the command palette can do besides opening a screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Go(Target),
    ToggleHideBalances,
    Lock,
    ToggleTheme,
    ToggleEarning,
    ToggleSidebar,
    CheckForUpdates,
    ShowHelp,
}

impl Action {
    /// Breadcrumb subtitle shown in the command palette.
    pub fn breadcrumb(self) -> String {
        match self {
            Self::Go(t) => t.breadcrumb(),
            Self::ShowHelp => String::from("Help"),
            _ => String::from("Quick action"),
        }
    }
}

/// A command palette entry: what it's called, other words people might type, an icon, and
/// its keyboard shortcut if it has one.
pub struct Command {
    pub title: &'static str,
    pub keywords: &'static str,
    pub icon: Icon,
    pub action: Action,
    pub shortcut: Option<&'static str>,
}

const fn go(title: &'static str, keywords: &'static str, icon: Icon, target: Target) -> Command {
    Command {
        title,
        keywords,
        icon,
        action: Action::Go(target),
        shortcut: None,
    }
}

const fn act(
    title: &'static str,
    keywords: &'static str,
    icon: Icon,
    action: Action,
    shortcut: Option<&'static str>,
) -> Command {
    Command {
        title,
        keywords,
        icon,
        action,
        shortcut,
    }
}

/// Actions and sections the palette offers on top of the screens themselves.
pub const COMMANDS: &[Command] = &[
    go(
        "Send XCR",
        "pay transfer money",
        Icon::Send,
        Target::segment(Screen::Pay, pay::SEND),
    ),
    go(
        "Send another token",
        "token usdx transfer convert",
        Icon::Coins,
        Target::segment(Screen::Pay, pay::SEND),
    ),
    go(
        "Send a drop",
        "gift link friends claim",
        Icon::Share,
        Target::segment(Screen::Pay, pay::SEND),
    ),
    go(
        "Pending payments",
        "cancel cancellable window not final",
        Icon::Pending,
        Target::segment(Screen::Pay, pay::SEND),
    ),
    go(
        "Receive XCR",
        "address qr code handle deposit",
        Icon::Receive,
        Target::segment(Screen::Pay, pay::RECEIVE),
    ),
    go(
        "Claim a drop or held payment",
        "redeem gift code",
        Icon::Download,
        Target::segment(Screen::Pay, pay::RECEIVE),
    ),
    go(
        "Claim an @handle",
        "username name register",
        Icon::Contacts,
        Target::segment(Screen::Pay, pay::RECEIVE),
    ),
    go(
        "Request money with an invoice",
        "dollars euros invoice bill local currency",
        Icon::Request,
        Target::segment(Screen::Pay, pay::REQUEST),
    ),
    go(
        "Pay buttons",
        "website shop checkout merchant",
        Icon::Merchant,
        Target::segment(Screen::Pay, pay::REQUEST),
    ),
    go(
        "Private shielded pool",
        "zk shielded private pool deposit unshield spend viewing keys fvk ivk innocence",
        Icon::Hide,
        Target::segment(Screen::Pay, pay::PRIVATE_POOL),
    ),
    go(
        "Viewing keys (FVK and IVK)",
        "audit fvk ivk xcrfvk1 xcrivk1 shielded viewing key",
        Icon::Show,
        Target::segment(Screen::Pay, pay::PRIVATE_POOL).card("Viewing keys"),
    ),
    go(
        "Proof of Innocence",
        "innocent payment clean set compliance zk shielded",
        Icon::Security,
        Target::segment(Screen::Pay, pay::PRIVATE_POOL).card("Proof of Innocence"),
    ),
    go(
        "Subscriptions and mandates",
        "recurring subscription mandate auto pay schedule xcrsubs1",
        Icon::Timer,
        Target::segment(Screen::Pay, pay::MORE).card(crate::subscriptions_tab::TITLE),
    ),
    go(
        "Pre-signed transfers",
        "lane offline sign ahead schedule",
        Icon::Pending,
        Target::segment(Screen::Pay, pay::MORE).card("Pre-signed transfers"),
    ),
    go(
        "Send on a date",
        "dated pre-signed later not before schedule future",
        Icon::Timer,
        Target::segment(Screen::Pay, pay::MORE).card("Pre-signed transfers"),
    ),
    go(
        "Limited keys",
        "app script spending limit key",
        Icon::Key,
        Target::segment(Screen::Pay, pay::MORE).card("Limited keys"),
    ),
    go(
        "Covered fees",
        "pay someone's fee sponsor",
        Icon::Coins,
        Target::segment(Screen::Pay, pay::MORE).card("Fee covered by someone else"),
    ),
    go(
        "Cash links",
        "send money as a link pin claim voucher take back",
        Icon::Link,
        Target::segment(Screen::Pay, pay::MORE).card("Cash links"),
    ),
    go(
        "Pay a Lightning invoice",
        "lightning bolt11 lnbc invoice bitcoin sats pay for someone preimage proof",
        Icon::Fast,
        Target::segment(Screen::Pay, pay::MORE).card(crate::lightning_tab::TITLE),
    ),
    go(
        "Metered cheques",
        "meter fuel charging taxi reading cheque cash",
        Icon::Timer,
        Target::segment(Screen::Pay, pay::MORE).card("Metered cheques"),
    ),
    go(
        "Trading keys",
        "trading app bot price band limited key",
        Icon::Key,
        Target::segment(Screen::Pay, pay::MORE).card("Limited keys"),
    ),
    go(
        "Swap tokens",
        "exchange convert buy sell",
        Icon::Swap,
        Target::segment(Screen::Trade, 0),
    ),
    go(
        "Do several trades at once",
        "bundle all or nothing",
        Icon::Bundle,
        Target::segment(Screen::Trade, 0),
    ),
    go(
        "Place an order",
        "limit order book bid ask",
        Icon::Trade,
        Target::segment(Screen::Trade, 1),
    ),
    go(
        "Trade Bitcoin or Litecoin",
        "bitcoin cross-chain atomic htlc",
        Icon::Link,
        Target::segment(Screen::Trade, 2),
    ),
    go(
        "Buy or sell for cash",
        "bank transfer p2p fiat",
        Icon::Bank,
        Target::segment(Screen::Trade, 3),
    ),
    go(
        "Move money into the Safety Vault",
        "savings protect vault deposit withdraw 24h",
        Icon::Vault,
        Target::segment(Screen::Security, security::SAVINGS).card("Safety Vault"),
    ),
    go(
        "Add to a pool",
        "liquidity pool earn fees grow",
        Icon::Invest,
        Target::screen(Screen::Grow),
    ),
    go(
        "Hold a payment for someone",
        "held escrow claim take back",
        Icon::Held,
        Target::segment(Screen::Together, 0).card("Held payments"),
    ),
    go(
        "Group pledges",
        "pool goal crowdfund",
        Icon::Pledge,
        Target::segment(Screen::Together, 0).card("Group pledges"),
    ),
    go(
        "Split costs with friends",
        "group tab share bill settle owe",
        Icon::Together,
        Target::segment(Screen::Together, 1),
    ),
    go(
        "Pledges paid in stages",
        "milestone veto stages crowdfund stop",
        Icon::Pledge,
        Target::segment(Screen::Together, 0).card("Pledges paid in stages"),
    ),
    go(
        "Issue a warranty card",
        "warranty guarantee deed shop sale customer claim void",
        Icon::Deed,
        Target::segment(Screen::Pay, pay::REQUEST).card(crate::warranty_tab::ISSUE_TITLE),
    ),
    go(
        "Warranties you hold",
        "warranty guarantee card check claim deed receipt",
        Icon::Deed,
        Target::segment(Screen::Activity, 0).card(crate::warranty_tab::HELD_TITLE),
    ),
    go(
        "Burn with a receipt",
        "burn destroy receipt",
        Icon::Receipt,
        Target::segment(Screen::Together, 0).card("Burn receipts"),
    ),
    go(
        "Deeds and endorsements",
        "deed certificate endorse ownership",
        Icon::Deed,
        Target::segment(Screen::Together, 2),
    ),
    go(
        "Prove this wallet is yours",
        "exchange challenge proof ownership",
        Icon::Ownership,
        Target::segment(Screen::Together, 2),
    ),
    go(
        "Who can pay you",
        "deposit filter block ownership",
        Icon::Filter,
        Target::segment(Screen::Together, 2),
    ),
    go(
        "Tax report",
        "tax csv records spreadsheet export gains cost basis fifo average",
        Icon::Report,
        Target::segment(Screen::Activity, 1),
    ),
    go(
        "Power and GPU",
        "cpu eco max gpu boost mining",
        Icon::Earn,
        Target::segment(Screen::Node, node::MINING),
    ),
    go(
        "Switch network",
        "practice mainnet testnet node",
        Icon::Network,
        Target::segment(Screen::Node, node::NODE),
    ),
    go(
        "Use this computer from your phone",
        "phone mobile pair qr code node port lan wifi rewards earn to phone wallet key",
        Icon::Node,
        Target::segment(Screen::Node, node::NODE).card(crate::phone_link_tab::TITLE),
    ),
    go(
        "Outbox",
        "offline waiting send later pass on relay forward queue retry",
        Icon::Upload,
        Target::segment(Screen::Node, node::NODE).card(crate::outbox_tab::TITLE),
    ),
    go(
        "Move to mainnet when it opens",
        "mainnet launch open automatic switch real xcr",
        Icon::Network,
        Target::segment(Screen::Node, node::NODE).card("Network"),
    ),
    go(
        "Things that need you",
        "to do needs attention review urgent",
        Icon::Notifications,
        Target::screen(Screen::Home).card("Needs you"),
    ),
    go(
        "Security checkup",
        "check safe done what's left",
        Icon::Security,
        Target::segment(Screen::Security, security::CHECKUP).card("Checkup"),
    ),
    go(
        "Show recovery phrase",
        "words backup seed 24",
        Icon::Phrase,
        Target::segment(Screen::Security, security::CHECKUP).card("Recovery phrase"),
    ),
    go(
        "Change password",
        "add set password passphrase unlock encrypt",
        Icon::Lock,
        Target::segment(Screen::Security, security::CHECKUP).card("Password"),
    ),
    go(
        "Metal plate backup",
        "steel plate stamp engrave numbers fire backup century xcrcentury1",
        Icon::Phrase,
        Target::segment(Screen::Security, security::CHECKUP).card("Metal plate backup"),
    ),
    go(
        "Post-quantum keys and key rotation",
        "pq key rotation slh-dsa-256s ml-dsa-87 fors escape key",
        Icon::Key,
        Target::segment(Screen::Security, security::KEYS).card(crate::key_rotation_tab::TITLE),
    ),
    go(
        "Multisig accounts",
        "multisig m-of-n xcrmsig1 shared account co-sign",
        Icon::Together,
        Target::segment(Screen::Security, security::KEYS).card(crate::multisig_tab::TITLE),
    ),
    go(
        "Cold signing and watch-only",
        "air-gapped offline cold sign watch-only xcrwatch1 xcrunsigned2 xcrsigned2",
        Icon::Security,
        Target::segment(Screen::Security, security::KEYS).card(crate::cold_sign_tab::TITLE),
    ),
    go(
        "Daily spending limit",
        "daily limit spending cap pocket 250 cooldown 24h",
        Icon::Wallet,
        Target::segment(Screen::Security, security::PAYMENTS).card(crate::daily_limit_card::TITLE),
    ),
    go(
        "Scam shield",
        "co-pilot copilot hold new recipient cancel code trusted",
        Icon::Security,
        Target::segment(Screen::Security, security::PAYMENTS).card("Scam shield settings"),
    ),
    go(
        "Contacts and check words",
        "address book look-alike verify",
        Icon::Contacts,
        Target::segment(Screen::Security, security::PAYMENTS).card("Contacts"),
    ),
    go(
        "Budgets",
        "envelope monthly limit spending",
        Icon::Coins,
        Target::segment(Screen::Security, security::PAYMENTS).card("Budgets"),
    ),
    go(
        "Legacy plan",
        "heirs inheritance inactive heartbeat",
        Icon::Family,
        Target::segment(Screen::Security, security::SAVINGS).card("Legacy plan"),
    ),
    go(
        "Estate cards",
        "estate seal heir inheritance cards claim",
        Icon::Deed,
        Target::segment(Screen::Security, security::SAVINGS).card("Estate cards"),
    ),
    go(
        "Backup shares",
        "split recovery phrase trusted people shamir",
        Icon::Phrase,
        Target::segment(Screen::Security, security::SAVINGS).card("Backup shares"),
    ),
    go(
        "People I look after",
        "co-pilot copilot guardian ward family watch sos",
        Icon::Family,
        Target::segment(Screen::Security, security::FAMILY).card("People I look after"),
    ),
    go(
        "Family pockets",
        "child pocket money allowance parent",
        Icon::Family,
        Target::segment(Screen::Security, security::FAMILY).card("Family pockets"),
    ),
    go(
        "Silent SOS",
        "duress guardian alert courier emergency",
        Icon::Support,
        Target::segment(Screen::Security, security::FAMILY).card("Silent SOS"),
    ),
    go(
        "Wallet details (Advanced)",
        "advanced full id authentication key release key data folder",
        Icon::Advanced,
        Target::segment(Screen::Settings, settings::ADVANCED).card("Wallet details"),
    ),
    go(
        "Licences",
        "open source fonts icons",
        Icon::Info,
        Target::segment(Screen::Settings, settings::GENERAL),
    ),
    act(
        "Help and keyboard shortcuts",
        "help guide support shortcuts accessibility",
        Icon::Support,
        Action::ShowHelp,
        None,
    ),
    act(
        "Hide or show balances",
        "privacy figures",
        Icon::Hide,
        Action::ToggleHideBalances,
        Some("Shift+H"),
    ),
    act(
        "Lock wallet",
        "password",
        Icon::Lock,
        Action::Lock,
        Some("L"),
    ),
    act(
        "Switch light or dark",
        "theme appearance dark mode",
        Icon::Settings,
        Action::ToggleTheme,
        None,
    ),
    act(
        "Pause or resume earning",
        "mining stop start",
        Icon::Earn,
        Action::ToggleEarning,
        None,
    ),
    act(
        "Collapse or expand the sidebar",
        "menu navigation",
        Icon::Advanced,
        Action::ToggleSidebar,
        Some("B"),
    ),
    act(
        "Check for updates",
        "update version",
        Icon::Refresh,
        Action::CheckForUpdates,
        None,
    ),
];

/// `Ctrl+1` … `Ctrl+9`, `Ctrl+0` (`⌘1` … `⌘9`, `⌘0` on macOS) open all 10 sidebar destinations.
pub fn screen_shortcut(screen: Screen) -> Option<String> {
    let i = Screen::ALL.iter().position(|s| *s == screen)?;
    let digit = match i {
        0..=8 => (i + 1).to_string(),
        9 => String::from("0"),
        _ => return None,
    };
    Some(shortcut_label(&digit))
}

/// Formats a command's shortcut key (`"Shift+H"`, `"L"`, `"B"`) with the platform modifier.
pub fn format_command_shortcut(key: &str) -> String {
    if let Some(rest) = key.strip_prefix("Shift+") {
        shift_shortcut_label(rest)
    } else {
        shortcut_label(key)
    }
}

/// Whether every word of `query` appears in `text` (case-insensitive).
pub fn matches(query: &str, text: &str) -> bool {
    let text = text.to_lowercase();
    query
        .split_whitespace()
        .all(|w| text.contains(&w.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_earlier_tab_names_still_open_the_right_place() {
        for (name, screen) in [
            ("wallet", Screen::Home),
            ("send", Screen::Pay),
            ("exchange", Screen::Trade),
            ("vault", Screen::Security),
            ("pools", Screen::Grow),
            ("advanced", Screen::Settings),
            ("together", Screen::Together),
            ("ownership", Screen::Together),
            ("mining", Screen::Node),
            ("node", Screen::Node),
            ("shielded", Screen::Pay),
            ("multisig", Screen::Security),
            ("cold-sign", Screen::Security),
            ("subscriptions", Screen::Pay),
        ] {
            assert_eq!(from_link(name).map(|t| t.screen), Some(screen), "{name}");
        }
    }

    #[test]
    fn every_screen_has_a_link_name_shortcut_and_group() {
        assert_eq!(Screen::ALL.len(), 10);
        for s in Screen::ALL {
            assert_eq!(from_link(s.link()).map(|t| t.screen), Some(s));
            assert!(screen_shortcut(s).is_some(), "{s:?} has no shortcut");
            let n = GROUPS.iter().filter(|g| g.screens.contains(&s)).count();
            assert_eq!(n, 1, "{s:?} is in {n} groups");
        }
    }

    #[test]
    fn the_command_line_wins_over_the_environment() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            initial_target(&args(&["--tab", "trade"]), Some("vault")).screen,
            Screen::Trade
        );
        assert_eq!(
            initial_target(&args(&["--tab=node"]), None).screen,
            Screen::Node
        );
        assert_eq!(initial_target(&[], Some("vault")).screen, Screen::Security);
        assert_eq!(initial_target(&[], Some("nonsense")).screen, Screen::Home);
    }
}
