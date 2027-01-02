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

//! A believable, fully offline wallet for UI screenshots and the preview's demo mode
//! (`XCR_MOBILE_DEMO=1`). Nothing here touches the network or a real key.

use std::collections::VecDeque;
use std::time::Instant;

use xcr_primitives::{Address, Amount, Hash32, PendingWithdrawal, VaultState};
use xcr_sdk::{AtomicSwapOffer, CredScript};
use xcr_wallet::atomic_swaps::{AtomicSwapSnapshot, HtlcView};
use xcr_wallet::fiat_escrow::{
    LocalFiatEscrow, P2pFiatSnapshot, default_community_mediator_pubkey,
};

use super::market::{MarketAsset, MarketSnapshot, OrderRow, PoolView};
use super::state::{Activity, Appearance, Snapshot};

/// Lightning invoices paid through someone who has Lightning, from both sides.
pub mod lightning;
/// The tax report.
mod tax;
mod tills;
/// A group splitting costs and pledges paid in stages.
mod together_more;
/// Warranty cards held and issued.
mod warranty;

fn id(b: u8) -> Hash32 {
    Hash32([b; 32])
}

/// What the demo's signed offers and codes commit to: the practice network, which the demo
/// wallet is on (`Snapshot::default`, and the practice node in its endpoint).
pub fn demo_chain() -> xcr_primitives::ChainDomain {
    super::net::Network::Testnet.profile().chain_domain()
}

fn xcr(whole: u64, frac_micros: u64) -> Amount {
    let per_micro = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
    Amount::from_bits(
        u128::from(whole) * xcr_primitives::BITS_PER_CREDIT + u128::from(frac_micros) * per_micro,
    )
}

/// Cross-chain offers from others and one of ours, an outgoing swap, cash offers, and two
/// cash trades: one we're buying (waiting for us to pay) and one we're selling.
fn demo_p2p(seed: &[u8; 32]) -> (AtomicSwapSnapshot, P2pFiatSnapshot) {
    let expiry = 4_000_000_000;
    let offer = |s: u8, xcr_whole: u64, asset: &str, amount: &str| {
        let (_, hl) = xcr_sdk::generate_htlc_secret(&[s; 32]);
        AtomicSwapOffer::sign_new(
            &demo_chain(),
            &[s; 32],
            xcr(xcr_whole, 0),
            asset,
            amount,
            hl,
            7_200,
            expiry,
        )
        .expect("demo offer")
    };
    let mine = |hl_seed: u8| {
        let (_, hl) = xcr_sdk::generate_htlc_secret(&[hl_seed; 32]);
        AtomicSwapOffer::sign_new(
            &demo_chain(),
            seed,
            xcr(120, 0),
            "ETH",
            "0.035",
            hl,
            7_200,
            expiry,
        )
        .expect("demo offer")
    };
    let me = xcr_sdk::account_keypair(seed);
    let swaps = AtomicSwapSnapshot {
        offers: vec![
            offer(0x41, 25, "BTC", "0.00025"),
            offer(0x42, 400, "USDC-BASE", "380.00"),
            offer(0x43, 80, "LN-BTC", "0.0008"),
            mine(0x44),
        ],
        htlcs: vec![HtlcView {
            escrow_id: id(0x50),
            sender: me.address(),
            recipient: Address::from_bytes([0x41; 32]),
            amount: xcr(25, 0),
            hashlock: id(0x51),
            expiry_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                + 95 * 60,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        }],
        ..Default::default()
    };

    let fiat_offer = |s: u8, xcr_whole: u64, rail: &str, price: &str| {
        AtomicSwapOffer::sign_new(
            &demo_chain(),
            &[s; 32],
            xcr(xcr_whole, 0),
            rail,
            price,
            id(s),
            86_400,
            expiry,
        )
        .expect("demo offer")
    };
    let seller = xcr_sdk::account_keypair(&[0x61; 32]);
    let buyer = xcr_sdk::account_keypair(&[0x62; 32]);
    let escrow = |buyer: &xcr_crypto::Keypair,
                  seller: &xcr_crypto::Keypair,
                  n: u8,
                  trade: u64,
                  label: &str| {
        let med = default_community_mediator_pubkey();
        LocalFiatEscrow {
            vault_id: id(n),
            script_uri: CredScript::two_of_three_escrow(
                buyer.public_key(),
                seller.public_key(),
                med,
            )
            .to_uri(),
            seller_address: seller.address(),
            buyer_address: buyer.address(),
            buyer_pubkey: buyer.public_key(),
            seller_pubkey: seller.public_key(),
            mediator_pubkey: med,
            trade_xcr: xcr(trade, 0),
            seller_bond_xcr: xcr(trade * 15 / 100, 0),
            fiat_label: label.into(),
            buyer_cosig_hex: String::new(),
            settled: false,
        }
    };
    let fiat = P2pFiatSnapshot {
        fiat_offers: vec![
            fiat_offer(0x63, 150, "FIAT:AUD:PayID", "225.00 AUD"),
            fiat_offer(0x64, 60, "FIAT:EUR:SEPA", "55.00 EUR"),
        ],
        escrows: vec![
            escrow(&buyer, &me, 0x71, 40, "XCR-4471"),
            escrow(&me, &seller, 0x70, 100, "XCR-2093"),
        ],
        my_completed_trades: 1,
        network_trade_endorsements: vec![(xcr_sdk::account_keypair(&[0x63; 32]).address(), 3)],
    };
    (swaps, fiat)
}

/// An unlocked, synced wallet with tokens, pools, open orders and a pending vault withdrawal.
pub fn demo_snapshot(appearance: Appearance) -> Snapshot {
    let seed = [0x5a; 32];
    let me = xcr_sdk::account_keypair(&seed).address();
    let other = Address::from_bytes([0x33; 32]);

    let assets = vec![
        MarketAsset {
            asset_id: id(1),
            ticker: "SUN".into(),
            total_supply: 1_000_000,
            decimals: 0,
            owner_balance: 420,
        },
        MarketAsset {
            asset_id: id(2),
            ticker: "KOI".into(),
            total_supply: 50_000,
            decimals: 0,
            owner_balance: 18,
        },
        MarketAsset {
            asset_id: id(3),
            ticker: "MAPLE".into(),
            total_supply: 2_000_000,
            decimals: 0,
            owner_balance: 0,
        },
    ];
    let pools = vec![
        PoolView {
            asset_id: id(1),
            ticker: "SUN".into(),
            reserve_xcr: xcr(12_500, 0),
            reserve_asset: 250_000,
            total_lp_shares: 55_900,
        },
        PoolView {
            asset_id: id(2),
            ticker: "KOI".into(),
            reserve_xcr: xcr(3_200, 0),
            reserve_asset: 1_600,
            total_lp_shares: 2_262,
        },
    ];
    let per_micro = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
    let order = |n: u8, maker, asset, sell, units: u64, price_micros: u128| {
        let price = price_micros * per_micro;
        OrderRow {
            order_id: Hash32([n; 32]),
            maker,
            asset_id: id(asset),
            is_sell_asset: sell,
            remaining_units: units,
            price_bits_per_unit: price,
            escrowed_xcr: Amount::from_bits(u128::from(units) * price),
        }
    };
    let orders = vec![
        order(10, other, 1, true, 900, 52_000),
        order(11, other, 1, true, 1_500, 54_500),
        order(12, other, 1, false, 700, 48_000),
        order(13, other, 1, false, 2_000, 46_000),
        order(14, me, 1, false, 100, 45_000),
        order(15, me, 2, true, 5, 2_100_000),
    ];

    let mut vault = VaultState::new(xcr(250, 0), 86_400_000, 2, Hash32::ZERO);
    vault.next_withdrawal_id = 2;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    vault.pending.push(PendingWithdrawal {
        id: 1,
        destination: me,
        amount: xcr(40, 0),
        unlock_at_ms: now_ms + 15 * 3_600_000 + 20 * 60_000,
    });

    // Minutes ago: two today, the rest over the last few days.
    let now = now_ms / 1000;
    let activity: VecDeque<Activity> = [
        ("Received a private payment of 12.5 XCR", true, 12),
        ("Swapped 8.00 XCR for 200 SUN", true, 95),
        ("Sent 3 XCR to @maya", true, 26 * 60),
        (
            "Couldn't send to address:9f2c41aa0b7e: isn't a registered address.",
            false,
            27 * 60,
        ),
        ("Received +100 XCR", true, 3 * 24 * 60),
    ]
    .into_iter()
    .map(|(t, ok, mins)| Activity {
        text: t.into(),
        ok,
        at_unix: now.saturating_sub(mins * 60),
    })
    .collect();

    let (swaps, fiat) = demo_p2p(&seed);
    // Lightning payments, and their locks beside the swaps' (`demo/lightning.rs`).
    let (lightning, ln_locks) = lightning::demo_lightning(me);
    let swaps = AtomicSwapSnapshot {
        htlcs: [swaps.htlcs.clone(), ln_locks].concat(),
        ..swaps
    };

    Snapshot {
        initialized: true,
        trade_key_hex: xcr_wallet::fiat_escrow::my_trade_pubkey_hex(&seed),
        watch_key_hex: super::home_node::watch_key_hex(
            &xcr_sdk::account_keypair(&seed).public_key(),
        ),
        home_node: demo_home_node(me),
        lightning,
        swaps,
        fiat,
        locked: false,
        backup_confirmed: true,
        appearance,
        address: me,
        short_address: me.short_hex(),
        full_address_hex: Hash32(me.0).to_hex(),
        stealth_uri: xcr_sdk::stealth_keypair(&seed).meta_address().to_uri(),
        handle: "@sam.xcr".into(),
        device_bound: true,
        biometric: Some(super::secure::Biometric::FaceId),
        biometric_unlock: true,
        balance: xcr(1_284, 520_000),
        vault,
        market: MarketSnapshot::new(assets, pools, orders),
        online: true,
        endpoint: "203.0.113.11:9501".into(),
        epoch: 48_211,
        last_sync: Some(Instant::now()),
        activity,
        ownership: demo_ownership(me),
        together: demo_together(me),
        group_tabs: together_more::demo_group_tabs(me),
        milestones: together_more::demo_milestones(me),
        offline: demo_offline(me),
        outbox: demo_outbox(me),
        family: demo_family(),
        guardian: xcr_wallet::guardian::GuardianView {
            status: xcr_wallet::guardian::GuardianStatus::Ready {
                generation: 1,
                signatures_left: 1_021,
            },
            record: None,
        },
        cancellable: demo_cancellable(me),
        cash_links: demo_cash_links(me),
        metered: demo_metered(me),
        trade_keys: demo_trade_keys(me),
        tax: tax::demo_tax(me, super::net::Network::Testnet),
        shield: demo_shield(me, &seed),
        estate: demo_estate(other),
        sos: demo_sos(other),
        tills: tills::demo_tills(me),
        warranty: warranty::demo_warranties(me, super::net::Network::Testnet),
        private_pool: {
            let eng = xcr_wallet::shielded_pool_engine::ShieldedPoolEngine::from_network_seed(
                &seed,
                super::net::Network::Testnet.profile(),
                None,
                None,
            );
            super::controller::private_pool::PrivatePoolView {
                synced: true,
                balance: xcr(120, 0),
                note_count: 2,
                private_address: eng.shielded_address_uri(),
                fvk_uri: eng.fvk_uri(),
                ivk_uri: eng.ivk_uri(),
                last_proof_hex: String::new(),
                last_accepted_summary: None,
            }
        },
        key_upgrade: super::controller::key_upgrade::KeyUpgradeView {
            synced: true,
            active_scheme: String::from("Hybrid (ML-DSA-65)"),
            generation: 0,
            has_escape_key: false,
            escape_signed_only: false,
            escape_root_short: None,
            escape_uses_remaining: None,
        },
        subscriptions: super::controller::subscriptions::SubscriptionsView {
            loaded: true,
            mandates: vec![xcr_sdk::SubscriptionMandate {
                id: 1,
                label: String::from("Cloud backup"),
                recipient: String::from("@maya.xcr"),
                amount: xcr(5, 0),
                interval_secs: 30 * 86_400,
                next_due_unix: now,
                completed_cycles: 2,
                active: true,
            }],
            last_mandate_id: None,
        },
        multisig: super::controller::multisig::MultisigView {
            my_signing_key_hex: xcr_wallet::cold_signing::cli_export_watch_pubkey_hex_with_seed(
                &seed,
            )
            .1,
            created_policy: None,
            signed_share_uri: None,
            combined_reply_uri: None,
        },
        cold_sign: super::controller::cold_sign::ColdSignView {
            watch_descriptor_uri: xcr_wallet::watch_only::cli_export_watch_descriptor_with_seed(
                &seed,
                Some("@sam.xcr"),
            ),
            inspected_summary: None,
            prepared_request_uri: None,
            prepared_bundle_text: None,
            signed_reply_uri: None,
        },
        ..Snapshot::default()
    }
}

/// Your computer: Credits Desktop on the home Wi-Fi, answering.
fn demo_home_node(me: Address) -> super::home_node::HomeNodeView {
    let addr: std::net::SocketAddr = "192.168.1.20:9501".parse().expect("a socket address");
    super::home_node::HomeNodeView {
        scope: Some((me, super::net::Network::Testnet)),
        computer: vec![addr],
        reachable: Some(addr),
    }
}

/// The Family screen: one child's account with some spending.
fn demo_family() -> xcr_wallet::family::FamilyView {
    use xcr_wallet::family::{AccountView, FamilySpend, FamilyView};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    FamilyView {
        children: vec![AccountView {
            session_id: id(60),
            name: "Maya".into(),
            other: Address::from_bytes([61; 32]),
            cap: xcr(20, 0),
            expiry_unix: now + 23 * 86_400,
            version: 1,
            spent: Some(xcr(7, 1_000)),
            revoked: false,
            recent: vec![
                FamilySpend {
                    to: Address::from_bytes([62; 32]),
                    amount: xcr(4, 500_000),
                    fee: Amount::from_bits(500),
                    unix: now - 2 * 3_600,
                },
                FamilySpend {
                    to: Address::from_bytes([63; 32]),
                    amount: xcr(2, 499_000),
                    fee: Amount::from_bits(500),
                    unix: now - 3 * 86_400,
                },
            ],
            code: "xcrlimitkey1_00".into(),
        }],
        ..FamilyView::default()
    }
}

/// A ticket held, an endorsement received and one issued, for the deeds and endorsements screen.
fn demo_ownership(
    me: Address,
) -> xcr_wallet::ownership_panel::OwnershipSnapshot<(Address, super::net::Network)> {
    use xcr_wallet::{DeedView, EndorsementView, WalletHoldings};
    let venue = Address::from_bytes([0x44; 32]);
    let auditor = Address::from_bytes([0x55; 32]);
    let endorsement = |id: u8, endorser, subject, schema: &str| EndorsementView {
        id: Hash32::from_bytes([id; 32]),
        endorser,
        subject,
        schema: schema.into(),
        claim_commitment: Hash32::ZERO,
        expiry_unix: 0,
        revoked: false,
    };
    xcr_wallet::ownership_panel::OwnershipSnapshot {
        loaded_for: Some((me, super::net::Network::Testnet)),
        holdings: WalletHoldings {
            deeds: vec![DeedView {
                id: Hash32::from_bytes([0x71; 32]),
                issuer: venue,
                holder: me,
                collection: "EXPO-2027".into(),
                title: "Row A, Seat 12".into(),
                content_hash: xcr_sdk::deed_content_hash("Expo 2027, 3 March, Row A Seat 12"),
            }],
            about_me: vec![endorsement(0x72, auditor, me, "AUDIT-PASS")],
            issued: vec![(
                endorsement(0x73, me, venue, "TRUSTED-SELLER"),
                Some("xcrclaim1_demo".into()),
            )],
        },
        deposit_filter: Some(xcr_wallet::deposit_filter::DepositFilterView {
            active: true,
            min_deposit: Amount::from_credits(1).unwrap_or(Amount::ZERO),
            only_approved: false,
            allowlist: Vec::new(),
        }),
        ..Default::default()
    }
}

/// The Offline screen: 20 XCR set aside with 12.50 left, a payment received offline that
/// settled and one waiting, and a payment signed for someone else to pass on.
fn demo_offline(me: Address) -> xcr_wallet::offline::OfflineView {
    use xcr_wallet::offline::{
        AllowanceOnChain, AllowanceView, OfflineView, ReceivedStatus, ReceivedView, RelayStatus,
        RelayView,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let shop = Address::from_bytes([0x5a; 32]);
    OfflineView {
        allowances: vec![AllowanceView {
            id: Hash32([0x0f; 32]),
            amount: xcr(20, 0),
            spent: xcr(7, 500_000),
            payments: 2,
            pay_until_unix: now + 5 * 86_400,
            returns_from_unix: now + 12 * 86_400 + 3_600,
            on_chain: Some(AllowanceOnChain {
                paid_out: xcr(4, 0),
                handed_in: 1,
                double_spent: false,
                closed: false,
            }),
            known_here: true,
        }],
        received: vec![
            ReceivedView {
                payment_id: Hash32([0x21; 32]),
                from: Address::from_bytes([0x7c; 32]),
                amount: xcr(3, 0),
                made_unix: now - 600,
                status: ReceivedStatus::Waiting,
            },
            ReceivedView {
                payment_id: Hash32([0x22; 32]),
                from: Address::from_bytes([0x3e; 32]),
                amount: xcr(1, 250_000),
                made_unix: now - 86_400,
                status: ReceivedStatus::Paid,
            },
        ],
        outbox: vec![RelayView {
            tx_id: Hash32([0x31; 32]),
            from: me,
            to: shop,
            amount: xcr(6, 0),
            mine: true,
            offline_payment: false,
            made_unix: now - 1_800,
            via: "text message".into(),
            status: RelayStatus::Waiting,
            tries: 0,
            next_try_unix: now - 1_800,
        }],
        accept_limit: xcr(25, 0),
        network_cap: xcr(100, 0),
        online: true,
        ..OfflineView::default()
    }
}

/// The outbox: the payment signed to send later (handed over by text message), someone's
/// payment passed on that waits for its next try, one this phone stopped trying, and one the
/// network already had.
fn demo_outbox(me: Address) -> super::outbox::OutboxView {
    use super::outbox::{ItemState, OutboxItem, OutboxView, Whose};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let item = |whose, tx: u8, from: Address, to: u8, amount, tries, state| OutboxItem {
        whose,
        tx_id: Hash32([tx; 32]),
        from,
        to: Address::from_bytes([to; 32]),
        amount,
        offline_payment: false,
        kept_unix: now - 3_600,
        tries,
        next_try_unix: now + 540,
        state,
        via: String::new(),
        code: String::new(),
    };
    let friend = Address::from_bytes([0x4b; 32]);
    let mut mine = item(
        Whose::Mine,
        0x31,
        me,
        0x5a,
        xcr(6, 0),
        0,
        ItemState::Waiting,
    );
    mine.via = "text message".into();
    let mut passed = item(
        Whose::Theirs,
        0x41,
        friend,
        0x62,
        xcr(4, 0),
        1,
        ItemState::Waiting,
    );
    passed.offline_payment = true;
    OutboxView {
        items: vec![
            item(
                Whose::Theirs,
                0x42,
                friend,
                0x63,
                xcr(2, 500_000),
                4,
                ItemState::GaveUp,
            ),
            passed,
            mine,
            item(
                Whose::Theirs,
                0x43,
                Address::from_bytes([0x2d; 32]),
                0x64,
                xcr(10, 0),
                0,
                ItemState::Accepted { already: true },
            ),
        ],
        unreadable: false,
    }
}

/// The Together screen: a pledge we backed, one that paid out, a poll, a held payment waiting
/// and one taken back, and a burn receipt.
fn demo_together(me: Address) -> xcr_wallet::community::CommunitySnapshot {
    use xcr_wallet::community::{
        BurnReceipt, CommunitySnapshot, GroupPledgeView, HeldPaymentRecord, HeldPaymentView,
        HeldStatus, PledgeOutcome, PollView,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let held = |b: u8, amt: Amount, expiry: u64, status| HeldPaymentView {
        record: HeldPaymentRecord {
            claim_id: id(b),
            recipient: Address::from_bytes([b; 32]),
            amount: amt,
            expiry_unix: expiry,
        },
        status,
    };
    CommunitySnapshot {
        loaded: true,
        polls_allowed: true,
        pledges: vec![
            GroupPledgeView {
                id: id(40),
                title: "New roof for the community hall".into(),
                pledged: xcr(640, 0),
                goal: xcr(1_000, 0),
                deadline_unix: now + 9 * 86_400,
                outcome: PledgeOutcome::Open,
            },
            GroupPledgeView {
                id: id(41),
                title: "Library books".into(),
                pledged: xcr(300, 0),
                goal: xcr(250, 0),
                deadline_unix: now - 3 * 86_400,
                outcome: PledgeOutcome::Funded,
            },
        ],
        my_pledges: vec![id(40)],
        polls: vec![PollView {
            id: id(50),
            title: "Keep the hall open on Sundays?".into(),
            topic: "public_goods_signal".into(),
            value: 0,
            yes: 6_200_000_000,
            no: 1_900_000_000,
            abstain: 400_000_000,
            deadline_unix: now + 4 * 86_400,
        }],
        poll_delegates: 12,
        held: vec![
            held(60, xcr(25, 0), now + 5 * 86_400, HeldStatus::Waiting),
            held(61, xcr(10, 0), now - 86_400, HeldStatus::Reclaimed),
        ],
        burns: vec![BurnReceipt {
            burner: me,
            asset_id: None,
            amount: xcr(5, 0).bits(),
            memo: "Retiring the raffle float".into(),
            salt: [7; 16],
        }],
        ..CommunitySnapshot::default()
    }
}

/// Cash links this wallet made: one waiting, one claimed, one that came back by itself and one
/// that expired a moment ago.
fn demo_cash_links(me: Address) -> super::controller::cash_links::CashLinksView {
    use xcr_wallet::community::{HeldPaymentRecord, HeldPaymentView, HeldStatus};
    let now = super::now_secs();
    let link = |b: u8, amt: Amount, expiry: u64, status| HeldPaymentView {
        record: HeldPaymentRecord {
            claim_id: id(b),
            recipient: Address::from_bytes([b; 32]),
            amount: amt.saturating_add(super::fee()),
            expiry_unix: expiry,
        },
        status,
    };
    super::controller::cash_links::CashLinksView {
        loaded: true,
        owner: Some((me, super::net::Network::Testnet)),
        mine: vec![
            link(70, xcr(20, 0), now + 6 * 86_400, HeldStatus::Waiting),
            link(71, xcr(5, 0), now + 86_400, HeldStatus::Claimed),
            link(72, xcr(12, 0), now - 2 * 86_400, HeldStatus::Reclaimed),
            link(73, xcr(3, 0), now - 20, HeldStatus::Waiting),
        ],
        ..Default::default()
    }
}

/// A cash link just made, with its PIN, as the screen shows it once.
pub fn demo_new_cash_link(me: Address) -> super::controller::cash_links::NewCashLink {
    let gift = xcr(20, 0);
    let link = xcr_sdk::CashLink {
        secret: [0x6b; 32],
        claim_id: id(70),
        sender: me,
        amount: gift.saturating_add(super::fee()),
        expiry_unix: super::now_secs() + 7 * 86_400,
        pin_required: true,
        kdf_rounds: xcr_sdk::CASH_LINK_DEFAULT_KDF_ROUNDS,
    };
    super::controller::cash_links::NewCashLink {
        claim_id: link.claim_id,
        url: link
            .to_url(xcr_sdk::CASH_LINK_DEFAULT_HOST)
            .unwrap_or_default(),
        text: link.to_text(),
        pin: Some(String::from("482913")),
        gift,
        total_cost: gift
            .saturating_add(super::fee())
            .saturating_add(super::fee()),
        expiry_unix: link.expiry_unix,
    }
}

/// Metered cheques this wallet wrote: one open with a reading signed, one cashed, one
/// cancelled.
fn demo_metered(me: Address) -> super::controller::metered::MeteredView {
    use super::controller::metered::{ChequeState, MeteredView, WrittenCheque};
    let now = super::now_secs();
    let cheque = |b: u8, max: Amount, expiry: u64, last, state| WrittenCheque {
        check_id: id(b),
        payee: Address::from_bytes([b; 32]),
        max_amount: max,
        expiry_unix: expiry,
        last_reading: last,
        state,
    };
    MeteredView {
        loaded: true,
        owner: Some((me, super::net::Network::Testnet)),
        written: vec![
            cheque(
                80,
                xcr(60, 0),
                now + 5 * 3_600,
                Some(xcr(18, 400_000)),
                ChequeState::Open,
            ),
            cheque(
                81,
                xcr(40, 0),
                now - 86_400,
                Some(xcr(31, 0)),
                ChequeState::Cashed,
            ),
            cheque(82, xcr(25, 0), now - 3_600, None, ChequeState::Cancelled),
        ],
        ..Default::default()
    }
}

/// Trading keys set up from this phone: one active for SUN that only sells, one revoked.
fn demo_trade_keys(me: Address) -> super::controller::trade_keys::TradeKeysView {
    use super::controller::trade_keys::{BoundTradeKey, TradeKeysView};
    let now = super::now_secs();
    let per_micro = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
    let key = |b: u8, name: &str, asset: u8, buy_micros: u128, revoked| {
        let pk = xcr_sdk::account_keypair(&[b; 32]).public_key();
        let mut code = [0u8; 33];
        code[0] = pk.scheme as u8;
        code[1..].copy_from_slice(pk.merkle_root.as_bytes());
        BoundTradeKey {
            name: name.into(),
            delegate: xcr_sdk::hex::hex_encode(&code),
            delegate_address: pk.to_address(),
            band: xcr_sdk::TradeKeyBand {
                asset_id: id(asset),
                min_sell_price_bits: 5_000_000 * per_micro,
                max_buy_price_bits: buy_micros * per_micro,
                max_units_per_order: Some(20),
                max_units_per_day: 100,
                max_fee_bits_per_order: 4 * xcr_primitives::MIN_BASE_FEE_BITS,
                max_fee_bits_per_day: 100 * xcr_primitives::MIN_BASE_FEE_BITS,
            },
            bound_unix: now - 3 * 86_400,
            revoked,
        }
    };
    TradeKeysView {
        loaded: true,
        owner: Some((me, super::net::Network::Testnet)),
        keys: vec![
            key(0x90, "Market maker", 1, 0, false),
            key(0x91, "Old bot", 2, 1_000_000, true),
        ],
    }
}

/// A payment on its way in that the sender can still cancel, and one of ours still cancellable.
fn demo_cancellable(me: Address) -> xcr_wallet::cancellable::CancellableView {
    use xcr_sdk::cancellable_sends::CancellableStatus;
    use xcr_wallet::cancellable::{CancellableView, PendingSend};
    let pending =
        |n: u8, sender: Address, recipient: Address, amount: Amount, left: u64| PendingSend {
            send_id: Hash32([n; 32]),
            sender,
            recipient,
            amount,
            cancel_until_unix: 1_900_000_000 + left,
            settles_at_unix: 1_900_000_300 + left,
            outgoing: sender == me,
            status: CancellableStatus::Cancellable,
            cancel_secs_left: left,
            settle_secs_left: left + 300,
        };
    let maya = xcr_sdk::account_keypair(&[0x4d; 32]).address();
    let shop = xcr_sdk::account_keypair(&[0x53; 32]).address();
    CancellableView {
        pending: vec![
            pending(1, maya, me, xcr(150, 0), 38 * 60),
            pending(2, me, shop, xcr(420, 0), 3 * 3_600 + 12 * 60),
        ],
        ..CancellableView::default()
    }
}

/// The scam shield on, Maya as co-pilot (registered on the network too), one held payment she
/// asked to cancel, and Dad, whom this wallet looks after, making a payment that can still be
/// cancelled.
fn demo_shield(
    me: Address,
    seed: &[u8; 32],
) -> crate::core::controller::safety::shield::ShieldView {
    use crate::core::controller::safety::shield::{
        Registered, ShieldView, ShieldedRow, WardRow, WatchedRow,
    };
    use xcr_sdk::recipient_shield::{KnownParty, ShieldPolicy};
    use xcr_wallet::recipient_shield::WatchedStatus;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let maya = [0x4d; 32];
    let dad = xcr_sdk::account_keypair(&[0x44; 32]).address();
    let known = |address: &str, name: Option<&str>| KnownParty {
        address: address.into(),
        name: name.map(Into::into),
        since_unix: now - 30 * 86_400,
    };
    let trusted = vec![known("@landlord.xcr", Some("Landlord"))];
    let mut all = trusted.clone();
    all.extend([known("@shop", None), known("@maya", None)]);
    ShieldView {
        owner: me,
        loaded: true,
        policy: ShieldPolicy {
            enabled: true,
            threshold: xcr(100, 0),
            window_secs: 4 * 3_600,
        },
        co_pilot: Some((
            "Maya".into(),
            xcr_sdk::stealth_keypair(&maya).meta_address().to_uri(),
        )),
        trusted,
        known: std::sync::Arc::new(all),
        sends: vec![ShieldedRow {
            send_id: Hash32([0x21; 32]),
            to: "@quick-refund".into(),
            amount: xcr(900, 0),
            cancel_until_unix: now + 3 * 3_600,
            told: true,
            asked: true,
            cancelled: false,
        }],
        registered: Registered::Code(xcr_wallet::cosigner_cancel::my_copilot_key_code(&maya)),
        register_delay_secs: 86_400,
        my_code: xcr_wallet::cosigner_cancel::my_copilot_key_code(seed),
        wards: vec![WardRow {
            name: "Dad".into(),
            address: dad,
        }],
        watched: vec![WatchedRow {
            send_id: Hash32([0x22; 32]),
            from: Some("Dad".into()),
            to: Some(Address::from_bytes([0x77; 32])),
            amount: xcr(2_500, 0),
            status: WatchedStatus::CanBeUndone {
                secs_left: 2 * 3_600 + 40 * 60,
            },
            asked: false,
            whole: true,
        }],
        window_limits: (600, 86_400),
        ..ShieldView::default()
    }
}

/// Three estate cards being handed over (stand-in text: real cards are only made on request),
/// and an estate an heir has opened, in its grace period.
fn demo_estate(owner: Address) -> crate::core::controller::safety::estate::EstateView {
    use crate::core::controller::safety::estate::{EstateView, MadeCard, OpenedEstate};
    let made = (1..=3)
        .map(|i| MadeCard {
            index: i,
            total: 3,
            threshold: 2,
            estate_id: "5e1d0c4b9a3f2e71".into(),
            printable: format!("Demo estate card {i} of 3"),
            parts: vec![
                format!("xcrpart1_demo{i}_1_1_DEMO"),
                format!("xcrpart1_demo{i}_2_2_DEMO"),
            ],
        })
        .collect();
    EstateView {
        made,
        cards: Vec::new(),
        loose_parts: String::new(),
        partial: None,
        opened: Some(OpenedEstate {
            owner,
            letter: "The papers are in the blue folder. Call Mr Hale first.".into(),
        }),
        // What an heir sees before the plan is final: the network tells them no more.
        stage: Some(xcr_wallet::estate_seal::EstateStage::NotFinalized),
        claimed: None,
    }
}

/// Silent SOS opened with the duress PIN: two guardians and a filled courier; and as a
/// guardian, Mum, whose forced vault withdrawal this wallet cancelled.
fn demo_sos(decoy: Address) -> crate::core::controller::safety::sos::SosView {
    use crate::core::controller::safety::sos::{AlertRow, GuardianRow, SosView, WardRow};
    use xcr_sdk::silent_sos::{AlertState, SosReason};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let guardian = |name: &str, first| GuardianRow {
        name: name.into(),
        first,
        last: first + 7,
        running_out: false,
    };
    SosView {
        open: true,
        decoy: Some(decoy),
        guardians: vec![guardian("Ana", 1), guardian("Ben", 1)],
        min_transfer: xcr(5, 0),
        courier: Some(Amount::from_bits(30 * xcr_primitives::BITS_PER_CHIP)),
        alarm_cost: xcr_wallet::silent_sos::sos_cost(2),
        loaded: true,
        wards: vec![WardRow {
            name: "Mum".into(),
            owner: xcr_sdk::account_keypair(&[0x4e; 32]).address(),
            first: 3,
            last: 10,
        }],
        alerts: vec![
            AlertRow {
                name: "Mum".into(),
                reason: SosReason::VaultWithdrawal,
                withdrawal_id: 3,
                sent_unix: now - 600,
                state: AlertState::Waiting,
                waiting: Some("cancelling in 20 minutes, as you asked".into()),
            },
            AlertRow {
                name: "Mum".into(),
                reason: SosReason::Drill,
                withdrawal_id: 0,
                sent_unix: now - 9 * 86_400,
                state: AlertState::Noted,
                waiting: None,
            },
        ],
        delay_secs: 1_800,
        ..SosView::default()
    }
}

/// The demo wallet's assets on other chains: a few holdings with values, one payment on its
/// way, and real addresses for the demo seed.
pub fn demo_external() -> xcr_multichain::app::View {
    use xcr_multichain::app::{ChainView, Holding, PendingView, View};
    use xcr_multichain::{ChainId, ExternalAsset, Network};

    let network = Network::Mainnet;
    let keys = xcr_multichain::keys::ExternalKeys::derive(&[0x5a; 32], network)
        .expect("demo seed derives");
    let held: &[(ExternalAsset, u128, u64)] = &[
        (ExternalAsset::Btc, 1_250_000, 132_480),
        (ExternalAsset::Ltc, 50_000_000, 6_400),
    ];
    let holdings = ExternalAsset::ALL
        .into_iter()
        .filter(|a| a.offered_at_launch() && a.available_on(network))
        .map(|asset| {
            let found = held.iter().find(|(a, ..)| *a == asset);
            Holding {
                asset,
                units: Some(found.map_or(0, |(_, u, _)| *u)),
                cents: Some(found.map_or(0, |(.., c)| *c)),
            }
        })
        .collect();
    let chains = ChainId::ALL
        .into_iter()
        .filter(|chain| chain.offered_at_launch())
        .map(|chain| ChainView {
            chain,
            address: keys.address(chain),
            locked: 0,
            unconfirmed: 0,
            synced_unix: Some(crate::core::now_secs()),
            error: None,
        })
        .collect();
    View {
        unlocked: true,
        enabled: true,
        network,
        holdings,
        chains,
        pending: vec![PendingView {
            asset: ExternalAsset::Btc,
            amount: 12_500_000,
            recipient: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into(),
            tx_id: "9caddcb50b760d61a1ce33a7b8484134cb634227f8537c706ff000c8a9f9285c".into(),
            sent_unix: crate::core::now_secs(),
            unacknowledged: false,
        }],
        history_len: 14,
        ..View::default()
    }
}
