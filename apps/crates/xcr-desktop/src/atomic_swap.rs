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

//! The swap with another coin panel. The swap logic itself (secrets, HTLCs, offers) is shared with
//! the mobile app in [`xcr_wallet::atomic_swaps`]; this file draws it, plus the desktop-only Bitcoin
//! P2WSH builder and funding check.

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use xcr_crypto::sha256;
use xcr_primitives::Hash32;
use xcr_sdk::{Bolt11Invoice, build_bitcoin_p2wsh_htlc, hex_decode_array, hex_encode};

pub use xcr_wallet::atomic_swaps::{EXTERNAL_RAILS, HtlcView};

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::ThemePalette;

pub type Bolt11ParseCache = Option<(String, Result<(Bolt11Invoice, String), String>)>;

pub struct AtomicSwapUiState {
    pub rail_idx: usize,
    pub post_xcr_str: String,
    pub post_ext_amount_str: String,
    pub post_timelock_mins: u64,
    pub bolt11_input: String,
    pub bolt11_cache: Bolt11ParseCache,
    pub bolt11_recipient_str: String,
    pub bolt11_xcr_str: String,
    pub manual_claim_escrow_hex: String,
    pub manual_claim_preimage_hex: String,
    pub btc_claim_pub33_hex: String,
    pub btc_refund_pub33_hex: String,
    pub generated_btc_p2wsh_addr: String,
    pub generated_btc_script_hex: String,
}

impl Default for AtomicSwapUiState {
    fn default() -> Self {
        Self {
            rail_idx: 0,
            post_xcr_str: String::from("25.00"),
            post_ext_amount_str: String::from("0.0025"),
            post_timelock_mins: 120,
            bolt11_input: String::new(),
            bolt11_cache: None,
            bolt11_recipient_str: String::new(),
            bolt11_xcr_str: String::from("10.00"),
            manual_claim_escrow_hex: String::new(),
            manual_claim_preimage_hex: String::new(),
            btc_claim_pub33_hex: String::new(),
            btc_refund_pub33_hex: String::new(),
            generated_btc_p2wsh_addr: String::new(),
            generated_btc_script_hex: String::new(),
        }
    }
}

#[inline]
fn hex_encode_bytes(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

/// secp256k1 generator `G` (`privkey = 1`) x-coordinate (`79be667e...16f81798`).
const SECP256K1_G_X: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

/// secp256k1 `2*G` (`privkey = 2`) x-coordinate (`c6047f94...5c709ee5`).
const SECP256K1_TWO_G_X: [u8; 32] = [
    0xc6, 0x04, 0x7f, 0x94, 0x41, 0xed, 0x7d, 0x6d, 0x30, 0x45, 0x40, 0x6e, 0x95, 0xc0, 0x7c, 0xd8,
    0x5c, 0x77, 0x8e, 0x4b, 0x8c, 0xef, 0x3c, 0xa7, 0xab, 0xac, 0x09, 0xb9, 0x5c, 0x70, 0x9e, 0xe5,
];

/// secp256k1 field prime `p = 2^256 - 2^32 - 977`.
const SECP256K1_FIELD_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

const SECP256K1_P_LIMBS: [u64; 4] = [
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// `(p + 1) / 4` in little-endian 64-bit limbs (`p == 3 mod 4`).
const SECP256K1_P_PLUS_1_DIV_4: [u64; 4] = [
    0xffff_ffff_bfff_ff0c,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
];

/// `2^256 mod p = 2^32 + 977`.
const SECP256K1_RED_C: u128 = 0x1_0000_03d1;

fn fp_from_be_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ]
}

fn fp_gte_p(a: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != SECP256K1_P_LIMBS[i] {
            return a[i] > SECP256K1_P_LIMBS[i];
        }
    }
    true
}

fn fp_sub_p(a: &mut [u64; 4]) {
    let mut borrow = 0u128;
    for i in 0..4 {
        let lhs = u128::from(a[i]);
        let rhs = u128::from(SECP256K1_P_LIMBS[i]) + borrow;
        if lhs >= rhs {
            a[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            a[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
}

fn fp_add_u128(a: &mut [u64; 4], mut add: u128) -> u128 {
    for limb in a.iter_mut() {
        if add == 0 {
            break;
        }
        let v = u128::from(*limb) + (add & 0xffff_ffff_ffff_ffff);
        *limb = v as u64;
        add = (add >> 64) + (v >> 64);
    }
    add
}

fn fp_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = u128::from(prod[i + j]) + u128::from(a[i]) * u128::from(b[j]) + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = carry as u64;
    }

    let mut acc = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = u128::from(prod[i]) + u128::from(prod[i + 4]) * SECP256K1_RED_C + carry;
        acc[i] = v as u64;
        carry = v >> 64;
    }
    let c2 = fp_add_u128(&mut acc, carry * SECP256K1_RED_C);
    if c2 > 0 {
        let _ = fp_add_u128(&mut acc, c2 * SECP256K1_RED_C);
    }
    if fp_gte_p(&acc) {
        fp_sub_p(&mut acc);
    }
    acc
}

fn fp_add_u64(a: &[u64; 4], b: u64) -> [u64; 4] {
    let mut acc = *a;
    let carry = fp_add_u128(&mut acc, u128::from(b));
    if carry > 0 {
        let _ = fp_add_u128(&mut acc, carry * SECP256K1_RED_C);
    }
    if fp_gte_p(&acc) {
        fp_sub_p(&mut acc);
    }
    acc
}

/// Verifies that `x` (`0 < x < p`) is the x-coordinate of a valid `secp256k1` curve point, i.e.
/// `x^3 + 7 mod p` has a non-zero square root `y` in `F_p`.
fn secp256k1_x_is_on_curve(x_be: &[u8; 32]) -> bool {
    let x = fp_from_be_bytes(x_be);
    let x2 = fp_mul(&x, &x);
    let x3 = fp_mul(&x2, &x);
    let rhs = fp_add_u64(&x3, 7);
    if rhs == [0u64; 4] {
        return false;
    }
    let mut y = [1u64, 0, 0, 0];
    let mut base = rhs;
    for &limb in &SECP256K1_P_PLUS_1_DIV_4 {
        let mut bits = limb;
        for _ in 0..64 {
            if bits & 1 == 1 {
                y = fp_mul(&y, &base);
            }
            base = fp_mul(&base, &base);
            bits >>= 1;
        }
    }
    fp_mul(&y, &y) == rhs
}

/// Validates a 33-byte SEC1 compressed Bitcoin public key (`02`/`03` + 32-byte x-coordinate),
/// explicitly rejecting empty strings, uncompressed keys, out-of-field or off-curve coordinates,
/// and the well-known insecure test points `G` (`privkey = 1`) and `2*G` (`privkey = 2`).
pub fn validate_btc_compressed_pubkey_hex(hex_str: &str) -> Result<[u8; 33], &'static str> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() {
        return Err("Enter a Bitcoin public key: 66 characters, starting with 02 or 03");
    }
    let Some(pk) = hex_decode_array::<33>(trimmed) else {
        return Err("A Bitcoin public key is 66 characters of 0-9 and a-f");
    };
    if pk[0] != 0x02 && pk[0] != 0x03 {
        return Err("A Bitcoin public key starts with 02 or 03");
    }
    let x: [u8; 32] = pk[1..].try_into().expect("32-byte x-coordinate");
    if x == [0u8; 32] || x >= SECP256K1_FIELD_P || !secp256k1_x_is_on_curve(&x) {
        return Err("This isn't a valid Bitcoin public key");
    }
    if x == SECP256K1_G_X || x == SECP256K1_TWO_G_X {
        return Err(
            "That's a well-known test key that anyone can spend from. Enter your own Bitcoin public key.",
        );
    }
    Ok(pk)
}

/// Candidate Esplora UTXO endpoints (`(label, url)`) for a Bitcoin `bc1q…` or practice `tb1q…`
/// SegWit `P2WSH` address. Practice mode in `xcr-multichain` uses Bitcoin Signet (`tb1q…`), with
/// Testnet4 and Testnet3 checked as fallbacks if Signet reports no UTXOs.
pub(crate) fn bitcoin_p2wsh_utxo_urls(
    address: &str,
) -> Result<Vec<(&'static str, String)>, String> {
    let clean = address.trim();
    if clean.len() < 14
        || clean.len() > 96
        || !clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(String::from(
            "That isn't a Bitcoin lock address (bc1q… or tb1q…)",
        ));
    }
    if clean.starts_with("tb1q") {
        Ok(vec![
            (
                "Signet",
                format!("https://mempool.space/signet/api/address/{clean}/utxo"),
            ),
            (
                "Testnet4",
                format!("https://mempool.space/testnet4/api/address/{clean}/utxo"),
            ),
            (
                "Testnet3",
                format!("https://mempool.space/testnet/api/address/{clean}/utxo"),
            ),
        ])
    } else if clean.starts_with("bc1q") {
        Ok(vec![(
            "Bitcoin",
            format!("https://mempool.space/api/address/{clean}/utxo"),
        )])
    } else {
        Err(String::from(
            "That isn't a Bitcoin lock address (bc1q… or tb1q…)",
        ))
    }
}

/// Stateless HTTPS Esplora UTXO check (`mempool.space`) for a generated Bitcoin `bc1q…` / `tb1q…`
/// SegWit `P2WSH` HTLC address (`CREATE_NO_WINDOW` — zero background daemon bloat).
pub fn probe_bitcoin_p2wsh_utxo(address: &str) -> Result<String, String> {
    let clean = address.trim();
    let urls = bitcoin_p2wsh_utxo_urls(clean)?;
    let curl = crate::updater::system_curl_binary()
        .map_err(|e| format!("Couldn't locate system curl: {e}"))?;

    let mut any_ok = false;
    for (network_label, api_url) in &urls {
        let mut cmd = Command::new(&curl);
        cmd.args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "8",
            api_url,
        ]);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("Couldn't run the check: {e}"))?;
        if !out.status.success() {
            continue;
        }
        any_ok = true;
        let body = String::from_utf8_lossy(&out.stdout);
        if body.trim() != "[]" {
            let count = body.matches("\"txid\"").count();
            return Ok(if urls.len() > 1 {
                format!("Bitcoin ({network_label}) has arrived at {clean} ({count} payments).")
            } else {
                format!("Bitcoin has arrived at {clean} ({count} payments).")
            });
        }
    }
    if !any_ok {
        return Err(String::from(
            "Couldn't reach mempool.space to check. Try again in a moment.",
        ));
    }
    Ok(format!("No bitcoin at {clean} yet."))
}

pub fn render_atomic_swap_subtab(ui: &mut egui::Ui, cx: &Cx, sw_ui: &mut AtomicSwapUiState) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    swap_steps(ui, cx);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_atomic_post_card(&mut cols[0], snap, sw_ui, cmd_tx, pal, now_unix);
            render_atomic_board_card(&mut cols[1], snap, sw_ui, cmd_tx, pal, now_unix);
        });
    } else {
        render_atomic_post_card(ui, snap, sw_ui, cmd_tx, pal, now_unix);
        render_atomic_board_card(ui, snap, sw_ui, cmd_tx, pal, now_unix);
    }

    let _ = sha256;
}

fn render_atomic_post_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    sw_ui: &mut AtomicSwapUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
    now_unix: u64,
) {
    let sw = &snap.atomic_swaps;
    kit::card(
        ui,
        &kit::theme(pal),
        "Offer a swap with Bitcoin or Litecoin",
        |ui| {
            ui.label(
            RichText::new(
                "Swap XCR directly with someone who has Bitcoin or Litecoin, with no go-between. Both sides lock their coins to the same secret, so either both are paid or both get their coins back.",
            )
            .small()
            .color(pal.text_muted),
        );
            egui::CollapsingHeader::new("Details")
                .id_salt("swap-details")
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "Each side's coins are locked so that only the secret can claim them, \
                             and only until a set time: after it, they go back to whoever locked \
                             them. That is what a hash time-locked contract (HTLC) is, one on \
                             each chain. The secret is saved on this computer before your offer \
                             is sent, so a crash can't strand your coins.",
                        )
                        .small()
                        .color(pal.text_muted),
                    );
                });
            ui.add_space(6.0);

            let cur_rail = EXTERNAL_RAILS[sw_ui.rail_idx.min(EXTERNAL_RAILS.len() - 1)];
            egui::ComboBox::from_id_salt("atomic_rail_combo")
                .width(ui.available_width())
                .selected_text(format!("{}: {}", cur_rail.0, cur_rail.1))
                .show_ui(ui, |ui| {
                    for (idx, (code, desc)) in EXTERNAL_RAILS.iter().enumerate() {
                        ui.selectable_value(&mut sw_ui.rail_idx, idx, format!("{code}: {desc}"));
                    }
                });

            ui.add_space(4.0);
            ui.columns(2, |cols| {
                cols[0].label("XCR to give");
                cols[0].add(kit::input(&mut sw_ui.post_xcr_str).desired_width(f32::INFINITY));
                cols[1].label(format!("{} to get", cur_rail.0));
                cols[1]
                    .add(kit::input(&mut sw_ui.post_ext_amount_str).desired_width(f32::INFINITY));
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Time limit").on_hover_text(
                    "If the swap hasn't finished by then, each side can take its coins back.",
                );
                ui.add(
                    egui::DragValue::new(&mut sw_ui.post_timelock_mins)
                        .range(15..=2_880)
                        .suffix(" min"),
                );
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
                        "You're posting a swap offer",
                        "Post offer",
                        UserCommand::PostCrossChainOffer {
                            counter_asset: cur_rail.0.to_owned(),
                            counter_amount: sw_ui.post_ext_amount_str.trim().to_owned(),
                            xcr_amount_str: sw_ui.post_xcr_str.clone(),
                            timelock_secs: sw_ui.post_timelock_mins * 60,
                        },
                    )
                    .hero(kit::typed_xcr(&sw_ui.post_xcr_str))
                    .line("You give", kit::typed_xcr(&sw_ui.post_xcr_str))
                    .line(
                        "You get",
                        format!("{} {}", sw_ui.post_ext_amount_str.trim(), cur_rail.0),
                    )
                    .line("Time limit", format!("{} min", sw_ui.post_timelock_mins))
                    .warn(
                        "Anyone can take this offer. Make sure the price is right before posting.",
                    ),
                );
            }

            ui.add_space(8.0);
            // The Lightning and Bitcoin tools are for people who already know they need them:
            // folded away under plain names, so the main path stays one form (Nielsen 8).
            egui::CollapsingHeader::new("Swap with a Lightning invoice")
                .id_salt("swap-lightning")
                .show(ui, |ui| {
            ui.add(
                kit::input(&mut sw_ui.bolt11_input)
                    .hint_text(
                        "Paste a Lightning invoice (it starts with lnbc or lntb)",
                    )
                    .desired_width(ui.available_width() - 16.0),
            );
            let trimmed_bolt11 = sw_ui.bolt11_input.trim();
            if !trimmed_bolt11.is_empty() {
                if sw_ui
                    .bolt11_cache
                    .as_ref()
                    .is_none_or(|(cached_in, _)| cached_in != trimmed_bolt11)
                {
                    let parsed = Bolt11Invoice::parse(trimmed_bolt11)
                        .map(|inv| {
                            let short_hl = inv.payment_hash.to_hex()[..18].to_owned();
                            (inv, short_hl)
                        })
                        .map_err(|e| e.to_string());
                    sw_ui.bolt11_cache = Some((trimmed_bolt11.to_owned(), parsed));
                }
                let AtomicSwapUiState {
                    bolt11_cache,
                    bolt11_recipient_str,
                    bolt11_xcr_str,
                    ..
                } = sw_ui;
                if let Some((_, res)) = bolt11_cache.as_ref() {
                    match res {
                        Ok((inv, short_hl)) => {
                            let sats_txt = inv
                                .amount_msat
                                .map(|m| format!("{} sats", m / 1_000))
                                .unwrap_or_else(|| String::from("any amount"));
                            ui.label(
                                RichText::new(format!(
                                    "A valid {} invoice for {sats_txt}",
                                    inv.network,
                                ))
                                .small()
                                .color(pal.success),
                            )
                            .on_hover_text(format!("Payment hash {short_hl}…"));
                            ui.columns(2, |cols| {
                                cols[0].label("Who gets the XCR");
                                cols[0].add(
                                    kit::input(bolt11_recipient_str)
                                        .hint_text("@peer.xcr or address:…")
                                        .desired_width(f32::INFINITY),
                                );
                                cols[1].label("XCR to lock");
                                cols[1].add(
                                    kit::input(bolt11_xcr_str)
                                        .desired_width(f32::INFINITY),
                                );
                            });
                            ui.add_space(4.0);
                            if xcr_ui::Button::secondary("Lock XCR to this invoice")
                                .full_width()
                                .show(ui, &kit::theme(pal))
                                .clicked()
                            {
                                let cmd = UserCommand::LockCrossChainHtlc {
                                    recipient: bolt11_recipient_str.clone(),
                                    xcr_amount_str: bolt11_xcr_str.clone(),
                                    hashlock: inv.payment_hash,
                                    timelock_secs: inv.expiry_secs.max(1_800),
                                };
                                match xcr_sdk::parse_decimal_xcr(&bolt11_xcr_str.clone()).filter(|a| !a.is_zero()) {
                                Some(amt) => review::request(
                                    ui.ctx(),
                                    Review::new("You're locking XCR for a swap", format!("Lock {}", amt.format_display()), cmd)
                                        .hero(amt.format_display())
                                        .address("Paid to, once they reveal the secret", bolt11_recipient_str.clone())
                                        .line("If the swap doesn't finish", format!("Refund after {} min", inv.expiry_secs.max(1_800) / 60))
                                        .warn("Only lock after checking the other side of the trade. Locked XCR can't be spent until the swap completes or the refund time passes."),
                                ),
                                // Nothing can be locked; the backend reports the problem.
                                None => {
                                    let _ = cmd_tx.send(cmd);
                                }
                            }
                            }
                        }
                        Err(e) => {
                            ui.label(
                                RichText::new(format!("This invoice can't be read: {e}"))
                                    .small()
                                    .color(pal.danger),
                            );
                        }
                    }
                }
            }

                });
            egui::CollapsingHeader::new("Make the Bitcoin side's lock address")
                .id_salt("swap-bitcoin")
                .show(ui, |ui| {
            if let Some(latest_sec) = sw.local_secrets.last() {
                ui.columns(2, |cols| {
                    cols[0]
                        .label("Bitcoin key that claims")
                        .on_hover_text("The public key that can take the bitcoin with the secret.");
                    cols[0].add(
                        kit::input(&mut sw_ui.btc_claim_pub33_hex)
                            .hint_text("02 or 03, then 64 more characters")
                            .desired_width(f32::INFINITY),
                    );
                    cols[1]
                        .label("Bitcoin key for the refund")
                        .on_hover_text("The public key that gets the bitcoin back after the time limit.");
                    cols[1].add(
                        kit::input(&mut sw_ui.btc_refund_pub33_hex)
                            .hint_text("02 or 03, then 64 more characters")
                            .desired_width(f32::INFINITY),
                    );
                });
                let claim_res = validate_btc_compressed_pubkey_hex(&sw_ui.btc_claim_pub33_hex);
                let refund_res = validate_btc_compressed_pubkey_hex(&sw_ui.btc_refund_pub33_hex);
                if !sw_ui.btc_claim_pub33_hex.trim().is_empty()
                    && let Err(err) = claim_res
                {
                    ui.label(
                        RichText::new(format!("Claim key: {err}"))
                            .small()
                            .color(pal.danger),
                    );
                } else if !sw_ui.btc_refund_pub33_hex.trim().is_empty()
                    && let Err(err) = refund_res
                {
                    ui.label(
                        RichText::new(format!("Refund key: {err}"))
                            .small()
                            .color(pal.danger),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    // Says what's missing rather than greying out.
                    let blocked = match (&claim_res, &refund_res) {
                        (Ok(c), Ok(r)) if c == r => Some("Use two different keys"),
                        (Ok(_), Ok(_)) => None,
                        _ => Some("Enter both Bitcoin keys"),
                    };
                    if xcr_ui::Button::secondary("Make the address")
                        .compact()
                        .blocked(blocked)
                        .show(ui, &kit::theme(pal))
                        .clicked()
                        && let (Ok(c_pk), Ok(r_pk)) = (claim_res, refund_res)
                    {
                        let is_main = matches!(
                            snap.active_mode,
                            crate::backend::ActiveNetworkMode::MainnetLiveOrStandby
                        );
                        let lock_u32 = (now_unix.saturating_add(7_200)).min(u32::MAX as u64) as u32;
                        if let Ok((script, addr)) = build_bitcoin_p2wsh_htlc(
                            is_main,
                            &latest_sec.hashlock,
                            &c_pk,
                            &r_pk,
                            lock_u32,
                        ) {
                            sw_ui.generated_btc_p2wsh_addr = addr;
                            sw_ui.generated_btc_script_hex = hex_encode_bytes(&script);
                        }
                    }
                    if !sw_ui.generated_btc_p2wsh_addr.is_empty() {
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(sw_ui.generated_btc_p2wsh_addr.clone());
                        }
                        if ui
                            .button("Copy script")
                            .on_hover_text("The full lock script, for Bitcoin software that asks for it.")
                            .clicked()
                        {
                            ui.ctx().copy_text(sw_ui.generated_btc_script_hex.clone());
                        }
                        if ui
                            .button("Check if it's funded")
                            .on_hover_text("Asks mempool.space whether bitcoin has arrived at this address.")
                            .clicked()
                        {
                            let _ = cmd_tx.send(UserCommand::ProbeBitcoinP2wshAddress {
                                address: sw_ui.generated_btc_p2wsh_addr.clone(),
                            });
                        }
                    }
                });
                if !sw_ui.generated_btc_p2wsh_addr.is_empty() {
                    let addr = &sw_ui.generated_btc_p2wsh_addr;
                    let short_addr = if addr.len() > 34 {
                        format!("{}…{}", &addr[..18], &addr[addr.len() - 12..])
                    } else {
                        addr.clone()
                    };
                    ui.label(
                        RichText::new(format!("Bitcoin lock address: {short_addr}"))
                            .small()
                            .monospace()
                            .color(pal.warning),
                    );
                }
                if !sw.btc_address_probe_status.is_empty() {
                    ui.label(
                        RichText::new(&sw.btc_address_probe_status)
                            .small()
                            .color(pal.info),
                    );
                }
            } else {
                ui.label(
                    RichText::new("Post an offer first: the Bitcoin lock uses its secret.")
                        .small()
                        .color(pal.text_muted),
                );
            }
                });
        },
    );
}

fn render_atomic_board_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    sw_ui: &mut AtomicSwapUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
    now_unix: u64,
) {
    let sw = &snap.atomic_swaps;
    let title = format!(
        "Offers ({}) and swaps in progress ({})",
        sw.offers.len(),
        sw.htlcs.len()
    );
    kit::card(ui, &kit::theme(pal), &title, |ui| {
        if sw.offers.is_empty() {
            ui.label(
                RichText::new("No swap offers yet. Offers you or others post show here.")
                    .small()
                    .color(pal.text_muted),
            );
        } else {
            for off in sw.offers.iter().take(5) {
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} for {} {}",
                            snap.display_amount(off.xcr_amount),
                            if snap.hide_figures {
                                "••••"
                            } else {
                                &off.counter_amount
                            },
                            off.counter_asset
                        ))
                        .strong()
                        .color(pal.text),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("From {}", off.maker_address.short_hex()))
                                .small()
                                .color(pal.text_muted),
                        )
                        .on_hover_text(format!("Secret's fingerprint {}…", &off.hashlock.to_hex()[..12]));
                        if ui
                            .button("Copy link")
                            .on_hover_text("A link to this offer, to send to someone.")
                            .clicked()
                        {
                            ui.ctx().copy_text(off.to_uri());
                        }
                        if off.maker_address != snap.account_address
                            && xcr_ui::Button::secondary("Take this offer")
                                .compact()
                                .show(ui, &kit::theme(pal))
                                .clicked()
                        {
                            let cmd = UserCommand::LockCrossChainHtlc {
                                recipient: Hash32(off.maker_address.0).to_hex(),
                                xcr_amount_str: off.xcr_amount.to_decimal_string(),
                                hashlock: off.hashlock,
                                timelock_secs: off.timelock_secs.max(1_800),
                            };
                            match xcr_sdk::parse_decimal_xcr(&off.xcr_amount.to_decimal_string()).filter(|a| !a.is_zero()) {
                                Some(amt) => review::request(
                                    ui.ctx(),
                                    Review::new("You're locking XCR for a swap", format!("Lock {}", amt.format_display()), cmd)
                                        .hero(amt.format_display())
                                        .address("Paid to, once they reveal the secret", Hash32(off.maker_address.0).to_hex())
                                        .line("If the swap doesn't finish", format!("Refund after {} min", off.timelock_secs.max(1_800) / 60))
                                        .warn("Only lock after checking the other side of the trade. Locked XCR can't be spent until the swap completes or the refund time passes."),
                                ),
                                // Nothing can be locked; the backend reports the problem.
                                None => {
                                    let _ = cmd_tx.send(cmd);
                                }
                            }
                        }
                    });
                });
                ui.add_space(4.0);
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Your swaps in progress").strong());

        let my_htlcs: Vec<&HtlcView> = sw
            .htlcs
            .iter()
            .filter(|h| h.sender == snap.account_address || h.recipient == snap.account_address)
            .collect();
        if my_htlcs.is_empty() {
            ui.label(
                RichText::new("No swaps in progress for this wallet.")
                    .small()
                    .color(pal.text_muted),
            );
        } else {
            for h in my_htlcs.into_iter().take(5) {
                let status_badge = match h.status {
                    0 => {
                        let rem = h.expiry_unix.saturating_sub(now_unix);
                        if rem > 0 {
                            format!(
                                "Locked · time limit ends in {}",
                                crate::backend::coarse_span(rem)
                            )
                        } else {
                            String::from("Time limit passed")
                        }
                    }
                    1 => String::from("Claimed"),
                    _ => String::from("Came back"),
                };
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            snap.display_amount(h.amount),
                            status_badge
                        ))
                        .small()
                        .strong(),
                    );
                    if let Some(pre) = h.revealed_preimage
                        && ui
                            .button("Copy the secret")
                            .on_hover_text("Use it to claim the other coin on its own chain.")
                            .clicked()
                    {
                        ui.ctx().copy_text(hex_encode_bytes(&pre));
                    }
                    if h.status == 0
                        && now_unix >= h.expiry_unix
                        && h.sender == snap.account_address
                        && ui.button("Take back").clicked()
                    {
                        review::request(
                            ui.ctx(),
                            Review::new(
                                "You're taking back XCR from a swap that didn't finish",
                                format!("Take back {}", h.amount.format_display()),
                                UserCommand::RefundCrossChainHtlc {
                                    escrow_id: h.escrow_id,
                                },
                            )
                            .summary(format!(
                                "You take back the {} you locked for this swap.",
                                h.amount.format_display()
                            ))
                            .detail(
                                "The time limit has passed and the other side never claimed it.",
                            )
                            .hero(h.amount.format_display()),
                        );
                    }
                });
            }
        }

        ui.add_space(6.0);
        egui::CollapsingHeader::new("Claim with a secret from the other chain")
            .id_salt("swap-manual-claim")
            .show(ui, |ui| {
        ui.columns(2, |cols| {
            cols[0].add(
                kit::input(&mut sw_ui.manual_claim_escrow_hex)
                    .hint_text("Swap ID (64 characters)")
                    .desired_width(f32::INFINITY),
            );
            cols[1].add(
                kit::input(&mut sw_ui.manual_claim_preimage_hex)
                    .hint_text("Secret (64 characters)")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.add_space(4.0);
        let missing = sw_ui.manual_claim_escrow_hex.trim().is_empty()
            || sw_ui.manual_claim_preimage_hex.trim().is_empty();
        if xcr_ui::Button::secondary("Claim")
            .compact()
            .blocked(missing.then_some("Enter the swap ID and the secret"))
            .show(ui, &kit::theme(pal))
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're claiming a swap",
                    "Claim",
                    UserCommand::ClaimCrossChainHtlc {
                        escrow_hex: sw_ui.manual_claim_escrow_hex.clone(),
                        preimage_hex: sw_ui.manual_claim_preimage_hex.clone(),
                    },
                )
                .summary("You claim the locked XCR with the secret from the other chain.")
                .line("Swap", sw_ui.manual_claim_escrow_hex.trim().to_owned())
                .warn("Claiming reveals the secret on Credits, so the other side can claim theirs too."),
            );
        }
            });
    });
}

/// How a swap with another coin goes, step by step (§6 Steps).
fn swap_steps(ui: &mut egui::Ui, cx: &Cx) {
    use xcr_ui::Step;
    const STEPS: [Step<'static>; 4] = [
        Step {
            title: "Agree a swap",
            detail: "Take an offer, or post one: how much XCR for how much of the other coin.",
            actor: "You",
        },
        Step {
            title: "Both sides lock their coins",
            detail: "Each side locks its coins to the same secret, on its own chain.",
            actor: "Both sides",
        },
        Step {
            title: "Claim",
            detail: "Claiming one side reveals the secret, which lets the other side claim too.",
            actor: "You",
        },
        Step {
            title: "Or get your coins back",
            detail: "If the other side never locks, each side takes its coins back after the time limit.",
            actor: "The network",
        },
    ];
    let me = cx.snap.account_address;
    let in_progress = cx
        .snap
        .atomic_swaps
        .htlcs
        .iter()
        .any(|h| h.status == 0 && (h.sender == me || h.recipient == me));
    let th = cx.th;
    let (title, current) = if in_progress {
        ("Your swap", 2)
    } else {
        ("How a swap with another coin works", 0)
    };
    kit::card(ui, &th, title, |ui| {
        xcr_ui::Stepper::new(&STEPS, current).show(ui, &th);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::{generate_htlc_secret, verify_htlc_preimage};

    #[test]
    fn default_ui_state_starts_blank_and_validator_rejects_insecure_generator_keys() {
        let def = AtomicSwapUiState::default();
        assert!(def.btc_claim_pub33_hex.is_empty());
        assert!(def.btc_refund_pub33_hex.is_empty());

        // Empty, wrong length, and uncompressed prefix must be rejected:
        assert!(validate_btc_compressed_pubkey_hex("").is_err());
        assert!(validate_btc_compressed_pubkey_hex("   ").is_err());
        assert!(validate_btc_compressed_pubkey_hex("02abcd").is_err());
        assert!(
            validate_btc_compressed_pubkey_hex(
                "04f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
            )
            .is_err()
        );

        // Well-known test keys G (privkey=1) and 2*G (privkey=2) must be rejected in both parities:
        assert!(
            validate_btc_compressed_pubkey_hex(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
            )
            .is_err()
        );

        // Valid compressed secp256k1 keys pass:
        let claim_pk = validate_btc_compressed_pubkey_hex(
            "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        )
        .expect("valid compressed pubkey");
        assert_eq!(claim_pk[0], 0x02);

        // Off-curve 33-byte keys (x = 5 has x^3 + 7 = 132, a quadratic non-residue mod p;
        // x >= p is out of field) must be rejected in both parities:
        assert!(
            validate_btc_compressed_pubkey_hex(
                "020000000000000000000000000000000000000000000000000000000000000005"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "030000000000000000000000000000000000000000000000000000000000000005"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
            )
            .is_err()
        );
    }

    #[test]
    fn practice_bitcoin_utxo_probe_prefers_signet_and_falls_back_to_testnet() {
        let tb_urls = bitcoin_p2wsh_utxo_urls(
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        )
        .expect("valid tb1q address");
        assert_eq!(tb_urls[0].0, "Signet");
        assert!(
            tb_urls[0]
                .1
                .starts_with("https://mempool.space/signet/api/address/tb1q")
        );
        assert!(tb_urls.iter().any(|(_, u)| u.contains("/testnet/api/")));

        let bc_urls = bitcoin_p2wsh_utxo_urls(
            "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        )
        .expect("valid bc1q address");
        assert_eq!(bc_urls.len(), 1);
        assert!(
            bc_urls[0]
                .1
                .starts_with("https://mempool.space/api/address/bc1q")
        );

        assert!(bitcoin_p2wsh_utxo_urls("TB1QUPPERCASE").is_err());
        assert!(bitcoin_p2wsh_utxo_urls("1BoatSLRHtKNngkdXEeobR76b53LETtpyT").is_err());
    }

    #[test]
    fn bolt11_and_bitcoin_p2wsh_atomic_swap_primitives_interoperate() {
        let (preimage, hashlock) = generate_htlc_secret(&[0x55; 32]);
        assert!(verify_htlc_preimage(&preimage, &hashlock));

        let claim_pk = validate_btc_compressed_pubkey_hex(
            "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        )
        .unwrap();
        let refund_pk = validate_btc_compressed_pubkey_hex(
            "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
        )
        .unwrap();
        let (script, addr) =
            build_bitcoin_p2wsh_htlc(true, &hashlock, &claim_pk, &refund_pk, 1_800_000_000)
                .unwrap();
        assert!(addr.starts_with("bc1q"));
        assert!(script.len() > 100);

        let inv_str = Bolt11Invoice::encode_with_sig(
            "lnbc",
            Some(250_000),
            1_798_761_600,
            &hashlock,
            "Credits Atomic Swap",
            3_600,
            &[0x11; 65],
        )
        .unwrap();
        let parsed = Bolt11Invoice::parse(&inv_str).unwrap();
        assert_eq!(parsed.payment_hash, hashlock);
        assert!(parsed.verify_preimage(&preimage));
    }
}
