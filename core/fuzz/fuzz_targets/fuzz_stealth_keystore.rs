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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for `StealthOutput`, `StealthClaim`, `StealthMetaAddress`,
//! `XCRENC06`/`XCRSEED1` keystores, `custody_codecs` sidecars (`XCRSUBS2`, `XCRHIST2`,
//! `XCRCOPL2`, `XCRRPIN1`, `XCRSCUR1`, `XCRABND1`, `XCRSPND1`, `xcrcash1_`, `xcrestate1_`,
//! `xcrsos1_`, `xcrown1_`), pairing V2 (`xcrpair2:`/`xcrpaired2:`), and `SponsoredFeeVoucherWire`
//! (`xcrsponsor1:`).

use libfuzzer_sys::fuzz_target;
use xcr_consensus::NetworkProfile;
use xcr_crypto::custody_codecs::{
    CashLinkRecord, DevicePairingSessionV2, PairingPayload, approve_device_pairing_v2_with_nonce,
    decode_account_binding, decode_stealth_pending_seqs, open_copilot_book_envelope,
    open_estate_kit_bytes, open_history_envelope, open_root_pin_envelope, open_sos_kit_bytes,
    open_sos_pack_text, open_subscriptions_envelope, open_wallet_file, read_ownership_proof,
};
use xcr_crypto::keystore_codec::{
    is_encrypted_wallet_bytes, is_wallet_file_bytes, open_any_wallet, parse_keystore_header,
};
use xcr_crypto::zeroize::ZeroizingSeed;
use xcr_crypto::{
    Keypair, SignatureScheme, StealthClaim, StealthKeypair, StealthMetaAddress,
    StealthMetaAddressV4, StealthOutput, StealthOutputV4, verify_stealth_claim,
};
use xcr_primitives::Address;
use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;

fuzz_target!(|data: &[u8]| {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let seed = [0x42u8; 32];
    let acct = Address::from_bytes([0x11; 32]);
    let text = String::from_utf8_lossy(data);

    // 1. StealthOutput / StealthOutputV4 / StealthMetaAddress / StealthClaim codecs + verify.
    if let Some(out) = StealthOutput::from_bytes(data) {
        if let Some(reencoded) = out.try_to_bytes() {
            assert_eq!(StealthOutput::from_bytes(&reencoded), Some(out));
        }
    }
    let _ = StealthOutputV4::from_bytes(data);
    if let Some(meta) = StealthMetaAddress::from_bytes(data) {
        let reencoded = meta.to_bytes();
        assert_eq!(StealthMetaAddress::from_bytes(&reencoded), Some(meta));
    }
    let _ = StealthMetaAddress::from_uri(&text);
    let _ = StealthMetaAddressV4::from_bytes(data);
    let _ = StealthMetaAddressV4::from_uri(&text);

    if let Some(claim) = StealthClaim::from_bytes(data) {
        let _ = verify_stealth_claim(&chain, &acct, &acct, &claim);
    }

    // 2. XCRENC06 / XCRSEED1 keystore pre-KDF header parser & unified opener.
    let _ = is_wallet_file_bytes(data);
    let _ = is_encrypted_wallet_bytes(data);
    // Avoid spending fuzz CPU on expensive Argon2id unless header is explicitly bounded low-cost;
    // parse_keystore_header runs strictly O(1) pre-KDF parameter validation.
    let _ = parse_keystore_header(data);
    if data.len() == 40 {
        let _ = open_any_wallet(data, None);
        let _ = open_any_wallet(data, Some("passphrase"));
    }

    // 3. Custody sidecars (`XCRSUBS2`, `XCRHIST2`, `XCRCOPL2`, `XCRRPIN1`, `XCRABND1`, `XCRSPND1`,
    //    generic wallet file, `xcrcash1_`, `xcrestate1_`, `xcrsos1_`, `xcrown1_`).
    let _ = open_subscriptions_envelope(&seed, data);
    let _ = open_history_envelope(&seed, data);
    let _ = open_copilot_book_envelope(&seed, data);
    let _ = open_root_pin_envelope(&seed, data);
    let _ = open_wallet_file(&seed, "fuzz", data);
    let _ = decode_account_binding(data);
    let _ = decode_stealth_pending_seqs(data, &acct);
    let _ = CashLinkRecord::from_code_bytes(data);
    let _ = CashLinkRecord::from_text(&text);
    let _ = open_estate_kit_bytes(&seed, &[0x11; 12], 1, 2, 3, data, &[0x22; 16]);
    let _ = open_sos_kit_bytes(&seed, data);
    let guardian = StealthKeypair::from_seed(&[0x33; 32]);
    let _ = open_sos_pack_text(&guardian, &text);
    let _ = read_ownership_proof(&chain, &text);

    // 4. Pairing V2 (`xcrpair2:` / `xcrpaired2:`).
    let mut sender_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x55; 32]);
    let _ = approve_device_pairing_v2_with_nonce(
        &text,
        &[0u16; 6],
        &mut sender_kp,
        &PairingPayload::FullMasterSeed(ZeroizingSeed::new(seed)),
        None,
        [0x77; 12],
    );
    let session = DevicePairingSessionV2::from_keygen_seeds(&[0x12; 32], &[0x34; 32]);
    let _ = session.complete(&text, &[0u16; 6], None);

    // 5. Sponsored registration voucher (`xcrsponsor1:`).
    let _ = SponsoredFeeVoucherWire::decode(data);
    let _ = SponsoredFeeVoucherWire::from_uri(&text);
});
