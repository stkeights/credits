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

//! Coverage-guided `libFuzzer` harness for all `xcr-contracts` byte/URI/text codecs:
//! `AtomicOpBundle`, `ConsensusTx`, `DigitalCheque`, `MeteredCheque`, `AtomicSwapOffer`,
//! `LimitedKeyGrant`, `gateway_interop`, `mnemonic`, `multipart_qr`, `payment_uri`,
//! `reward_policy`, `sealed_blobs`, `shamir_codec`, `unified_address`, and `watch_uri`.

use libfuzzer_sys::fuzz_target;
use xcr_consensus::NetworkProfile;
use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::bundles::{AtomicOpBundle, decode_bundle_ops, decode_bundle_ops_v2};
use xcr_contracts::cheques::DigitalCheque;
use xcr_contracts::consensus_tx::{
    AccessList, BuilderTip, ConsensusTx, ConsensusTxOuterAuth, EncryptedEnvelope,
};
use xcr_contracts::gateway_interop::{
    Http402Challenge, Http402Credential, parse_kv_attributes, verify_webhook_signature,
};
use xcr_contracts::metered_cheques::{MeterReading, MeteredCheque};
use xcr_contracts::mnemonic::decode_mnemonic_24;
use xcr_contracts::multipart_qr::{PartCollector, parse_part};
use xcr_contracts::payment_uri::{BearerVoucher, PaymentRequestUri, parse_decimal_xcr, url_decode};
use xcr_contracts::reward_policy::SignedRewardPolicy;
use xcr_contracts::sealed_blobs::{
    decode_htlc_records_tsv, decode_micropass_book_tsv, decode_voucher_records_tsv,
    open_htlc_records, open_micropass_book, open_notebook_bytes, open_voucher_records,
};
use xcr_contracts::session_keys::LimitedKeyGrant;
use xcr_contracts::shamir_codec::ShamirShare;
use xcr_contracts::unified_address::decode_unified;
use xcr_contracts::watch_uri::WatchOnlyDescriptor;

fuzz_target!(|data: &[u8]| {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let seed = [0x42u8; 32];
    let text = String::from_utf8_lossy(data);

    // 1. AtomicOpBundle & BundleOp / BundleOpV2.
    if let Ok(bundle) = AtomicOpBundle::decode(data)
        && let Ok(reencoded) = bundle.encode()
    {
        assert_eq!(AtomicOpBundle::decode(&reencoded).ok(), Some(bundle));
    }
    let _ = decode_bundle_ops(data);
    let _ = decode_bundle_ops_v2(data);

    // 2. ConsensusTx, AccessList, BuilderTip, ConsensusTxOuterAuth, EncryptedEnvelope.
    if let Some(tx) = ConsensusTx::decode(data) {
        let _ = tx.try_tx_id(&chain);
        let _ = tx.outer_auth();
        if let Ok(reencoded) = tx.encode() {
            assert_eq!(ConsensusTx::decode(&reencoded), Some(tx));
        }
    }
    let mut al_pos = 0usize;
    let _ = AccessList::decode_at(data, &mut al_pos);
    let mut tip_pos = 0usize;
    let _ = BuilderTip::decode_at(data, &mut tip_pos);
    let _ = ConsensusTxOuterAuth::decode_framed_extensions(data);
    if let Some(env) = EncryptedEnvelope::decode(data)
        && let Ok(reencoded) = env.encode()
    {
        assert_eq!(EncryptedEnvelope::decode(&reencoded), Some(env));
    }

    // 3. DigitalCheque, MeteredCheque, MeterReading, AtomicSwapOffer, LimitedKeyGrant.
    let _ = DigitalCheque::from_bytes(&chain, data);
    let _ = DigitalCheque::from_uri(&chain, &text);
    let _ = MeteredCheque::decode_unverified(data);
    let _ = MeteredCheque::from_bytes(&chain, data);
    let _ = MeteredCheque::from_uri(&chain, &text);
    let _ = MeterReading::from_bytes(data);
    let _ = MeterReading::from_uri(&text);
    let _ = AtomicSwapOffer::from_bytes(&chain, data);
    let _ = AtomicSwapOffer::from_uri(&chain, &text);
    let _ = LimitedKeyGrant::from_bytes(&chain, data);
    let _ = LimitedKeyGrant::from_uri(&chain, &text);

    // 4. gateway_interop (HTTP 402 headers, KV attributes, webhook signatures).
    let _ = Http402Challenge::parse_header(&text);
    let _ = Http402Credential::parse_header(&text);
    let _ = parse_kv_attributes(&text);
    let _ = verify_webhook_signature("fuzz-secret", &text, &text, 1_800_000_000, 300);

    // 5. Mnemonic, multipart QR, payment URI / bearer voucher, reward policy.
    let _ = decode_mnemonic_24(&text);
    let _ = parse_part(&text);
    let mut collector = PartCollector::new();
    let _ = collector.add(&text);
    let _ = PaymentRequestUri::parse(&text);
    let _ = BearerVoucher::parse(&text);
    let _ = parse_decimal_xcr(&text);
    let _ = url_decode(&text);
    let _ = SignedRewardPolicy::from_bytes(data);
    let _ = SignedRewardPolicy::from_text(&text);

    // 6. Sealed blobs, Shamir share URIs, Unified Address, Watch-Only URI/file.
    let _ = open_notebook_bytes(&seed, data);
    let _ = open_htlc_records(&seed, data);
    let _ = open_voucher_records(&seed, data);
    let _ = open_micropass_book(&seed, data);
    let _ = decode_htlc_records_tsv(&text);
    let _ = decode_voucher_records_tsv(&text);
    let _ = decode_micropass_book_tsv(&text);
    let _ = ShamirShare::from_uri(&text);
    let _ = ShamirShare::from_uri_legacy(&text);
    let _ = decode_unified(&text);
    let _ = WatchOnlyDescriptor::decode_uri(&text);
    let _ = WatchOnlyDescriptor::decode_watch_file_bytes(data);
});
