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

use super::*;
use std::fs;

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr_payments_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn issued_key_list_keeps_labels_and_never_the_secret() {
    let dir = tmp_dir("book");
    let seed = [0x31; 32];
    let grant = LimitedKeyGrant::issue(
        &crate::cli_chain(),
        &seed,
        Amount::from_credits(5).unwrap(),
        None,
        2_000_000_000,
        [9; 32],
    )
    .unwrap();
    let path = issued_keys_path(&dir, &grant.owner, "practice");
    append_issued_key(&path, "Game: Tab\tand more", &grant).unwrap();
    assert!(
        xcr_sdk::owner_only::is_owner_only(&path),
        "limited-keys sidecar must be written owner-only"
    );
    let text =
        String::from_utf8(xcr_sdk::owner_only::read_owner_only_file(&path).unwrap()).unwrap();
    let secret_hex = hex_encode(&grant.session_secret.unwrap());
    assert!(
        !text.contains(&secret_hex),
        "the key's secret reached the disk"
    );
    // A broken line doesn't hide the good one.
    xcr_sdk::owner_only::write_owner_only_file(&path, format!("junk\tzz\n{text}").as_bytes())
        .unwrap();
    let keys = read_issued_keys(&path);
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0, "Game: Tab\tand more");
    assert_eq!(keys[0].1, grant.public_grant());
}

#[test]
fn covered_fee_and_pay_button_reject_cleartext_non_loopback_http() {
    let addr = xcr_crypto::format_payable_address(&Address([0x44; 32]));
    let bad_cover = format!("xcr:{addr}?amount=1&cover=http%3A%2F%2Fshop.example%2Fcover");
    let err = read_covered_link(&bad_cover).unwrap_err();
    assert!(
        err.contains("https://") || err.contains("cleartext"),
        "expected cleartext HTTP rejection, got: {err}"
    );

    let https_cover = format!("xcr:{addr}?amount=1&cover=https%3A%2F%2Fshop.example%2Fcover");
    assert_eq!(
        read_covered_link(&https_cover).unwrap().cover_host,
        "shop.example"
    );

    let loopback_cover = format!("xcr:{addr}?amount=1&cover=http%3A%2F%2F127.0.0.1%3A8080%2Fcover");
    // Under remote-only policy, loopback SSRF is refused (`16 H-09`); explicit loopback policy
    // allows it for local dev.
    assert!(
        read_covered_link_with_policy(
            &loopback_cover,
            crate::wallet_http::HttpPolicy::remote_only()
        )
        .is_err()
    );
    assert_eq!(
        read_covered_link_with_policy(
            &loopback_cover,
            crate::wallet_http::HttpPolicy::allow_loopback()
        )
        .unwrap()
        .cover_host,
        "127.0.0.1:8080"
    );

    let btn_err = open_pay_button("http://shop.example/pay-button.json").unwrap_err();
    assert!(
        btn_err.contains("https://") || btn_err.contains("cleartext"),
        "expected cleartext pay button rejection, got: {btn_err}"
    );
}

#[test]
fn key_status_follows_revocation_expiry_and_spend() {
    let mut k = IssuedKey {
        session_id: Hash32::ZERO,
        label: String::new(),
        max_spend: Amount::from_credits(5).unwrap(),
        allowed_recipient: None,
        expiry_unix: 1_000,
        spent: Some(Amount::from_credits(2).unwrap()),
        revoked: false,
    };
    assert_eq!(k.status(999), KeyStatus::Active);
    assert_eq!(k.remaining(), Amount::from_credits(3).unwrap());
    assert_eq!(k.status(1_001), KeyStatus::Expired);
    k.spent = Some(Amount::from_credits(5).unwrap());
    assert_eq!(k.status(999), KeyStatus::UsedUp);
    k.revoked = true;
    assert_eq!(k.status(999), KeyStatus::Revoked);
}

#[test]
fn issuing_checks_inputs_before_signing() {
    let dir = tmp_dir("inputs");
    let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let ctx = PaymentsCtx {
        seed: Some([0x32; 32]),
        node,
        dir: &dir,
        network: "practice",
        now_unix: 1_800_000_000,
    };
    let mut view = PaymentsView::default();
    let zero = run(
        PaymentsAction::IssueLimitedKey {
            label: "x".into(),
            max_spend: Amount::ZERO,
            recipient: String::new(),
            valid_for_secs: 86_400,
        },
        &ctx,
        &mut view,
    );
    assert!(zero.is_err());
    let too_long = run(
        PaymentsAction::IssueLimitedKey {
            label: "x".into(),
            max_spend: Amount::from_credits(1).unwrap(),
            recipient: String::new(),
            valid_for_secs: LIMITED_KEY_MAX_SECS + 1,
        },
        &ctx,
        &mut view,
    );
    assert!(too_long.is_err());
    // Any recipient: no network needed, the key is issued and listed.
    let ok = run(
        PaymentsAction::IssueLimitedKey {
            label: "Shop bot".into(),
            max_spend: Amount::from_credits(1).unwrap(),
            recipient: String::new(),
            valid_for_secs: 86_400,
        },
        &ctx,
        &mut view,
    );
    assert!(ok.is_ok(), "{ok:?}");
    let new = view.new_limited_key.clone().unwrap();
    assert!(new.uri.starts_with(LimitedKeyGrant::PREFIX));
    assert_eq!(view.limited_keys.len(), 1);
    assert_eq!(view.limited_keys[0].label, "Shop bot");
    assert_eq!(view.limited_keys[0].expiry_unix, 1_800_086_400);
    run(PaymentsAction::DismissNewLimitedKey, &ctx, &mut view).unwrap();
    assert!(view.new_limited_key.is_none());

    let locked = PaymentsCtx { seed: None, ..ctx };
    assert!(run(PaymentsAction::RefreshLimitedKeys, &locked, &mut view).is_err());
}
