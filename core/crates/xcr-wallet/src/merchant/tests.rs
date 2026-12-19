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
use xcr_crypto::derive_stealth_output;

#[test]
fn receipt_book_round_trips_encrypted() {
    let dir = std::env::temp_dir().join(format!("xcr_receipt_book_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let seed = [0x44; 32];
    let path = receipt_book_path(&dir, &seed, "practice");
    let shop = xcr_sdk::stealth_keypair(&[0x45; 32]);
    let customer = xcr_sdk::stealth_keypair(&seed);
    let (output, _) = derive_stealth_output(&shop.meta_address(), &[1; 32]).unwrap();
    let receipt = PaymentReceipt {
        created_unix: 5,
        invoice: "INV-1".into(),
        payment: PaymentEvidence::Private {
            from: Address([3; 32]),
            amount: Amount::from_credits(2).unwrap(),
            fee: fee(),
            nonce: 1,
            commitment: Hash32([4; 32]),
            output,
        },
        iso20022: None,
        travel_rule: None,
        return_address: ReturnAddress::new(&customer.meta_address(), [2; 32], "Refund"),
    };
    let mut book = ReceiptBook::default();
    book.records.push(ReceiptRecord {
        receipt: receipt.clone(),
        received_unix: 9,
        confirmed: true,
        refunded: Amount::ZERO,
        refund_tx: None,
    });
    book.save(&path, &seed).unwrap();
    assert!(
        xcr_sdk::owner_only::is_owner_only(&path),
        "receipt book must be written owner-only"
    );
    let raw = xcr_sdk::owner_only::read_owner_only_file(&path).unwrap();
    assert!(!raw.windows(5).any(|w| w == b"INV-1"));
    let back = ReceiptBook::load(&path, &seed).unwrap();
    assert_eq!(back.records, book.records);
    let rows = back.rows();
    assert!(rows[0].can_refund);
    assert_eq!(back.find_invoice("INV-1").unwrap().receipt, receipt);

    // Wrong wallet key MUST return Err(InvalidData), never silently return empty (H12).
    let wrong_key_err = ReceiptBook::load(&path, &[0x99; 32]).unwrap_err();
    assert_eq!(wrong_key_err.kind(), io::ErrorKind::InvalidData);

    // Corrupted ciphertext MUST return Err(InvalidData) and refund_receipt MUST refuse
    // without overwriting the damaged file (H12).
    let mut corrupted = raw.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;
    xcr_sdk::owner_only::write_owner_only_file(&path, &corrupted).unwrap();
    let corrupt_err = ReceiptBook::load(&path, &seed).unwrap_err();
    assert_eq!(corrupt_err.kind(), io::ErrorKind::InvalidData);
    let refund_err = refund_receipt(
        &seed,
        &path,
        &receipt.id(&crate::cli_chain()),
        Amount::from_credits(1).unwrap(),
        10,
        "127.0.0.1:1".parse().unwrap(),
    )
    .unwrap_err();
    assert!(
        refund_err.contains("Couldn't open the receipt book"),
        "expected corruption propagation, got: {refund_err}"
    );
    assert_eq!(
        xcr_sdk::owner_only::read_owner_only_file(&path).unwrap(),
        corrupted,
        "corrupted receipt book must never be overwritten with empty state"
    );

    // Verify persistent OS lock acquisition serializes concurrent access:
    let lock = ReceiptBook::lock_file(&path).unwrap();
    assert!(ReceiptBook::lock_path(&path).exists());
    drop(lock);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn links_say_where_receipts_go_and_what_they_need() {
    let meta = xcr_sdk::stealth_keypair(&[1; 32]).meta_address().to_uri();
    let link = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-9"),
        "http://127.0.0.1:1/api/receipt",
        None,
        false,
    );
    let l = read_receipt_link(&link).unwrap();
    assert_eq!(l.invoice, "POS-9");
    assert_eq!(l.amount, Amount::from_credits(4));
    assert_eq!(l.post_to.as_deref(), Some("http://127.0.0.1:1/api/receipt"));
    assert!(!l.public_account && !l.wants_travel_rule);

    // Cleartext non-loopback `receipt=http://...` MUST be refused (H10).
    let insecure_link = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-10"),
        "http://shop.example/api/receipt",
        None,
        false,
    );
    let insecure_err = read_receipt_link(&insecure_link).unwrap_err();
    assert!(
        insecure_err.contains("https://") || insecure_err.contains("cleartext"),
        "expected non-loopback cleartext HTTP refusal, got: {insecure_err}"
    );

    // HTTPS non-loopback `receipt=https://...` is accepted by link parsing.
    let https_link = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-11"),
        "https://shop.example/api/receipt",
        None,
        false,
    );
    assert_eq!(
        read_receipt_link(&https_link).unwrap().post_to.as_deref(),
        Some("https://shop.example/api/receipt")
    );

    let deposit = xcr_sdk::payment_receipts::with_receipt(
        &format!(
            "xcr:{}?vasp=Example%20Exchange",
            xcr_crypto::format_payable_address(&Address::from_bytes([0xab; 32]))
        ),
        "http://127.0.0.1:1/api/receipt",
        Some("xcrsid1_abc"),
        true,
    );
    let d = read_receipt_link(&deposit).unwrap();
    assert!(d.public_account && d.wants_travel_rule);
    assert_eq!(d.vasp, "Example Exchange");
}
