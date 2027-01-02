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

//! Zero-dependency build script compiling `csrc/ctgrind_shim.c` when `--features valgrind` is
//! enabled on Linux (requires `<valgrind/memcheck.h>`).

fn main() {
    println!("cargo:rerun-if-changed=csrc/ctgrind_shim.c");
    println!("cargo:rerun-if-env-changed=CC");

    if std::env::var_os("CARGO_FEATURE_VALGRIND").is_none() {
        return;
    }

    let out_dir =
        std::path::PathBuf::from(std::env::var("OUT_DIR").expect("CARGO must set OUT_DIR"));
    let obj_path = out_dir.join("ctgrind_shim.o");
    let lib_path = out_dir.join("libctgrind_shim.a");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());

    let cc_status = std::process::Command::new(&cc)
        .args(["-O2", "-fPIC", "-c", "csrc/ctgrind_shim.c", "-o"])
        .arg(&obj_path)
        .status()
        .unwrap_or_else(|e| {
            panic!("failed to invoke C compiler '{cc}' for csrc/ctgrind_shim.c: {e}")
        });
    assert!(
        cc_status.success(),
        "C compiler '{cc}' failed compiling csrc/ctgrind_shim.c (install valgrind development headers, e.g. `apt-get install valgrind`)"
    );

    let ar_status = std::process::Command::new("ar")
        .args(["rcs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to invoke `ar` to archive libctgrind_shim.a");
    assert!(
        ar_status.success(),
        "`ar` failed creating libctgrind_shim.a"
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=ctgrind_shim");
}
