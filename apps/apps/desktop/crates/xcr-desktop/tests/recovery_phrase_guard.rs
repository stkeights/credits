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

//! The recovery phrase is shown to be written down and never put on the clipboard: any program
//! on the computer can read the clipboard, and clipboard managers and sync services may keep it.

use std::fs;
use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src").flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn recovery_words_are_never_put_on_the_clipboard() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 50, "found only {} source files", files.len());
    let mut copies = 0;
    for file in files {
        let text = fs::read_to_string(&file).expect("read source");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !line.contains("copy_text(") {
                continue;
            }
            copies += 1;
            // The call's argument only, which rustfmt may wrap onto the next lines.
            let joined = lines[i..lines.len().min(i + 4)].join(" ");
            let from = joined.find("copy_text(").expect("checked above");
            let call = joined[from..]
                .split(");")
                .next()
                .expect("split yields at least one piece")
                .to_lowercase();
            for secret in ["words", "mnemonic", "phrase", "seed", "plate", "century"] {
                assert!(
                    !call.contains(secret),
                    "{}: the recovery phrase must not be copyable, found: {line}",
                    file.display()
                );
            }
        }
    }
    assert!(copies > 10, "found only {copies} clipboard copies");
}

#[test]
fn the_word_grid_cannot_be_selected_and_copied() {
    let onboarding =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/screens/onboarding.rs"))
            .unwrap()
            .replace("\r\n", "\n");
    let grid = &onboarding[onboarding.find("pub fn word_grid").expect("word_grid")..];
    let grid = &grid[..grid.find("\n}\n").expect("end of word_grid")];
    assert!(grid.contains("interaction.selectable_labels = false"));
}
