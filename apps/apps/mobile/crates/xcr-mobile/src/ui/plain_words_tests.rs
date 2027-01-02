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

//! The main path speaks plainly (`docs/DESIGN.md` §1.5): no network epochs (people read time),
//! no protocol names. Desktop has the same test (`screens_say_no_protocol_words`).

use std::path::Path;

/// Every source file of the app, by its path under `src`, so a new screen can't slip past a
/// list.
fn sources() -> Vec<(String, String)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("source folder").flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("source file");
                let name = path.strip_prefix(root).unwrap_or(&path).display();
                out.push((name.to_string().replace('\\', "/"), text));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files.sort();
    files
}

/// The text inside a source file's string literals, line by line, including the lines a long
/// string continues on. Comments and test code never reach the screen, so they are skipped: a
/// test file (`tests.rs`, `*_tests.rs`) and an inline `#[cfg(test)] mod … { … }`.
fn literal_text(name: &str, src: &str) -> Vec<(usize, String)> {
    let file = name.rsplit('/').next().unwrap_or(name);
    if file == "tests.rs" || file.ends_with("_tests.rs") {
        return Vec::new();
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut inside = false;
    let mut test_mod_end: Option<String> = None;
    for (n, line) in lines.iter().enumerate() {
        if let Some(end) = &test_mod_end {
            if line == end {
                test_mod_end = None;
            }
            continue;
        }
        let next = lines.get(n + 1).map_or("", |l| l.trim());
        if !inside
            && line.trim() == "#[cfg(test)]"
            && next.starts_with("mod ")
            && next.ends_with('{')
        {
            let indent = &line[..line.len() - line.trim_start().len()];
            test_mod_end = Some(format!("{indent}}}"));
            continue;
        }
        if !inside && line.trim_start().starts_with("//") {
            continue;
        }
        let mut text = String::new();
        let mut prev = ' ';
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' && prev != '\\' && !(prev == '\'' && chars.peek() == Some(&'\'')) {
                inside = !inside;
            } else if inside {
                text.push(c);
            }
            // An escaped backslash doesn't escape the quote after it.
            prev = if prev == '\\' && c == '\\' { ' ' } else { c };
        }
        if !text.is_empty() {
            out.push((n, text));
        }
    }
    out
}

/// No network epochs, no protocol or library names in anything the phone shows. A technical
/// name may appear only where it is explained or is not shown at all, and those places are
/// listed here with why.
#[test]
fn screens_say_no_protocol_words() {
    // (word, matched without regard to case)
    let words = [
        ("epoch", true),
        ("HTLC", false),
        ("on-chain", true),
        ("on chain", true),
        ("onchain", true),
        ("travel-rule", true),
        ("travel rule", true),
        ("1-RTT", true),
        ("escrow", true),
        ("wgpu", true),
        // The Legacy plan's words, as GETTING_STARTED's estate section and desktop's Legacy
        // plan card say them: the people in your plan, a private message, an executor card.
        ("blinded recipient", true),
        ("shielded-pool", true),
        ("shielded pool", true),
        ("quantum-encrypted", true),
        ("quantum encrypted", true),
        ("512-byte", true),
    ];
    // (file under src, word, why it may stay)
    let allowed: &[(&str, &str, &str)] = &[(
        "ui/merchant.rs",
        "travel rule",
        "Pay with a receipt's note says what the sender details are before it names the rule, \
         as desktop's tooltip on the same switch does",
    )];
    let mut found = Vec::new();
    for (name, src) in sources() {
        for (n, text) in literal_text(&name, &src) {
            let lower = text.to_lowercase();
            for (word, any_case) in words {
                let hit = if any_case {
                    lower.contains(&word.to_lowercase())
                } else {
                    text.contains(word)
                };
                let ok = allowed
                    .iter()
                    .any(|(f, w, _)| *f == name && w.eq_ignore_ascii_case(word));
                if hit && !ok {
                    found.push(format!("{name}:{}: {word:?} in {text:?}", n + 1));
                }
            }
        }
    }
    assert!(found.is_empty(), "protocol words on screen: {found:#?}");
}

/// The reader itself: continued strings count, comments and test modules don't.
#[test]
fn literal_text_reads_what_the_screen_can_show() {
    let src = "let a = \"one \\\n    two\";\n// \"not shown\"\nlet b = 'x';\n#[cfg(test)]\nmod tests {\n    const T: &str = \"test only\";\n}\nlet c = \"three\";\n";
    let got: Vec<String> = literal_text("x.rs", src)
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    assert_eq!(got, ["one \\", "    two", "three"]);
    assert!(literal_text("ui/a_tests.rs", src).is_empty());
}
