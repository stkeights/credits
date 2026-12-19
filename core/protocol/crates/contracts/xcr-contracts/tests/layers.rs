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

//! Keeps every crate in this repository on the rules layer.
//!
//! These are the rules every node must compute identically. A change here can split the network.
//! The node and the wallets stay in `xcr-core` and call these crates. They are not members here.
//! Every crate in this workspace must be listed; a new crate fails this test until it is.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum Layer {
    Sys = 0,
    Primitives = 1,
    Crypto = 2,
    Proofs = 3,
    Contracts = 4,
    Consensus = 5,
    Ledger = 6,
    Messages = 7,
    Transition = 8,
}

const LAYERS: &[(&str, Layer)] = &[
    ("xcr-csprng", Layer::Sys),
    ("xcr-primitives", Layer::Primitives),
    ("xcr-codec", Layer::Primitives),
    ("xcr-crypto", Layer::Crypto),
    ("xcr-bulletproofs", Layer::Proofs),
    ("xcr-stark", Layer::Proofs),
    ("xcr-stark-circuits", Layer::Proofs),
    ("xcr-contracts", Layer::Contracts),
    ("xcr-ponc", Layer::Consensus),
    ("xcr-consensus", Layer::Consensus),
    ("xcr-state", Layer::Ledger),
    ("xcr-wire-protocol", Layer::Messages),
    ("xcr-epoch-kernel", Layer::Transition),
    ("xcr-state-transition", Layer::Transition),
];

fn workspace_crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file() && dir.join("crates").is_dir())
        .expect("workspace root")
        .join("crates")
}

fn package_names() -> Vec<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(workspace_crates()).expect("read crates directory") {
        let path = entry.expect("directory entry").path();
        if !path.is_dir() {
            continue;
        }
        if path.join("Cargo.toml").is_file() {
            names.push(path.file_name().unwrap().to_string_lossy().into_owned());
            continue;
        }
        for inner in fs::read_dir(&path).expect("read group directory") {
            let inner = inner.expect("directory entry").path();
            if inner.join("Cargo.toml").is_file() {
                names.push(inner.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
    }
    names
}

fn layer_of(name: &str) -> Option<Layer> {
    LAYERS.iter().find(|(n, _)| *n == name).map(|(_, l)| *l)
}

/// The workspace crates `name` is built with: its `[dependencies]` and `[build-dependencies]`.
/// What only its tests use (`[dev-dependencies]`) is not part of what it ships.
fn crate_dir(name: &str) -> PathBuf {
    let root = workspace_crates();
    for entry in fs::read_dir(&root).expect("read crates directory") {
        let path = entry.expect("directory entry").path();
        if !path.is_dir() {
            continue;
        }
        if path.file_name().and_then(|s| s.to_str()) == Some(name)
            && path.join("Cargo.toml").is_file()
        {
            return path;
        }
        let nested = path.join(name);
        if nested.join("Cargo.toml").is_file() {
            return nested;
        }
    }
    panic!("crate {name} is not in {}", root.display());
}

fn shipped_deps(name: &str) -> Vec<String> {
    let manifest = fs::read_to_string(crate_dir(name).join("Cargo.toml")).expect("read manifest");
    let mut deps = Vec::new();
    let mut shipped = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            shipped = line == "[dependencies]" || line == "[build-dependencies]";
        } else if shipped
            && let Some((dep, _)) = line.split_once('=')
            && dep.trim().starts_with("xcr-")
        {
            deps.push(dep.trim().to_owned());
        }
    }
    deps
}

#[test]
fn every_workspace_crate_has_a_layer() {
    let mut on_disk = package_names();
    on_disk.sort();
    let mut listed: Vec<String> = LAYERS.iter().map(|(n, _)| (*n).to_owned()).collect();
    listed.sort();
    assert_eq!(
        on_disk, listed,
        "give every crate a layer in LAYERS (and remove crates that no longer exist)"
    );
}

#[test]
fn no_crate_depends_on_a_layer_below_its_own() {
    let mut problems = Vec::new();
    for (name, layer) in LAYERS {
        for dep in shipped_deps(name) {
            let dep_layer =
                layer_of(&dep).unwrap_or_else(|| panic!("{name} depends on unlisted crate {dep}"));
            if dep_layer > *layer {
                problems.push(format!(
                    "{name} ({layer:?}) may not depend on {dep} ({dep_layer:?})"
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
