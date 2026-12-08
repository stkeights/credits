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

//! Which shares a seal holds: each author's shares, which authors a proposer takes when they
//! don't all fit, and when leaving an author out is justified.

use std::collections::{BTreeMap, BTreeSet};

use xcr_crypto::PublicKey;
use xcr_ponc::{ComputeShare, EpochShareDag};
use xcr_primitives::{Address, Hash32};
use xcr_wire_protocol::p2p::{
    MAX_EPOCH_SEAL_SHARES, MAX_SEAL_SHARES_WIRE_BYTES, seal_shares_wire_bytes,
};

use crate::seal::SealShares;

/// One author's shares within a seal or a Share-DAG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthorShares {
    pub weight: u64,
    pub count: usize,
    pub bytes: usize,
}

/// Each author's shares in `shares`, with the weight `weight_of` gives the author.
pub fn author_shares(
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    weight_of: impl Fn(&Address) -> u64,
) -> BTreeMap<Address, AuthorShares> {
    let mut out: BTreeMap<Address, AuthorShares> = BTreeMap::new();
    for entry in shares {
        let author = entry.0.author;
        let per = out.entry(author).or_insert_with(|| AuthorShares {
            weight: weight_of(&author),
            ..AuthorShares::default()
        });
        per.count += 1;
        per.bytes += seal_shares_wire_bytes(std::slice::from_ref(entry));
    }
    out
}

/// Every share in `dag` with the keys named for its author, in the DAG's own order.
pub fn dag_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    dag.shares()
        .iter()
        .filter_map(|share| {
            let (author_pk, reward_pk) = share_meta.get(&share.author)?;
            Some((share.clone(), *author_pk, *reward_pk))
        })
        .collect()
}

/// The order a proposer considers authors in: most work first, then by address.
pub fn considered_before(a: (u64, &Address), b: (u64, &Address)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 < b.1)
}

/// The authors a proposer's seal holds: all of them when their shares fit. When they don't,
/// authors are taken whole, heaviest first, and an author whose shares no longer fit is left
/// out. Every validator can check that rule against the seal ([`omission_is_justified`]).
pub fn choose_authors(per_author: &BTreeMap<Address, AuthorShares>) -> BTreeSet<Address> {
    let mut order: Vec<(&Address, &AuthorShares)> = per_author.iter().collect();
    order.sort_by(|a, b| b.1.weight.cmp(&a.1.weight).then(a.0.cmp(b.0)));
    let mut chosen: BTreeSet<Address> = BTreeSet::new();
    let (mut count, mut bytes) = (0usize, 0usize);
    for (author, per) in order {
        if count + per.count <= MAX_EPOCH_SEAL_SHARES
            && bytes + per.bytes <= MAX_SEAL_SHARES_WIRE_BYTES
        {
            chosen.insert(*author);
            count += per.count;
            bytes += per.bytes;
        }
    }
    chosen
}

/// Selects a parent-closed subset of shares for an epoch seal (`<= MAX_EPOCH_SEAL_SHARES` and
/// `<= MAX_SEAL_SHARES_WIRE_BYTES`, `CONS-01`), pulling in any unselected ancestor authors of a
/// candidate author before inserting it and skipping any candidate whose unselected ancestor
/// closure exceeds remaining seal capacity so descendants never cascade-orphan high-weight work.
pub fn select_seal_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    let all = shares_with_parents_present(dag_shares(dag, share_meta));
    let per_author = author_shares(&all, |author| dag.worker_weight(author));
    if per_author.is_empty() {
        return Vec::new();
    }
    let id_to_author: BTreeMap<Hash32, Address> =
        all.iter().map(|(sh, _, _)| (sh.id, sh.author)).collect();
    let mut parent_authors: BTreeMap<Address, BTreeSet<Address>> = BTreeMap::new();
    for (sh, _, _) in &all {
        let deps = parent_authors.entry(sh.author).or_default();
        for p in &sh.parents {
            if let Some(&pa) = id_to_author.get(p)
                && pa != sh.author
            {
                deps.insert(pa);
            }
        }
    }

    let mut order: Vec<(&Address, &AuthorShares)> = per_author.iter().collect();
    order.sort_by(|a, b| b.1.weight.cmp(&a.1.weight).then(a.0.cmp(b.0)));

    let mut chosen: BTreeSet<Address> = BTreeSet::new();
    let (mut count, mut bytes) = (0usize, 0usize);
    for &(author, _) in &order {
        if chosen.contains(author) {
            continue;
        }
        let mut closure: BTreeSet<Address> = BTreeSet::new();
        let mut stack = vec![*author];
        let mut missing_dep = false;
        while let Some(cur) = stack.pop() {
            if chosen.contains(&cur) || !closure.insert(cur) {
                continue;
            }
            if !per_author.contains_key(&cur) {
                missing_dep = true;
                break;
            }
            if let Some(deps) = parent_authors.get(&cur) {
                for &dep in deps {
                    if !chosen.contains(&dep) && !closure.contains(&dep) {
                        stack.push(dep);
                    }
                }
            }
        }
        if missing_dep {
            continue;
        }
        let (mut add_count, mut add_bytes) = (0usize, 0usize);
        for a in &closure {
            if let Some(per) = per_author.get(a) {
                add_count = add_count.saturating_add(per.count);
                add_bytes = add_bytes.saturating_add(per.bytes);
            }
        }
        if count.saturating_add(add_count) <= MAX_EPOCH_SEAL_SHARES
            && bytes.saturating_add(add_bytes) <= MAX_SEAL_SHARES_WIRE_BYTES
        {
            chosen.extend(closure);
            count += add_count;
            bytes += add_bytes;
        }
    }

    let out: SealShares = all
        .into_iter()
        .filter(|(share, _, _)| chosen.contains(&share.author))
        .collect();
    shares_with_parents_present(out)
}

/// Drops every share whose parent is not in the same set, repeating until nothing more drops.
pub(crate) fn shares_with_parents_present(mut out: SealShares) -> SealShares {
    loop {
        let ids: BTreeSet<Hash32> = out.iter().map(|(share, _, _)| share.id).collect();
        let before = out.len();
        out.retain(|(share, _, _)| share.parents.iter().all(|parent| ids.contains(parent)));
        if out.len() == before {
            break;
        }
    }
    out
}

/// Whether a seal holding `included` could rightly leave out an author with shares `omitted`:
/// only if those shares did not fit once every included author the proposer considered first
/// (heavier, or as heavy with a lower address) was in.
pub fn omission_is_justified(
    included: &BTreeMap<Address, AuthorShares>,
    author: &Address,
    omitted: AuthorShares,
) -> bool {
    let (mut count, mut bytes) = (0usize, 0usize);
    for (other, per) in included {
        if considered_before((per.weight, other), (omitted.weight, author)) {
            count += per.count;
            bytes += per.bytes;
        }
    }
    count + omitted.count > MAX_EPOCH_SEAL_SHARES
        || bytes + omitted.bytes > MAX_SEAL_SHARES_WIRE_BYTES
}
