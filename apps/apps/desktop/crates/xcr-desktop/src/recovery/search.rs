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

//! The search for missing words, on its own thread so the screen stays responsive. It runs
//! on the device only and asks no node anything: each possible phrase is checked against
//! its checksum, and, when the person gave an address, the address it would have is worked
//! out here and compared. The screen polls [`Search`] for progress and can stop it.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use xcr_consensus::NetworkProfile;

use super::phrase::{WORDS, checksum_fits, pack, put, word};

/// The most phrases that fit shown as a list.
pub const MOST_SHOWN: usize = 32;

/// One phrase that fits.
#[derive(Clone, PartialEq, Eq)]
pub struct Candidate {
    /// All 24 words.
    pub words: String,
    /// The words the search filled in: (0-based place, word).
    pub filled: Vec<(usize, &'static str)>,
    /// The seed carries the mark of wallets made by recent versions of Credits
    /// (`xcr_sdk::is_current_seed`), so it is much more likely to be the person's.
    pub recent: bool,
    /// Its public address (`address:…`) on `network`.
    pub address: String,
    pub network: NetworkProfile,
}

impl std::fmt::Debug for Candidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Candidate")
            .field("words", &"<redacted>")
            .field("filled", &format_args!("[{} redacted]", self.filled.len()))
            .field("recent", &self.recent)
            .field("address", &self.address)
            .field("network", &self.network)
            .finish()
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        super::scrub(&mut self.words);
    }
}

/// How a search ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The phrases that fit (recent ones first), and how many fit in all.
    Fits(Vec<Candidate>, usize),
    /// The one phrase whose address matches the one given.
    Matched(Candidate),
    /// No possible phrase passes the checksum.
    NoneFit,
    /// Phrases fit, but none has the address given; how many were compared.
    NoAddressMatch(usize),
    /// The person stopped it.
    Stopped,
}

/// What a running search has done so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Checking each possible phrase's checksum: done of total.
    Narrowing(u64, u64),
    /// Working out each fitting phrase's address: done of total.
    Comparing(u64, u64),
}

#[derive(Default)]
struct Shared {
    narrowed: AtomicU64,
    compared: AtomicU64,
    to_compare: AtomicU64,
    stop: AtomicBool,
    outcome: Mutex<Option<Outcome>>,
}

/// A search running in the background. Dropping it stops the search.
pub struct Search {
    total: u64,
    shared: Arc<Shared>,
}

impl Search {
    /// Starts searching. `options` holds, for each of the 24 places, the words it could be.
    /// `address` is the start of an address to compare with; `networks` are where to look for
    /// it, the first being the one whose addresses the list shows.
    pub fn start(
        options: Vec<Vec<u16>>,
        address: Option<Vec<u8>>,
        networks: Vec<NetworkProfile>,
    ) -> Self {
        let total = options
            .iter()
            .fold(1u64, |n, o| n.saturating_mul(o.len() as u64));
        let shared = Arc::new(Shared::default());
        let s = Arc::clone(&shared);
        let spawned = thread::Builder::new()
            .name("phrase-search".into())
            .spawn(move || {
                // The known words are most of the phrase: wiped when the search ends.
                let options = Wiped(options);
                let out = run(&options, address.as_deref(), &networks, &s);
                *s.outcome
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(out);
            });
        if spawned.is_err() {
            *shared
                .outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Outcome::Stopped);
        }
        Self { total, shared }
    }

    /// How many possible phrases there are.
    #[cfg(test)]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Where it is.
    pub fn progress(&self) -> Progress {
        let to_compare = self.shared.to_compare.load(Ordering::Relaxed);
        if to_compare > 0 {
            Progress::Comparing(self.shared.compared.load(Ordering::Relaxed), to_compare)
        } else {
            Progress::Narrowing(self.shared.narrowed.load(Ordering::Relaxed), self.total)
        }
    }

    /// Asks it to stop; it ends with [`Outcome::Stopped`] shortly after.
    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }

    /// The outcome, once it has finished.
    pub fn outcome(&self) -> Option<Outcome> {
        self.shared.outcome.lock().unwrap().clone()
    }

    /// Waits for the outcome (tests).
    #[cfg(test)]
    pub fn wait(&self) -> Outcome {
        loop {
            if let Some(o) = self.outcome() {
                return o;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

impl Drop for Search {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Word indices that are part of a phrase, zeroed when dropped (each word is 11 bits of the
/// seed).
struct Wiped<T: Zero>(T);

trait Zero {
    fn zero(&mut self);
}

impl Zero for Vec<Vec<u16>> {
    fn zero(&mut self) {
        for v in self.iter_mut() {
            v.fill(0);
        }
        std::hint::black_box(&*self);
    }
}

impl Zero for Vec<(bool, Vec<u16>)> {
    fn zero(&mut self) {
        for (_, v) in self.iter_mut() {
            v.fill(0);
        }
        std::hint::black_box(&*self);
    }
}

impl<T: Zero> Drop for Wiped<T> {
    fn drop(&mut self) {
        self.0.zero();
    }
}

impl<T: Zero> std::ops::Deref for Wiped<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zero> std::ops::DerefMut for Wiped<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// The 24 words of a phrase as indices.
fn indices(options: &[Vec<u16>], unknown: &[usize], pick: &[u16]) -> [u16; WORDS] {
    let mut out = [0u16; WORDS];
    for (place, o) in options.iter().enumerate() {
        out[place] = o.first().copied().unwrap_or(0);
    }
    for (k, &place) in unknown.iter().enumerate() {
        out[place] = pick[k];
    }
    out
}

fn seed_of(idx: &[u16; WORDS]) -> [u8; 32] {
    let mut b = [0u8; 33];
    pack(idx, &mut b);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&b[..32]);
    b.fill(0);
    std::hint::black_box(&b);
    seed
}

fn wipe(seed: &mut [u8; 32]) {
    seed.fill(0);
    std::hint::black_box(seed);
}

fn address_on(seed: &[u8; 32], net: NetworkProfile) -> xcr_primitives::Address {
    let mut keys = xcr_sdk::network_seed(seed, net);
    let addr = xcr_sdk::account_keypair(&keys).address();
    wipe(&mut keys);
    addr
}

fn candidate(
    idx: &[u16; WORDS],
    unknown: &[usize],
    recent: bool,
    net: NetworkProfile,
) -> Candidate {
    let mut seed = seed_of(idx);
    let address = address_on(&seed, net).short_hex();
    wipe(&mut seed);
    Candidate {
        words: idx.iter().map(|&i| word(i)).collect::<Vec<_>>().join(" "),
        filled: unknown.iter().map(|&p| (p, word(idx[p]))).collect(),
        recent,
        address,
        network: net,
    }
}

fn run(
    options: &[Vec<u16>],
    address: Option<&[u8]>,
    networks: &[NetworkProfile],
    s: &Shared,
) -> Outcome {
    if options.len() != WORDS || options.iter().any(Vec::is_empty) || networks.is_empty() {
        return Outcome::NoneFit;
    }
    let unknown: Vec<usize> = (0..WORDS).filter(|&p| options[p].len() > 1).collect();
    let mut base = [0u8; 33];
    for (place, o) in options.iter().enumerate() {
        if o.len() == 1 {
            put(&mut base, place, o[0]);
        }
    }

    // 1. Narrow down by the checksum: cheap, one hash per possible phrase.
    let mut counter = vec![0usize; unknown.len()];
    let mut fits: Wiped<Vec<Vec<u16>>> = Wiped(Vec::new());
    let mut done = 0u64;
    loop {
        if done.is_multiple_of(4096) {
            if s.stop.load(Ordering::Relaxed) {
                base.fill(0);
                return Outcome::Stopped;
            }
            s.narrowed.store(done, Ordering::Relaxed);
        }
        let mut b = base;
        for (k, &place) in unknown.iter().enumerate() {
            put(&mut b, place, options[place][counter[k]]);
        }
        if checksum_fits(&b) {
            fits.push(
                unknown
                    .iter()
                    .enumerate()
                    .map(|(k, &p)| options[p][counter[k]])
                    .collect(),
            );
        }
        b.fill(0);
        done += 1;
        // The next combination, like an odometer.
        let mut k = 0;
        loop {
            if k == counter.len() {
                break;
            }
            counter[k] += 1;
            if counter[k] < options[unknown[k]].len() {
                break;
            }
            counter[k] = 0;
            k += 1;
        }
        if k == counter.len() {
            break;
        }
    }
    base.fill(0);
    s.narrowed.store(done, Ordering::Relaxed);
    if fits.is_empty() {
        return Outcome::NoneFit;
    }

    // Seeds made by recent versions carry a 16-bit mark: look at those first.
    let mut ranked: Wiped<Vec<(bool, Vec<u16>)>> = Wiped(
        std::mem::take(&mut *fits)
            .into_iter()
            .map(|pick| {
                let mut seed = seed_of(&indices(options, &unknown, &pick));
                let recent = xcr_sdk::is_current_seed(&seed);
                wipe(&mut seed);
                (recent, pick)
            })
            .collect(),
    );
    ranked.sort_by_key(|(recent, _)| !*recent);

    let Some(want) = address else {
        let n = ranked.len();
        let list = ranked
            .iter()
            .take(MOST_SHOWN)
            .map(|(recent, pick)| {
                candidate(
                    &indices(options, &unknown, pick),
                    &unknown,
                    *recent,
                    networks[0],
                )
            })
            .collect();
        return Outcome::Fits(list, n);
    };

    // 2. Compare addresses: the slow part, one key per phrase and network.
    s.to_compare.store(ranked.len() as u64, Ordering::Relaxed);
    for (n, (recent, pick)) in ranked.iter().enumerate() {
        if s.stop.load(Ordering::Relaxed) {
            return Outcome::Stopped;
        }
        let mut idx = indices(options, &unknown, pick);
        let mut seed = seed_of(&idx);
        let hit = networks
            .iter()
            .copied()
            .find(|&net| address_on(&seed, net).0.starts_with(want));
        wipe(&mut seed);
        if let Some(net) = hit {
            s.compared.store(n as u64 + 1, Ordering::Relaxed);
            return Outcome::Matched(candidate(&idx, &unknown, *recent, net));
        }
        idx.fill(0);
        s.compared.store(n as u64 + 1, Ordering::Relaxed);
    }
    Outcome::NoAddressMatch(ranked.len())
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn candidate_debug_redacts_words() {
        let c = Candidate {
            words: String::from("abandon ability able secretcandidatewords"),
            filled: vec![(0, "abandon")],
            recent: true,
            address: String::from("address:0000"),
            network: NetworkProfile::TestnetBeta,
        };
        let dbg = format!("{c:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("secretcandidatewords"), "{dbg}");
        assert!(!dbg.contains("abandon"), "{dbg}");
    }
}
