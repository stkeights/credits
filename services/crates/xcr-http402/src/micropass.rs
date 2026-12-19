// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! **Web micropass**: a website's `<xcr-micropass>` button asks the visitor's *own* wallet to pay
//! a tiny `HTTP 402` challenge for a page, with no login, no cookie and no account.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]` `[INTEROP-FROZEN]`
//!
//! Changing the encrypted `XCRMPAS1` micropass budget book strands local site-budget state, and
//! changing the `<xcr-micropass>` / HTTP 402 browser-wallet handshake breaks embedded sites.
//! See `xcr-org/.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::path::Path;
use std::{fs, io};

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{domain_hash, os_random_fill, zeroize_bytes};
use xcr_primitives::Amount;
use xcr_sdk::http_client::json_string_field;
use xcr_sdk::{WalletNotebook, hex_decode_array, hex_encode};

/// The script a website embeds: defines the `<xcr-micropass>` element.
pub const EMBED_MICROPASS_JS: &str = include_str!("../web/xcr-micropass.js");

/// The wallet's micropass window (`GET /micropass`), with `__XCR_MICROPASS_TOKEN__` to fill in.
pub const MICROPASS_PAGE_HTML: &str = include_str!("../web/micropass.html");

/// Most sites with a budget: every one is a notebook envelope ([`xcr_sdk::wallet_notebook::MAX_ENVELOPES`]).
pub const MAX_SITES: usize = xcr_sdk::wallet_notebook::MAX_ENVELOPES;
/// Most paid challenges remembered at once. They are forgotten once they expire.
pub const MAX_USED_CHALLENGES: usize = 4_096;
/// Longest a challenge may still have to run when it is paid.
pub const MAX_CHALLENGE_TTL_SECS: u64 = 3_600;
/// Most requests waiting for the visitor to confirm.
pub const MAX_PENDING_CONFIRMS: usize = 8;

const BOOK_MAGIC: [u8; 8] = *b"XCRMPAS1";

/// A website's origin as a wallet records it: `https://news.example` or
/// `http://localhost:3000`, lower case, with no path.
pub fn normalize_origin(origin: &str) -> Option<String> {
    let o = origin.trim().to_ascii_lowercase();
    let host = o
        .strip_prefix("https://")
        .or_else(|| o.strip_prefix("http://"))?;
    (!host.is_empty()
        && o.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)))
    .then_some(o)
}

/// The notebook envelope that holds a site's monthly budget: `web:` and 26 hex digits of a hash
/// of the origin.
pub fn envelope_name(origin: &str) -> String {
    let h = domain_hash("XCR.GW.MICROPASS.SITE.V1", &[origin.as_bytes()]);
    format!("web:{}", &h.to_hex()[..26])
}

/// What a site may charge without the visitor being asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiteAllowance {
    /// Most one payment may be.
    pub ceiling: Amount,
    /// Most all payments in one UTC month may add up to.
    pub monthly_limit: Amount,
    /// Already paid to this site this month.
    pub spent_this_month: Amount,
}

/// Whether a payment goes through unasked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Within the site's ceiling and budget.
    Auto,
    /// The visitor must confirm, for this reason.
    Confirm(&'static str),
}

/// The one rule: pay unasked only a site with a budget, at most its ceiling, within what is
/// left of its month.
pub fn decide(allowance: Option<SiteAllowance>, amount: Amount) -> Decision {
    let Some(a) = allowance else {
        return Decision::Confirm("You haven't given this site a budget.");
    };
    if amount > a.ceiling {
        return Decision::Confirm("This is more than you let this site charge at once.");
    }
    match a.spent_this_month.checked_add(amount) {
        Some(total) if total <= a.monthly_limit => Decision::Auto,
        _ => Decision::Confirm("This would go over this site's budget for the month."),
    }
}

/// A site the visitor gave a budget, as the gateway's own file records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRule {
    pub origin: String,
    pub ceiling: Amount,
}

/// The gateway's micropass file: the sites with a budget, and the challenges already paid.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MicropassBook {
    pub sites: Vec<SiteRule>,
    /// `(key of a paid challenge, when the challenge expires)`.
    used: Vec<([u8; 16], u64)>,
}

fn challenge_key(recipient: &str, challenge_id: &str) -> [u8; 16] {
    let h = domain_hash(
        "XCR.GW.MICROPASS.PAID.V1",
        &[
            &(recipient.len() as u64).to_le_bytes(),
            recipient.as_bytes(),
            challenge_id.as_bytes(),
        ],
    );
    let mut key = [0u8; 16];
    key.copy_from_slice(&h.0[..16]);
    key
}

impl MicropassBook {
    pub fn site(&self, origin: &str) -> Option<&SiteRule> {
        self.sites.iter().find(|s| s.origin == origin)
    }

    /// Sets a site's ceiling, adding the site if it is new.
    pub fn set_site(&mut self, origin: &str, ceiling: Amount) -> Result<(), String> {
        if let Some(s) = self.sites.iter_mut().find(|s| s.origin == origin) {
            s.ceiling = ceiling;
            return Ok(());
        }
        if self.sites.len() >= MAX_SITES {
            return Err(format!("You can give up to {MAX_SITES} sites a budget."));
        }
        self.sites.push(SiteRule {
            origin: origin.to_owned(),
            ceiling,
        });
        Ok(())
    }

    pub fn remove_site(&mut self, origin: &str) {
        self.sites.retain(|s| s.origin != origin);
    }

    /// True if this challenge has been paid (or a payment of it was started).
    pub fn is_used(&self, recipient: &str, challenge_id: &str) -> bool {
        let key = challenge_key(recipient, challenge_id);
        self.used.iter().any(|(k, _)| *k == key)
    }

    /// Writes a challenge down as paid. Expired ones are forgotten first; if the list is still
    /// full the challenge is refused rather than an unexpired one forgotten.
    pub fn mark_used(
        &mut self,
        recipient: &str,
        challenge_id: &str,
        expires_unix: u64,
        now: u64,
    ) -> Result<(), &'static str> {
        if self.is_used(recipient, challenge_id) {
            return Err("This payment request was already paid.");
        }
        self.used.retain(|(_, exp)| *exp > now);
        if self.used.len() >= MAX_USED_CHALLENGES {
            return Err("Too many payments at once. Try again in a few minutes.");
        }
        self.used
            .push((challenge_key(recipient, challenge_id), expires_unix));
        Ok(())
    }

    fn encode(&self) -> String {
        let mut out = String::new();
        for s in &self.sites {
            out.push_str(&format!("s\t{}\t{}\n", s.origin, s.ceiling.bits()));
        }
        for (key, exp) in &self.used {
            out.push_str(&format!("u\t{}\t{exp}\n", hex_encode(key)));
        }
        out
    }

    fn decode(text: &str) -> Self {
        let mut book = Self::default();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                ["s", origin, ceiling] => {
                    if let (Some(origin), Ok(bits)) =
                        (normalize_origin(origin), ceiling.parse::<u64>())
                    {
                        book.sites.push(SiteRule {
                            origin,
                            ceiling: Amount::from_bits(bits),
                        });
                    }
                }
                ["u", key, exp] => {
                    if let (Some(key), Ok(exp)) = (hex_decode_array::<16>(key), exp.parse::<u64>())
                    {
                        book.used.push((key, exp));
                    }
                }
                _ => {}
            }
        }
        book
    }

    /// Seals the book with a key from the wallet's `seed` (ChaCha20-Poly1305, a fresh nonce).
    pub fn seal(&self, seed: &[u8; 32]) -> Vec<u8> {
        let mut key = domain_hash("XCR.GW.MICROPASS.KEY.V1", &[seed]).0;
        let mut nonce = [0u8; 12];
        os_random_fill(&mut nonce);
        let mut data = self.encode().into_bytes();
        let tag = seal_in_place(&key, &nonce, &BOOK_MAGIC, &mut data);
        zeroize_bytes(&mut key);
        let mut out = Vec::with_capacity(8 + 12 + data.len() + 16);
        out.extend_from_slice(&BOOK_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&data);
        out.extend_from_slice(&tag);
        out
    }

    /// Opens a sealed book. `None` if it isn't one, was changed, or is another wallet's.
    pub fn open(raw: &[u8], seed: &[u8; 32]) -> Option<Self> {
        if raw.len() < 8 + 12 + 16 || raw[..8] != BOOK_MAGIC {
            return None;
        }
        let mut key = domain_hash("XCR.GW.MICROPASS.KEY.V1", &[seed]).0;
        let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
        let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
        let mut data = raw[20..raw.len() - 16].to_vec();
        let ok = open_in_place(&key, &nonce, &BOOK_MAGIC, &mut data, &tag);
        zeroize_bytes(&mut key);
        if !ok {
            return None;
        }
        Some(Self::decode(&String::from_utf8(data).ok()?))
    }

    /// Reads the book at `path`. A missing file is an empty book; one that can't be opened is
    /// an error, so the list of paid challenges is never silently lost.
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        match fs::read(path) {
            Ok(raw) => Self::open(&raw, seed).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the micropass file can't be opened with this wallet",
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Seals and saves the book durably with owner-only permissions.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        xcr_sdk::owner_only::write_owner_only_file(path, &self.seal(seed))
    }

    /// What `origin` may charge unasked, from this book's ceiling and the notebook's envelope.
    pub fn allowance(
        &self,
        notebook: &WalletNotebook,
        origin: &str,
        now: u64,
        mainnet: bool,
    ) -> Option<SiteAllowance> {
        let rule = self.site(origin)?;
        let envelope = envelope_name(origin);
        let monthly_limit = notebook
            .envelope(&envelope)?
            .monthly_limit
            .filter(|l| !l.is_zero())?;
        (!rule.ceiling.is_zero()).then(|| SiteAllowance {
            ceiling: rule.ceiling,
            monthly_limit,
            spent_this_month: notebook.spent_this_month(&envelope, now, mainnet),
        })
    }
}

/// What the wallet's micropass window sends the gateway: the site (from the browser's message
/// event) and the site's `XCR-402` challenge, every field a string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicropassRequest {
    pub origin: String,
    pub challenge_id: String,
    pub resource: String,
    pub recipient: String,
    pub amount: Amount,
    pub network: String,
    pub expires_unix: u64,
    pub mac_hex: String,
}

impl MicropassRequest {
    /// Reads and checks the request's shape. What it asks for is judged later.
    pub fn from_json(body: &str) -> Result<Self, &'static str> {
        const BAD: &str = "This isn't a payment request the wallet understands.";
        let field = |k: &str| json_string_field(body, k).ok_or(BAD);
        let origin =
            normalize_origin(&field("origin")?).ok_or("The wallet can't tell which site asked.")?;
        let plain = |s: &str, max: usize| {
            !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..0x7f).contains(&b))
        };
        let challenge_id = field("challenge_id")?;
        let resource = field("resource")?;
        let mac_hex = field("mac")?;
        let network = field("network")?;
        if !plain(&challenge_id, 128)
            || resource.len() > 512
            || resource.chars().any(char::is_control)
            || mac_hex.len() != 64
            || !mac_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || !plain(&network, 64)
        {
            return Err(BAD);
        }
        let amount_bits: u64 = field("amount_bits")?.parse().map_err(|_| BAD)?;
        if amount_bits == 0 {
            return Err(BAD);
        }
        Ok(Self {
            origin,
            challenge_id,
            resource,
            recipient: field("recipient")?,
            amount: Amount::from_bits(amount_bits),
            network,
            expires_unix: field("expires_unix")?.parse().map_err(|_| BAD)?,
            mac_hex,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits(n: u64) -> Amount {
        Amount::from_bits(n)
    }

    #[test]
    fn only_a_site_with_a_budget_within_ceiling_and_month_is_paid_unasked() {
        let a = SiteAllowance {
            ceiling: bits(20_000),
            monthly_limit: bits(50_000),
            spent_this_month: bits(0),
        };
        assert_eq!(decide(Some(a), bits(10_000)), Decision::Auto);
        assert_eq!(decide(Some(a), bits(20_000)), Decision::Auto);
        assert!(matches!(
            decide(Some(a), bits(20_001)),
            Decision::Confirm(_)
        ));
        assert!(matches!(decide(None, bits(1)), Decision::Confirm(_)));
        let nearly = SiteAllowance {
            spent_this_month: bits(40_000),
            ..a
        };
        assert_eq!(decide(Some(nearly), bits(10_000)), Decision::Auto);
        assert!(matches!(
            decide(Some(nearly), bits(10_001)),
            Decision::Confirm(_)
        ));
        let spent = SiteAllowance {
            spent_this_month: bits(50_000),
            ..a
        };
        assert!(matches!(decide(Some(spent), bits(1)), Decision::Confirm(_)));
        let huge = SiteAllowance {
            ceiling: bits(u64::MAX),
            monthly_limit: bits(u64::MAX),
            spent_this_month: bits(2),
        };
        assert!(matches!(
            decide(Some(huge), bits(u64::MAX)),
            Decision::Confirm(_)
        ));
    }

    #[test]
    fn origins_are_sites_and_each_gets_its_own_envelope() {
        assert_eq!(
            normalize_origin("HTTPS://News.Example").as_deref(),
            Some("https://news.example")
        );
        assert_eq!(
            normalize_origin("http://localhost:3000").as_deref(),
            Some("http://localhost:3000")
        );
        for bad in [
            "null",
            "",
            "news.example",
            "https://",
            "https://news.example/path",
            "https://a b",
            "file:///home/me/page.html",
            "javascript:alert(1)",
            "https://news.example\tx",
        ] {
            assert_eq!(normalize_origin(bad), None, "{bad}");
        }
        let a = envelope_name("https://news.example");
        assert_eq!(a.len(), 30);
        assert_ne!(a, envelope_name("http://news.example"));
        assert_ne!(a, envelope_name("https://news.example:8443"));
        let mut nb = WalletNotebook::default();
        nb.add_envelope(&a, Some(bits(5))).unwrap();
        assert_eq!(nb.envelope(&a).unwrap().name, a);
    }

    #[test]
    fn the_book_is_sealed_remembers_paid_challenges_and_takes_its_budget_from_the_notebook() {
        let seed = [7u8; 32];
        let mut book = MicropassBook::default();
        book.set_site("https://news.example", bits(20_000)).unwrap();
        book.mark_used("address/private:shop", "X402-1", 2_000, 1_000)
            .unwrap();
        assert!(book.is_used("address/private:shop", "X402-1"));
        assert!(!book.is_used("address/private:other", "X402-1"));
        assert!(!book.is_used("address/private:shop", "X402-2"));
        assert!(
            book.mark_used("address/private:shop", "X402-1", 2_000, 1_001)
                .is_err()
        );

        let sealed = book.seal(&seed);
        assert!(!sealed.windows(12).any(|w| w == b"news.example"));
        assert_eq!(MicropassBook::open(&sealed, &seed).unwrap(), book);
        assert!(MicropassBook::open(&sealed, &[8u8; 32]).is_none());
        let mut flipped = sealed.clone();
        flipped[25] ^= 1;
        assert!(MicropassBook::open(&flipped, &seed).is_none());

        book.mark_used("address/private:shop", "X402-3", 9_000, 3_000)
            .unwrap();
        assert!(!book.is_used("address/private:shop", "X402-1"));

        let mut nb = WalletNotebook::default();
        let now = 1_800_000_000;
        assert_eq!(
            book.allowance(&nb, "https://news.example", now, false),
            None
        );
        let env = envelope_name("https://news.example");
        nb.add_envelope(&env, Some(bits(50_000))).unwrap();
        nb.record_spend("xcrsid1_shop", bits(12_000), Some(&env), now, false);
        nb.record_spend("xcrsid1_shop", bits(1_000), Some(&env), now, true);
        assert_eq!(
            book.allowance(&nb, "https://news.example", now, false),
            Some(SiteAllowance {
                ceiling: bits(20_000),
                monthly_limit: bits(50_000),
                spent_this_month: bits(12_000),
            })
        );
        assert_eq!(
            book.allowance(&nb, "https://evil.example", now, false),
            None
        );
        assert_eq!(
            book.allowance(&nb, "https://news.example", now + 40 * 86_400, false)
                .unwrap()
                .spent_this_month,
            bits(0)
        );
    }

    #[test]
    fn requests_are_read_strictly() {
        let good = r#"{"origin":"https://news.example","challenge_id":"X402-ab","resource":"/a/1","recipient":"address/private:x","amount_bits":"10000","network":"xcr-devnet-local","expires_unix":"1900000000","mac":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
        let req = MicropassRequest::from_json(good).unwrap();
        assert_eq!(req.origin, "https://news.example");
        assert_eq!(req.amount, bits(10_000));
        for (from, to) in [
            (r#""origin":"https://news.example""#, r#""origin":"null""#),
            (r#""amount_bits":"10000""#, r#""amount_bits":"0""#),
            (r#""amount_bits":"10000""#, r#""amount_bits":"-5""#),
            (r#""amount_bits":"10000""#, r#""amount_bits":"1e9""#),
            (r#""challenge_id":"X402-ab""#, r#""challenge_id":"""#),
            (r#""challenge_id":"X402-ab""#, r#""challenge_id":"a b""#),
            (r#""mac":"00"#, r#""mac":"zz"#),
            (r#""expires_unix":"1900000000""#, r#""expires_unix":"soon""#),
        ] {
            assert!(good.contains(from), "{from}");
            assert!(
                MicropassRequest::from_json(&good.replace(from, to)).is_err(),
                "{to}"
            );
        }
        assert!(MicropassRequest::from_json("{}").is_err());
    }

    #[test]
    fn the_embed_script_and_the_wallet_window_handle_untrusted_text_safely() {
        assert!(EMBED_MICROPASS_JS.contains("customElements.define('xcr-micropass'"));
        assert!(EMBED_MICROPASS_JS.contains("pop.postMessage(msg, wallet)"));
        assert!(EMBED_MICROPASS_JS.contains("ev.origin !== wallet"));
        assert!(EMBED_MICROPASS_JS.contains("ev.source !== pop"));
        assert!(EMBED_MICROPASS_JS.contains("credentials: 'omit'"));
        assert!(!EMBED_MICROPASS_JS.contains("innerHTML"));
        assert!(!EMBED_MICROPASS_JS.contains("document.cookie"));
        assert!(MICROPASS_PAGE_HTML.contains("__XCR_MICROPASS_TOKEN__"));
        assert!(MICROPASS_PAGE_HTML.contains("site = ev.origin"));
        assert!(MICROPASS_PAGE_HTML.contains("ev.source !== window.opener"));
        assert!(MICROPASS_PAGE_HTML.contains("}, site);"));
        assert!(!MICROPASS_PAGE_HTML.contains("'*'"));
        assert!(!MICROPASS_PAGE_HTML.contains("innerHTML"));
        for storage in [
            "document.cookie",
            "localStorage",
            "sessionStorage",
            "indexedDB",
        ] {
            assert!(!MICROPASS_PAGE_HTML.contains(storage), "{storage}");
            assert!(!EMBED_MICROPASS_JS.contains(storage), "{storage}");
        }
    }
}
