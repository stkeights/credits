// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Metered payment-channel stream terms, `XCR-402-Stream` challenges, channel-open requests,
//! voucher errors, and seller-side channel/income accounting records.
//!
//! # Post-Launch Change Impact: `[INTEROP-FROZEN]`
//!
//! Changing `XCR-402-Stream` challenge attributes, stream-terms encoding, or channel-open /
//! voucher wire schemas breaks deployed metered-streaming buyers and gateways.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_http_kit::{json_escape, parse_http_url};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_sdk::{PICO_PER_BIT, hex_decode, hex_encode, paychan_open_signing_digest};

use crate::http402_auth::{escape_attr, parse_kv_attributes};
use crate::reverse_proxy::UpstreamTarget;
use crate::unit_framer::StreamUnit;

/// The `WWW-Authenticate` scheme of a streaming challenge.
pub const STREAM_SCHEME: &str = "XCR-402-Stream";
/// How long a streaming challenge can be used.
pub const STREAM_CHALLENGE_TTL_SECS: u64 = 300;
/// A channel must outlive the session by this long, so the gateway can settle before it expires:
/// the default of [`StreamResource::settle_margin_secs`].
pub const SETTLE_MARGIN_SECS: u64 = 300;

/// The price and payment rhythm of a stream. Everything a buyer needs to work out what it can
/// lose is here, and all of it is in the challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamTerms {
    pub unit: StreamUnit,
    /// Price of one unit in atto-XCR (`1 bit = 10^-12 XCR = 1_000_000` sub-bit pico units, so
    /// `1 / 1_000_000 bit = 10^-18 XCR`, atto-XCR), allowing a unit to cost less than a single
    /// bit while supporting high-value per-unit prices beyond `u64::MAX`.
    pub price_pico_per_unit: u128,
    /// The buyer owes a voucher at least this often, counted in units received.
    pub voucher_interval_units: u64,
    /// Units delivered beyond what has been paid for: the seller's whole exposure.
    pub credit_units: u64,
    /// Most units one session delivers.
    pub max_units: u64,
}

impl StreamTerms {
    /// What `units` cost, in bits, rounded up.
    pub fn cost_bits(&self, units: u64) -> u128 {
        u128::from(units)
            .checked_mul(self.price_pico_per_unit)
            .map_or(u128::MAX, |pico| pico.div_ceil(PICO_PER_BIT))
    }

    /// How many units `paid_bits` pays for in full.
    pub fn units_covered(&self, paid_bits: u128) -> u64 {
        if self.price_pico_per_unit == 0 {
            return 0;
        }
        let Some(pico) = paid_bits.checked_mul(PICO_PER_BIT) else {
            return u64::MAX;
        };
        let units = pico / self.price_pico_per_unit;
        u64::try_from(units).unwrap_or(u64::MAX)
    }

    /// The most the seller can have delivered without being paid: the cost of the credit window.
    pub fn max_unpaid_bits(&self) -> u128 {
        self.cost_bits(self.credit_units)
    }

    /// The smallest channel deposit accepted: enough to pay for one credit window.
    pub fn min_deposit_bits(&self) -> u128 {
        self.max_unpaid_bits().max(1)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.price_pico_per_unit == 0 {
            return Err("price_pico must be at least 1".into());
        }
        if self.voucher_interval_units == 0 {
            return Err("interval must be at least 1 unit".into());
        }
        if self.credit_units < self.voucher_interval_units {
            return Err(
                "credit must be at least interval, so a buyer paying for what it has received never stalls the stream"
                    .into(),
            );
        }
        if self.max_units == 0 {
            return Err("max_units must be at least 1".into());
        }
        if u128::from(self.max_units)
            .checked_mul(self.price_pico_per_unit)
            .is_none()
        {
            return Err("max_units × price_pico overflows".into());
        }
        Ok(())
    }
}

/// A resource this gateway streams for payment: where it comes from and what it costs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamResource {
    /// The name buyers ask for (`?resource=NAME`).
    pub name: String,
    /// The `http://host[:port]/path` the gateway fetches and passes on.
    pub upstream_url: String,
    pub terms: StreamTerms,
    /// A session ends after this long, whatever has been delivered.
    pub max_session_secs: u64,
    /// A stream waiting for a voucher gives up after this long.
    pub stall_timeout_secs: u64,
    /// A channel must outlive the session by this long, so the gateway can settle before the
    /// channel expires ([`SETTLE_MARGIN_SECS`] unless the seller chooses otherwise).
    pub settle_margin_secs: u64,
}

impl StreamResource {
    /// Parses `NAME,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/stream`
    /// (`--stream`). `upstream=` comes last and takes the rest of the text. Optional:
    /// `max_secs=` (default 600), `stall_secs=` (default 15) and `margin_secs=` (default
    /// [`SETTLE_MARGIN_SECS`]).
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let (head, upstream) = spec
            .split_once(",upstream=")
            .ok_or("missing ,upstream=http://… (it must come last)")?;
        let mut parts = head.split(',');
        let name = parts.next().unwrap_or("").trim().to_owned();
        let mut unit = None;
        let mut price = None;
        let mut interval = None;
        let mut credit = None;
        let mut max_units = None;
        let mut max_secs = 600u64;
        let mut stall_secs = 15u64;
        let mut margin_secs = SETTLE_MARGIN_SECS;
        for part in parts {
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| format!("expected key=value, got `{part}`"))?;
            let num = || {
                v.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("`{k}` needs a whole number, got `{v}`"))
            };
            let num128 = || {
                v.trim()
                    .parse::<u128>()
                    .map_err(|_| format!("`{k}` needs a whole number, got `{v}`"))
            };
            match k.trim() {
                "unit" => {
                    unit = Some(
                        StreamUnit::parse(v.trim())
                            .ok_or("unit must be byte, line or sse-event")?,
                    );
                }
                "price_pico" => price = Some(num128()?),
                "interval" => interval = Some(num()?),
                "credit" => credit = Some(num()?),
                "max_units" => max_units = Some(num()?),
                "max_secs" => max_secs = num()?,
                "stall_secs" => stall_secs = num()?,
                "margin_secs" => margin_secs = num()?,
                other => return Err(format!("unknown stream option `{other}`")),
            }
        }
        let res = Self {
            name,
            upstream_url: upstream.trim().to_owned(),
            terms: StreamTerms {
                unit: unit.ok_or("missing unit=")?,
                price_pico_per_unit: price.ok_or("missing price_pico=")?,
                voucher_interval_units: interval.ok_or("missing interval=")?,
                credit_units: credit.ok_or("missing credit=")?,
                max_units: max_units.ok_or("missing max_units=")?,
            },
            max_session_secs: max_secs,
            stall_timeout_secs: stall_secs,
            settle_margin_secs: margin_secs,
        };
        res.validate()?;
        Ok(res)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 128
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        {
            return Err("a stream's name is 1 to 128 letters, digits or / . _ -".into());
        }
        parse_http_url(&self.upstream_url).map_err(|e| e.to_string())?;
        let (base_url, query) = self
            .upstream_url
            .split_once('?')
            .map_or((self.upstream_url.as_str(), None), |(u, q)| (u, Some(q)));
        if let Some(q) = query
            && q.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
        {
            return Err(
                "stream upstream query contains control characters, whitespace, or fragment".into(),
            );
        }
        UpstreamTarget::parse(base_url).map_err(|e| e.to_string())?;
        if self.max_session_secs == 0 || self.max_session_secs > 86_400 {
            return Err("max_secs must be between 1 and 86400".into());
        }
        if self.stall_timeout_secs == 0 || self.stall_timeout_secs > self.max_session_secs {
            return Err("stall_secs must be between 1 and max_secs".into());
        }
        if self.settle_margin_secs == 0 || self.settle_margin_secs > 86_400 {
            return Err("margin_secs must be between 1 and 86400".into());
        }
        self.terms.validate()
    }

    /// How long a channel must still have to run when a session opens on it.
    pub fn min_channel_ttl_secs(&self) -> u64 {
        self.max_session_secs
            .saturating_add(self.settle_margin_secs)
    }
}

/// A streaming `402` challenge: `WWW-Authenticate: XCR-402-Stream …`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamChallenge {
    pub challenge_id: String,
    pub resource: String,
    /// The gateway's account address (64 hex digits): the channel's payee.
    pub payee: String,
    pub network: String,
    pub terms: StreamTerms,
    /// `terms.max_unpaid_bits()`, stated so the bound needs no arithmetic to read.
    pub max_unpaid_bits: u128,
    pub min_deposit_bits: u128,
    /// The channel must not expire sooner than this many seconds after the session opens.
    pub min_channel_ttl_secs: u64,
    pub expires_unix: u64,
    pub mac_hex: String,
}

impl StreamChallenge {
    pub(crate) fn canonical(&self) -> String {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.challenge_id,
            self.resource,
            self.payee,
            self.network,
            self.terms.unit.as_str(),
            self.terms.price_pico_per_unit,
            self.terms.voucher_interval_units,
            self.terms.credit_units,
            self.terms.max_units,
            self.min_deposit_bits,
            self.min_channel_ttl_secs,
            self.expires_unix,
        )
    }

    pub fn to_www_authenticate_header(&self) -> String {
        format!(
            r#"{STREAM_SCHEME} challenge_id="{}", resource="{}", payee="{}", network="{}", unit="{}", price_pico_per_unit="{}", voucher_interval_units="{}", credit_units="{}", max_unpaid_bits="{}", max_units="{}", min_deposit_bits="{}", min_channel_ttl_secs="{}", expires_unix="{}", mac="{}""#,
            escape_attr(&self.challenge_id),
            escape_attr(&self.resource),
            escape_attr(&self.payee),
            escape_attr(&self.network),
            self.terms.unit.as_str(),
            self.terms.price_pico_per_unit,
            self.terms.voucher_interval_units,
            self.terms.credit_units,
            self.max_unpaid_bits,
            self.terms.max_units,
            self.min_deposit_bits,
            self.min_channel_ttl_secs,
            self.expires_unix,
            escape_attr(&self.mac_hex),
        )
    }

    pub fn parse_header(header_val: &str) -> Option<Self> {
        let rest = header_val.trim().strip_prefix(STREAM_SCHEME)?;
        if !rest.starts_with(' ') {
            return None;
        }
        let a = parse_kv_attributes(rest);
        let num = |k: &str| a.get(k)?.parse::<u64>().ok();
        let num128 = |k: &str| a.get(k)?.parse::<u128>().ok();
        let terms = StreamTerms {
            unit: StreamUnit::parse(a.get("unit")?)?,
            price_pico_per_unit: num128("price_pico_per_unit")?,
            voucher_interval_units: num("voucher_interval_units")?,
            credit_units: num("credit_units")?,
            max_units: num("max_units")?,
        };
        let ch = Self {
            challenge_id: a.get("challenge_id")?.clone(),
            resource: a.get("resource")?.clone(),
            payee: a.get("payee")?.clone(),
            network: a.get("network")?.clone(),
            terms,
            max_unpaid_bits: num128("max_unpaid_bits")?,
            min_deposit_bits: num128("min_deposit_bits")?,
            min_channel_ttl_secs: num("min_channel_ttl_secs")?,
            expires_unix: num("expires_unix")?,
            mac_hex: a.get("mac")?.clone(),
        };
        (terms.validate().is_ok()
            && ch.max_unpaid_bits == terms.max_unpaid_bits()
            && !ch.challenge_id.is_empty()
            && ch.payee.len() == 64
            && ch.mac_hex.len() == 64)
            .then_some(ch)
    }

    pub fn to_json_body(&self) -> String {
        format!(
            r#"{{"status":402,"scheme":"{STREAM_SCHEME}","challenge_id":"{}","resource":"{}","payee":"{}","network":"{}","unit":"{}","price_pico_per_unit":{},"voucher_interval_units":{},"credit_units":{},"max_unpaid_bits":{},"max_units":{},"max_session_cost_bits":{},"min_deposit_bits":{},"min_channel_ttl_secs":{},"expires_unix":{},"mac":"{}","www_authenticate":"{}","bound":"The seller delivers at most credit_units units beyond what the highest voucher pays for, so it can lose at most max_unpaid_bits. A buyer that signs vouchers only for units it has received pays for nothing it did not get."}}"#,
            json_escape(&self.challenge_id),
            json_escape(&self.resource),
            json_escape(&self.payee),
            json_escape(&self.network),
            self.terms.unit.as_str(),
            self.terms.price_pico_per_unit,
            self.terms.voucher_interval_units,
            self.terms.credit_units,
            self.max_unpaid_bits,
            self.terms.max_units,
            self.terms.cost_bits(self.terms.max_units),
            self.min_deposit_bits,
            self.min_channel_ttl_secs,
            self.expires_unix,
            json_escape(&self.mac_hex),
            json_escape(&self.to_www_authenticate_header()),
        )
    }
}

/// What a buyer posts to `/api/402/stream/open`: the challenge it accepts and a signed channel
/// open ([`xcr_sdk::sign_paychan_open`]) paying the challenge's payee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamOpenRequest {
    /// The `WWW-Authenticate` value, as received.
    pub challenge_header: String,
    pub payer_pubkey: PublicKey,
    pub deposit: Amount,
    pub fee: Amount,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

impl StreamOpenRequest {
    pub fn to_json(&self) -> String {
        let mut pk = vec![self.payer_pubkey.scheme as u8];
        pk.extend_from_slice(self.payer_pubkey.merkle_root.as_bytes());
        format!(
            r#"{{"challenge":"{}","payer_pubkey":"{}","deposit_bits":"{}","fee_bits":"{}","expiry_unix":"{}","salt":"{}","sig":"{}"}}"#,
            json_escape(&self.challenge_header),
            hex_encode(&pk),
            self.deposit.bits(),
            self.fee.bits(),
            self.expiry_unix,
            hex_encode(&self.salt),
            hex_encode(&self.sig),
        )
    }

    pub fn from_json(body: &str) -> Option<Self> {
        let field = |k: &str| xcr_sdk::http_client::json_string_field(body, k);
        let pk = hex_decode(&field("payer_pubkey")?)?;
        if pk.len() != 33 {
            return None;
        }
        let sig = hex_decode(&field("sig")?)?;
        if sig.is_empty() || sig.len() > xcr_crypto::MAX_AGILE_SIG_BYTES {
            return None;
        }
        Some(Self {
            challenge_header: field("challenge")?,
            payer_pubkey: PublicKey {
                scheme: SignatureScheme::from_u8(pk[0])?,
                merkle_root: Hash32::from_bytes(pk[1..].try_into().ok()?),
            },
            deposit: Amount::from_bits(field("deposit_bits")?.parse().ok()?),
            fee: Amount::from_bits(field("fee_bits")?.parse().ok()?),
            expiry_unix: field("expiry_unix")?.parse().ok()?,
            salt: hex_decode(&field("salt")?)?.try_into().ok()?,
            sig,
        })
    }

    /// The payer's account address.
    pub fn payer(&self) -> Address {
        self.payer_pubkey.to_address()
    }

    /// The channel this request opens on the network `chain`: the digest its signature covers.
    pub fn channel_id(&self, chain: &ChainDomain, payee: &Address) -> Hash32 {
        paychan_open_signing_digest(
            chain,
            &self.payer(),
            payee,
            self.deposit,
            self.fee,
            self.expiry_unix,
            &self.salt,
        )
    }
}

/// Why a voucher was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VoucherError {
    UnknownSession,
    Malformed,
    WrongChannel,
    /// Not above the highest voucher already accepted (or the amount already settled).
    NotMonotonic,
    /// Above the channel's deposit.
    OverDeposit,
    /// Above what the whole session can cost.
    OverSessionMax,
    /// The session's time is up, or the channel is too close to its expiry to settle.
    Expired,
    BadSignature,
    /// The voucher could not be saved, so it was not accepted.
    Storage,
}

impl VoucherError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownSession => "unknown or finished stream session",
            Self::Malformed => "malformed xcrchan1_ voucher",
            Self::WrongChannel => "voucher is for a different channel",
            Self::NotMonotonic => "voucher does not exceed the highest one already accepted",
            Self::OverDeposit => "voucher exceeds the channel deposit",
            Self::OverSessionMax => "voucher exceeds what this session can cost",
            Self::Expired => "session or channel has expired",
            Self::BadSignature => "invalid voucher signature",
            Self::Storage => "voucher could not be stored; try again",
        }
    }
}

/// A channel as the gateway knows it when a session opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelState {
    pub channel_id: Hash32,
    pub payer_pubkey: PublicKey,
    /// Cumulative amount already settled on chain (or owed by a voucher still to be settled).
    pub base_bits: u128,
    /// The highest cumulative amount a voucher may name: settled plus what is left in escrow.
    pub capacity_bits: u128,
    pub expiry_unix: u64,
}

/// A channel a session was opened on, remembered until its payer may reclaim it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenChannel {
    pub expiry_unix: u64,
    /// What this gateway knows the node has paid out of the channel so far, in bits.
    pub settled_bits: u128,
    /// The stream it was last used for.
    pub resource: String,
}

impl OpenChannel {
    pub(crate) fn to_line(&self) -> String {
        format!(
            "{} {} {}",
            self.expiry_unix, self.settled_bits, self.resource
        )
    }

    pub(crate) fn from_line(line: &str) -> Option<Self> {
        let mut parts = line.trim().splitn(3, ' ');
        Some(Self {
            expiry_unix: parts.next()?.parse().ok()?,
            settled_bits: parts.next()?.parse().ok()?,
            resource: parts.next()?.to_owned(),
        })
    }
}

/// What a settled voucher paid this gateway: one line of the seller's history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamIncome {
    pub channel_id: Hash32,
    /// The stream that was sold.
    pub resource: String,
    pub amount: Amount,
    /// The channel's cumulative amount after this payment: with the channel id, what names it.
    pub cumulative_bits: u128,
}

impl StreamIncome {
    pub(crate) fn file_name(&self) -> String {
        format!(
            "{}.{}.income",
            self.channel_id.to_hex(),
            self.cumulative_bits
        )
    }

    pub(crate) fn from_file(name: &str, text: &str) -> Option<Self> {
        let mut name_parts = name.strip_suffix(".income")?.splitn(2, '.');
        let channel_id = xcr_sdk::hex_decode_array::<32>(name_parts.next()?).map(Hash32)?;
        let cumulative_bits = name_parts.next()?.parse().ok()?;
        let (amount, resource) = text.trim().split_once(' ')?;
        Some(Self {
            channel_id,
            resource: resource.to_owned(),
            amount: Amount::from_bits(amount.parse().ok()?),
            cumulative_bits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms() -> StreamTerms {
        StreamTerms {
            unit: StreamUnit::Line,
            price_pico_per_unit: 2_500_000,
            voucher_interval_units: 4,
            credit_units: 6,
            max_units: 1_000,
        }
    }

    #[test]
    fn cost_rounds_up_and_the_stated_bound_is_the_credit_window() {
        let t = terms();
        assert_eq!(t.cost_bits(0), 0);
        assert_eq!(t.cost_bits(1), 3);
        assert_eq!(t.cost_bits(4), 10);
        assert_eq!(t.units_covered(10), 4);
        assert_eq!(t.units_covered(9), 3);
        assert_eq!(t.max_unpaid_bits(), t.cost_bits(t.credit_units));
        assert_eq!(t.max_unpaid_bits(), 15);

        for price in [1u128, 999_999, 1_000_000, 2_500_000, 7_777_777] {
            let t = StreamTerms {
                price_pico_per_unit: price,
                ..terms()
            };
            for paid in 0..200u128 {
                let deliverable = t.units_covered(paid) + t.credit_units;
                assert!(
                    t.cost_bits(deliverable) <= paid + t.max_unpaid_bits(),
                    "price {price} paid {paid}"
                );
            }
        }

        assert!(
            StreamTerms {
                credit_units: 3,
                ..terms()
            }
            .validate()
            .is_err()
        );
        assert!(
            StreamTerms {
                price_pico_per_unit: 0,
                ..terms()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn spec_parsing_validates_fields() {
        let r = StreamResource::parse_spec(
            "v1/chat,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/stream?a=1,b=2",
        )
        .unwrap();
        assert_eq!(r.name, "v1/chat");
        assert_eq!(r.upstream_url, "http://127.0.0.1:9000/v1/stream?a=1,b=2");
        assert_eq!(r.terms.unit, StreamUnit::SseEvent);
        assert_eq!(r.terms.credit_units, 40);
        assert!(StreamResource::parse_spec("x,unit=byte").is_err());
        assert!(
            StreamResource::parse_spec(
                "x,unit=byte,price_pico=1,interval=5,credit=1,max_units=9,upstream=http://h/"
            )
            .is_err()
        );
        assert!(
            StreamResource::parse_spec(
                "x,unit=byte,price_pico=1,interval=1,credit=1,max_units=9,upstream=https://h/"
            )
            .is_err()
        );
        // SSRF metadata / unspecified / link-local / NAT64 upstream IPs must be rejected.
        for bad_ip in [
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0:8080/stream",
            "http://[::]:8080/stream",
            "http://[fe80::1]:8080/stream",
            "http://[fd00:ec2::254]/latest",
            "http://[64:ff9b::169.254.169.254]/latest",
            "http://100.100.100.200/latest",
        ] {
            let spec = format!(
                "x,unit=byte,price_pico=1,interval=1,credit=1,max_units=9,upstream={bad_ip}"
            );
            assert!(
                StreamResource::parse_spec(&spec).is_err(),
                "expected SSRF upstream `{bad_ip}` to be rejected"
            );
        }
    }

    #[test]
    fn price_pico_per_unit_supports_u128_values_above_u64_max() {
        // 100 XCR per unit in atto-XCR (10^-18 XCR) = 100 * 10^18 > u64::MAX (~1.84 * 10^19).
        let huge_price: u128 = 100_000_000_000_000_000_000;
        assert!(huge_price > u128::from(u64::MAX));
        let spec = format!(
            "v1/high,unit=sse-event,price_pico={huge_price},interval=1,credit=2,max_units=10,upstream=http://127.0.0.1:9000/stream"
        );
        let res = StreamResource::parse_spec(&spec).unwrap();
        assert_eq!(res.terms.price_pico_per_unit, huge_price);
        assert_eq!(
            res.terms.cost_bits(1),
            100 * xcr_primitives::BITS_PER_CREDIT
        );
        assert_eq!(
            res.terms
                .units_covered(200 * xcr_primitives::BITS_PER_CREDIT),
            2
        );

        let ch = StreamChallenge {
            challenge_id: "STRM-U128".to_owned(),
            resource: res.name.clone(),
            payee: "aa".repeat(32),
            network: "xcr-devnet-local".to_owned(),
            terms: res.terms,
            max_unpaid_bits: res.terms.max_unpaid_bits(),
            min_deposit_bits: res.terms.min_deposit_bits(),
            min_channel_ttl_secs: 600,
            expires_unix: 1_800_000_300,
            mac_hex: "bb".repeat(32),
        };
        let hdr = ch.to_www_authenticate_header();
        let parsed = StreamChallenge::parse_header(&hdr).expect("u128 price_pico must round-trip");
        assert_eq!(parsed.terms.price_pico_per_unit, huge_price);
        assert_eq!(
            parsed.max_unpaid_bits,
            200 * xcr_primitives::BITS_PER_CREDIT
        );
    }
}
