// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Merchant point-of-sale, signed checkout intents, HMAC-SHA256 webhooks, durable 3-day retry
//! outbox, in-memory checkout index, background receipt desk, fee sponsorship, embeddable
//! checkout widget, travel-rule receipts, private refunds, and proof-of-reserves.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod checkout_index;
pub mod checkout_intent;
pub mod cover_fee;
pub mod hmac;
pub mod hmac_webhook;
pub mod invoices;
pub mod merchant;
pub mod outbox;
pub mod pay_widget;
pub mod receipt_desk;

pub use checkout_index::{CLAIM_FEE_KIND, CheckoutIndex, ReceiptSummary};
pub use checkout_intent::{CheckoutIntent, MAX_CHECKOUT_INTENT_SECS, sign_checkout_intent};
pub use cover_fee::{
    COVER_FEE_MIN_PAYMENT_BITS, CoveredFeeOutcome, checkout_answer, sponsor_covered_payment,
};
pub use hmac::{hmac_sha256, hmac_sha256_parts};
pub use hmac_webhook::{
    DEFAULT_PROCESSED_KEEP_SECS, DEFAULT_WEBHOOK_TOLERANCE_SECS, DeliveryError,
    MIN_WEBHOOK_SECRET_LEN, PaymentEvent, ProcessedWebhooks, RETIRED_DEFAULT_WEBHOOK_SECRET,
    VerifiedWebhook, WEBHOOK_SIGNATURE_HEADER, WebhookSignatureError, check_webhook_secret,
    check_webhook_url, generate_webhook_secret, new_event_id, payment_event_json,
    send_signed_webhook, verify_webhook, verify_webhook_signature, webhook_event_id,
    webhook_signature,
};
pub use invoices::{Invoices, is_valid_invoice_token, memo_invoice_token, reference_of};
pub use pay_widget::{EMBED_CHECKOUT_JS, public_pay_button_json, render_qr_svg};
pub use receipt_desk::{NOT_A_RECEIPT, QUEUED, ReceiptDesk, well_formed};
