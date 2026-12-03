// SPDX-License-Identifier: Apache-2.0

//! Sending XCR, and recording what was sent.

use xcr_cli::{SafeSendError, SafeSendOutcome, cli_send_to_recipient_with_seed};
use xcr_sdk::Recipient;
use xcr_types::Amount;

use super::Worker;
use super::shared::{fee, network_error, now_secs, read, short};

impl Worker {
    fn record_sent(&self, seed: &[u8; 32], to: &Recipient, amount: Amount, memo: &str) {
        self.books.current(&self.paths.data(), &self.state, |b| {
            b.record(seed, xcr_sdk::KIND_SENT, amount, to.as_str(), memo);
        });
        self.safety_after_send(seed, to.as_str(), amount);
    }

    /// Sends XCR through [`cli_send_to_recipient_with_seed`], which never falls back to a
    /// hashed, unspendable address (see `xcr_sdk::recipient`).
    pub(super) fn send_xcr(&self, to: &Recipient, amount: Amount, memo: &str) {
        let Some(seed) = self.seed() else { return };
        if !self.spendable_check(amount.saturating_add(fee())) {
            return;
        }
        let shown = read(&self.state).show(amount);
        match cli_send_to_recipient_with_seed(
            &seed,
            to,
            amount,
            fee(),
            memo,
            now_secs(),
            self.endpoint(),
        ) {
            Ok(SafeSendOutcome::Private { .. }) => {
                self.record_sent(&seed, to, amount, memo);
                self.remember_paid(&seed, to.as_str());
                self.ok(format!("Sent {shown} privately to {}", short(to.as_str())));
            }
            Ok(SafeSendOutcome::FreeTransfer { .. }) => {
                self.record_sent(&seed, to, amount, memo);
                self.remember_paid(&seed, to.as_str());
                self.ok(format!("Sent {shown} to {}", short(to.as_str())));
            }
            Err(SafeSendError::Network(e)) => self.fail(network_error(&e)),
            Err(SafeSendError::Rejected(m)) => self.fail(m),
        }
    }
}
