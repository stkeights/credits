// SPDX-License-Identifier: Apache-2.0

//! "More ways to pay" on the Send & Receive tab: limited keys, covered fees, pre-signed
//! transfers, pay buttons, local-currency invoices, cash links and metered cheques.
//!
//! The wallet logic is shared with Credits Mobile (`xcr_cli::payments`). This module draws the
//! cards and runs actions on the backend thread. Anything that moves money or hands out
//! spending power goes through [`review`](crate::review) first.

// The cards' shared state, the backend handler and the layout.
mod view;

// One module per card.
mod cash_claim;
mod cash_links;
mod covered_fees;
mod limited_keys;
mod local_invoices;
mod metered;
mod metered_cash;
mod pay_buttons;
mod presigned;

#[cfg(test)]
mod links_and_cheques_tests;
#[cfg(test)]
mod tests;

pub(crate) use view::handle;
pub use view::{PaymentsUi, render_more, render_requests, take_code_from_send_box};
