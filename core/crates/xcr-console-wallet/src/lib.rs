//! Encrypted `wallet.xcr` creation, 24-word recovery, stealth/payable addresses, balance
//! lookup, payment submission, and miner reward-key binding.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

pub mod ops;
pub mod passphrase;

pub use ops::{
    ACCOUNT_LATER, NewWallet, ReceiveInfo, account_identity, balance_line, create_wallet,
    pay_this_wallet, receive_address, restore_wallet, send_payment,
};
pub use passphrase::{MIN_PASSPHRASE_CHARS, PIN_REFUSED, parse_pin, parse_unlock_secret};
pub use xcr_console_sys::sanitize_terminal_text;
