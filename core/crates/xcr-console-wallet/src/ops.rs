//! Sealed `wallet.xcr` creation, recovery, stealth/payable addresses, and RPC payment dispatch.

use std::fs;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::sanitize_terminal_text;
use xcr_crypto::PublicKey;
use xcr_net_link::NodeRpcResponse;
use xcr_sdk::ZeroizingPassphrase;
use xcr_wallet::private_default::{PayChoice, PayRoute, PaySent};

use crate::passphrase::{PIN_REFUSED, parse_pin, parse_unlock_secret};

/// Shown when a newly created wallet cannot immediately register its pocket because the node is offline.
pub const ACCOUNT_LATER: &str =
    "The pocket registers once the node is running. Start it from the Node tab.";

/// A wallet that was just created. `words` is the 24-word phrase, shown once.
#[derive(Clone, Debug)]
pub struct NewWallet {
    pub words: String,
    pub card: String,
    pub address: String,
    pub stealth: Option<String>,
    pub note: String,
}

/// The receive address, and the stealth URI when the wallet helper returns one.
#[derive(Clone, Debug)]
pub struct ReceiveInfo {
    pub address: String,
    pub stealth: Option<String>,
}

/// Saves a new wallet sealed with `pin`. `replace` must be set to overwrite a file that is already there.
pub fn create_wallet(layout: &Layout, pin: &str, replace: bool) -> Result<NewWallet, String> {
    parse_pin(pin)?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let path = layout.wallet_file();
    if wallet_present(&path) {
        if !replace {
            return Err(
                "A wallet already exists. It was left as it is. Restore is not required."
                    .to_owned(),
            );
        }
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    let seed = xcr_sdk::new_master_seed();
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    let wallet = xcr_wallet::WalletFile::with_passphrase(&path, passphrase);
    xcr_wallet::save_wallet_seed(&wallet, &seed).map_err(|e| e.to_string())?;
    let (words, card) = xcr_wallet::cli_export_backup_words(&wallet).map_err(|_| {
        "The wallet was saved, but the 24 words could not be shown. Restore is not possible from this screen.".to_owned()
    })?;
    let note = register_note(layout, pin);
    let receive = receive_address(layout, &ZeroizingPassphrase::new(pin.to_owned()))?;
    Ok(NewWallet {
        words,
        card,
        address: receive.address,
        stealth: receive.stealth,
        note,
    })
}

/// Restores a wallet from 24 words and seals it with `pin`. An existing file is kept unless `replace` is set.
pub fn restore_wallet(
    layout: &Layout,
    words: &str,
    pin: &str,
    replace: bool,
) -> Result<ReceiveInfo, String> {
    parse_pin(pin)?;
    xcr_sdk::decode_mnemonic_24(words).map_err(|e| e.to_string())?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let path = layout.wallet_file();
    if wallet_present(&path) {
        if !replace {
            return Err("A wallet already exists. It was left as it is.".to_owned());
        }
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    let wallet =
        xcr_wallet::WalletFile::with_passphrase(&path, ZeroizingPassphrase::new(pin.to_owned()));
    let network = layout.network_profile();
    with_network(network, || {
        xcr_wallet::cli_recover_from_words(&wallet, words)
    })
    .map_err(|e| e.to_string())?;
    receive_address(layout, &ZeroizingPassphrase::new(pin.to_owned()))
}

/// The payable address and stealth URI. Works offline without a running node.
pub fn receive_address(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<ReceiveInfo, String> {
    let wallet = open_wallet(layout, pin)?;
    let master = xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?;
    let network = layout.network_profile();
    let keys = xcr_sdk::network_seed(&master, network);
    let address = xcr_crypto::format_payable_address(&xcr_sdk::account_keypair(&keys).address());
    let stealth = with_network(network, || xcr_wallet::cli_stealth_address(&wallet))
        .ok()
        .map(|(_, uri)| uri);
    Ok(ReceiveInfo { address, stealth })
}

/// Returns `(formatted_payable_address, Address)` from one single Argon2id unlock of `wallet.xcr`.
pub fn account_identity(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(String, xcr_types::Address), String> {
    let wallet = open_wallet(layout, pin)?;
    let master = xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?;
    let keys = xcr_sdk::network_seed(&master, layout.network_profile());
    let address = xcr_sdk::account_keypair(&keys).address();
    Ok((xcr_crypto::format_payable_address(&address), address))
}

/// Queries the account balance line from the local node.
pub fn balance_line(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    let addr = require_node_for_wallet(layout)?;
    let wallet = open_wallet(layout, pin)?;
    let network = layout.network_profile();
    let (_address, response) = with_network(network, || xcr_wallet::cli_get_balance(&wallet, addr))
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    Ok(format_balance(response))
}

/// Sends `amount` (a decimal XCR string) to `to`. `memo` may be empty.
pub fn send_payment(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    to: &str,
    amount: &str,
    memo: &str,
) -> Result<String, String> {
    if to.chars().any(char::is_control)
        || amount.chars().any(char::is_control)
        || memo.chars().any(char::is_control)
    {
        return Err("Payment fields cannot contain control characters.".to_owned());
    }
    let addr = require_node_for_wallet(layout)?;
    let amount = xcr_sdk::parse_decimal_xcr(amount)
        .ok_or_else(|| "Could not read that amount. Use a number such as 1.50.".to_owned())?;
    let wallet = open_wallet(layout, pin)?;
    let network = layout.network_profile();
    let sent = with_network(network, || {
        xcr_wallet::private_default::cli_pay(
            &wallet,
            to,
            amount,
            memo,
            xcr_types::Amount::from_bits(500),
            addr,
            PayChoice::Default,
        )
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    Ok(describe_sent(&sent))
}

fn require_node_for_wallet(layout: &Layout) -> Result<SocketAddr, String> {
    if !wallet_present(&layout.wallet_file()) {
        return Err("No wallet yet.".to_owned());
    }
    xcr_console_node::local_rpc(layout)
}

fn register_note(layout: &Layout, pin: &str) -> String {
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    match xcr_console_node::local_rpc(layout) {
        Ok(addr) => {
            register_account(layout, &passphrase, addr).unwrap_or_else(|_| ACCOUNT_LATER.to_owned())
        }
        Err(_) => ACCOUNT_LATER.to_owned(),
    }
}

/// Saves this wallet's public key (`pay_to.pubkey`) for the node to pay on next startup.
pub fn pay_this_wallet(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    let wallet = open_wallet(layout, pin)?;
    let master = xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?;
    publish_pay_to(layout, &master)?;
    if xcr_console_node::status_at(layout).running {
        Ok("This wallet is saved as the reward address. The running node was not changed. Stop it and start it again. Coins already in the node's own wallet stay there.".to_owned())
    } else {
        Ok("This wallet is saved as the reward address. The node pays it when it starts. Coins already in the node's own wallet stay there.".to_owned())
    }
}

fn open_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<xcr_wallet::WalletFile, String> {
    let path = layout.wallet_file();
    if !wallet_present(&path) {
        return Err("No wallet yet.".to_owned());
    }
    if parse_unlock_secret(pin.as_str()).is_err() {
        return Err(PIN_REFUSED.to_owned());
    }
    Ok(xcr_wallet::WalletFile::with_passphrase(path, pin.clone()))
}

fn publish_pay_to(layout: &Layout, master: &[u8; 32]) -> Result<(), String> {
    let keys = xcr_sdk::network_seed(master, layout.network_profile());
    let pk = xcr_sdk::account_keypair(&keys).public_key();
    write_pay_to(layout, &pk)
}

fn write_pay_to(layout: &Layout, pk: &PublicKey) -> Result<(), String> {
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    fs::write(
        layout.node_dir().join(xcr_node::PAY_TO_FILE),
        xcr_node::pay_to_bytes(pk),
    )
    .map_err(|e| e.to_string())
}

fn register_account(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    addr: SocketAddr,
) -> Result<String, String> {
    let wallet = open_wallet(layout, pin)?;
    let master = xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?;
    let network = layout.network_profile();
    let keys = xcr_sdk::network_seed(&master, network);
    let grant = xcr_types::Amount::from_credits(20).expect("20 XCR fits in Amount");
    let daily = xcr_types::DEFAULT_ACCOUNT_DAILY_LIMIT;
    let (address, public_key, signature) =
        xcr_sdk::sign_account_registration(&network.chain_domain(), &keys, daily, grant);
    let request = xcr_net_link::NodeRpcRequest::RegisterAccount {
        address,
        public_key,
        grant_from_miner: grant,
        daily_limit: daily,
        signature,
    };
    let response = xcr_net_link::rpc_call(addr, &request, Duration::from_secs(8))
        .map_err(|e| e.to_string())?;
    Ok(registration_note(response))
}

fn registration_note(response: NodeRpcResponse) -> String {
    match response {
        NodeRpcResponse::Error(message) => {
            format!(
                "The wallet is saved. The node said: {}",
                sanitize_terminal_text(&message)
            )
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => format!(
            "The wallet is saved. The node said: {}",
            sanitize_terminal_text(&message)
        ),
        _ => "Pocket registered.".to_owned(),
    }
}

fn format_balance(response: NodeRpcResponse) -> String {
    match response {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => format!("Balance: {}", balance.format_display()),
        NodeRpcResponse::AccountInfo { found: false, .. } => {
            "Balance: no pocket yet. It registers once the node is running.".to_owned()
        }
        NodeRpcResponse::Error(message) => format!("Balance: {}", sanitize_terminal_text(&message)),
        _ => "Balance: the node sent an unexpected reply.".to_owned(),
    }
}

fn describe_sent(sent: &PaySent) -> String {
    let mut line = match &sent.answer {
        NodeRpcResponse::ContractReceipt { accepted: true, .. } => "Sent privately.".to_owned(),
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => {
            let mut line = "Sent publicly.".to_owned();
            if let PayRoute::Public { why: Some(why) } = sent.route {
                line.push(' ');
                line.push_str(why);
            }
            line
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        } => refusal(message),
        NodeRpcResponse::Error(message) => refusal(message),
        _ => "The node answered, but the payment result was not a receipt.".to_owned(),
    };
    if let Some(extra) = sent.shield.as_ref().and_then(|shield| shield.line()) {
        line.push(' ');
        line.push_str(&extra);
    }
    line
}

fn refusal(message: &str) -> String {
    let clean = sanitize_terminal_text(message);
    if clean.is_empty() {
        "The node refused the payment.".to_owned()
    } else {
        format!("The node refused the payment: {clean}")
    }
}

fn wallet_present(path: &std::path::Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn with_network<T>(network: NetworkProfile, f: impl FnOnce() -> T) -> T {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    xcr_wallet::set_cli_network(network);
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_console_node::{START_NODE, TempLayout, status_at};
    use xcr_types::{Amount, Hash32};

    #[test]
    fn create_restore_and_offline_balance() {
        let tmp = TempLayout::new("wallet");
        let layout = &tmp.layout;
        assert!(create_wallet(layout, "135790", false).is_err());
        assert!(create_wallet(layout, "short77", false).is_err());
        let created = create_wallet(layout, "correct- battery9", false).unwrap();
        assert_eq!(created.words.split_whitespace().count(), 24);
        assert!(
            created
                .card
                .contains(created.words.split_whitespace().next().unwrap())
        );
        assert!(created.address.starts_with("address:"));
        assert!(
            created
                .stealth
                .as_deref()
                .is_some_and(|uri| !uri.is_empty())
        );
        assert_eq!(created.note, ACCOUNT_LATER);
        assert!(layout.wallet_file().is_file());
        let sealed = fs::read(layout.wallet_file()).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(&sealed));
        assert!(!sealed.windows(32).any(|w| w == created.words.as_bytes()));
        assert!(!layout.node_dir().join(xcr_node::PAY_TO_FILE).exists());
        let untouched = status_at(layout);
        assert!(untouched.reward_line.contains("node's own wallet"));
        assert!(!untouched.reward_line.contains(&created.address));

        let pin = ZeroizingPassphrase::new("correct- battery9".to_owned());
        let again = receive_address(layout, &pin).unwrap();
        assert_eq!(again.address, created.address);
        let (ident_text, _) = account_identity(layout, &pin).unwrap();
        assert_eq!(ident_text, created.address);
        let wrong = receive_address(
            layout,
            &ZeroizingPassphrase::new("wrong-passphrase".to_owned()),
        );
        assert!(wrong.unwrap_err().contains("PIN"));
        assert!(parse_pin("13579").is_err());
        assert!(parse_pin("1357901").is_err());
        assert!(parse_pin("12345678\n").is_err());
        assert!(parse_pin("12345678").is_ok());
        assert!(parse_unlock_secret("135790").is_ok());

        let balance = balance_line(layout, &pin).unwrap_err();
        assert_eq!(balance, START_NODE);
        let send = send_payment(layout, &pin, "address:00", "1", "").unwrap_err();
        assert_eq!(send, START_NODE);

        assert!(create_wallet(layout, "correct- battery9", false).is_err());
        let before = fs::read(layout.wallet_file()).unwrap();
        let bad =
            restore_wallet(layout, "not a wallet phrase", "correct- battery9", true).unwrap_err();
        assert!(!bad.is_empty());
        assert_eq!(fs::read(layout.wallet_file()).unwrap(), before);
        assert!(restore_wallet(layout, &created.words, "135790", true).is_err());
        assert!(restore_wallet(layout, &created.words, "correct- battery9", false).is_err());
        assert_eq!(fs::read(layout.wallet_file()).unwrap(), before);

        let restored = restore_wallet(layout, &created.words, "second-passphrase9", true).unwrap();
        assert_eq!(restored.address, created.address);
        let resealed = fs::read(layout.wallet_file()).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(&resealed));
        assert_ne!(resealed, before);

        let chosen = pay_this_wallet(
            layout,
            &ZeroizingPassphrase::new("second-passphrase9".to_owned()),
        )
        .unwrap();
        assert!(chosen.contains("when it starts"));
        let pay = fs::read(layout.node_dir().join(xcr_node::PAY_TO_FILE)).unwrap();
        assert_eq!(pay.len(), 33);
        let status = status_at(layout);
        assert!(status.reward_line.contains(&created.address));
        let refused = pay_this_wallet(layout, &ZeroizingPassphrase::new("000000".to_owned()));
        assert!(refused.unwrap_err().contains("PIN"));
    }

    #[test]
    fn untrusted_rpc_strings_strip_ansi_escapes_and_bidi_controls() {
        let hostile = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\x1b[H\u{202e}spoofed\nline";
        assert_eq!(
            format_balance(NodeRpcResponse::Error(hostile.to_owned())),
            "Balance: spoofed line"
        );
        assert_eq!(
            refusal(hostile),
            "The node refused the payment: spoofed line"
        );
    }

    #[test]
    fn refusal_shows_the_node_message_and_a_private_receipt_says_private() {
        let refused = PaySent {
            route: PayRoute::Private,
            shield: None,
            answer: NodeRpcResponse::FastPayReceipt {
                accepted: false,
                tx_id: Hash32::ZERO,
                finality_latency_ms: 0,
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                new_state_root: Hash32::ZERO,
                message: "daily limit".to_owned(),
            },
            confirmed_in: Duration::from_secs(0),
        };
        let text = describe_sent(&refused);
        assert!(text.contains("refused"));
        assert!(text.contains("daily limit"));

        let private = PaySent {
            route: PayRoute::Private,
            shield: None,
            answer: NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: Hash32::ZERO,
                amount: Amount::from_bits(500),
                new_state_root: Hash32::ZERO,
                message: String::new(),
            },
            confirmed_in: Duration::from_secs(0),
        };
        assert_eq!(describe_sent(&private), "Sent privately.");
    }
}
