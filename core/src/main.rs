//! `xcr-keys`: an operator's Credits keys from one remembered phrase.

mod derive;
mod files;
mod phrase;
mod prompt;
mod sha512;
mod ssh_ed25519;

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process;

use xcr_consensus::NetworkProfile;
use xcr_contracts::keys::pocket_keypair;
use xcr_crypto::PeerIdentity;
use xcr_release::ReleaseAuthority;
use xcr_secrets::network_seed;

use crate::derive::derive;
use crate::files::{write_node_identity, write_wallet};

struct Opts {
    password_stdin: bool,
    network: NetworkProfile,
    data_dir: Option<PathBuf>,
    release_wallet: Option<PathBuf>,
    classical_wallet: Option<PathBuf>,
    spending_wallet: Option<PathBuf>,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return;
    }
    if let Err(e) = run(args) {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

fn run(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let opts = parse(args)?;
    let phrase = prompt::read_phrase(opts.password_stdin)?;
    eprintln!("Stretching the phrase. This takes a few seconds.");
    let _ = io::stderr().flush();
    let keys =
        derive(phrase.as_str()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let network_name = match opts.network {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta => "testnet",
        NetworkProfile::LocalDevnet => "devnet",
    };
    let member = ReleaseAuthority::single_signer(keys.release());
    let classical = ReleaseAuthority::single_signer(keys.classical());
    let node = PeerIdentity::from_seed(*keys.node());
    let miner = pocket_keypair(&network_seed(keys.miner(), opts.network)).address();
    let spending = pocket_keypair(&network_seed(keys.wallet(), opts.network)).address();

    println!("SSH public key              : {}", keys.ssh_line);
    println!("SSH fingerprint             : {}", keys.ssh_fingerprint);
    println!(
        "The SSH public key is the tie to the phrase. It is not a secret. The private key is not stored."
    );
    println!();
    println!("Release member");
    println!(
        "  Signing pubkey            : {}",
        member.classical_pubkey_hex()
    );
    println!(
        "  Quantum-safe key          : {}",
        member.authority_key_hex()
    );
    println!("  Give the quantum-safe key to release-policy --members.");
    println!();
    println!("Classical release key");
    println!(
        "  Signing pubkey            : {}",
        classical.classical_pubkey_hex()
    );
    println!("  Pin this only for the coordinator's phrase.");
    println!();
    println!("Node identity");
    println!(
        "  Validator                 : {node_addr}",
        node_addr = node.address()
    );
    println!("  Transport key             : {}", hex(&node.static_pub()));
    println!();
    println!("Miner wallet ({network_name})");
    println!("  Address                   : {miner}");
    println!();
    println!("Spending wallet ({network_name})");
    println!("  Address                   : {spending}");

    if let Some(dir) = &opts.data_dir {
        let identity = dir.join("node_identity.bin");
        let miner_path = dir.join("miner.wallet");
        absent(&[&identity, &miner_path])?;
        write_node_identity(&identity, keys.node())?;
        write_wallet(&miner_path, keys.miner())?;
        println!();
        println!("Wrote {}", identity.display());
        println!("Wrote {}", miner_path.display());
    }
    if let Some(path) = &opts.release_wallet {
        write_wallet(path, keys.release())?;
        println!("Wrote {}", path.display());
    }
    if let Some(path) = &opts.classical_wallet {
        write_wallet(path, keys.classical())?;
        println!("Wrote {}", path.display());
    }
    if let Some(path) = &opts.spending_wallet {
        write_wallet(path, keys.wallet())?;
        println!("Wrote {}", path.display());
    }
    Ok(())
}

fn absent(paths: &[&PathBuf]) -> io::Result<()> {
    for path in paths {
        if path.symlink_metadata().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists and was left as it is", path.display()),
            ));
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Opts, String> {
    let mut opts = Opts {
        password_stdin: false,
        network: NetworkProfile::Mainnet,
        data_dir: None,
        release_wallet: None,
        classical_wallet: None,
        spending_wallet: None,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Err(usage()),
            "--password-stdin" => opts.password_stdin = true,
            "--mainnet" => opts.network = NetworkProfile::Mainnet,
            "--testnet" => opts.network = NetworkProfile::TestnetBeta,
            "--devnet" => opts.network = NetworkProfile::LocalDevnet,
            "--data-dir" => opts.data_dir = Some(need(&mut args, "--data-dir")?),
            "--release-wallet" => opts.release_wallet = Some(need(&mut args, "--release-wallet")?),
            "--classical-wallet" => {
                opts.classical_wallet = Some(need(&mut args, "--classical-wallet")?)
            }
            "--spending-wallet" => {
                opts.spending_wallet = Some(need(&mut args, "--spending-wallet")?)
            }
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
    }
    Ok(opts)
}

fn need(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<PathBuf, String> {
    args.next()
        .filter(|s| !s.starts_with("--"))
        .map(PathBuf::from)
        .ok_or_else(|| format!("{flag} needs a path\n{}", usage()))
}

fn usage() -> String {
    "\
Usage: xcr-keys [--password-stdin] [--mainnet|--testnet|--devnet]
                [--data-dir DIR] [--release-wallet FILE]
                [--classical-wallet FILE] [--spending-wallet FILE]

The phrase is typed at the terminal (twice), or read from one line with --password-stdin.
It is never a command-line argument."
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_select_the_network_and_the_files() {
        let opts = parse([
            "--testnet".to_owned(),
            "--data-dir".to_owned(),
            "D:/node".to_owned(),
            "--release-wallet".to_owned(),
            "E:/release.wallet".to_owned(),
        ])
        .unwrap();
        assert_eq!(opts.network, NetworkProfile::TestnetBeta);
        assert_eq!(opts.data_dir.unwrap(), PathBuf::from("D:/node"));
        assert!(opts.release_wallet.is_some());
        assert!(parse(["--data-dir".to_owned()]).is_err());
        assert!(parse(["--phrase".to_owned(), "secret".to_owned()]).is_err());
    }
}
