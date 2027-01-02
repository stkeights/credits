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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Backups of the seed: recovery words, the century plate and Shamir shares.

use crate::wallet_file::WalletFile;
use std::io;

use xcr_primitives::Address;
use xcr_sdk::{
    ShamirShare, combine_secret_shamir, decode_mnemonic_24, encode_century_backup_uri,
    encode_mnemonic_24, format_backup_card_24, format_century_backup_plate, recover_century_backup,
    split_secret_shamir,
};

use crate::stealth::cli_stealth_address;
use crate::vault_session::WalletVault;
use crate::wallet_file::{load_master_seed, save_wallet_seed};

/// Splits a wallet's master seed into `total_shares` `K-of-N` Shamir Guardian Shares.
pub fn cli_split_shamir_backup(
    wallet_path: &WalletFile,
    threshold: u8,
    total_shares: u8,
    entropy: [u8; 32],
) -> io::Result<Vec<ShamirShare>> {
    let seed = load_master_seed(wallet_path)?;
    split_secret_shamir(&seed, threshold, total_shares, &entropy)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

/// Reconstructs a wallet file from at least `K` comma-separated `xcrshare1_...` Guardian Share URIs.
pub fn cli_combine_shamir_backup(
    wallet_path: &WalletFile,
    share_uris: &[&str],
) -> io::Result<(Address, String)> {
    let mut parsed = Vec::with_capacity(share_uris.len());
    for u in share_uris {
        let s = ShamirShare::from_uri(u)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        parsed.push(s);
    }
    let rec = combine_secret_shamir(&parsed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    WalletVault::wipe_all_sidecars_at(wallet_path.path())?;
    save_wallet_seed(wallet_path, rec.as_bytes())?;
    cli_stealth_address(wallet_path)
}

/// Exports the wallet's 24-word checksummed paper backup phrase and numbered recovery card.
pub fn cli_export_backup_words(wallet_path: &WalletFile) -> io::Result<(String, String)> {
    let seed = load_master_seed(wallet_path)?;
    Ok((encode_mnemonic_24(&seed), format_backup_card_24(&seed)))
}

/// Recovers a wallet file from a 24-word checksummed paper backup phrase.
pub fn cli_recover_from_words(
    wallet_path: &WalletFile,
    words_phrase: &str,
) -> io::Result<(Address, String)> {
    let seed = decode_mnemonic_24(words_phrase)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    WalletVault::wipe_all_sidecars_at(wallet_path.path())?;
    save_wallet_seed(wallet_path, &seed)?;
    cli_stealth_address(wallet_path)
}

/// Exports the wallet's language-neutral `GF(256)` Reed-Solomon `RS(44, 36)` Century Backup plate and URI.
pub fn cli_export_century_backup(wallet_path: &WalletFile) -> io::Result<(String, String)> {
    let seed = load_master_seed(wallet_path)?;
    Ok((
        encode_century_backup_uri(&seed),
        format_century_backup_plate(&seed),
    ))
}

/// Recovers a wallet file from a language-neutral `RS(44, 36)` Century Backup plate or URI
/// (healing up to 8 `???` erasures or 4 silent group errors).
pub fn cli_recover_from_century_backup(
    wallet_path: &WalletFile,
    century_text: &str,
) -> io::Result<(Address, String)> {
    let seed = recover_century_backup(century_text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    WalletVault::wipe_all_sidecars_at(wallet_path.path())?;
    save_wallet_seed(wallet_path, seed.as_bytes())?;
    cli_stealth_address(wallet_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use xcr_consensus::NetworkProfile;
    use xcr_crypto::SignatureScheme;
    use xcr_sdk::RotatedAccountBinding;

    fn seed_stale_sidecars(wallet_path: &std::path::Path) -> Vec<PathBuf> {
        let dir = wallet_path.parent().unwrap();
        let files = vec![
            crate::key_change::account_binding_path_for_network(
                wallet_path,
                NetworkProfile::Mainnet,
            ),
            crate::key_change::account_binding_path_for_network(
                wallet_path,
                NetworkProfile::TestnetBeta,
            ),
            crate::private_default::pool_target_path(wallet_path),
            wallet_path.with_extension("pooltarget"),
            crate::vault_session::SidecarKind::StealthCursor
                .path_for(wallet_path, NetworkProfile::Mainnet),
            crate::vault_session::SidecarKind::PairedGrant
                .path_for(wallet_path, NetworkProfile::Mainnet),
            crate::vault_session::SidecarKind::Balance
                .path_for(wallet_path, NetworkProfile::Mainnet),
            dir.join("offline-12345678-mainnet.dat"),
            dir.join("p2p_fiat_escrows.txt"),
        ];
        for f in &files {
            xcr_sdk::owner_only::write_owner_only_file(f, b"stale-sidecar").unwrap();
            assert!(f.exists(), "fixture must exist: {}", f.display());
        }
        // Also persist a real rotated binding for the active network so we verify it is cleared.
        crate::key_change::save_rotated_account_binding(
            wallet_path,
            &RotatedAccountBinding {
                account_address: Address::from_bytes([0xee; 32]),
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 4,
            },
        )
        .unwrap();
        files
    }

    #[test]
    fn hi32_all_three_backup_recovery_paths_wipe_stale_sidecars_before_saving_seed() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_hi32_backup_wipe_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let src_wallet = WalletFile::new(dir.join("source.wallet"));
        let seed = [0x4Au8; 32];
        save_wallet_seed(&src_wallet, &seed).unwrap();
        let (words, _) = cli_export_backup_words(&src_wallet).unwrap();
        let (century_uri, _) = cli_export_century_backup(&src_wallet).unwrap();
        let shares = cli_split_shamir_backup(&src_wallet, 2, 3, [0x99; 32]).unwrap();
        let share_uris: Vec<String> = shares.iter().take(2).map(|s| s.to_uri()).collect();
        let share_refs: Vec<&str> = share_uris.iter().map(String::as_str).collect();

        // 1. 24-word recovery
        let dst1 = WalletFile::new(dir.join("words_dir").join("credit.wallet"));
        xcr_secrets::owner_only::create_owner_only_dir(dst1.path().parent().unwrap()).unwrap();
        let stale1 = seed_stale_sidecars(dst1.path());
        cli_recover_from_words(&dst1, &words).unwrap();
        for f in &stale1 {
            assert!(
                !f.exists(),
                "HI-32 cli_recover_from_words left stale sidecar {}",
                f.display()
            );
        }
        assert!(!crate::key_change::account_binding_path(dst1.path()).exists());

        // 2. Century RS(44,36) recovery
        let dst2 = WalletFile::new(dir.join("century_dir").join("credit.wallet"));
        xcr_secrets::owner_only::create_owner_only_dir(dst2.path().parent().unwrap()).unwrap();
        let stale2 = seed_stale_sidecars(dst2.path());
        cli_recover_from_century_backup(&dst2, &century_uri).unwrap();
        for f in &stale2 {
            assert!(
                !f.exists(),
                "HI-32 cli_recover_from_century_backup left stale sidecar {}",
                f.display()
            );
        }
        assert!(!crate::key_change::account_binding_path(dst2.path()).exists());

        // 3. Shamir Guardian Share recovery
        let dst3 = WalletFile::new(dir.join("shamir_dir").join("credit.wallet"));
        xcr_secrets::owner_only::create_owner_only_dir(dst3.path().parent().unwrap()).unwrap();
        let stale3 = seed_stale_sidecars(dst3.path());
        cli_combine_shamir_backup(&dst3, &share_refs).unwrap();
        for f in &stale3 {
            assert!(
                !f.exists(),
                "HI-32 cli_combine_shamir_backup left stale sidecar {}",
                f.display()
            );
        }
        assert!(!crate::key_change::account_binding_path(dst3.path()).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
