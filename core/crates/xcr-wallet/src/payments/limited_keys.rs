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

//! Limited keys: issuing one, listing the ones issued, and revoking one.

use super::*;

/// The file listing the limited keys a wallet issued on one network. It holds only public
/// grants and labels: a key's secret never touches the disk.
pub fn issued_keys_path(dir: &Path, owner: &Address, network: &str) -> PathBuf {
    dir.join(format!("limited-keys-{}-{network}.txt", owner.short_hex()))
}

/// Reads the issued-key list (`<label>\t<public grant hex>` per line) from an owner-only file.
/// Unreadable lines are skipped, so one bad line never hides the rest.
pub fn read_issued_keys(path: &Path) -> Vec<(String, LimitedKeyGrant)> {
    read_issued_keys_in(path, &xcr_sdk::key_rotation::NotRotated)
}

/// [`read_issued_keys`] verifying grant signatures against `keys` so rotated PQ owner grants
/// (`SLH-DSA-256s`, `HybridMlDsa87`, `SlhDsa`, `HybridMultisig`) load cleanly (`DA-C4-05`).
pub fn read_issued_keys_in(
    path: &Path,
    keys: &dyn xcr_sdk::key_rotation::AccountKeys,
) -> Vec<(String, LimitedKeyGrant)> {
    let Ok(raw) = xcr_sdk::owner_only::read_owner_only_file(path) else {
        return Vec::new();
    };
    let Ok(text) = String::from_utf8(raw) else {
        return Vec::new();
    };
    let chain = crate::cli_chain();
    text.lines()
        .filter_map(|l| {
            let (label, hex) = l.split_once('\t')?;
            let grant = LimitedKeyGrant::from_bytes_in(keys, &chain, &hex_decode(hex.trim())?)?;
            Some((url_decode(label), grant.public_grant()))
        })
        .collect()
}

pub(super) fn append_issued_key(
    path: &Path,
    label: &str,
    grant: &LimitedKeyGrant,
) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_sdk::owner_only::create_owner_only_dir(parent)?;
    }
    let mut lock_os = path.as_os_str().to_owned();
    lock_os.push(".lock");
    let lock_file = xcr_sdk::owner_only::open_or_create_lock_file(&PathBuf::from(lock_os))?;
    lock_file.lock()?;

    let mut buf = match xcr_sdk::owner_only::read_owner_only_file(path) {
        Ok(existing) => existing,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    if !buf.is_empty() && !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }
    let line = format!(
        "{}\t{}\n",
        url_encode(label),
        hex_encode(&grant.public_grant().to_bytes())
    );
    buf.extend_from_slice(line.as_bytes());
    xcr_sdk::owner_only::write_owner_only_file(path, &buf)
}

pub(super) fn load_issued_keys(
    ctx: &PaymentsCtx<'_>,
    seed: &[u8; 32],
    ask_network: bool,
) -> Vec<IssuedKey> {
    let (owner, kp) = crate::helpers::active_account_for_seed(seed);
    let local_keys = crate::key_change::local_account_keys_for(owner, kp.public_key());
    let mut keys: Vec<IssuedKey> =
        read_issued_keys_in(&issued_keys_path(ctx.dir, &owner, ctx.network), &local_keys)
            .into_iter()
            .filter(|(_, g)| g.owner == owner)
            .map(|(label, g)| IssuedKey {
                session_id: g.session_id,
                label,
                max_spend: g.max_spend,
                allowed_recipient: g.allowed_recipient,
                expiry_unix: g.expiry_unix,
                spent: None,
                revoked: false,
            })
            .collect();
    // Newest (latest expiry) first.
    keys.sort_by_key(|k| std::cmp::Reverse(k.expiry_unix));
    if ask_network && !keys.is_empty() {
        for chunk in keys.chunks_mut(MAX_LIMITED_KEY_QUERY) {
            let ids = chunk.iter().map(|k| k.session_id).collect();
            if let Ok(NodeRpcResponse::LimitedKeyStates { states }) = rpc_call(
                ctx.node,
                &NodeRpcRequest::GetLimitedKeyStates { session_ids: ids },
                RPC_TIMEOUT,
            ) {
                for (k, (id, spent, revoked)) in chunk.iter_mut().zip(states) {
                    if k.session_id == id {
                        k.spent = Some(spent);
                        k.revoked = revoked;
                    }
                }
            }
        }
    }
    keys
}

pub(super) fn issue_limited_key(
    ctx: &PaymentsCtx<'_>,
    view: &mut PaymentsView,
    label: &str,
    max_spend: Amount,
    recipient: &str,
    valid_for_secs: u64,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    if max_spend.is_zero() {
        return Err("Enter how much the key may spend.".into());
    }
    if !(LIMITED_KEY_MIN_SECS..=LIMITED_KEY_MAX_SECS).contains(&valid_for_secs) {
        return Err("A limited key lasts between an hour and a year.".into());
    }
    let label = label.trim();
    let label = if label.is_empty() {
        "Limited key"
    } else {
        label
    };
    let allowed = if recipient.trim().is_empty() {
        None
    } else {
        Some(
            crate::transfers::cli_resolve_account_address_for_seed(
                seed.as_bytes(),
                None,
                recipient,
                ctx.node,
            )
            .map_err(|_| {
                format!(
                    "Couldn't find `{}` on the network. A limited key pays a public address (address:…) or an @handle.",
                    recipient.trim()
                )
            })?,
        )
    };
    // A limited key lets its holder spend up to the cap: the shield judges it as a payment
    // of the cap to the one recipient it allows, or to nobody in particular.
    let shield_to = allowed.map_or_else(
        crate::recipient_shield::ShieldTo::nobody,
        crate::recipient_shield::ShieldTo::address,
    );
    crate::recipient_shield::gate(seed.as_bytes(), &shield_to, max_spend)
        .map_err(|e| e.to_string())?;
    let (owner, mut owner_kp) = crate::helpers::active_account_for_seed(seed.as_bytes());
    let mut entropy = xcr_crypto::os_random_32();
    let grant_res = LimitedKeyGrant::issue_for_account(
        &crate::cli_chain(),
        owner,
        &mut owner_kp,
        max_spend,
        allowed,
        ctx.now_unix.saturating_add(valid_for_secs),
        entropy,
    );
    xcr_sdk::zeroize_bytes(&mut entropy);
    let grant = grant_res.map_err(str::to_owned)?;
    append_issued_key(
        &issued_keys_path(ctx.dir, &owner, ctx.network),
        label,
        &grant,
    )
    .map_err(|e| format!("Couldn't save the key list: {e}"))?;
    view.new_limited_key = Some(NewLimitedKey {
        session_id: grant.session_id,
        label: label.to_owned(),
        uri: grant.to_uri(),
    });
    view.limited_keys = load_issued_keys(ctx, seed.as_bytes(), false);
    Ok(format!(
        "Limited key \"{label}\" is ready. Copy it to the app now: it isn't shown again."
    ))
}

pub(super) fn revoke_limited_key(
    ctx: &PaymentsCtx<'_>,
    view: &mut PaymentsView,
    session_id: Hash32,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let (owner, mut kp) = crate::helpers::active_account_for_seed(seed.as_bytes());
    let local_keys = crate::key_change::local_account_keys_for(owner, kp.public_key());
    let Some((label, grant)) =
        read_issued_keys_in(&issued_keys_path(ctx.dir, &owner, ctx.network), &local_keys)
            .into_iter()
            .find(|(_, g)| g.session_id == session_id)
    else {
        return Err("This wallet didn't issue that key.".into());
    };
    let req =
        crate::session_keys::build_limited_key_revoke_request(&crate::cli_chain(), &grant, &mut kp);
    let res = rpc_call(ctx.node, &req, RPC_TIMEOUT);
    receipt(res)?;
    if view
        .new_limited_key
        .as_ref()
        .is_some_and(|k| k.session_id == session_id)
    {
        view.new_limited_key = None;
    }
    view.limited_keys = load_issued_keys(ctx, seed.as_bytes(), true);
    Ok(format!(
        "\"{label}\" is revoked. It can't spend anything more."
    ))
}
