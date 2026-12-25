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

//! The self-check a binary runs before it is trusted to replace the running one.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: The `--self-check` CLI contract is invoked by older running nodes
//!   to vet newly staged binaries before executable swap; breaking this ABI causes live upgrades
//!   to abort. Pure frozen CLI flags and `SELF_CHECK_OK` banner formatting/parsing now delegate to
//!   `xcr_wire_protocol::update_abi` in `xcr-protocol`.

use super::*;
use xcr_wire_protocol::update_abi::{
    SELF_CHECK_FLAG, SELF_CHECK_OK_PREFIX, format_self_check_ok, parse_self_check_ok,
};

/// Fast `< 50 ms` cryptographic, PoNC, and ZK self-test executed by `xcr-headless-node --self-check` inside
/// a staged binary *before* the live daemon ever swaps its own executable.
pub fn execute_local_self_check() -> Result<String, String> {
    // 1. Post-quantum Hybrid Schnorr25519 + ML-DSA-65 sign + verify self-test:
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let msg = b"xcr-node-preflight-self-check-v1";
    let sig = kp
        .sign_publishing_key_bundle(msg)
        .ok_or_else(|| "hybrid key bundle sign failed".to_owned())?;
    if !kp.public_key().verify(msg, &sig) {
        return Err("hybrid signature verification self-check failed".to_owned());
    }

    // 2. PoNC VM evaluation self-test:
    let share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &Hash32([0x11; 32]),
        kp.address(),
        Some(kp.address()),
        Vec::new(),
        0,
        1,
        &PoncVmConfig::devnet_profile(),
    );
    if share.verified_weight == 0 {
        return Err("PoNC CPU share self-check produced zero weight".to_owned());
    }

    // 3. 672-byte Logarithmic Bulletproof range-proof + torsion-free check:
    let amt = Amount::from_credits(10)
        .ok_or_else(|| "Bulletproof64 self-check amount out of range".to_owned())?;
    let gamma = Scalar::hash_from_parts("XCR.SELF_CHECK.GAMMA", &[b"ok"]);
    let (comm, proof) = BulletproofRange64::prove(amt, gamma, 64, &[0x24; 32])
        .ok_or_else(|| "Bulletproof64 prove self-check failed".to_owned())?;
    if !proof.verify(&comm, 64) {
        return Err("Bulletproof64 verify self-check failed".to_owned());
    }

    Ok(format_self_check_ok(
        xcr_primitives::FULL_VERSION,
        xcr_primitives::BUILD_NUMBER,
    ))
}

/// Runs `<staged_bin> --self-check` in a child process and verifies `SELF_CHECK_OK` output,
/// catching OS/CPU/glibc mismatches or corrupted executables before swapping. Drains `stdout` and
/// `stderr` concurrently BEFORE waiting so large output can never deadlock on the OS pipe buffer
/// (WAL Audit H-3). Returns the build number the binary reports, which the caller compares with
/// the signed manifest's.
pub fn run_preflight_self_check(staged_bin: &Path) -> Result<u64, String> {
    run_preflight_self_check_banner(staged_bin).map(|(_, build, _)| build)
}

/// Runs `<staged_bin> --self-check` and returns `(reported_version, reported_build, captured_stdout)`
/// so the verbatim `SELF_CHECK_OK` banner can be supplied to `authorize_binary_swap` (Gate 4).
pub(super) fn run_preflight_self_check_banner(
    staged_bin: &Path,
) -> Result<(String, u64, String), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staged_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod +x {} failed: {e}", staged_bin.display()))?;
    }
    let out = super::constitution::run_bounded_raw(
        staged_bin,
        &[SELF_CHECK_FLAG],
        Duration::from_secs(5),
        super::constitution::MAX_CHILD_STDOUT_BYTES,
        super::constitution::MAX_CHILD_STDERR_BYTES,
    )
    .map_err(|e| {
        if e.contains("took longer than") {
            format!(
                "staged binary {} timed out (> 5s) during --self-check",
                staged_bin.display()
            )
        } else {
            format!(
                "failed running {} {SELF_CHECK_FLAG}: {e}",
                staged_bin.display()
            )
        }
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "staged binary failed --self-check ({}): {}",
            out.status,
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if let Some((version, build)) = parse_self_check_ok(&stdout) {
        return Ok((version, build, stdout));
    }
    match stdout.lines().find(|l| l.starts_with(SELF_CHECK_OK_PREFIX)) {
        Some(line) => Err(format!(
            "staged binary's SELF_CHECK_OK banner names no build: {line}"
        )),
        None => Err(format!(
            "staged binary missing SELF_CHECK_OK banner: {stdout}"
        )),
    }
}
