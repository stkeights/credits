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

//! The keyholders' check that independent builders reproduced a release
//! (`contrib/repro/check-builds.sh`, `docs/REPRODUCIBLE_BUILDS.md`), run for real: three builders
//! with their own SSH keys sign a SHA256SUMS, and the check must pass only when enough listed
//! builders agree and every release file is the reproduced build. That two independent builds
//! give the same bytes in the first place is shown by `.github/workflows/reproducible.yml`,
//! which builds every release binary twice on separate machines.
//!
//! Needs `sh`, `tar`, `python3` and `ssh-keygen`, so it runs on Unix only.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

const TAG: &str = "v9.9.9-testnet";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(cmd: &mut Command) -> (bool, String) {
    let out = cmd.output().expect("run");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn sha256_hex(data: &[u8]) -> String {
    xcr_codec::hex::hex_encode(&xcr_crypto::sha256(data))
}

/// A tiny valid PE32+ file as `contrib/repro` leaves a built `.exe`: zero checksum, no signature.
fn built_exe(fill: u8) -> Vec<u8> {
    let mut b = vec![fill; 0x400];
    b[..64].fill(0);
    b[..2].copy_from_slice(b"MZ");
    b[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x200].fill(0);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let opt_size: u16 = 112 + 16 * 8;
    b[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes());
    b[0x80 + 20..0x80 + 22].copy_from_slice(&opt_size.to_le_bytes());
    let opt = 0x80 + 24;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sec = opt + usize::from(opt_size);
    b[sec..sec + 5].copy_from_slice(b".text");
    b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    b
}

/// What Authenticode signing does to it: updates checksum and appends a valid 8-byte-aligned
/// `WIN_CERTIFICATE` PKCS#7 DER `SEQUENCE` table.
fn signed(exe: &[u8]) -> Vec<u8> {
    let mut b = exe.to_vec();
    let opt = 0x80 + 24;
    b[opt + 64..opt + 68].copy_from_slice(&0xBEEFu32.to_le_bytes());
    let offset = b.len() as u32;
    let body_len: usize = 988;
    let mut der = vec![
        0x30u8,
        0x82,
        ((body_len >> 8) & 0xff) as u8,
        (body_len & 0xff) as u8,
    ];
    der.resize(der.len() + body_len, 0x5A);
    let dw_length = (8 + der.len()) as u32;
    let mut cert = Vec::new();
    cert.extend_from_slice(&dw_length.to_le_bytes());
    cert.extend_from_slice(&0x0200u16.to_le_bytes());
    cert.extend_from_slice(&0x0002u16.to_le_bytes());
    cert.extend_from_slice(&der);
    cert.resize(cert.len().next_multiple_of(8), 0);
    b.extend_from_slice(&cert);
    let entry = opt + 112 + 4 * 8;
    b[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
    b[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());
    b
}

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Option<Self> {
        for tool in ["ssh-keygen", "python3", "tar"] {
            if Command::new("sh")
                .args(["-c", &format!("command -v {tool}")])
                .output()
                .map(|o| !o.status.success())
                .unwrap_or(true)
            {
                eprintln!("skipped: {tool} is not installed");
                return None;
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "xcr-repro-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self { dir })
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.join(p)
    }

    fn write(&self, p: &str, data: &[u8]) {
        let p = self.path(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    /// The reproduced build and the release made from it, with the Windows files signed.
    fn release(&self) -> String {
        let full = b"full linux archive".to_vec();
        let cli_exe = built_exe(2);
        let sums = format!(
            "{}  credits-{TAG}-linux-x86_64.tar.gz\n{}  windows-x86_64/xcr-cli.exe\n",
            sha256_hex(&full),
            sha256_hex(&cli_exe),
        );
        self.write(&format!("release/credits-{TAG}-linux-x86_64.tar.gz"), &full);
        let win = format!("credits-{TAG}-windows-x86_64");
        self.write(&format!("pack/{win}/xcr-cli.exe"), &signed(&cli_exe));
        let (ok, out) = run(Command::new("tar")
            .arg("-czf")
            .arg(self.path(&format!("release/{win}.tar.gz")))
            .arg("-C")
            .arg(self.path("pack"))
            .arg(&win));
        assert!(ok, "{out}");
        sums
    }

    /// `name` builds, signs `sums` with its own key, and is listed as a builder when `listed`.
    fn builder(&self, name: &str, sums: &str, listed: bool) {
        let key = self.path(&format!("keys/{name}"));
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        let (ok, out) = run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
            .arg(&key));
        assert!(ok, "{out}");
        let rel = format!("att/{TAG}/{name}/SHA256SUMS");
        self.write(&rel, sums.as_bytes());
        let (ok, out) = run(Command::new("sh")
            .arg(root().join("contrib/repro/attest.sh"))
            .arg(self.path(&rel))
            .args(["--tag", TAG, "--name", name, "--key"])
            .arg(&key));
        assert!(ok, "{out}");
        if listed {
            let line = out
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with(&format!("{name} namespaces=\"xcr-build\"")))
                .expect("attest.sh prints the allowed_signers line")
                .to_owned();
            let signers = self.path("allowed_signers");
            let mut all = std::fs::read_to_string(&signers).unwrap_or_default();
            all.push_str(&line);
            all.push('\n');
            std::fs::write(signers, all).unwrap();
        }
    }

    fn check(&self, min: u32) -> (bool, String) {
        self.check_args(&["--min", &min.to_string()])
    }

    fn check_auto(&self) -> (bool, String) {
        self.check_args(&[])
    }

    fn check_args(&self, extra: &[&str]) -> (bool, String) {
        let mut cmd = Command::new("sh");
        cmd.arg(root().join("contrib/repro/check-builds.sh"))
            .arg(TAG)
            .args(extra)
            .arg("--attestations")
            .arg(self.path("att"))
            .arg("--signers")
            .arg(self.path("allowed_signers"))
            .arg("--release-files")
            .arg(self.path("release"));
        run(&mut cmd)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Proves CLAIM-REL-08.
#[test]
fn a_release_passes_only_when_three_listed_builders_reproduced_it() {
    let Some(f) = Fixture::new("pass") else {
        return;
    };
    let sums = f.release();
    f.builder("alice", &sums, true);
    f.builder("bob", &sums, true);
    // Not listed in allowed_signers: never counts, however good the build.
    f.builder("mallory", &sums, false);
    let (ok, out) = f.check(3);
    assert!(!ok, "two listed builders are not enough:\n{out}");
    assert!(out.contains("2 valid build(s)"), "{out}");

    f.builder("carol", &sums, true);
    let (ok, out) = f.check(3);
    assert!(ok, "{out}");
    assert!(out.contains("3 of 3 listed builder(s) agree"), "{out}");
    // The Windows executable matches once its signature is removed.
    assert!(
        out.contains("xcr-cli.exe = windows-x86_64/xcr-cli.exe"),
        "{out}"
    );
}

/// Proves CLAIM-REL-08.
#[test]
fn builders_who_disagree_stop_the_release() {
    let Some(f) = Fixture::new("disagree") else {
        return;
    };
    let sums = f.release();
    f.builder("alice", &sums, true);
    f.builder("bob", &sums, true);
    f.builder("carol", &sums, true);
    let other = sums.replacen(&sums[..1], if &sums[..1] == "0" { "1" } else { "0" }, 1);
    f.builder("dave", &other, true);
    let (ok, out) = f.check(3);
    assert!(!ok, "{out}");
    assert!(out.contains("don't agree (dave)"), "{out}");
}

/// Proves CLAIM-REL-08.
#[test]
fn a_release_file_that_is_not_the_reproduced_build_is_refused() {
    let Some(f) = Fixture::new("tampered") else {
        return;
    };
    let sums = f.release();
    for name in ["alice", "bob", "carol"] {
        f.builder(name, &sums, true);
    }
    assert!(f.check(3).0);

    // A Windows executable changed anywhere but in its signature.
    let win = format!("credits-{TAG}-windows-x86_64");
    let mut exe = signed(&built_exe(2));
    exe[0x300] ^= 1;
    f.write(&format!("pack/{win}/xcr-cli.exe"), &exe);
    let (ok, out) = run(Command::new("tar")
        .arg("-czf")
        .arg(f.path(&format!("release/{win}.tar.gz")))
        .arg("-C")
        .arg(f.path("pack"))
        .arg(&win));
    assert!(ok, "{out}");
    let (ok, out) = f.check(3);
    assert!(!ok, "{out}");
    assert!(
        out.contains("xcr-cli.exe is not the reproduced build"),
        "{out}"
    );

    // A Linux archive that differs by one byte.
    f.write(&format!("pack/{win}/xcr-cli.exe"), &signed(&built_exe(2)));
    run(Command::new("tar")
        .arg("-czf")
        .arg(f.path(&format!("release/{win}.tar.gz")))
        .arg("-C")
        .arg(f.path("pack"))
        .arg(&win));
    f.write(
        &format!("release/credits-{TAG}-linux-x86_64.tar.gz"),
        b"full linux archivf",
    );
    let (ok, out) = f.check(3);
    assert!(!ok, "{out}");
    assert!(
        out.contains(&format!(
            "credits-{TAG}-linux-x86_64.tar.gz is not the reproduced build"
        )),
        "{out}"
    );
}

/// Auto-quorum scales fault-tolerantly with the listed builders (`K(N) = min(3, (N + 1) / 2)`):
/// solo launch (`1-of-1`) and `1-of-2` / `2-of-3` / `3-of-5` never deadlock on an offline builder,
/// and an alphabetically-first rogue dissenter cannot hijack the majority hash or permanently DoS
/// a release once excluded with `--ignore-dissent`.
///
/// Proves CLAIM-REL-08.
#[test]
fn fault_tolerant_builder_quorum_scales_from_solo_launch_and_handles_dissent() {
    let Some(f) = Fixture::new("quorum") else {
        return;
    };
    let sums = f.release();

    // N = 1 (solo launch): auto quorum K(1) = 1 passes once the sole builder attests.
    f.builder("alice", &sums, true);
    let (ok, out) = f.check_auto();
    assert!(ok, "1-of-1 solo launch must pass:\n{out}");
    assert!(out.contains("1 of 1 listed builder(s) agree"), "{out}");

    // N = 2: add a second builder in allowed_signers who is offline (no attestation).
    // Auto quorum K(2) = 1 still passes without deadlocking!
    let signers_path = f.path("allowed_signers");
    let mut signers = std::fs::read_to_string(&signers_path).unwrap();
    signers.push_str("bob_offline namespaces=\"xcr-build\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH3mWjp3tEx/8bUvEgdIcP7j0P2qbYDrSRWZiFT9hjvM\n");
    std::fs::write(&signers_path, &signers).unwrap();
    let (ok, out) = f.check_auto();
    assert!(ok, "1-of-2 must survive 1 offline builder:\n{out}");
    assert!(out.contains("1 of 2 listed builder(s) agree"), "{out}");

    // N = 3: add a third builder -> auto quorum K(3) = 2. Only 1 attestation fails; 2-of-3 passes!
    signers.push_str("carol_offline namespaces=\"xcr-build\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH3mWjp3tEx/8bUvEgdIcP7j0P2qbYDrSRWZiFT9hjvM\n");
    std::fs::write(&signers_path, &signers).unwrap();
    let (ok, out) = f.check_auto();
    assert!(!ok, "1-of-3 must fail K(3) = 2:\n{out}");
    assert!(out.contains("at least 2 are needed"), "{out}");

    // Add a real 2nd matching attestation (dave) -> N = 4, K(4) = 2, 2 agreeing -> passes!
    f.builder("dave", &sums, true);
    let (ok, out) = f.check_auto();
    assert!(ok, "2-of-4 must pass K(4) = 2:\n{out}");

    // Add a 3rd matching attestation (erin) -> N = 5, K(5) = 3, 3 agreeing -> passes!
    f.builder("erin", &sums, true);
    let (ok, out) = f.check_auto();
    assert!(ok, "3-of-5 must pass K(5) = 3:\n{out}");
    assert!(out.contains("3 of 5 listed builder(s) agree"), "{out}");

    // Alphabetically-first rogue dissenter (`aa_rogue`) submits tampered SHA256SUMS:
    // Default halts (catching disagreement) AND does NOT let `aa_rogue` win plurality!
    let tampered = sums.replacen(&sums[..1], if &sums[..1] == "0" { "1" } else { "0" }, 1);
    f.builder("aa_rogue", &tampered, true);
    let (ok, out) = f.check_auto();
    assert!(!ok, "dissenting builder must halt by default:\n{out}");
    assert!(out.contains("don't agree (aa_rogue)"), "{out}");

    // Explicit `--ignore-dissent aa_rogue` excludes the rogue builder (never counted) and passes
    // using the 3 agreeing honest builders!
    let (ok, out) = f.check_args(&["--ignore-dissent", "aa_rogue"]);
    assert!(ok, "--ignore-dissent must unblock valid quorum:\n{out}");
    assert!(out.contains("3 of 6 listed builder(s) agree"), "{out}");
    assert!(out.contains("excluded dissenting builder(s)"), "{out}");
}

/// The keyholders' publishing script runs the check before it signs anything, enforces the
/// fault-tolerant quorum `K(N) = min(3, (N + 1) / 2)` on Mainnet (allowing explicit
/// `--emergency-single-builder` hotfix fallback while never dropping below 1), and forwards
/// `--ignore-dissent`.
///
/// Proves CLAIM-REL-08.
#[test]
fn the_publishing_script_checks_the_builders_before_it_signs() {
    let script = std::fs::read_to_string(root().join("scripts/publish-node-release.sh")).unwrap();
    let check = script
        .find("contrib/repro/check-builds.sh\" \"$TAG\" --min \"$MIN_BUILDERS\"")
        .expect("publish-node-release.sh runs check-builds.sh on the release files");
    let sign = script
        .find("release-archives-sign --wallet")
        .expect("publish-node-release.sh signs with xcr-cli");
    assert!(check < sign, "the builders are checked before signing");
    assert!(script.contains("QUORUM=$(( (LISTED_BUILDERS + 1) / 2 ))"));
    assert!(
        script.contains(
            "if [ \"$CHANNEL\" = mainnet ] && [ \"$MIN_BUILDERS\" -lt \"$QUORUM\" ]; then"
        )
    );
    assert!(script.contains("--emergency-single-builder"));
    assert!(script.contains("--ignore-dissent"));
    let checker = std::fs::read_to_string(root().join("contrib/repro/check-builds.sh")).unwrap();
    assert!(checker.contains("MIN=$(( (listed + 1) / 2 ))"));
    assert!(checker.contains("--ignore-dissent"));
}
