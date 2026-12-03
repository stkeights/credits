// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

const TARGETS: &[&str] = &[
    "aarch64-apple-ios",
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "x86_64-linux-android",
];

#[test]
fn bundled_notices_match_shared_mobile_engine() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    xcr_mobile::licences::audit::verify_or_update_notices(
        &manifest_dir.join("../.."),
        "xcr-mobile",
        TARGETS,
        &manifest_dir.join("assets/licences.txt"),
        "Credits Mobile shared engine (xcr-mobile)",
    );
}
