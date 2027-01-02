// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery phrase is shown to be written down and never put on the clipboard: any program
//! on the computer can read the clipboard, and clipboard managers and sync services may keep it.

use std::fs;
use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src").flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn recovery_words_are_never_put_on_the_clipboard() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(
        files.len() >= 12,
        "expected full desktop src tree, found only {} source files",
        files.len()
    );
    let mut copies = 0usize;
    for file in files {
        let text = fs::read_to_string(&file).expect("read source");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !line.contains("clipboard_set_text(") {
                continue;
            }
            copies += 1;
            let joined = lines[i..lines.len().min(i + 4)].join(" ");
            let from = joined.find("clipboard_set_text(").expect("checked above");
            let call = joined[from..]
                .split(';')
                .next()
                .expect("split yields at least one piece")
                .to_lowercase();
            for secret in [
                "words", "mnemonic", "phrase", "seed", "plate", "century", "secret", "pass",
            ] {
                assert!(
                    !call.contains(secret),
                    "{}: recovery/secret material must NEVER be passed to clipboard_set_text, found: {line}",
                    file.display()
                );
            }
        }
    }
    assert!(
        copies >= 1,
        "expected at least one public address clipboard_set_text call, found {copies}"
    );
}

#[test]
fn backup_word_grid_has_no_clipboard_calls() {
    let wallet_view = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ui/wallet_view.rs"),
    )
    .expect("read wallet_view.rs")
    .replace("\r\n", "\n");
    let grid_start = wallet_view
        .find("pub fn draw_non_copyable_word_grid")
        .expect("draw_non_copyable_word_grid");
    let grid_fn = &wallet_view[grid_start..];
    let grid_body = &grid_fn[..grid_fn.find("\n}\n").expect("end of word grid fn")];
    assert!(
        !grid_body.contains("clipboard"),
        "RAM-only word grid must never touch the clipboard"
    );
    assert!(
        !grid_body.contains("button("),
        "RAM-only word grid must not expose any copy buttons"
    );
}
