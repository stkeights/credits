// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic headless golden-frame and tray lifecycle tests for Credits Desktop.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_desktop::domain::state::ThemeMode;
use xcr_desktop::ui::{
    DesktopApp, NavPage, TransparencyTab, render_headless_view, render_preview_pngs,
};
use xcr_mia_gpu::{
    Color, TrayAction, WindowConfig, WindowEvent, WindowHandle, WindowHostCallbacks,
};

fn count_non_bg_pixels(fb: &xcr_mia_gpu::SoftwareFramebuffer, bg: Color) -> usize {
    let word = bg.to_argb_u32();
    fb.pixels.iter().filter(|&&px| px != word).count()
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "xcr_desktop_golden_{tag}_{}_{nanos}",
        std::process::id()
    ))
}

#[test]
fn all_six_views_render_cleanly_at_1440x900_and_1024x680() {
    let bg_dark = Color::hex(0x0c0e11);
    let bg_light = Color::hex(0xe6e9ef);

    for (w, h) in [(1440u32, 900u32), (1024u32, 680u32)] {
        let mut frame_hashes = Vec::new();
        for page in NavPage::ALL {
            let fb = render_headless_view(
                w,
                h,
                page,
                ThemeMode::Dark,
                TransparencyTab::LiveNetworkStatus,
            );
            assert_eq!(fb.width, w);
            assert_eq!(fb.height, h);
            let non_bg = count_non_bg_pixels(&fb, bg_dark);
            assert!(
                non_bg > 80_000,
                "page {page:?} at {w}x{h} rendered too few pixels ({non_bg})"
            );
            // Simple checksum to confirm each view renders distinct visual content.
            let checksum: u64 = fb
                .pixels
                .iter()
                .enumerate()
                .step_by(61)
                .fold(0u64, |acc, (i, &px)| {
                    acc.wrapping_add((px as u64).wrapping_mul((i as u64).wrapping_add(1)))
                });
            frame_hashes.push((page, checksum));
        }

        // Verify all 6 views produce distinct frames.
        for i in 0..frame_hashes.len() {
            for j in (i + 1)..frame_hashes.len() {
                assert_ne!(
                    frame_hashes[i].1, frame_hashes[j].1,
                    "views {:?} and {:?} rendered identical frames at {w}x{h}",
                    frame_hashes[i].0, frame_hashes[j].0
                );
            }
        }

        // Also verify Light theme Wallet and What the Network Sees sub-tab.
        let light_fb = render_headless_view(
            w,
            h,
            NavPage::Wallet,
            ThemeMode::Light,
            TransparencyTab::LiveNetworkStatus,
        );
        assert!(count_non_bg_pixels(&light_fb, bg_light) > 80_000);

        let privacy_fb = render_headless_view(
            w,
            h,
            NavPage::StatusPrivacy,
            ThemeMode::Dark,
            TransparencyTab::WhatNetworkSees,
        );
        assert!(count_non_bg_pixels(&privacy_fb, bg_dark) > 80_000);

        let updates_fb = render_headless_view(
            w,
            h,
            NavPage::StatusPrivacy,
            ThemeMode::Dark,
            TransparencyTab::UpdatesProtocol,
        );
        assert!(count_non_bg_pixels(&updates_fb, bg_dark) > 80_000);
    }
}

#[test]
fn preview_png_exporter_writes_all_nine_valid_pngs() {
    let dir = unique_temp_dir("previews");
    let paths = render_preview_pngs(&dir).expect("export preview pngs");
    assert_eq!(paths.len(), 9);
    assert!(
        paths
            .iter()
            .any(|p| p.file_name().and_then(|n| n.to_str()) == Some("08_updates.png")),
        "expected 08_updates.png in exported previews"
    );

    let png_sig: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    for p in &paths {
        let bytes = fs::read(p).expect("read exported png");
        assert!(bytes.len() > 10_000, "unexpectedly small png: {}", p.display());
        assert_eq!(&bytes[0..8], &png_sig, "invalid PNG signature: {}", p.display());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn close_hides_to_tray_and_tray_quit_exits_cleanly() {
    let mut app = DesktopApp::new_preview_at(
        NavPage::Wallet,
        ThemeMode::Dark,
        TransparencyTab::LiveNetworkStatus,
    );
    let mut handle = WindowHandle::new(true);
    let cfg = WindowConfig::default();
    let mut fb = xcr_mia_gpu::SoftwareFramebuffer::new(cfg.width, cfg.height);

    // Initial frame syncs tray state cleanly.
    app.on_frame(&mut fb, 0.016, &mut handle);
    assert!(handle.is_visible());
    assert!(!handle.quit_requested());

    // Closing the window MUST hide to tray (NOT quit).
    app.on_event(WindowEvent::CloseRequested, &mut handle);
    assert!(!handle.is_visible());
    assert!(!handle.quit_requested());

    // Tray OpenWindow restores visibility.
    app.on_event(WindowEvent::Tray(TrayAction::OpenWindow), &mut handle);
    assert!(handle.is_visible());
    assert!(!handle.quit_requested());

    // Tray QuitApp triggers clean shutdown and quit.
    app.on_event(WindowEvent::Tray(TrayAction::QuitApp), &mut handle);
    assert!(handle.quit_requested());
}
