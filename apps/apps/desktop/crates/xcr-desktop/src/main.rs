// SPDX-License-Identifier: AGPL-3.0-only
//! Native Credits (XCR) Desktop executable entry point.
//!
//! Supports:
//! - `--export-previews <dir>` — renders deterministic `1440x900` PNGs of all views and exits
//! - `--network <mainnet|testnet|devnet>` — selects the target network profile
//! - Single-instance focus (`focus_existing_instance("XcrCreditsDesktopV2")`)
//! - Native window + system tray host (`run_native_window`) on a dedicated 16 MiB stack thread.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;

use xcr_console_node::Layout;
use xcr_desktop::backend::controller::DesktopController;
use xcr_desktop::ui::{DesktopApp, render_preview_pngs};
use xcr_mia_gpu::{WindowConfig, focus_existing_instance, run_native_window};

const APP_ID: &str = "XcrCreditsDesktopV2";
const UI_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct CliOptions {
    export_previews: Option<PathBuf>,
    network: Option<String>,
}

fn parse_cli_args() -> CliOptions {
    let mut opts = CliOptions::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--export-previews" => {
                if let Some(dir) = args.next() {
                    opts.export_previews = Some(PathBuf::from(dir));
                }
            }
            "--network" => {
                if let Some(net) = args.next() {
                    opts.network = Some(net);
                }
            }
            other => {
                if let Some(dir) = other.strip_prefix("--export-previews=") {
                    opts.export_previews = Some(PathBuf::from(dir));
                } else if let Some(net) = other.strip_prefix("--network=") {
                    opts.network = Some(net.to_owned());
                }
            }
        }
    }
    opts
}

fn main() -> ExitCode {
    let opts = parse_cli_args();

    // Headless preview export mode (CLI) — exits immediately after writing PNGs.
    if let Some(out_dir) = opts.export_previews {
        return match render_preview_pngs(&out_dir) {
            Ok(_) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    // If another desktop instance is already running (even hidden in the system tray), focus it.
    if focus_existing_instance(APP_ID) {
        return ExitCode::SUCCESS;
    }

    let layout = Layout::from_env();
    xcr_desktop::updater::cleanup_leftovers_on_startup(&layout.root);
    if let Some(ref net) = opts.network {
        let _ = layout.set_network_name(net);
    }

    let config = WindowConfig {
        title: "Credits".to_owned(),
        app_id: APP_ID.to_owned(),
        width: 1360,
        height: 860,
        min_width: 960,
        min_height: 640,
        dark_titlebar: true,
        hide_to_tray_on_close: true,
        enable_tray: true,
        detach_console: true,
        tray_tooltip: "Credits Desktop".to_owned(),
    };

    let ui_thread = thread::Builder::new()
        .name("xcr-desktop-ui".to_owned())
        .stack_size(UI_THREAD_STACK_BYTES)
        .spawn(move || {
            let controller = DesktopController::start(layout);
            let app = DesktopApp::new(controller);
            run_native_window(config, app)
        });

    match ui_thread {
        Ok(handle) => match handle.join() {
            Ok(Ok(())) => ExitCode::SUCCESS,
            Ok(Err(_)) | Err(_) => ExitCode::FAILURE,
        },
        Err(_) => ExitCode::FAILURE,
    }
}
