//! TailScaler — desktop helper for Tailscale device tagging, enrollment and
//! user invitations. Run with `--demo` for the fixture-backed demo mode.

use std::sync::Arc;

use tailscaler::api::{ReqwestClient, TailscaleApi};
use tailscaler::creds;
use tailscaler::demo::MockApi;
use tailscaler::views::App;

fn main() -> eframe::Result<()> {
    let demo = std::env::args().any(|a| a == "--demo" || a == "demo")
        || std::env::var("TAILSCALER_DEMO").is_ok();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let handle = runtime.handle().clone();

    let api: Arc<dyn TailscaleApi> = if demo {
        Arc::new(MockApi::new())
    } else {
        let token = match creds::load_token() {
            Ok(t) => t,
            Err(_) => {
                eprintln!("No API token in the keychain. Store one with the README instructions, or run with --demo.");
                std::process::exit(2);
            }
        };
        let tailnet = std::env::var("TAILSCALE_TAILNET")
            .unwrap_or_else(|_| "example.com".into());
        match ReqwestClient::new(&token, &tailnet) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                eprintln!("failed to build API client: {e}");
                std::process::exit(2);
            }
        }
    };

    let version = env!("TAILSCALER_VERSION");
    eprintln!("TailScaler {version} (demo={demo})");

    let icon = egui::viewport::IconData {
        rgba: include_bytes!("../assets/icon_32x32.png").to_vec(),
        width: 32,
        height: 32,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 700.0])
            .with_icon(icon),
        ..Default::default()
    };
    eframe::run_native(
        &format!("TailScaler {version}"),
        options,
        Box::new(move |_cc| Ok(Box::new(App::new(api, handle, demo)))),
    )
}

use eframe::egui;
