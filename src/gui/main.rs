//! Adatech Antivirus desktop app: dashboard window + system tray icon,
//! running real-time protection in the background.

#![windows_subsystem = "windows"]

mod app;
mod shared;
mod win;

use adatech::{icon, install, util};
use eframe::egui;

fn main() -> eframe::Result<()> {
    let minimized = std::env::args().any(|a| a == "--minimized");

    // Only one copy runs; a second launch just brings the window forward.
    let Some(listener) = win::try_primary() else {
        win::signal_primary();
        return Ok(());
    };

    let _ = util::ensure_dirs();
    if let Ok(ico) = install::write_icon() {
        let _ = install::register_notifications(&ico);
    }

    let rgba = icon::shield_rgba(64, icon::COLOR_BRAND, icon::Glyph::Check);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Adatech Antivirus")
            .with_inner_size([1080.0, 700.0])
            .with_min_inner_size([920.0, 600.0])
            .with_icon(std::sync::Arc::new(egui::IconData { rgba, width: 64, height: 64 })),
        ..Default::default()
    };
    eframe::run_native(
        "Adatech Antivirus",
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, listener, minimized)))),
    )
}
