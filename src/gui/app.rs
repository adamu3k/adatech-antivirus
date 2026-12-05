//! The Adatech Antivirus window: sidebar navigation and pages.

use crate::shared::{Health, Level, ScanKind, ScanState, Shared, UpdateState};
use adatech::config::Config;
use adatech::icon::{self, Glyph};
use adatech::scanner::{self, ScanAction};
use adatech::signatures::Severity;
use adatech::license::{self, LicenseStatus};
use adatech::{feeds, install, logger, quarantine, system, update, util, web, VERSION};
use eframe::egui::{
    self, vec2, Align, Align2, Color32, FontId, Layout, Margin, RichText, Sense, Stroke, TextStyle, TextureHandle, Ui,
};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const ACCENT: Color32 = Color32::from_rgb(37, 99, 235);
const GOOD: Color32 = Color32::from_rgb(22, 163, 74);
const WARN: Color32 = Color32::from_rgb(234, 140, 0);
const BAD: Color32 = Color32::from_rgb(220, 38, 38);
const SIDEBAR: Color32 = Color32::from_rgb(15, 23, 42);
const SIDEBAR_HOVER: Color32 = Color32::from_rgb(30, 41, 59);
const BG: Color32 = Color32::from_rgb(241, 244, 249);
const MUTED: Color32 = Color32::from_rgb(100, 116, 139);
const TEXT: Color32 = Color32::from_rgb(15, 23, 42);
const BORDER: Color32 = Color32::from_rgb(226, 232, 240);

// --- theme (light / dark) -------------------------------------------------
static DARK: AtomicBool = AtomicBool::new(false);
fn dark() -> bool {
    DARK.load(Ordering::Relaxed)
}
fn set_dark(on: bool) {
    DARK.store(on, Ordering::Relaxed);
}
/// Window / page background.
fn bg() -> Color32 {
    if dark() {
        Color32::from_rgb(17, 24, 39)
    } else {
        BG
    }
}
/// Card / panel surface drawn on top of the background.
fn surface() -> Color32 {
    if dark() {
        Color32::from_rgb(30, 41, 59)
    } else {
        Color32::WHITE
    }
}
/// Primary text / foreground colour.
fn fg() -> Color32 {
    if dark() {
        Color32::from_rgb(226, 232, 240)
    } else {
        TEXT
    }
}
/// Hairline border colour.
fn border() -> Color32 {
    if dark() {
        Color32::from_rgb(51, 65, 85)
    } else {
        BORDER
    }
}

/// Apply the egui style for the current theme (call on start and on toggle).
fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals = if dark() { egui::Visuals::dark() } else { egui::Visuals::light() };
    style.visuals.panel_fill = bg();
    style.visuals.override_text_color = Some(fg());
    style.visuals.selection.bg_fill = ACCENT;
    style.spacing.item_spacing = vec2(8.0, 8.0);
    style.spacing.button_padding = vec2(12.0, 6.0);
    style.text_styles = [
        (TextStyle::Heading, FontId::proportional(24.0)),
        (TextStyle::Body, FontId::proportional(14.5)),
        (TextStyle::Button, FontId::proportional(14.5)),
        (TextStyle::Small, FontId::proportional(12.0)),
        (TextStyle::Monospace, FontId::monospace(13.0)),
    ]
    .into();
    ctx.set_style(style);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Scan,
    Protection,
    Quarantine,
    Tools,
    Update,
    Logs,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tool {
    Processes,
    Startup,
    Hosts,
    Url,
    Blocklist,
}

type Slot<T> = Arc<Mutex<Option<T>>>;

#[derive(Default)]
struct Stats {
    hashes: usize,
    patterns: usize,
    domains: usize,
    last_update: Option<String>,
    last_scan: Option<String>,
    last_scan_summary: Option<String>,
    quarantined: usize,
}

pub struct App {
    shared: Arc<Shared>,
    page: Page,
    cfg: Config,
    cfg_dirty: Option<Instant>,
    tray: Option<TrayIcon>,
    tray_state: u8,
    hide_at_frame: Option<u64>,
    frames: u64,
    told_about_tray: bool,
    tex_brand: TextureHandle,
    tex_good: TextureHandle,
    tex_warn: TextureHandle,
    tex_bad: TextureHandle,
    stats: Stats,
    stats_at: Instant,
    tool: Tool,
    url_input: String,
    url_result: Option<web::UrlVerdict>,
    procs: Slot<(usize, Vec<system::ProcessFinding>)>,
    procs_busy: Arc<AtomicBool>,
    startup: Slot<Vec<(system::StartupEntry, system::EntryAssessment)>>,
    startup_busy: Arc<AtomicBool>,
    hosts: Option<Result<Vec<(usize, String, String)>, String>>,
    block_input: String,
    custom_domains: Vec<String>,
    quarantine_items: Vec<quarantine::QItem>,
    confirm_purge: bool,
    logs: Vec<logger::Event>,
    feed_status: Vec<feeds::FeedStatus>,
    flash: Option<(String, bool, Instant)>,
    autostart: bool,
    key_input: String,
    // licensing
    license: LicenseStatus,
    license_checked: Instant,
    activate_input: String,
    activating: Arc<AtomicBool>,
    activate_msg: Slot<(String, bool)>,
    applied_dark: bool,
    // in-app update
    update_busy: Arc<AtomicBool>,
    update_msg: Slot<(String, bool)>,
}

fn texture(ctx: &egui::Context, name: &str, color: [u8; 3], glyph: Glyph) -> TextureHandle {
    let rgba = icon::shield_rgba(128, color, glyph);
    ctx.load_texture(name, egui::ColorImage::from_rgba_unmultiplied([128, 128], &rgba), egui::TextureOptions::LINEAR)
}

fn tray_icon_for(state: u8) -> Option<tray_icon::Icon> {
    let (c, g) = match state {
        0 => (icon::COLOR_GOOD, Glyph::Check),
        1 => (icon::COLOR_WARN, Glyph::Exclaim),
        _ => (icon::COLOR_DANGER, Glyph::Exclaim),
    };
    tray_icon::Icon::from_rgba(icon::shield_rgba(32, c, g), 32, 32).ok()
}

fn build_tray(shared: &Arc<Shared>) -> Option<TrayIcon> {
    let menu = Menu::new();
    let open = MenuItem::new("Open Adatech Antivirus", true, None);
    let scan = MenuItem::new("Run Smart scan", true, None);
    let upd = MenuItem::new("Update threat database", true, None);
    let rt = MenuItem::new("Turn real-time protection on / off", true, None);
    let quit = MenuItem::new("Exit Adatech", true, None);
    menu.append_items(&[
        &open,
        &PredefinedMenuItem::separator(),
        &scan,
        &upd,
        &rt,
        &PredefinedMenuItem::separator(),
        &quit,
    ])
    .ok()?;
    let (open_id, scan_id, upd_id, rt_id, quit_id) =
        (open.id().clone(), scan.id().clone(), upd.id().clone(), rt.id().clone(), quit.id().clone());
    let s = shared.clone();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        if e.id == open_id {
            s.show_window();
        } else if e.id == scan_id {
            s.start_scan(ScanKind::Smart);
            s.notify("Smart scan started", "Adatech is checking the most vulnerable areas of your PC.");
        } else if e.id == upd_id {
            s.start_update(true);
        } else if e.id == rt_id {
            s.toggle_realtime();
        } else if e.id == quit_id {
            s.quit();
        }
    }));
    let s2 = shared.clone();
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            s2.show_window();
        }
    }));
    TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Adatech Antivirus")
        .with_icon(tray_icon_for(0)?)
        .with_menu_on_left_click(false)
        .build()
        .ok()
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, listener: TcpListener, minimized: bool) -> Self {
        let ctx = &cc.egui_ctx;
        let cfg_early = Config::load();
        set_dark(cfg_early.dark_mode);
        apply_theme(ctx);

        let shared = Shared::new(ctx.clone());
        {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            if let Ok(h) = cc.window_handle() {
                if let RawWindowHandle::Win32(w) = h.as_raw() {
                    shared.hwnd.store(w.hwnd.get(), Ordering::SeqCst);
                }
            }
        }
        let s = shared.clone();
        std::thread::spawn(move || {
            for c in listener.incoming() {
                if c.is_ok() {
                    s.show_window();
                }
            }
        });

        let tray = build_tray(&shared);
        let cfg = Config::load();
        if cfg.realtime_enabled {
            shared.start_realtime();
        }
        shared.start_background();

        let mut app = Self {
            page: Page::Overview,
            cfg_dirty: None,
            tray,
            tray_state: 0,
            hide_at_frame: minimized.then_some(3),
            frames: 0,
            told_about_tray: minimized,
            tex_brand: texture(ctx, "shield-brand", icon::COLOR_BRAND, Glyph::Check),
            tex_good: texture(ctx, "shield-good", icon::COLOR_GOOD, Glyph::Check),
            tex_warn: texture(ctx, "shield-warn", icon::COLOR_WARN, Glyph::Exclaim),
            tex_bad: texture(ctx, "shield-bad", icon::COLOR_DANGER, Glyph::Exclaim),
            stats: Stats::default(),
            stats_at: Instant::now() - Duration::from_secs(60),
            tool: Tool::Processes,
            url_input: String::new(),
            url_result: None,
            procs: Arc::new(Mutex::new(None)),
            procs_busy: Arc::new(AtomicBool::new(false)),
            startup: Arc::new(Mutex::new(None)),
            startup_busy: Arc::new(AtomicBool::new(false)),
            hosts: None,
            block_input: String::new(),
            custom_domains: Vec::new(),
            quarantine_items: Vec::new(),
            confirm_purge: false,
            logs: Vec::new(),
            feed_status: feeds::load_status(),
            flash: None,
            autostart: install::autostart_enabled(),
            key_input: cfg.abusech_auth_key.clone(),
            license: license::status(&cfg),
            license_checked: Instant::now(),
            activate_input: String::new(),
            activating: Arc::new(AtomicBool::new(false)),
            activate_msg: Arc::new(Mutex::new(None)),
            applied_dark: dark(),
            update_busy: Arc::new(AtomicBool::new(false)),
            update_msg: Arc::new(Mutex::new(None)),
            cfg,
            shared,
        };
        // Re-check the license online in the background (renewals / revocation).
        if license::configured(&app.cfg) && !matches!(app.license, LicenseStatus::Unlicensed) {
            let cfg = app.cfg.clone();
            let ctx2 = ctx.clone();
            std::thread::spawn(move || {
                let _ = license::refresh(&cfg);
                ctx2.request_repaint();
            });
        }
        app.refresh_stats();
        app
    }

    fn refresh_stats(&mut self) {
        let e = self.shared.engine();
        let st = logger::State::load();
        self.stats = Stats {
            hashes: e.matcher.hash_count(),
            patterns: e.matcher.pattern_count(),
            domains: e.matcher.domains.len(),
            last_update: st.last_update,
            last_scan: st.last_scan,
            last_scan_summary: st.last_scan_summary,
            quarantined: quarantine::list().len(),
        };
        self.stats_at = Instant::now();
    }

    fn flash(&mut self, msg: impl Into<String>, ok: bool) {
        self.flash = Some((msg.into(), ok, Instant::now()));
    }

    fn save_cfg_later(&mut self) {
        self.cfg_dirty = Some(Instant::now());
    }

    fn save_cfg_now(&mut self) {
        self.cfg.realtime_enabled = self.shared.realtime_running();
        if let Err(e) = self.cfg.save() {
            self.flash(format!("Could not save settings: {e:#}"), false);
        }
        self.cfg_dirty = None;
        self.shared.reload();
        self.refresh_stats();
    }

    fn go(&mut self, p: Page) {
        self.page = p;
        self.confirm_purge = false;
        match p {
            Page::Quarantine => self.quarantine_items = quarantine::list(),
            Page::Logs => {
                self.logs = logger::tail(400);
                self.logs.reverse();
            }
            Page::Update => self.feed_status = feeds::load_status(),
            Page::Tools => self.custom_domains = adatech::signatures::SignatureDb::load_custom().domains,
            Page::Settings => {
                self.cfg = Config::load();
                self.autostart = install::autostart_enabled();
            }
            _ => {}
        }
        self.refresh_stats();
    }
}

// ------------------------------------------------------------ widgets --

fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(surface())
        .corner_radius(12)
        .stroke(Stroke::new(1.0_f32, border()))
        .inner_margin(18)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(26.0).strong().color(fg()));
    ui.label(RichText::new(subtitle).size(14.0).color(MUTED));
    ui.add_space(12.0);
}

fn section(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).size(16.5).strong().color(fg()));
    ui.add_space(4.0);
}

fn primary(ui: &mut Ui, text: &str) -> bool {
    ui.add(
        egui::Button::new(RichText::new(text).color(Color32::WHITE).strong().size(14.5))
            .fill(ACCENT)
            .min_size(vec2(140.0, 36.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .clicked()
}

fn secondary(ui: &mut Ui, text: &str) -> bool {
    ui.add(
        egui::Button::new(RichText::new(text).color(fg()).size(14.0))
            .fill(surface())
            .stroke(Stroke::new(1.0_f32, border()))
            .min_size(vec2(0.0, 32.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .clicked()
}

fn danger_button(ui: &mut Ui, text: &str) -> bool {
    ui.add(
        egui::Button::new(RichText::new(text).color(Color32::WHITE).size(14.0))
            .fill(BAD)
            .min_size(vec2(0.0, 32.0)),
    )
    .clicked()
}

fn pill(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new().fill(color).corner_radius(10).inner_margin(Margin::symmetric(8, 2)).show(ui, |ui| {
        ui.label(RichText::new(text).color(Color32::WHITE).size(11.5).strong());
    });
}

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => Color32::from_rgb(147, 51, 234),
        Severity::High => BAD,
        Severity::Medium => WARN,
        Severity::Low => Color32::from_rgb(59, 130, 246),
    }
}

fn level_color(l: Level) -> Color32 {
    match l {
        Level::Info => ACCENT,
        Level::Good => GOOD,
        Level::Warn => WARN,
        Level::Bad => BAD,
    }
}

fn muted(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).color(MUTED).size(12.5));
}

fn truncated(ui: &mut Ui, text: impl Into<String>, color: Color32, size: f32) {
    ui.add(egui::Label::new(RichText::new(text.into()).color(color).size(size)).truncate());
}

fn toggle(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let (rect, mut resp) = ui.allocate_exact_size(vec2(46.0, 24.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let bg = if *on { GOOD } else { Color32::from_gray(190) };
    ui.painter().rect_filled(rect, 12u8, bg);
    let x = egui::lerp((rect.left() + 12.0)..=(rect.right() - 12.0), t);
    ui.painter().circle_filled(egui::pos2(x, rect.center().y), 9.0, Color32::WHITE);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A labelled on/off row. Returns true when changed.
fn setting_row(ui: &mut Ui, title: &str, desc: &str, on: &mut bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let w = ui.available_width() - 70.0;
        ui.vertical(|ui| {
            ui.set_width(w);
            ui.label(RichText::new(title).strong().size(14.5));
            ui.label(RichText::new(desc).color(MUTED).size(12.5));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            changed = toggle(ui, on).changed();
        });
    });
    changed
}

fn ago(ts: &Option<String>) -> String {
    match ts.as_deref().and_then(util::hours_since) {
        None => "never".into(),
        Some(h) if h < 1.0 / 60.0 => "just now".into(),
        Some(h) if h < 1.0 => format!("{} min ago", (h * 60.0) as u64),
        Some(h) if h < 48.0 => format!("{} h ago", h as u64),
        Some(h) => format!("{} days ago", (h / 24.0) as u64),
    }
}

fn nav_button(ui: &mut Ui, icon: &str, label: &str, selected: bool, badge: usize) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::click());
    let bg = if selected {
        ACCENT
    } else if resp.hovered() {
        SIDEBAR_HOVER
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 8u8, bg);
    let col = if selected { Color32::WHITE } else { Color32::from_rgb(203, 213, 225) };
    ui.painter().text(rect.left_center() + vec2(14.0, 0.0), Align2::LEFT_CENTER, icon, FontId::proportional(16.0), col);
    ui.painter().text(rect.left_center() + vec2(42.0, 0.0), Align2::LEFT_CENTER, label, FontId::proportional(15.0), col);
    if badge > 0 {
        let c = rect.right_center() - vec2(18.0, 0.0);
        ui.painter().circle_filled(c, 10.0, BAD);
        ui.painter().text(c, Align2::CENTER_CENTER, badge.to_string(), FontId::proportional(11.0), Color32::WHITE);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

fn run_elevated_cli(args: &str) -> Result<(), String> {
    let cli = util::sibling_exe("adatech").ok_or("adatech.exe was not found next to the app")?;
    let script = format!(
        "Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -WindowStyle Hidden -Wait",
        cli.display().to_string().replace('\'', "''"),
        args
    );
    util::command("powershell")
        .args(["-NoProfile", "-Command", &script])
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn license_badge(s: &LicenseStatus) -> (String, Color32) {
    match s {
        LicenseStatus::Unconfigured => ("OFF".into(), MUTED),
        LicenseStatus::Active { .. } => ("ACTIVE".into(), GOOD),
        LicenseStatus::Expiring { .. } => ("EXPIRING".into(), WARN),
        LicenseStatus::Expired { .. } => ("EXPIRED".into(), BAD),
        LicenseStatus::Unlicensed => ("NOT ACTIVATED".into(), WARN),
        LicenseStatus::Invalid(_) => ("INVALID".into(), BAD),
    }
}

fn license_detail(s: &LicenseStatus) -> String {
    match s {
        LicenseStatus::Unconfigured => "Licensing is off — the app is fully unlocked.".into(),
        LicenseStatus::Active { name, days_left, .. } => match days_left {
            Some(d) => format!("{name} · {d} day(s) left"),
            None => format!("{name} · lifetime"),
        },
        LicenseStatus::Expiring { name, days_left, .. } => format!("{name} · {days_left} day(s) left — renew soon"),
        LicenseStatus::Expired { name, .. } => format!("{name} · expired"),
        LicenseStatus::Unlicensed => "Enter a key to activate this device.".into(),
        LicenseStatus::Invalid(m) => m.clone(),
    }
}

/// Storefront URL (the Apps Script web app serves it on GET).
fn store_url(cfg: &Config) -> String {
    if license::configured(cfg) {
        license::activation_url(cfg)
    } else {
        "https://github.com".to_string()
    }
}

fn open_url(url: &str) {
    let _ = util::command("cmd").args(["/c", "start", "", url]).spawn();
}

// ---------------------------------------------------------------- app --

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.frames += 1;
        if self.hide_at_frame == Some(self.frames) {
            self.hide_at_frame = None;
            self.shared.hide_window();
        }

        if dark() != self.applied_dark {
            apply_theme(ctx);
            self.applied_dark = dark();
        }

        // Pick up background activation / update results.
        let act_result = self.activate_msg.lock().unwrap().take();
        if let Some((msg, ok)) = act_result {
            self.flash(msg, ok);
            self.license = license::status(&self.cfg);
            self.license_checked = Instant::now();
        }
        let upd_result = self.update_msg.lock().unwrap().take();
        if let Some((msg, ok)) = upd_result {
            self.flash(msg, ok);
        }
        if self.license_checked.elapsed() > Duration::from_secs(5) {
            self.license = license::status(&self.cfg);
            self.license_checked = Instant::now();
        }

        if ctx.input(|i| i.viewport().close_requested()) {
            if self.cfg.close_to_tray && self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.shared.hide_window();
                if !self.told_about_tray {
                    self.told_about_tray = true;
                    self.shared.notify(
                        "Adatech is still protecting you",
                        "Adatech keeps running in the system tray. Right-click the shield icon for options.",
                    );
                }
            } else {
                self.shared.quit();
            }
        }

        if let Some(t) = self.cfg_dirty {
            if t.elapsed() > Duration::from_millis(700) {
                self.save_cfg_now();
            }
        }
        if self.stats_at.elapsed() > Duration::from_secs(3) {
            self.refresh_stats();
        }

        let health = self.shared.health();
        let state = match health {
            Health::Good => 0,
            Health::Warning(_) => 1,
            Health::Danger(_) => 2,
        };
        if state != self.tray_state {
            self.tray_state = state;
            if let Some(t) = &self.tray {
                let _ = t.set_icon(tray_icon_for(state));
                let tip = match &health {
                    Health::Good => "Adatech Antivirus - You are protected".to_string(),
                    Health::Warning(m) | Health::Danger(m) => format!("Adatech Antivirus - {m}"),
                };
                let _ = t.set_tooltip(Some(tip));
            }
        }

        if !self.license.unlocked() {
            self.license_gate(ctx);
            ctx.request_repaint_after(Duration::from_millis(300));
            return;
        }

        self.sidebar(ctx, &health);
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(bg()).inner_margin(Margin::same(26)))
            .show(ctx, |ui| {
                if let Some((msg, ok, t)) = &self.flash {
                    if t.elapsed() < Duration::from_secs(6) {
                        let (m, c) = (msg.clone(), if *ok { GOOD } else { BAD });
                        egui::Frame::new().fill(c).corner_radius(8).inner_margin(10).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(m).color(Color32::WHITE).strong());
                        });
                        ui.add_space(10.0);
                    }
                }
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.page {
                    Page::Overview => self.page_overview(ui, &health),
                    Page::Scan => self.page_scan(ui),
                    Page::Protection => self.page_protection(ui),
                    Page::Quarantine => self.page_quarantine(ui),
                    Page::Tools => self.page_tools(ui),
                    Page::Update => self.page_update(ui),
                    Page::Logs => self.page_logs(ui),
                    Page::Settings => self.page_settings(ui),
                });
            });

        let busy = self.shared.scanning()
            || self.shared.updating()
            || self.procs_busy.load(Ordering::Relaxed)
            || self.startup_busy.load(Ordering::Relaxed);
        ctx.request_repaint_after(if busy { Duration::from_millis(150) } else { Duration::from_secs(1) });
    }
}

impl App {
    fn sidebar(&mut self, ctx: &egui::Context, health: &Health) {
        egui::SidePanel::left("nav")
            .exact_width(228.0)
            .resizable(false)
            .frame(egui::Frame::new().fill(SIDEBAR).inner_margin(Margin::symmetric(12, 18)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&self.tex_brand).fit_to_exact_size(vec2(38.0, 38.0)));
                    ui.vertical(|ui| {
                        ui.add_space(1.0);
                        ui.label(RichText::new("ADATECH").color(Color32::WHITE).strong().size(19.0));
                        ui.label(RichText::new("ANTIVIRUS").color(Color32::from_rgb(148, 163, 184)).size(11.0));
                    });
                });
                ui.add_space(22.0);
                let threats = self.shared.scan_unresolved() + self.shared.alerts.lock().unwrap().len();
                let items = [
                    (Page::Overview, "🏠", "Overview", threats),
                    (Page::Scan, "🔍", "Computer scan", 0),
                    (Page::Protection, "🛡", "Protection", 0),
                    (Page::Quarantine, "📦", "Quarantine", 0),
                    (Page::Tools, "🔧", "Tools", 0),
                    (Page::Update, "🔄", "Update", 0),
                    (Page::Logs, "📋", "Log files", 0),
                    (Page::Settings, "⚙", "Settings", 0),
                ];
                for (p, ic, label, badge) in items {
                    if nav_button(ui, ic, label, self.page == p, badge) {
                        self.go(p);
                    }
                    ui.add_space(2.0);
                }
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.label(RichText::new(format!("Version {VERSION}")).color(Color32::from_rgb(100, 116, 139)).size(11.0));
                    let (txt, c) = match health {
                        Health::Good => ("Protected", GOOD),
                        Health::Warning(_) => ("Attention needed", WARN),
                        Health::Danger(_) => ("Threats detected", BAD),
                    };
                    ui.horizontal(|ui| {
                        let (rect, _) = ui.allocate_exact_size(vec2(10.0, 16.0), Sense::hover());
                        ui.painter().circle_filled(rect.center(), 5.0, c);
                        ui.label(RichText::new(txt).color(c).strong());
                    });
                });
            });
    }

    // -------------------------------------------------------- licensing --

    fn license_gate(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(bg()).inner_margin(Margin::same(26)))
            .show(ctx, |ui| {
                if let Some((msg, ok, t)) = &self.flash {
                    if t.elapsed() < Duration::from_secs(6) {
                        let (m, c) = (msg.clone(), if *ok { GOOD } else { BAD });
                        egui::Frame::new().fill(c).corner_radius(8).inner_margin(10).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(m).color(Color32::WHITE).strong());
                        });
                    }
                }
                ui.vertical_centered(|ui| {
                    ui.add_space(36.0);
                    ui.add(egui::Image::new(&self.tex_brand).fit_to_exact_size(vec2(72.0, 72.0)));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Activate Adatech Antivirus").size(26.0).strong().color(fg()));
                    let reason = match &self.license {
                        LicenseStatus::Expired { name, .. } => {
                            format!("Your {name} license has expired. Renew it to keep your protection active.")
                        }
                        LicenseStatus::Invalid(m) => format!("This license could not be verified: {m}"),
                        _ => "Enter your license key to unlock the dashboard and controls.".to_string(),
                    };
                    ui.label(RichText::new(reason).size(14.5).color(MUTED));
                    ui.add_space(20.0);

                    let busy = self.activating.load(Ordering::Relaxed);
                    let mut submit = false;
                    egui::Frame::new()
                        .fill(surface())
                        .corner_radius(14)
                        .stroke(Stroke::new(1.0_f32, border()))
                        .inner_margin(22)
                        .show(ui, |ui| {
                            ui.set_width(420.0);
                            let field = egui::TextEdit::singleline(&mut self.activate_input)
                                .hint_text("ADA-XXXX-XXXX-XXXX-XXXX")
                                .desired_width(f32::INFINITY)
                                .font(FontId::monospace(16.0))
                                .margin(Margin::same(10));
                            let resp = ui.add_enabled(!busy, field);
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                submit = true;
                            }
                            ui.add_space(12.0);
                            let can = !busy && self.activate_input.trim().len() >= 8;
                            let label = if busy { "Activating…" } else { "Activate" };
                            if ui
                                .add_enabled(
                                    can,
                                    egui::Button::new(RichText::new(label).color(Color32::WHITE).strong().size(15.0))
                                        .fill(ACCENT)
                                        .min_size(vec2(ui.available_width(), 42.0)),
                                )
                                .clicked()
                            {
                                submit = true;
                            }
                        });

                    ui.add_space(16.0);
                    if ui.link(RichText::new("Buy a license / get a key").color(ACCENT).size(14.0)).clicked() {
                        open_url(&store_url(&self.cfg));
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("Device ID  {}", license::device_id())).size(11.5).color(MUTED));
                    ui.add_space(26.0);
                    ui.label(
                        RichText::new(
                            "Adatech keeps protecting this PC in the background. Activation unlocks the full app.",
                        )
                        .size(11.5)
                        .color(MUTED),
                    );

                    if submit {
                        self.start_activation();
                    }
                });
            });
    }

    fn start_activation(&mut self) {
        if self.activating.swap(true, Ordering::SeqCst) {
            return;
        }
        let key = self.activate_input.trim().to_string();
        let cfg = self.cfg.clone();
        let busy = self.activating.clone();
        let slot = self.activate_msg.clone();
        let ctx = self.shared.ctx.clone();
        std::thread::spawn(move || {
            let msg = match license::activate(&cfg, &key) {
                Ok(lp) => {
                    let name = if lp.name.is_empty() { lp.plan } else { lp.name };
                    (format!("Activated — {name}. Thank you!"), true)
                }
                Err(e) => (format!("{e:#}"), false),
            };
            *slot.lock().unwrap() = Some(msg);
            busy.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
    }

    fn start_update_check(&mut self, apply: bool) {
        if self.update_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let repo = self.cfg.update_repo.clone();
        let busy = self.update_busy.clone();
        let slot = self.update_msg.clone();
        let ctx = self.shared.ctx.clone();
        let quit = self.shared.clone();
        std::thread::spawn(move || {
            let msg = match update::check(&repo) {
                Ok(None) => (format!("You are up to date (version {VERSION})."), true),
                Ok(Some(rel)) => {
                    if apply {
                        match update::download_and_apply(&rel) {
                            Ok(()) => {
                                *slot.lock().unwrap() =
                                    Some((format!("Installing version {}… the app will restart.", rel.version), true));
                                ctx.request_repaint();
                                std::thread::sleep(Duration::from_millis(1200));
                                quit.quit();
                                return;
                            }
                            Err(e) => (format!("Update failed: {e:#}"), false),
                        }
                    } else {
                        (format!("Version {} is available. Click \"Update now\" to install.", rel.version), true)
                    }
                }
                Err(e) => (format!("{e:#}"), false),
            };
            *slot.lock().unwrap() = Some(msg);
            busy.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
    }

    // ---------------------------------------------------------- overview --
    fn page_overview(&mut self, ui: &mut Ui, health: &Health) {
        let (color, tex, title, sub) = match health {
            Health::Good => (
                GOOD,
                self.tex_good.clone(),
                "You are protected".to_string(),
                "All protection features are active and your threat database is up to date.".to_string(),
            ),
            Health::Warning(m) => (WARN, self.tex_warn.clone(), "Attention needed".to_string(), m.clone()),
            Health::Danger(m) => (BAD, self.tex_bad.clone(), "Security alert".to_string(), m.clone()),
        };
        egui::Frame::new().fill(color).corner_radius(16).inner_margin(26).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(110.0, 110.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 54.0, Color32::WHITE);
                egui::Image::new(&tex).paint_at(ui, rect.shrink(18.0));
                ui.add_space(14.0);
                ui.vertical(|ui| {
                    ui.add_space(14.0);
                    ui.label(RichText::new(title).size(30.0).strong().color(Color32::WHITE));
                    ui.label(RichText::new(sub).size(15.0).color(Color32::WHITE));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| match health {
                        Health::Good => {}
                        Health::Warning(_) => {
                            if !self.shared.realtime_running() {
                                if white_button(ui, "Turn on real-time protection") {
                                    self.shared.set_realtime(true);
                                }
                            } else if white_button(ui, "Update now") {
                                self.shared.start_update(true);
                                self.go(Page::Update);
                            }
                        }
                        Health::Danger(_) => {
                            if self.shared.scan_unresolved() > 0 && white_button(ui, "Review scan results") {
                                self.go(Page::Scan);
                            }
                            if !self.shared.alerts.lock().unwrap().is_empty() && white_button(ui, "View alerts") {
                                self.go(Page::Protection);
                            }
                        }
                    });
                });
            });
        });
        ui.add_space(14.0);

        let rt_on = self.shared.realtime_running();
        ui.columns(3, |c| {
            stat_card(
                &mut c[0],
                "Real-time protection",
                if rt_on { "Active" } else { "Off" },
                if rt_on { GOOD } else { WARN },
                &format!("{} folder(s) guarded", self.cfg.realtime_paths.len()),
            );
            stat_card(
                &mut c[1],
                "Threat database",
                &format!("{} signatures", self.stats.hashes + self.stats.patterns),
                ACCENT,
                &format!("Updated {}", ago(&self.stats.last_update)),
            );
            stat_card(
                &mut c[2],
                "Last scan",
                &ago(&self.stats.last_scan),
                TEXT,
                self.stats.last_scan_summary.as_deref().unwrap_or("Run your first scan"),
            );
        });
        ui.add_space(14.0);

        card(ui, |ui| {
            section(ui, "Quick actions");
            ui.horizontal_wrapped(|ui| {
                if primary(ui, "🔍  Smart scan") {
                    self.shared.start_scan(ScanKind::Smart);
                    self.go(Page::Scan);
                }
                if secondary(ui, "🔄  Update database") {
                    self.shared.start_update(true);
                    self.go(Page::Update);
                }
                if secondary(ui, &format!("📦  Quarantine ({})", self.stats.quarantined)) {
                    self.go(Page::Quarantine);
                }
                if secondary(ui, "🔧  Check running programs") {
                    self.tool = Tool::Processes;
                    self.go(Page::Tools);
                }
            });
        });
        ui.add_space(14.0);

        card(ui, |ui| {
            section(ui, "Recent activity");
            let items: Vec<_> = self.shared.activity.lock().unwrap().iter().take(7).cloned().collect();
            if items.is_empty() {
                muted(ui, "No activity yet.");
            }
            for it in items {
                activity_row(ui, &it);
            }
        });
    }

    // -------------------------------------------------------------- scan --
    fn page_scan(&mut self, ui: &mut Ui) {
        header(ui, "Computer scan", "Find and remove viruses, ransomware, spyware and other threats.");

        enum Act {
            None,
            Start(ScanKind),
            Cancel,
            Resolve(usize, ScanAction),
            Allow(usize),
            QuarantineAll,
            NewScan,
        }
        let mut act = Act::None;
        {
            let state = self.shared.scan.lock().unwrap();
            match &*state {
                ScanState::Running { label, progress } => {
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.add(egui::Spinner::new().size(28.0));
                            ui.label(RichText::new(format!("{label} in progress...")).size(20.0).strong());
                        });
                        ui.add_space(6.0);
                        let files = progress.files.load(Ordering::Relaxed);
                        let bytes = progress.bytes.load(Ordering::Relaxed);
                        let threats = progress.threats.load(Ordering::Relaxed);
                        ui.columns(3, |c| {
                            big_number(&mut c[0], "Files scanned", &files.to_string(), TEXT);
                            big_number(&mut c[1], "Data scanned", &util::human_bytes(bytes), TEXT);
                            big_number(&mut c[2], "Threats found", &threats.to_string(), if threats > 0 { BAD } else { GOOD });
                        });
                        truncated(ui, progress.current_file(), MUTED, 12.0);
                        ui.add_space(6.0);
                        if progress.cancel.load(Ordering::Relaxed) {
                            muted(ui, "Stopping...");
                        } else if secondary(ui, "Stop scan") {
                            act = Act::Cancel;
                        }
                    });
                }
                other => {
                    ui.columns(3, |c| {
                        if scan_option(&mut c[0], "⚡", "Smart scan", "Downloads, Desktop, Temp, startup items and running programs. Takes a few minutes.") {
                            act = Act::Start(ScanKind::Smart);
                        }
                        if scan_option(&mut c[1], "💻", "Full scan", "Every file on every drive. The most thorough check; can take a long time.") {
                            act = Act::Start(ScanKind::Full);
                        }
                        if scan_option(&mut c[2], "📁", "Custom scan", "Choose the folders (or files) you want to check, including USB drives.") {
                            if let Some(p) = rfd::FileDialog::new().set_title("Choose folders to scan").pick_folders() {
                                act = Act::Start(ScanKind::Custom(p));
                            }
                        }
                    });
                    ui.horizontal(|ui| {
                        if ui.link("Or scan individual files...").clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_title("Choose files to scan").pick_files() {
                                act = Act::Start(ScanKind::Custom(p));
                            }
                        }
                    });
                    if let ScanState::Done { label, report, outcomes } = other {
                        ui.add_space(10.0);
                        card(ui, |ui| {
                            let n = report.detections.len();
                            ui.horizontal(|ui| {
                                let (t, c) = if n == 0 {
                                    ("✔  No threats found".to_string(), GOOD)
                                } else {
                                    (format!("⚠  {n} threat(s) found"), BAD)
                                };
                                ui.label(RichText::new(t).size(21.0).strong().color(c));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if secondary(ui, "Clear results") {
                                        act = Act::NewScan;
                                    }
                                });
                            });
                            muted(
                                ui,
                                format!(
                                    "{label}{} · {} files · {} · {:.1} s · finished {}",
                                    if report.cancelled { " (stopped)" } else { "" },
                                    report.files_scanned,
                                    util::human_bytes(report.bytes_scanned),
                                    report.duration_secs,
                                    report.finished
                                ),
                            );
                            let unresolved = report
                                .detections
                                .iter()
                                .filter(|d| !outcomes.get(&scanner::outcome_key(d)).is_some_and(|o| o.starts_with("OK:")))
                                .count();
                            if unresolved > 1 && primary(ui, "Quarantine all remaining threats") {
                                act = Act::QuarantineAll;
                            }
                            for (i, d) in report.detections.iter().enumerate() {
                                ui.separator();
                                ui.horizontal(|ui| {
                                    pill(ui, &d.severity.to_string().to_uppercase(), sev_color(d.severity));
                                    ui.label(RichText::new(&d.name).strong().size(15.0));
                                    muted(ui, format!("{} · {} engine", d.category, d.engine));
                                });
                                truncated(ui, &d.object, MUTED, 12.5);
                                egui::CollapsingHeader::new("Why was this detected?").id_salt(("det", i)).show(ui, |ui| {
                                    for det in &d.details {
                                        muted(ui, format!("• {det}"));
                                    }
                                });
                                match outcomes.get(&scanner::outcome_key(d)) {
                                    Some(o) if o.starts_with("OK:") => {
                                        ui.label(RichText::new(format!("✔ {}", o.trim_start_matches("OK: "))).color(GOOD));
                                    }
                                    other => {
                                        if let Some(o) = other {
                                            ui.label(RichText::new(format!("✖ {}", o.trim_start_matches("FAIL: "))).color(BAD));
                                        }
                                        ui.horizontal(|ui| {
                                            if primary(ui, "Quarantine") {
                                                act = Act::Resolve(i, ScanAction::Quarantine);
                                            }
                                            if secondary(ui, "Delete") {
                                                act = Act::Resolve(i, ScanAction::Delete);
                                            }
                                            if secondary(ui, "It's safe - allow") {
                                                act = Act::Allow(i);
                                            }
                                        });
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }

        match act {
            Act::None => {}
            Act::Start(k) => self.shared.start_scan(k),
            Act::Cancel => {
                if let ScanState::Running { progress, .. } = &*self.shared.scan.lock().unwrap() {
                    progress.cancel.store(true, Ordering::Relaxed);
                }
            }
            Act::NewScan => *self.shared.scan.lock().unwrap() = ScanState::Idle,
            Act::Resolve(i, a) => {
                let mut s = self.shared.scan.lock().unwrap();
                if let ScanState::Done { report, outcomes, .. } = &mut *s {
                    if let Some(d) = report.detections.get(i).cloned() {
                        let r = scanner::act_on_one(&d, a);
                        outcomes.insert(scanner::outcome_key(&d), r);
                    }
                }
            }
            Act::QuarantineAll => {
                let mut s = self.shared.scan.lock().unwrap();
                if let ScanState::Done { report, outcomes, .. } = &mut *s {
                    for d in report.detections.clone() {
                        let k = scanner::outcome_key(&d);
                        if !outcomes.get(&k).is_some_and(|o| o.starts_with("OK:")) {
                            let r = scanner::act_on_one(&d, ScanAction::Quarantine);
                            outcomes.insert(k, r);
                        }
                    }
                }
            }
            Act::Allow(i) => {
                let sha = {
                    let mut s = self.shared.scan.lock().unwrap();
                    match &mut *s {
                        ScanState::Done { report, outcomes, .. } => report.detections.get(i).and_then(|d| {
                            outcomes.insert(scanner::outcome_key(d), "OK: Allowed - marked as safe".into());
                            d.sha256.clone()
                        }),
                        _ => None,
                    }
                };
                if let Some(h) = sha {
                    self.cfg = Config::load();
                    if !self.cfg.allowed_hashes.contains(&h) {
                        self.cfg.allowed_hashes.push(h);
                    }
                    self.save_cfg_now();
                    self.flash("The file was marked as safe and will not be detected again.", true);
                }
            }
        }
    }

    // -------------------------------------------------------- protection --
    fn page_protection(&mut self, ui: &mut Ui) {
        header(ui, "Protection", "Real-time file protection and the ransomware shield work in the background.");
        card(ui, |ui| {
            let mut on = self.shared.realtime_running();
            if setting_row(
                ui,
                "Real-time file system protection",
                "Scans every file that is downloaded, created or changed in the guarded folders and blocks threats immediately.",
                &mut on,
            ) {
                self.shared.set_realtime(on);
            }
            ui.separator();
            let mut changed = false;
            changed |= setting_row(
                ui,
                "Ransomware shield",
                "Places hidden bait files and watches for mass file encryption. Alerts you instantly when ransomware behaviour is seen.",
                &mut self.cfg.ransomware_shield,
            );
            ui.separator();
            changed |= setting_row(
                ui,
                "Stop ransomware automatically",
                "When ransomware behaviour is detected, terminate programs (outside Windows) that started just before the attack.",
                &mut self.cfg.kill_suspects,
            );
            ui.separator();
            changed |= setting_row(
                ui,
                "Quarantine threats automatically",
                "High-risk threats are moved to quarantine without asking. Suspicious files are only reported.",
                &mut self.cfg.auto_quarantine,
            );
            ui.separator();
            changed |= setting_row(
                ui,
                "Potentially unwanted applications",
                "Also detect crypto miners, hacking tools and similar programs.",
                &mut self.cfg.detect_pua,
            );
            if changed {
                self.save_cfg_now();
            }
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Guarded folders");
            let mut remove = None;
            for (i, p) in self.cfg.realtime_paths.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("📁").size(16.0));
                    ui.label(p);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary(ui, "Remove") {
                            remove = Some(i);
                        }
                    });
                });
            }
            if let Some(i) = remove {
                self.cfg.realtime_paths.remove(i);
                self.save_cfg_now();
            }
            if secondary(ui, "+ Add folder...") {
                if let Some(ps) = rfd::FileDialog::new().set_title("Choose folders to guard").pick_folders() {
                    for p in ps {
                        let s = p.display().to_string();
                        if !self.cfg.realtime_paths.contains(&s) {
                            self.cfg.realtime_paths.push(s);
                        }
                    }
                    self.save_cfg_now();
                }
            }
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section(ui, "Protection activity");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !self.shared.alerts.lock().unwrap().is_empty() && secondary(ui, "Dismiss alerts") {
                        self.shared.alerts.lock().unwrap().clear();
                    }
                });
            });
            let alerts = self.shared.alerts.lock().unwrap().clone();
            for a in alerts {
                ui.label(RichText::new(format!("⚠ {a}")).color(BAD));
            }
            let items: Vec<_> = self.shared.activity.lock().unwrap().iter().take(60).cloned().collect();
            if items.is_empty() {
                muted(ui, "Nothing to report yet.");
            }
            for it in items {
                activity_row(ui, &it);
            }
        });
    }

    // -------------------------------------------------------- quarantine --
    fn page_quarantine(&mut self, ui: &mut Ui) {
        header(ui, "Quarantine", "Threats are locked away here so they cannot run. Restore a file only if you are sure it is safe.");
        let mut refresh = false;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section(ui, &format!("{} item(s)", self.quarantine_items.len()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !self.quarantine_items.is_empty() {
                        if self.confirm_purge {
                            if danger_button(ui, "Yes, delete everything") {
                                let _ = quarantine::purge();
                                self.confirm_purge = false;
                                refresh = true;
                            }
                            if secondary(ui, "Cancel") {
                                self.confirm_purge = false;
                            }
                        } else if secondary(ui, "Delete all") {
                            self.confirm_purge = true;
                        }
                    }
                });
            });
            if self.quarantine_items.is_empty() {
                ui.add_space(10.0);
                ui.label(RichText::new("✔  Quarantine is empty").color(GOOD).size(17.0));
            }
            let mut msg: Option<(String, bool)> = None;
            let mut allow_hash = None;
            for q in &self.quarantine_items {
                ui.separator();
                ui.horizontal(|ui| {
                    pill(ui, &q.severity.to_string().to_uppercase(), sev_color(q.severity));
                    ui.label(RichText::new(&q.threat).strong());
                });
                truncated(ui, &q.original_path, MUTED, 12.5);
                muted(ui, format!("Quarantined {} · {}", q.quarantined_at, util::human_bytes(q.size)));
                ui.horizontal(|ui| {
                    if secondary(ui, "Restore") {
                        msg = Some(match quarantine::restore(&q.id, false) {
                            Ok(i) => (format!("Restored {}", i.original_path), true),
                            Err(e) => (format!("{e:#}"), false),
                        });
                    }
                    if secondary(ui, "Restore and allow") {
                        msg = Some(match quarantine::restore(&q.id, false) {
                            Ok(i) => {
                                allow_hash = Some(i.sha256.clone());
                                (format!("Restored and marked as safe: {}", i.original_path), true)
                            }
                            Err(e) => (format!("{e:#}"), false),
                        });
                    }
                    if danger_button(ui, "Delete permanently") {
                        msg = Some(match quarantine::delete(&q.id) {
                            Ok(i) => (format!("Deleted {}", i.threat), true),
                            Err(e) => (format!("{e:#}"), false),
                        });
                    }
                });
            }
            if let Some((m, ok)) = msg {
                self.flash(m, ok);
                refresh = true;
            }
            if let Some(h) = allow_hash {
                self.cfg = Config::load();
                self.cfg.allowed_hashes.push(h);
                self.save_cfg_now();
            }
        });
        if refresh {
            self.quarantine_items = quarantine::list();
            self.refresh_stats();
        }
    }

    // ------------------------------------------------------------- tools --
    fn page_tools(&mut self, ui: &mut Ui) {
        header(ui, "Tools", "Extra checks for running programs, auto-start entries, the hosts file and dangerous websites.");
        ui.horizontal_wrapped(|ui| {
            for (t, label) in [
                (Tool::Processes, "Running programs"),
                (Tool::Startup, "Startup items"),
                (Tool::Hosts, "Hosts file"),
                (Tool::Url, "Link checker"),
                (Tool::Blocklist, "Web protection"),
            ] {
                let sel = self.tool == t;
                let b = egui::Button::new(RichText::new(label).color(if sel { Color32::WHITE } else { TEXT }))
                    .fill(if sel { ACCENT } else { Color32::WHITE })
                    .stroke(Stroke::new(1.0_f32, if sel { ACCENT } else { BORDER }))
                    .min_size(vec2(0.0, 32.0));
                if ui.add(b).clicked() {
                    self.tool = t;
                }
            }
        });
        ui.add_space(8.0);
        match self.tool {
            Tool::Processes => self.tool_processes(ui),
            Tool::Startup => self.tool_startup(ui),
            Tool::Hosts => self.tool_hosts(ui),
            Tool::Url => self.tool_url(ui),
            Tool::Blocklist => self.tool_blocklist(ui),
        }
    }

    fn tool_processes(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            section(ui, "Running programs");
            muted(ui, "Checks the program file of every process that is running right now.");
            let busy = self.procs_busy.load(Ordering::Relaxed);
            if busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Scanning running programs...");
                });
            } else if primary(ui, "Scan running programs") {
                self.procs_busy.store(true, Ordering::Relaxed);
                let (slot, flag, engine) = (self.procs.clone(), self.procs_busy.clone(), self.shared.engine());
                std::thread::spawn(move || {
                    let r = system::scan_processes(&engine, false);
                    *slot.lock().unwrap() = Some(r);
                    flag.store(false, Ordering::Relaxed);
                });
            }
            let res = self.procs.lock().unwrap().clone();
            if let Some((total, findings)) = res {
                ui.separator();
                if findings.is_empty() {
                    ui.label(RichText::new(format!("✔  {total} programs checked - no threats found")).color(GOOD).size(16.0));
                }
                for f in &findings {
                    for d in &f.detections {
                        ui.horizontal(|ui| {
                            pill(ui, &d.severity.to_string().to_uppercase(), sev_color(d.severity));
                            ui.label(RichText::new(&d.name).strong());
                        });
                    }
                    truncated(ui, f.exe.display().to_string(), MUTED, 12.5);
                    for (pid, name) in &f.pids {
                        ui.horizontal(|ui| {
                            ui.label(format!("{name} (pid {pid})"));
                            if danger_button(ui, "Terminate") {
                                let ok = system::kill(*pid);
                                self.flash(if ok { format!("Terminated {name}") } else { format!("Could not terminate {name}") }, ok);
                            }
                        });
                    }
                    ui.separator();
                }
            }
        });
    }

    fn tool_startup(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            section(ui, "Startup items");
            muted(ui, "Programs that start automatically: registry Run keys, Winlogon, startup folders and scheduled tasks.");
            if self.startup_busy.load(Ordering::Relaxed) {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking startup items...");
                });
            } else if primary(ui, "Check startup items") {
                self.startup_busy.store(true, Ordering::Relaxed);
                let (slot, flag, engine) = (self.startup.clone(), self.startup_busy.clone(), self.shared.engine());
                std::thread::spawn(move || {
                    let r: Vec<_> = system::startup_entries()
                        .into_iter()
                        .map(|e| {
                            let a = system::assess_entry(&engine, &e);
                            (e, a)
                        })
                        .collect();
                    *slot.lock().unwrap() = Some(r);
                    flag.store(false, Ordering::Relaxed);
                });
            }
            let res = self.startup.lock().unwrap().clone();
            if let Some(mut rows) = res {
                rows.sort_by(|a, b| b.1.verdict.cmp(&a.1.verdict));
                let bad = rows.iter().filter(|r| r.1.verdict >= system::Verdict::Suspicious).count();
                ui.separator();
                if bad == 0 {
                    ui.label(RichText::new(format!("✔  {} entries checked - nothing malicious or suspicious", rows.len())).color(GOOD).size(16.0));
                } else {
                    ui.label(RichText::new(format!("⚠  {bad} entr(ies) need attention")).color(BAD).size(16.0));
                }
                for (e, a) in rows {
                    ui.separator();
                    ui.horizontal(|ui| {
                        let (t, c) = match a.verdict {
                            system::Verdict::Ok => ("OK", GOOD),
                            system::Verdict::Info => ("INFO", ACCENT),
                            system::Verdict::Suspicious => ("SUSPICIOUS", WARN),
                            system::Verdict::Malicious => ("MALICIOUS", BAD),
                        };
                        pill(ui, t, c);
                        ui.label(RichText::new(&e.name).strong());
                        muted(ui, &e.location);
                    });
                    truncated(ui, &e.command, MUTED, 12.0);
                    for n in &a.notes {
                        ui.label(RichText::new(format!("• {n}")).color(WARN).size(12.5));
                    }
                    for d in &a.detections {
                        ui.label(RichText::new(format!("⚠ {} ({})", d.name, d.severity)).color(BAD));
                    }
                }
            }
        });
    }

    fn tool_hosts(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            section(ui, "Hosts file");
            muted(ui, "Malware edits the hosts file to redirect banking, update or security websites. This check finds such changes.");
            if primary(ui, "Check hosts file") {
                self.hosts = Some(system::hosts_check().map_err(|e| e.to_string()));
            }
            match &self.hosts {
                None => {}
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(BAD));
                }
                Some(Ok(f)) if f.is_empty() => {
                    ui.label(RichText::new("✔  The hosts file is clean").color(GOOD).size(16.0));
                }
                Some(Ok(f)) => {
                    ui.label(RichText::new(format!("⚠  {} suspicious entr(ies)", f.len())).color(BAD).size(16.0));
                    for (n, line, reason) in f {
                        ui.label(format!("Line {n}: {}", line.trim()));
                        muted(ui, reason);
                    }
                    muted(ui, format!("Edit {} as Administrator to remove them.", system::hosts_path().display()));
                }
            }
        });
    }

    fn tool_url(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            section(ui, "Link checker");
            muted(ui, "Paste a link from an e-mail or message before you open it.");
            let mut go = false;
            ui.horizontal(|ui| {
                let r = ui.add(egui::TextEdit::singleline(&mut self.url_input).hint_text("https://...").desired_width(520.0));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    go = true;
                }
                if primary(ui, "Check link") {
                    go = true;
                }
            });
            if go && !self.url_input.trim().is_empty() {
                let e = self.shared.engine();
                let v = web::check_url(self.url_input.trim(), &|h| e.matcher.blocked_domain(h));
                logger::log("url-check", &format!("{} ({})", v.level(), v.score), Some(self.url_input.trim()));
                self.url_result = Some(v);
            }
            if let Some(v) = &self.url_result {
                ui.add_space(6.0);
                let (t, c) = match v.level() {
                    "dangerous" => ("DANGEROUS - do not open this link", BAD),
                    "suspicious" => ("SUSPICIOUS - be careful", WARN),
                    _ => ("SAFE - no threats found", GOOD),
                };
                egui::Frame::new().fill(c).corner_radius(10).inner_margin(14).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(t).color(Color32::WHITE).strong().size(18.0));
                    ui.label(RichText::new(format!("{}  ·  risk score {}", v.host, v.score)).color(Color32::WHITE));
                });
                for r in &v.reasons {
                    ui.label(format!("• {r}"));
                }
            }
        });
    }

    fn tool_blocklist(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            section(ui, "Web protection");
            ui.label(format!(
                "{} malware and phishing websites are in the threat database (updated automatically).",
                self.stats.domains
            ));
            muted(ui, "Enforcing the list blocks these sites in every browser by adding them to the Windows hosts file. Windows will ask for administrator permission.");
            ui.horizontal(|ui| {
                if primary(ui, "Block in all browsers") {
                    match run_elevated_cli("--no-banner web apply") {
                        Ok(()) => self.flash("Approve the Windows prompt to enforce web protection.", true),
                        Err(e) => self.flash(e, false),
                    }
                }
                if secondary(ui, "Stop blocking") {
                    match run_elevated_cli("--no-banner web remove") {
                        Ok(()) => self.flash("Approve the Windows prompt to remove the blocklist.", true),
                        Err(e) => self.flash(e, false),
                    }
                }
            });
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Your own blocked websites");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.block_input).hint_text("example.com").desired_width(320.0));
                if primary(ui, "Block website") {
                    let d = web::parse_host(&self.block_input).0;
                    if web::is_valid_domain(&d) {
                        let mut c = adatech::signatures::SignatureDb::load_custom();
                        if !c.domains.contains(&d) {
                            c.domains.push(d.clone());
                            let _ = c.save(&adatech::signatures::SignatureDb::custom_path());
                        }
                        self.custom_domains = c.domains;
                        self.block_input.clear();
                        self.shared.reload();
                        self.flash(format!("{d} added. Use 'Block in all browsers' to enforce it."), true);
                    } else {
                        self.flash("That is not a valid website address.", false);
                    }
                }
            });
            let mut remove = None;
            for (i, d) in self.custom_domains.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(d);
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                let mut c = adatech::signatures::SignatureDb::load_custom();
                let d = self.custom_domains.remove(i);
                c.domains.retain(|x| *x != d);
                let _ = c.save(&adatech::signatures::SignatureDb::custom_path());
                self.shared.reload();
            }
        });
    }

    // ------------------------------------------------------------ update --
    fn page_update(&mut self, ui: &mut Ui) {
        header(ui, "Update", "Adatech downloads fresh malware signatures and dangerous-website lists from public threat-intelligence feeds.");
        card(ui, |ui| {
            ui.columns(3, |c| {
                big_number(&mut c[0], "Malware signatures", &self.stats.hashes.to_string(), TEXT);
                big_number(&mut c[1], "Blocked websites", &self.stats.domains.to_string(), TEXT);
                big_number(&mut c[2], "Last update", &ago(&self.stats.last_update), TEXT);
            });
            ui.separator();
            let state = match &*self.shared.update.lock().unwrap() {
                UpdateState::Idle => None,
                UpdateState::Running(m) => Some((true, m.clone(), true)),
                UpdateState::Done { ok, message } => Some((false, message.clone(), *ok)),
            };
            match state {
                Some((true, m, _)) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(m);
                    });
                }
                other => {
                    if let Some((_, m, ok)) = other {
                        ui.label(RichText::new(if ok { format!("✔ {m}") } else { format!("✖ {m}") }).color(if ok { GOOD } else { BAD }));
                        if self.feed_status.is_empty() || ok {
                            self.feed_status = feeds::load_status();
                        }
                    }
                    if primary(ui, "🔄  Update now") {
                        self.shared.start_update(true);
                    }
                }
            }
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Threat feeds");
            if self.feed_status.is_empty() {
                muted(ui, "No update has been run yet.");
            }
            for s in &self.feed_status {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(if s.ok { "✔" } else { "✖" }).color(if s.ok { GOOD } else { BAD }).size(16.0));
                    let w = (ui.available_width() - 240.0).max(200.0);
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.label(RichText::new(&s.title).strong());
                        ui.label(RichText::new(&s.source).color(MUTED).size(11.5));
                        if !s.ok {
                            ui.label(RichText::new(&s.message).color(BAD).size(11.5));
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(ago(&s.updated)).color(MUTED));
                        ui.label(RichText::new(format!("{} entries", s.entries)).strong());
                    });
                });
            }
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "MalwareBazaar (optional)");
            muted(ui, "Add a free abuse.ch Auth-Key to also download MalwareBazaar's newest samples with malware family names (for example AgentTesla, Formbook, LockBit).");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.key_input).password(true).hint_text("abuse.ch Auth-Key").desired_width(360.0));
                if secondary(ui, "Save key") {
                    self.cfg = Config::load();
                    self.cfg.abusech_auth_key = self.key_input.trim().to_string();
                    self.save_cfg_now();
                    self.flash("Key saved. Run an update to download MalwareBazaar.", true);
                }
                if ui.link("Get a free key").clicked() {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(feeds::ABUSE_CH_KEY_URL));
                }
            });
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Automatic updates");
            let before = self.cfg.auto_update_hours;
            egui::ComboBox::from_id_salt("autoupd")
                .selected_text(match self.cfg.auto_update_hours {
                    0 => "Off".to_string(),
                    h => format!("Every {h} hours"),
                })
                .show_ui(ui, |ui| {
                    for (h, l) in [(0, "Off"), (1, "Every hour"), (3, "Every 3 hours"), (6, "Every 6 hours"), (12, "Every 12 hours"), (24, "Every day")] {
                        ui.selectable_value(&mut self.cfg.auto_update_hours, h, l);
                    }
                });
            if before != self.cfg.auto_update_hours {
                self.save_cfg_now();
            }
        });
    }

    // -------------------------------------------------------------- logs --
    fn page_logs(&mut self, ui: &mut Ui) {
        header(ui, "Log files", "Everything Adatech detected and did.");
        card(ui, |ui| {
            ui.horizontal(|ui| {
                if secondary(ui, "Refresh") {
                    self.logs = logger::tail(400);
                    self.logs.reverse();
                }
                if secondary(ui, "Open log folder") {
                    let _ = std::process::Command::new("explorer").arg(util::data_dir().join("logs")).spawn();
                }
            });
            if self.logs.is_empty() {
                muted(ui, "No events yet.");
            }
            for e in &self.logs {
                let c = if e.kind.contains("detection") || e.kind.starts_with("ransomware") {
                    BAD
                } else if e.kind == "quarantine" || e.kind == "delete" {
                    WARN
                } else {
                    ACCENT
                };
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&e.time).color(MUTED).size(12.5));
                    pill(ui, &e.kind, c);
                    ui.label(&e.message);
                });
                if let Some(p) = &e.path {
                    truncated(ui, p, MUTED, 11.5);
                }
            }
        });
    }

    // ---------------------------------------------------------- settings --
    fn page_settings(&mut self, ui: &mut Ui) {
        header(ui, "Settings", "Changes are saved automatically.");
        card(ui, |ui| {
            section(ui, "General");
            let mut a = self.autostart;
            if setting_row(ui, "Start with Windows", "Start Adatech in the system tray when you log in, so protection is always on.", &mut a) {
                let exe = std::env::current_exe().unwrap_or_default();
                match install::set_autostart(a, &exe) {
                    Ok(()) => self.autostart = a,
                    Err(e) => self.flash(format!("{e:#}"), false),
                }
            }
            ui.separator();
            if setting_row(ui, "Keep running in the tray", "Closing the window keeps Adatech protecting you in the background.", &mut self.cfg.close_to_tray) {
                self.save_cfg_later();
            }
            ui.separator();
            if setting_row(ui, "Notifications", "Show Windows notifications for threats, scans and updates.", &mut self.cfg.notifications) {
                self.save_cfg_later();
            }
            ui.separator();
            let mut d = self.cfg.dark_mode;
            if setting_row(ui, "Dark mode", "Use a dark colour theme throughout the app.", &mut d) {
                self.cfg.dark_mode = d;
                set_dark(d);
                self.save_cfg_later();
            }
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Detection engine");
            let mut ch = false;
            ch |= setting_row(ui, "Heuristic analysis", "Detect new and unknown malware by its behaviour and structure.", &mut self.cfg.heuristics);
            ui.separator();
            ch |= setting_row(ui, "Aggressive heuristics", "Find more threats, with a higher chance of false alarms.", &mut self.cfg.aggressive_heuristics);
            ui.separator();
            ch |= setting_row(ui, "Scan inside archives", "Look inside ZIP files and Office documents.", &mut self.cfg.scan_archives);
            ui.separator();
            ch |= setting_row(ui, "Potentially unwanted applications", "Detect crypto miners and hacking tools.", &mut self.cfg.detect_pua);
            ui.separator();
            ch |= ui.add(egui::Slider::new(&mut self.cfg.max_file_size_mb, 10..=1024).text("MB - largest file to scan fully")).changed();
            ch |= ui.add(egui::Slider::new(&mut self.cfg.archive_max_depth, 1..=6).text("levels of nested archives")).changed();
            ch |= ui.add(egui::Slider::new(&mut self.cfg.ransomware_threshold, 10..=200).text("changed files that trigger ransomware analysis")).changed();
            if ch {
                self.save_cfg_later();
            }
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Exclusions");
            muted(ui, "Files and folders that are never scanned. Only exclude things you trust.");
            let mut remove = None;
            for (i, e) in self.cfg.exclusions.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(e);
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                self.cfg.exclusions.remove(i);
                self.save_cfg_now();
            }
            ui.horizontal(|ui| {
                if secondary(ui, "+ Exclude folder...") {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.cfg.exclusions.push(p.display().to_string());
                        self.save_cfg_now();
                    }
                }
                if secondary(ui, "+ Exclude file...") {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.cfg.exclusions.push(p.display().to_string());
                        self.save_cfg_now();
                    }
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(format!("{} file(s) marked as safe", self.cfg.allowed_hashes.len()));
                if !self.cfg.allowed_hashes.is_empty() && ui.small_button("Reset").clicked() {
                    self.cfg.allowed_hashes.clear();
                    self.save_cfg_now();
                }
            });
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Licensing");
            let (badge, col) = license_badge(&self.license);
            ui.horizontal(|ui| {
                pill(ui, &badge, col);
                ui.label(RichText::new(license_detail(&self.license)).color(MUTED).size(13.0));
            });
            ui.add_space(8.0);
            muted(ui, "Device ID (bound to your license):");
            ui.label(RichText::new(license::device_id()).monospace().size(12.0));
            ui.add_space(10.0);
            ui.label(RichText::new("Activation server — your Google Apps Script web-app URL (ends in /exec):").size(13.0));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.cfg.activation_url)
                        .hint_text("https://script.google.com/macros/s/.../exec")
                        .desired_width(460.0),
                )
                .lost_focus()
            {
                self.save_cfg_later();
            }
            muted(ui, "Leave blank to keep the app fully unlocked (licensing off).");
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if license::configured(&self.cfg) {
                    if secondary(ui, "Open store / buy keys") {
                        open_url(&store_url(&self.cfg));
                    }
                    if secondary(ui, "Re-check now") {
                        let cfg = self.cfg.clone();
                        let ctx = self.shared.ctx.clone();
                        let slot = self.activate_msg.clone();
                        std::thread::spawn(move || {
                            let msg = match license::refresh(&cfg) {
                                Ok(_) => ("License re-checked.".to_string(), true),
                                Err(e) => (format!("{e:#}"), false),
                            };
                            *slot.lock().unwrap() = Some(msg);
                            ctx.request_repaint();
                        });
                    }
                    if matches!(self.license, LicenseStatus::Active { .. } | LicenseStatus::Expiring { .. })
                        && secondary(ui, "Deactivate this device")
                    {
                        license::clear();
                        self.license = license::status(&self.cfg);
                        self.flash("License removed from this device.", true);
                    }
                } else {
                    muted(ui, "No activation server set — licensing is off.");
                }
            });
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "Software updates");
            ui.label(RichText::new("GitHub repository (owner/name) that publishes releases:").size(13.0));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.cfg.update_repo)
                        .hint_text("yourname/adatech-antivirus")
                        .desired_width(320.0),
                )
                .lost_focus()
            {
                self.save_cfg_later();
            }
            ui.add_space(8.0);
            let busy = self.update_busy.load(Ordering::Relaxed);
            let has_repo = !self.cfg.update_repo.trim().is_empty();
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!busy && has_repo, egui::Button::new("Check for updates")).clicked() {
                    self.start_update_check(false);
                }
                if ui.add_enabled(!busy && has_repo, egui::Button::new("Update now")).clicked() {
                    self.start_update_check(true);
                }
                if busy {
                    ui.spinner();
                }
            });
            muted(ui, &format!("Current version: {VERSION}"));
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            section(ui, "About");
            ui.label(format!("Adatech Antivirus {VERSION}"));
            muted(ui, "Threat intelligence: romainmarcoux/malicious-hash (MalwareBazaar, URLhaus, AlienVault), Neo23x0/signature-base, malware-filter (URLhaus & phishing lists), abuse.ch MalwareBazaar.");
            ui.horizontal(|ui| {
                if secondary(ui, "Open data folder") {
                    let _ = std::process::Command::new("explorer").arg(util::data_dir()).spawn();
                }
                if secondary(ui, "Reset all settings") {
                    self.cfg = Config::default();
                    self.save_cfg_now();
                    self.flash("Settings restored to defaults.", true);
                }
            });
        });
    }
}

fn white_button(ui: &mut Ui, text: &str) -> bool {
    ui.add(
        egui::Button::new(RichText::new(text).color(fg()).strong())
            .fill(surface())
            .min_size(vec2(0.0, 34.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .clicked()
}

fn stat_card(ui: &mut Ui, title: &str, value: &str, color: Color32, detail: &str) {
    card(ui, |ui| {
        ui.label(RichText::new(title).color(MUTED).size(13.0));
        ui.label(RichText::new(value).color(color).size(22.0).strong());
        truncated(ui, detail, MUTED, 12.0);
    });
}

fn big_number(ui: &mut Ui, title: &str, value: &str, color: Color32) {
    ui.vertical(|ui| {
        ui.label(RichText::new(title).color(MUTED).size(12.5));
        ui.label(RichText::new(value).color(color).size(24.0).strong());
    });
}

fn scan_option(ui: &mut Ui, icon: &str, title: &str, desc: &str) -> bool {
    let mut clicked = false;
    card(ui, |ui| {
        ui.label(RichText::new(icon).size(30.0));
        ui.label(RichText::new(title).size(18.0).strong());
        let w = ui.available_width();
        ui.allocate_ui_with_layout(vec2(w, 54.0), Layout::top_down(Align::LEFT), |ui| {
            ui.set_min_height(54.0);
            ui.label(RichText::new(desc).color(MUTED).size(12.5));
        });
        clicked = primary(ui, &format!("Start {}", title.to_lowercase()));
    });
    clicked
}

fn activity_row(ui: &mut Ui, it: &crate::shared::LogItem) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 5.0, level_color(it.level));
        ui.label(RichText::new(&it.time).color(MUTED).size(12.0));
        ui.label(RichText::new(&it.title).strong());
    });
    if !it.detail.is_empty() {
        ui.horizontal(|ui| {
            ui.add_space(18.0);
            ui.label(RichText::new(&it.detail).color(MUTED).size(12.5));
        });
    }
}

#[allow(dead_code)]
fn _unused(_: PathBuf) {}
