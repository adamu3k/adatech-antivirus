//! Background controller shared by the window, the tray menu and worker
//! threads: real-time protection, scans, updates and notifications.

use crate::win;
use adatech::config::Config;
use adatech::realtime::{self, RtEvent};
use adatech::scanner::{self, Engine, Progress, ScanAction, ScanReport};
use adatech::signatures::Matcher;
use adatech::{feeds, install, logger, system, util};
use eframe::egui;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Good,
    Warn,
    Bad,
}

#[derive(Clone)]
pub struct LogItem {
    pub time: String,
    pub level: Level,
    pub title: String,
    pub detail: String,
}

pub enum ScanKind {
    Smart,
    Full,
    Custom(Vec<PathBuf>),
}

impl ScanKind {
    fn label(&self) -> &'static str {
        match self {
            ScanKind::Smart => "Smart scan",
            ScanKind::Full => "Full scan",
            ScanKind::Custom(_) => "Custom scan",
        }
    }
}

pub enum ScanState {
    Idle,
    Running { label: String, progress: Arc<Progress> },
    Done { label: String, report: ScanReport, outcomes: HashMap<String, String> },
}

pub enum UpdateState {
    Idle,
    Running(String),
    Done { ok: bool, message: String },
}

#[derive(Clone, PartialEq)]
pub enum Health {
    Good,
    Warning(String),
    Danger(String),
}

struct RtHandle {
    stop: Arc<AtomicBool>,
    join: JoinHandle<()>,
}

pub struct Shared {
    pub ctx: egui::Context,
    engine: RwLock<Arc<Engine>>,
    rt: Mutex<Option<RtHandle>>,
    pub activity: Mutex<VecDeque<LogItem>>,
    pub scan: Mutex<ScanState>,
    pub update: Mutex<UpdateState>,
    /// Real-time alerts the user has not dismissed yet.
    pub alerts: Mutex<Vec<String>>,
    pub last_update: Mutex<Option<String>>,
    pub hwnd: AtomicIsize,
    pub visible: AtomicBool,
}

impl Shared {
    pub fn new(ctx: egui::Context) -> Arc<Self> {
        Arc::new(Self {
            ctx,
            engine: RwLock::new(Arc::new(Engine::new(Config::load(), Matcher::load_all()))),
            rt: Mutex::new(None),
            activity: Mutex::new(VecDeque::new()),
            scan: Mutex::new(ScanState::Idle),
            update: Mutex::new(UpdateState::Idle),
            alerts: Mutex::new(Vec::new()),
            last_update: Mutex::new(logger::State::load().last_update),
            hwnd: AtomicIsize::new(0),
            visible: AtomicBool::new(true),
        })
    }

    pub fn engine(&self) -> Arc<Engine> {
        self.engine.read().unwrap().clone()
    }

    pub fn config(&self) -> Config {
        self.engine().cfg.clone()
    }

    /// Rebuilds the engine from the saved config and databases and
    /// restarts real-time protection so it uses the new settings.
    pub fn reload(self: &Arc<Self>) {
        let e = Arc::new(Engine::new(Config::load(), Matcher::load_all()));
        *self.engine.write().unwrap() = e;
        if self.realtime_running() {
            self.stop_realtime();
            self.start_realtime();
        }
        self.ctx.request_repaint();
    }

    pub fn push(&self, level: Level, title: &str, detail: &str) {
        let mut a = self.activity.lock().unwrap();
        a.push_front(LogItem {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            level,
            title: title.to_string(),
            detail: detail.to_string(),
        });
        a.truncate(300);
        drop(a);
        self.ctx.request_repaint();
    }

    pub fn notify(&self, title: &str, body: &str) {
        if !self.config().notifications {
            return;
        }
        let (t, b) = (title.to_string(), body.to_string());
        std::thread::spawn(move || {
            let mut n = notify_rust::Notification::new();
            n.summary(&t).body(&b);
            #[cfg(windows)]
            n.app_id(install::AUMID);
            let _ = n.show();
        });
    }

    // ------------------------------------------------------- window --

    pub fn show_window(&self) {
        win::show(self.hwnd.load(Ordering::SeqCst));
        self.visible.store(true, Ordering::SeqCst);
        self.ctx.request_repaint();
    }

    pub fn hide_window(&self) {
        win::hide(self.hwnd.load(Ordering::SeqCst));
        self.visible.store(false, Ordering::SeqCst);
    }

    pub fn quit(&self) {
        self.stop_realtime();
        std::process::exit(0);
    }

    // ------------------------------------------------------ realtime --

    pub fn realtime_running(&self) -> bool {
        self.rt.lock().unwrap().as_ref().is_some_and(|h| !h.join.is_finished())
    }

    pub fn start_realtime(self: &Arc<Self>) {
        let mut g = self.rt.lock().unwrap();
        if g.as_ref().is_some_and(|h| !h.join.is_finished()) {
            return;
        }
        let engine = self.engine();
        let paths: Vec<PathBuf> = engine.cfg.realtime_paths.iter().map(PathBuf::from).collect();
        let kill = engine.cfg.kill_suspects;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let me = self.clone();
        let join = std::thread::spawn(move || {
            let res = realtime::run(&engine, paths, kill, &stop2, &|ev| me.on_rt(ev));
            if let Err(e) = res {
                me.push(Level::Bad, "Real-time protection could not start", &format!("{e:#}"));
            }
            me.ctx.request_repaint();
        });
        *g = Some(RtHandle { stop, join });
    }

    pub fn stop_realtime(&self) {
        let h = self.rt.lock().unwrap().take();
        if let Some(h) = h {
            h.stop.store(true, Ordering::SeqCst);
            let _ = h.join.join();
        }
    }

    /// Turns protection on/off and remembers the choice.
    pub fn set_realtime(self: &Arc<Self>, on: bool) {
        let mut c = Config::load();
        c.realtime_enabled = on;
        let _ = c.save();
        if on {
            self.start_realtime();
        } else {
            self.stop_realtime();
            self.notify("Real-time protection is off", "Your computer is not protected against new threats.");
        }
        self.ctx.request_repaint();
    }

    pub fn toggle_realtime(self: &Arc<Self>) {
        let on = !self.realtime_running();
        self.set_realtime(on);
    }

    fn on_rt(&self, ev: RtEvent) {
        match ev {
            RtEvent::Watching { path, error: Some(e) } => {
                self.push(Level::Warn, "Cannot guard folder", &format!("{}: {e}", path.display()))
            }
            RtEvent::Watching { .. } | RtEvent::Shield { .. } => {}
            RtEvent::Started => {
                let n = self.config().realtime_paths.len();
                self.push(Level::Good, "Real-time protection started", &format!("Guarding {n} folder(s)"))
            }
            RtEvent::Threat { detection, action } => {
                let ok = action.starts_with("OK:");
                let file = detection.file.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                self.push(
                    Level::Bad,
                    &format!("{} {}", if ok { "Threat removed:" } else { "Threat detected:" }, detection.name),
                    &format!("{}\n{}", detection.object, action.trim_start_matches("OK: ").trim_start_matches("FAIL: ")),
                );
                if !ok {
                    self.alerts.lock().unwrap().push(format!("{} in {}", detection.name, detection.object));
                }
                self.notify(
                    if ok { "Threat removed" } else { "Threat detected" },
                    &format!("{}\n{file}{}", detection.name, if ok { " was moved to quarantine." } else { "" }),
                );
            }
            RtEvent::Ransomware { reason, processes } => {
                let killed: Vec<String> = processes
                    .iter()
                    .filter(|p| p.killed == Some(true))
                    .map(|p| format!("{} (pid {})", p.name, p.pid))
                    .collect();
                let suspects: Vec<String> = processes.iter().take(8).map(|p| format!("{} (pid {})", p.name, p.pid)).collect();
                let detail = if killed.is_empty() {
                    format!("{reason}\nRecently started: {}", suspects.join(", "))
                } else {
                    format!("{reason}\nTerminated: {}", killed.join(", "))
                };
                self.push(Level::Bad, "Ransomware behaviour detected", &detail);
                self.alerts.lock().unwrap().push(format!("Ransomware behaviour: {reason}"));
                self.notify("Ransomware alert", &reason);
            }
            RtEvent::Error(e) => self.push(Level::Warn, "Real-time protection", &e),
            RtEvent::Stopped => self.push(Level::Info, "Real-time protection stopped", ""),
        }
    }

    // ---------------------------------------------------------- scan --

    pub fn scanning(&self) -> bool {
        matches!(*self.scan.lock().unwrap(), ScanState::Running { .. })
    }

    pub fn start_scan(self: &Arc<Self>, kind: ScanKind) {
        let progress = Arc::new(Progress::default());
        let label = kind.label().to_string();
        {
            let mut s = self.scan.lock().unwrap();
            if matches!(*s, ScanState::Running { .. }) {
                return;
            }
            *s = ScanState::Running { label: label.clone(), progress: progress.clone() };
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let engine = me.engine();
            let roots = match kind {
                ScanKind::Smart => system::quick_scan_roots(),
                ScanKind::Full => system::all_drives(),
                ScanKind::Custom(p) => system::dedupe_existing(p),
            };
            let report = engine.scan_paths(&roots, &progress);
            let action = if engine.cfg.auto_quarantine { ScanAction::Quarantine } else { ScanAction::Report };
            let (outcomes, cleaned, _) = scanner::act_on(&report, action, false);
            scanner::record_report(&label, &report);
            let n = report.detections.len();
            let msg = if report.cancelled {
                format!("Stopped after {} files - {n} threat(s) found", report.files_scanned)
            } else if n == 0 {
                format!("No threats found in {} files", report.files_scanned)
            } else {
                format!("{n} threat(s) found, {cleaned} moved to quarantine")
            };
            me.push(if n == 0 { Level::Good } else { Level::Bad }, &format!("{label} finished"), &msg);
            me.notify(&format!("{label} finished"), &msg);
            *me.scan.lock().unwrap() = ScanState::Done { label, report, outcomes };
            me.ctx.request_repaint();
        });
    }

    /// Detections from the last scan that were neither cleaned nor allowed.
    pub fn scan_unresolved(&self) -> usize {
        match &*self.scan.lock().unwrap() {
            ScanState::Done { report, outcomes, .. } => report
                .detections
                .iter()
                .filter(|d| !outcomes.get(&scanner::outcome_key(d)).is_some_and(|o| o.starts_with("OK:")))
                .count(),
            _ => 0,
        }
    }

    // -------------------------------------------------------- update --

    pub fn updating(&self) -> bool {
        matches!(*self.update.lock().unwrap(), UpdateState::Running(_))
    }

    pub fn start_update(self: &Arc<Self>, manual: bool) {
        {
            let mut u = self.update.lock().unwrap();
            if matches!(*u, UpdateState::Running(_)) {
                return;
            }
            *u = UpdateState::Running("Connecting...".into());
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let cfg = me.config();
            let r = feeds::update_all(&cfg, &|m: &str| {
                *me.update.lock().unwrap() = UpdateState::Running(m.to_string());
                me.ctx.request_repaint();
            });
            match r {
                Ok(s) => {
                    me.reload();
                    *me.last_update.lock().unwrap() = logger::State::load().last_update;
                    let failed = s.statuses.iter().filter(|x| !x.ok).count();
                    let msg = format!(
                        "{} malware signatures and {} dangerous websites are now blocked{}",
                        s.total_hashes,
                        s.total_domains,
                        if failed > 0 { format!(" ({failed} feed(s) could not be reached)") } else { String::new() }
                    );
                    me.push(Level::Good, "Threat database updated", &msg);
                    if manual {
                        me.notify("Update complete", &msg);
                    }
                    *me.update.lock().unwrap() = UpdateState::Done { ok: true, message: msg };
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    me.push(Level::Warn, "Update failed", &msg);
                    if manual {
                        me.notify("Update failed", &msg);
                    }
                    *me.update.lock().unwrap() = UpdateState::Done { ok: false, message: msg };
                }
            }
            me.ctx.request_repaint();
        });
    }

    /// Periodic automatic updates.
    pub fn start_background(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            loop {
                let hours = me.config().auto_update_hours;
                if hours > 0 {
                    let last = me.last_update.lock().unwrap().clone();
                    let due = last.as_deref().and_then(util::hours_since).map_or(true, |h| h >= hours as f64);
                    if due {
                        me.start_update(false);
                    }
                }
                std::thread::sleep(Duration::from_secs(300));
            }
        });
    }

    // -------------------------------------------------------- health --

    pub fn health(&self) -> Health {
        let alerts = self.alerts.lock().unwrap().len() + self.scan_unresolved();
        if alerts > 0 {
            return Health::Danger(format!("{alerts} threat(s) need your attention"));
        }
        if !self.realtime_running() {
            return Health::Warning("Real-time protection is turned off".into());
        }
        let last = self.last_update.lock().unwrap().clone();
        match last.as_deref().and_then(util::hours_since) {
            None => Health::Warning("The threat database has never been updated".into()),
            Some(h) if h > 72.0 => Health::Warning("The threat database is out of date".into()),
            _ => Health::Good,
        }
    }
}
