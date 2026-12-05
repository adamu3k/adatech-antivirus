//! Real-time protection: watches folders and scans every new or changed
//! file, plus a ransomware shield using canary (bait) files and detection
//! of mass file encryption. Events are delivered through a callback so the
//! CLI and the desktop app can present them differently.

use crate::logger;
use crate::quarantine;
use crate::scanner::{Detection, Engine};
use crate::signatures::Severity;
use crate::system;
use crate::util;
use anyhow::Result;
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const CANARY_NAME: &str = "~$adatech-shield.docx";
const CANARY_CONTENT: &[u8] = b"Adatech Antivirus ransomware shield bait file. Do not modify or delete.\r\n";

const RANSOM_EXTS: &[&str] = &[
    "locked", "encrypted", "crypt", "crypted", "crypto", "lockbit", "ryk", "conti", "akira", "royal", "wncry", "wnry",
    "locky", "cerber", "zepto", "odin", "djvu", "basta", "phobos", "dharma", "enc",
];
/// Formats that are already compressed (high entropy is normal for them).
const COMPRESSED_EXTS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "zip", "7z", "rar", "gz", "mp3", "mp4", "mkv", "avi", "docx", "xlsx", "pptx",
    "pdf", "exe", "dll", "msi", "cab", "jar", "apk", "iso",
];

#[derive(Clone, Debug)]
pub struct SuspectProc {
    pub pid: u32,
    pub name: String,
    pub exe: String,
    /// None = not attempted, Some(true) = terminated.
    pub killed: Option<bool>,
}

#[derive(Clone, Debug)]
pub enum RtEvent {
    Watching { path: PathBuf, error: Option<String> },
    Shield { enabled: bool, baits: usize },
    Started,
    Threat { detection: Detection, action: String },
    Ransomware { reason: String, processes: Vec<SuspectProc> },
    Error(String),
    Stopped,
}

fn write_canary(p: &Path) -> std::io::Result<()> {
    let _ = std::fs::remove_file(p);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.attributes(0x2); // FILE_ATTRIBUTE_HIDDEN
    }
    opts.open(p)?.write_all(CANARY_CONTENT)
}

fn canary_intact(p: &Path) -> bool {
    std::fs::read(p).map(|d| d == CANARY_CONTENT).unwrap_or(false)
}

fn sample_entropy(p: &Path) -> Option<f64> {
    let mut f = std::fs::File::open(p).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = f.read(&mut buf).ok()?;
    (n >= 512).then(|| util::entropy(&buf[..n]))
}

fn handle_detections(engine: &Engine, dets: &[Detection], on: &dyn Fn(RtEvent)) {
    let mut done: HashMap<String, String> = HashMap::new();
    for d in dets {
        logger::log("realtime-detection", &d.name, Some(&d.object));
        let key = util::norm(&d.file);
        let action = if let Some(a) = done.get(&key) {
            a.clone()
        } else if engine.cfg.auto_quarantine && d.severity >= Severity::High {
            let a = match quarantine::quarantine_file(&d.file, &d.name, d.severity) {
                Ok(q) => {
                    logger::log("quarantine", &d.name, Some(&q.original_path));
                    format!("OK: Quarantined (id {})", q.id)
                }
                Err(e) => format!("FAIL: could not quarantine: {e:#}"),
            };
            done.insert(key, a.clone());
            a
        } else {
            "Reported".to_string()
        };
        on(RtEvent::Threat { detection: d.clone(), action });
    }
}

fn ransomware_alert(reason: String, kill_suspects: bool, on: &dyn Fn(RtEvent)) {
    logger::log("ransomware", &reason, None);
    let mut processes = Vec::new();
    for p in system::recent_processes(180) {
        let exe = p.exe.as_ref().map(|e| e.display().to_string()).unwrap_or_default();
        let system_bin = p.exe.as_deref().map(system::is_system_binary).unwrap_or(true);
        let killed = if kill_suspects && !system_bin {
            let ok = system::kill(p.pid);
            if ok {
                logger::log("ransomware-kill", &format!("terminated pid {} {}", p.pid, p.name), Some(&exe));
            }
            Some(ok)
        } else {
            None
        };
        processes.push(SuspectProc { pid: p.pid, name: p.name, exe, killed });
    }
    on(RtEvent::Ransomware { reason, processes });
}

/// Runs until `stop` becomes true.
pub fn run(engine: &Engine, paths: Vec<PathBuf>, kill_suspects: bool, stop: &AtomicBool, on: &dyn Fn(RtEvent)) -> Result<()> {
    let cfg = &engine.cfg;
    let paths: Vec<PathBuf> = paths.into_iter().filter(|p| p.is_dir()).collect();
    if paths.is_empty() {
        anyhow::bail!("no existing folders to protect - add folders in the settings");
    }

    let mut canaries: HashMap<String, PathBuf> = HashMap::new();
    if cfg.ransomware_shield {
        for p in &paths {
            let c = p.join(CANARY_NAME);
            if canary_intact(&c) || write_canary(&c).is_ok() {
                canaries.insert(util::norm(&c), c);
            }
        }
    }

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    for p in &paths {
        let error = watcher.watch(p, RecursiveMode::Recursive).err().map(|e| e.to_string());
        on(RtEvent::Watching { path: p.clone(), error });
    }
    on(RtEvent::Shield { enabled: cfg.ransomware_shield, baits: canaries.len() });
    on(RtEvent::Started);
    logger::log("realtime", "real-time protection started", None);

    let window = Duration::from_secs(cfg.ransomware_window_secs.max(1));
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut recent: VecDeque<(Instant, PathBuf)> = VecDeque::new();
    let mut last_alert: Option<Instant> = None;
    let mut suppress_canary_until = Instant::now() + Duration::from_secs(2);

    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(ev)) => {
                let changed = matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_));
                let removed = matches!(ev.kind, EventKind::Remove(_));
                for p in ev.paths {
                    let key = util::norm(&p);
                    if let Some(c) = canaries.get(&key) {
                        if (changed || removed) && Instant::now() > suppress_canary_until && !canary_intact(c) {
                            ransomware_alert(format!("Bait file was modified or deleted: {}", c.display()), kill_suspects, on);
                            let _ = write_canary(c);
                            suppress_canary_until = Instant::now() + Duration::from_secs(2);
                        }
                        continue;
                    }
                    if !changed || engine.is_excluded(&p) {
                        continue;
                    }
                    pending.insert(p.clone(), Instant::now());
                    recent.push_back((Instant::now(), p));
                }
            }
            Ok(Err(e)) => on(RtEvent::Error(format!("watcher error: {e}"))),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Mass-encryption detection.
        while recent.front().is_some_and(|(t, _)| t.elapsed() > window) {
            recent.pop_front();
        }
        let cooled = last_alert.map_or(true, |t| t.elapsed() > Duration::from_secs(60));
        if cfg.ransomware_shield && cooled && recent.len() >= cfg.ransomware_threshold {
            let distinct: HashSet<&PathBuf> = recent.iter().map(|(_, p)| p).collect();
            if distinct.len() >= cfg.ransomware_threshold {
                let (mut bad, mut checked) = (0, 0);
                for p in distinct.iter().take(40) {
                    let ext = crate::heuristics::extension(&p.to_string_lossy());
                    if RANSOM_EXTS.contains(&ext.as_str()) {
                        bad += 1;
                        checked += 1;
                    } else if !COMPRESSED_EXTS.contains(&ext.as_str()) {
                        if let Some(e) = sample_entropy(p) {
                            checked += 1;
                            if e > 7.5 {
                                bad += 1;
                            }
                        }
                    }
                }
                if checked >= 5 && bad * 2 >= checked {
                    ransomware_alert(
                        format!(
                            "{} files changed in {}s and {bad}/{checked} sampled files look encrypted",
                            distinct.len(),
                            window.as_secs()
                        ),
                        kill_suspects,
                        on,
                    );
                    last_alert = Some(Instant::now());
                }
            }
        }

        // Scan files once they have been quiet for a moment.
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, t)| t.elapsed() > Duration::from_millis(800))
            .map(|(p, _)| p.clone())
            .collect();
        for p in ready {
            pending.remove(&p);
            if !p.is_file() {
                continue;
            }
            if let Ok((_, dets)) = engine.scan_file(&p) {
                if !dets.is_empty() {
                    handle_detections(engine, &dets, on);
                }
            }
        }
    }
    logger::log("realtime", "real-time protection stopped", None);
    on(RtEvent::Stopped);
    Ok(())
}
