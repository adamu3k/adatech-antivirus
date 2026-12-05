//! Scan engine: combines hash signatures, byte signatures, heuristics and
//! archive inspection, and scans directory trees in parallel.

use crate::config::Config;
use crate::heuristics::{self, FileKind};
use crate::signatures::{Category, Matcher, Severity, Target};
use crate::{logger, quarantine, util};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    /// Real file on disk (the outer archive for archive members).
    pub file: PathBuf,
    /// What was detected, e.g. `C:\x.zip > dropper.exe`.
    pub object: String,
    pub name: String,
    pub severity: Severity,
    pub category: Category,
    pub engine: String,
    pub details: Vec<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanReport {
    pub started: String,
    pub finished: String,
    pub roots: Vec<String>,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub errors: u64,
    pub duration_secs: f64,
    #[serde(default)]
    pub cancelled: bool,
    pub detections: Vec<Detection>,
}

pub struct Engine {
    pub cfg: Config,
    pub matcher: Matcher,
    excl: Vec<String>,
    excl_ext: HashSet<String>,
    allowed: HashSet<String>,
}

impl Engine {
    pub fn new(cfg: Config, matcher: Matcher) -> Self {
        let mut excl: Vec<String> = cfg.exclusions.iter().map(|e| util::norm(Path::new(e))).collect();
        // Self-protection: never scan our own data folder or executable.
        excl.push(util::norm(&util::data_dir()));
        if let Ok(exe) = std::env::current_exe() {
            excl.push(util::norm(&exe));
            for sib in ["adatech", "adatech-gui"] {
                excl.push(util::norm(&exe.with_file_name(format!("{sib}{}", std::env::consts::EXE_SUFFIX))));
            }
        }
        let excl_ext = cfg.excluded_extensions.iter().map(|e| e.trim_start_matches('.').to_lowercase()).collect();
        let allowed = cfg.allowed_hashes.iter().map(|h| h.trim().to_lowercase()).collect();
        Self { cfg, matcher, excl, excl_ext, allowed }
    }

    pub fn is_excluded(&self, p: &Path) -> bool {
        let n = util::norm(p);
        let sep = std::path::MAIN_SEPARATOR;
        for e in &self.excl {
            let base = e.trim_end_matches(['\\', '/']);
            if base.is_empty() {
                continue;
            }
            if n == base || n.starts_with(&format!("{base}{sep}")) {
                return true;
            }
        }
        if !self.excl_ext.is_empty() {
            let ext = heuristics::extension(&n);
            if !ext.is_empty() && self.excl_ext.contains(&ext) {
                return true;
            }
        }
        false
    }

    fn hash_detection(&self, file: &Path, object: &str, sha: &str) -> Option<Detection> {
        self.matcher.lookup_hash(sha).map(|h| Detection {
            file: file.to_path_buf(),
            object: object.to_string(),
            name: h.name.clone(),
            severity: h.severity,
            category: h.category,
            engine: "hash".into(),
            details: vec![format!("SHA-256 {sha}")],
            sha256: Some(sha.to_string()),
        })
    }

    /// Scans one file. Returns (bytes read, detections).
    pub fn scan_file(&self, path: &Path) -> std::io::Result<(u64, Vec<Detection>)> {
        let size = std::fs::metadata(path)?.len();
        let max = self.cfg.max_file_size_mb.saturating_mul(1024 * 1024);
        let display = path.display().to_string();
        if size > max {
            let sha = util::sha256_file(path)?;
            if self.allowed.contains(&sha) {
                return Ok((size, Vec::new()));
            }
            return Ok((size, self.hash_detection(path, &display, &sha).into_iter().collect()));
        }
        let data = std::fs::read(path)?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Ok((size, self.scan_bytes(path, &display, &name, &data, 0)))
    }

    /// Scans an in-memory object (a file or an archive member).
    pub fn scan_bytes(&self, file: &Path, object: &str, name: &str, data: &[u8], depth: u32) -> Vec<Detection> {
        let mut out = Vec::new();
        let sha = util::sha256_hex(data);
        if self.allowed.contains(&sha) {
            return out;
        }
        if let Some(d) = self.hash_detection(file, object, &sha) {
            out.push(d);
        }
        let kind = heuristics::detect_kind(name, data);
        let target = match kind {
            FileKind::Pe => Target::Pe,
            FileKind::Script => Target::Script,
            FileKind::Ole | FileKind::Pdf | FileKind::Macro => Target::Document,
            _ => Target::Any,
        };
        // Archives that will be unpacked are matched member-by-member instead,
        // otherwise stored (uncompressed) members would be reported twice.
        let unpack = kind == FileKind::Zip && self.cfg.scan_archives && depth < self.cfg.archive_max_depth;
        if out.is_empty() && !unpack {
            for p in self.matcher.match_bytes(data, target) {
                if p.category == Category::Pua && !self.cfg.detect_pua {
                    continue;
                }
                out.push(Detection {
                    file: file.to_path_buf(),
                    object: object.to_string(),
                    name: p.name.clone(),
                    severity: p.severity,
                    category: p.category,
                    engine: "signature".into(),
                    details: vec!["Matched a byte signature".into()],
                    sha256: Some(sha.clone()),
                });
            }
        }
        if out.is_empty() && self.cfg.heuristics {
            let r = heuristics::analyze(name, data, kind);
            let (hi, med) = heuristics::thresholds(self.cfg.aggressive_heuristics);
            let verdict = if r.score >= hi {
                Some((format!("Heur.{}.Generic", r.family), Severity::High, Category::Malware))
            } else if r.score >= med {
                Some((format!("Suspicious.{}", r.family), Severity::Medium, Category::Suspicious))
            } else {
                None
            };
            if let Some((dname, severity, category)) = verdict {
                let mut details = vec![format!("Heuristic score {}", r.score)];
                details.extend(r.reasons);
                out.push(Detection {
                    file: file.to_path_buf(),
                    object: object.to_string(),
                    name: dname,
                    severity,
                    category,
                    engine: "heuristic".into(),
                    details,
                    sha256: Some(sha.clone()),
                });
            }
        }
        if unpack {
            self.scan_zip(file, object, data, depth, &mut out);
        }
        out
    }

    fn scan_zip(&self, file: &Path, object: &str, data: &[u8], depth: u32, out: &mut Vec<Detection>) {
        let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else { return };
        let max = self.cfg.max_file_size_mb.saturating_mul(1024 * 1024);
        let mut total: u64 = 0;
        for i in 0..zip.len().min(20_000) {
            let Ok(mut entry) = zip.by_index(i) else { continue };
            if entry.is_dir() {
                continue;
            }
            let ename = entry.name().to_string();
            let (size, csize) = (entry.size(), entry.compressed_size());
            total = total.saturating_add(size);
            let bomb_ratio = csize > 0 && size / csize > 250 && size > 100 * 1024 * 1024;
            if bomb_ratio || total > 4 * 1024 * 1024 * 1024 {
                out.push(Detection {
                    file: file.to_path_buf(),
                    object: object.to_string(),
                    name: "Suspicious.ZipBomb".into(),
                    severity: Severity::Medium,
                    category: Category::Suspicious,
                    engine: "archive".into(),
                    details: vec![format!("Extreme decompressed size at entry '{ename}'")],
                    sha256: None,
                });
                return;
            }
            if size > max {
                continue;
            }
            let mut buf = Vec::with_capacity(size.min(max) as usize);
            if (&mut entry).take(max + 1).read_to_end(&mut buf).is_err() {
                continue;
            }
            let inner = format!("{object} > {ename}");
            let base = heuristics::base_name(&ename).to_string();
            out.extend(self.scan_bytes(file, &inner, &base, &buf, depth + 1));
        }
    }

    /// Recursively scans files and folders using all CPU cores. Live
    /// counters are published through `progress`, which can also cancel.
    pub fn scan_paths(&self, roots: &[PathBuf], progress: &Progress) -> ScanReport {
        let start = Instant::now();
        let started = util::now_iso();
        let detections = Mutex::new(Vec::new());
        let p = progress;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(self.cfg.threads).build().expect("thread pool");

        pool.install(|| {
            for root in roots {
                if p.cancel.load(Ordering::Relaxed) {
                    break;
                }
                WalkDir::new(root)
                    .follow_links(false)
                    .into_iter()
                    .filter_entry(|e| !self.is_excluded(e.path()))
                    .take_while(|_| !p.cancel.load(Ordering::Relaxed))
                    .filter_map(|e| match e {
                        Ok(e) => Some(e),
                        Err(_) => {
                            p.errors.fetch_add(1, Ordering::Relaxed);
                            None
                        }
                    })
                    .filter(|e| e.file_type().is_file())
                    .par_bridge()
                    .for_each(|e| {
                        if p.cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        if let Ok(mut cur) = p.current.try_lock() {
                            cur.clear();
                            cur.push_str(&e.path().to_string_lossy());
                        }
                        match self.scan_file(e.path()) {
                            Ok((n, dets)) => {
                                p.files.fetch_add(1, Ordering::Relaxed);
                                p.bytes.fetch_add(n, Ordering::Relaxed);
                                if !dets.is_empty() {
                                    p.threats.fetch_add(dets.len() as u64, Ordering::Relaxed);
                                    detections.lock().unwrap().extend(dets);
                                }
                            }
                            Err(_) => {
                                p.errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    });
            }
        });

        let mut detections = detections.into_inner().unwrap();
        detections.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.object.cmp(&b.object)));
        ScanReport {
            started,
            finished: util::now_iso(),
            roots: roots.iter().map(|r| r.display().to_string()).collect(),
            files_scanned: p.files.load(Ordering::Relaxed),
            bytes_scanned: p.bytes.load(Ordering::Relaxed),
            errors: p.errors.load(Ordering::Relaxed),
            duration_secs: start.elapsed().as_secs_f64(),
            cancelled: p.cancel.load(Ordering::Relaxed),
            detections,
        }
    }
}

/// Live scan counters shared with the UI.
#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub threats: AtomicU64,
    pub errors: AtomicU64,
    pub cancel: AtomicBool,
    pub current: Mutex<String>,
}

impl Progress {
    pub fn current_file(&self) -> String {
        self.current.lock().map(|c| c.clone()).unwrap_or_default()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanAction {
    Report,
    Quarantine,
    Delete,
}

/// Outcome text for a detection, keyed by normalised file path.
pub fn outcome_key(d: &Detection) -> String {
    util::norm(&d.file)
}

/// Applies `action` to the report's threats. High/critical detections are
/// always eligible; medium/low ones only with `include_suspicious`.
/// Returns (outcomes, cleaned, failed). Outcome texts start with "OK:" or "FAIL:".
pub fn act_on(report: &ScanReport, action: ScanAction, include_suspicious: bool) -> (HashMap<String, String>, usize, usize) {
    let mut outcomes = HashMap::new();
    let (mut cleaned, mut failed) = (0, 0);
    for d in &report.detections {
        logger::log("scan-detection", &d.name, Some(&d.object));
        if action == ScanAction::Report || !(d.severity >= Severity::High || include_suspicious) {
            continue;
        }
        let key = outcome_key(d);
        if outcomes.contains_key(&key) {
            continue;
        }
        let text = act_on_one(d, action);
        if text.starts_with("OK:") {
            cleaned += 1;
        } else {
            failed += 1;
        }
        outcomes.insert(key, text);
    }
    (outcomes, cleaned, failed)
}

pub fn act_on_one(d: &Detection, action: ScanAction) -> String {
    match action {
        ScanAction::Quarantine => match quarantine::quarantine_file(&d.file, &d.name, d.severity) {
            Ok(q) => {
                logger::log("quarantine", &d.name, Some(&q.original_path));
                format!("OK: Quarantined (id {})", q.id)
            }
            Err(e) => format!("FAIL: {e:#}"),
        },
        ScanAction::Delete => match std::fs::remove_file(&d.file) {
            Ok(()) => {
                logger::log("delete", &d.name, Some(&d.file.display().to_string()));
                "OK: Deleted".into()
            }
            Err(e) => format!("FAIL: {e}"),
        },
        ScanAction::Report => "Reported".into(),
    }
}

/// Saves the JSON report, updates the status file and logs the scan.
pub fn record_report(label: &str, report: &ScanReport) -> PathBuf {
    let summary = if report.cancelled {
        format!("cancelled after {} files, {} threat(s)", report.files_scanned, report.detections.len())
    } else if report.detections.is_empty() {
        format!("clean ({} files)", report.files_scanned)
    } else {
        format!("{} threat(s) in {} files", report.detections.len(), report.files_scanned)
    };
    let mut state = logger::State::load();
    state.last_scan = Some(report.finished.clone());
    state.last_scan_summary = Some(format!("{label}: {summary}"));
    state.save();
    let path = util::data_dir()
        .join("logs")
        .join(format!("scan-{}.json", chrono::Local::now().format("%Y%m%d-%H%M%S")));
    if let Ok(s) = serde_json::to_string_pretty(report) {
        let _ = std::fs::write(&path, s);
    }
    logger::log("scan", &format!("{label} finished: {summary}"), None);
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::{SignatureDb, EICAR_HEX};
    use std::io::Write;

    fn engine() -> Engine {
        Engine::new(Config::default(), Matcher::new(&SignatureDb::builtin()))
    }

    #[test]
    fn detects_eicar_inside_nested_zip() {
        let eicar = hex::decode(EICAR_HEX).unwrap();
        let mut inner = Vec::new();
        {
            let mut z = zip::ZipWriter::new(Cursor::new(&mut inner));
            z.start_file("eicar.com", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(&eicar).unwrap();
            z.finish().unwrap();
        }
        let mut outer = Vec::new();
        {
            let mut z = zip::ZipWriter::new(Cursor::new(&mut outer));
            z.start_file("inner.zip", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(&inner).unwrap();
            z.finish().unwrap();
        }
        let e = engine();
        let d = e.scan_bytes(Path::new("t.zip"), "t.zip", "t.zip", &outer, 0);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].object.ends_with("inner.zip > eicar.com"));
    }

    #[test]
    fn clean_data_has_no_detections() {
        let e = engine();
        assert!(e.scan_bytes(Path::new("a.txt"), "a.txt", "a.txt", b"just a text file", 0).is_empty());
    }
}
