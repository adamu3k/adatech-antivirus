//! System inspection: running processes, auto-start locations, hosts file.

use crate::heuristics;
use crate::scanner::{Detection, Engine};
use crate::util;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use sysinfo::{Pid, System};

pub fn all_drives() -> Vec<PathBuf> {
    if cfg!(windows) {
        (b'A'..=b'Z')
            .map(|c| PathBuf::from(format!("{}:\\", c as char)))
            .filter(|p| p.exists())
            .collect()
    } else {
        vec![PathBuf::from("/")]
    }
}

pub fn startup_folders() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(a) = std::env::var("APPDATA") {
        v.push(PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Ok(p) = std::env::var("PROGRAMDATA") {
        v.push(PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    v
}

/// Locations most often abused by malware, plus everything currently
/// running or configured to auto-start.
pub fn quick_scan_roots() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(h) = util::user_home() {
        for d in ["Downloads", "Desktop"] {
            v.push(h.join(d));
        }
    }
    if let Ok(t) = std::env::var("TEMP") {
        v.push(PathBuf::from(t));
    }
    v.extend(startup_folders());
    for p in running_processes() {
        if let Some(exe) = p.exe {
            v.push(exe);
        }
    }
    for e in startup_entries() {
        if let Some(p) = command_to_path(&e.command) {
            v.push(p);
        }
    }
    dedupe_existing(v)
}

pub fn dedupe_existing(v: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    v.into_iter().filter(|p| p.exists() && seen.insert(util::norm(p))).collect()
}

pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub start_time: u64,
}

pub fn running_processes() -> Vec<ProcInfo> {
    let mut sys = System::new();
    sys.refresh_processes();
    sys.processes()
        .iter()
        .map(|(pid, p)| ProcInfo {
            pid: pid.as_u32(),
            name: p.name().to_string(),
            exe: p.exe().map(Path::to_path_buf),
            start_time: p.start_time(),
        })
        .collect()
}

pub fn kill(pid: u32) -> bool {
    let mut sys = System::new();
    sys.refresh_processes();
    sys.process(Pid::from_u32(pid)).map(|p| p.kill()).unwrap_or(false)
}

/// Processes started within the last `secs` seconds (excluding ourselves).
pub fn recent_processes(secs: u64) -> Vec<ProcInfo> {
    let now = chrono::Utc::now().timestamp() as u64;
    let me = std::process::id();
    running_processes()
        .into_iter()
        .filter(|p| p.pid != me && p.start_time > 0 && now.saturating_sub(p.start_time) <= secs)
        .collect()
}

pub fn is_system_binary(p: &Path) -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    util::norm(p).starts_with(&util::norm(Path::new(&root)))
}

#[derive(Clone)]
pub struct ProcessFinding {
    pub exe: PathBuf,
    pub pids: Vec<(u32, String)>,
    pub detections: Vec<Detection>,
    pub killed: Vec<u32>,
}

pub fn scan_processes(engine: &Engine, kill_infected: bool) -> (usize, Vec<ProcessFinding>) {
    let mut by_exe: HashMap<String, (PathBuf, Vec<(u32, String)>)> = HashMap::new();
    for p in running_processes() {
        if let Some(exe) = p.exe {
            by_exe.entry(util::norm(&exe)).or_insert_with(|| (exe.clone(), Vec::new())).1.push((p.pid, p.name));
        }
    }
    let total = by_exe.len();
    let mut findings = Vec::new();
    for (_, (exe, pids)) in by_exe {
        if engine.is_excluded(&exe) {
            continue;
        }
        let Ok((_, dets)) = engine.scan_file(&exe) else { continue };
        if dets.is_empty() {
            continue;
        }
        let mut killed = Vec::new();
        if kill_infected {
            for (pid, _) in &pids {
                if kill(*pid) {
                    killed.push(*pid);
                }
            }
        }
        findings.push(ProcessFinding { exe, pids, detections: dets, killed });
    }
    (total, findings)
}

#[derive(Clone)]
pub struct StartupEntry {
    pub location: String,
    pub name: String,
    pub command: String,
}

pub fn startup_entries() -> Vec<StartupEntry> {
    let mut v = Vec::new();
    #[cfg(windows)]
    registry_entries(&mut v);
    for dir in startup_folders() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            v.push(StartupEntry {
                location: dir.display().to_string(),
                name,
                command: format!("\"{}\"", e.path().display()),
            });
        }
    }
    #[cfg(windows)]
    scheduled_task_entries(&mut v);
    v
}

#[cfg(windows)]
fn registry_entries(v: &mut Vec<StartupEntry>) {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;
    let keys = [
        (HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    ];
    for (hive, hname, path) in keys {
        let Ok(k) = RegKey::predef(hive).open_subkey(path) else { continue };
        for (name, _) in k.enum_values().flatten() {
            if let Ok(val) = k.get_value::<String, _>(&name) {
                v.push(StartupEntry { location: format!("{hname}\\{path}"), name, command: val });
            }
        }
    }
    if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon") {
        for vn in ["Shell", "Userinit"] {
            if let Ok(val) = k.get_value::<String, _>(vn) {
                v.push(StartupEntry {
                    location: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon".into(),
                    name: vn.into(),
                    command: val,
                });
            }
        }
    }
}

use crate::util::parse_csv_line;

#[cfg(windows)]
fn scheduled_task_entries(v: &mut Vec<StartupEntry>) {
    let Ok(out) = util::command("schtasks").args(["/query", "/fo", "csv", "/v"]).output() else {
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let Some(header) = lines.next() else { return };
    let header = parse_csv_line(header);
    let (Some(name_i), Some(run_i)) = (
        header.iter().position(|h| h == "TaskName"),
        header.iter().position(|h| h == "Task To Run"),
    ) else {
        return;
    };
    let mut seen = HashSet::new();
    for line in lines {
        let f = parse_csv_line(line);
        let (Some(name), Some(run)) = (f.get(name_i), f.get(run_i)) else { continue };
        if name == "TaskName" || name.starts_with("\\Microsoft\\") || run.contains("COM handler") || run.is_empty() {
            continue;
        }
        if seen.insert(name.clone()) {
            v.push(StartupEntry { location: "Task Scheduler".into(), name: name.clone(), command: run.clone() });
        }
    }
}

/// Extracts the executable path from a command line.
pub fn command_to_path(cmd: &str) -> Option<PathBuf> {
    let cmd = util::expand_env(cmd.trim());
    if cmd.is_empty() {
        return None;
    }
    let raw = if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next()?.to_string()
    } else if let Some(i) = cmd.to_lowercase().find(".exe") {
        cmd[..i + 4].to_string()
    } else {
        cmd.split_whitespace().next()?.to_string()
    };
    let p = PathBuf::from(raw.trim());
    if p.is_absolute() || p.exists() {
        return Some(p);
    }
    // Bare names such as "rundll32.exe" resolve through System32.
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let sys = PathBuf::from(root).join("System32").join(&p);
    Some(if sys.exists() { sys } else { p })
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Verdict {
    Ok,
    Info,
    Suspicious,
    Malicious,
}

#[derive(Clone)]
pub struct EntryAssessment {
    pub verdict: Verdict,
    pub notes: Vec<String>,
    pub detections: Vec<Detection>,
}

const LOLBINS: &[&str] = &[
    "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "cmd.exe",
];

pub fn assess_entry(engine: &Engine, e: &StartupEntry) -> EntryAssessment {
    let mut a = EntryAssessment { verdict: Verdict::Ok, notes: Vec::new(), detections: Vec::new() };
    let raise = |a: &mut EntryAssessment, v: Verdict| a.verdict = a.verdict.max(v);

    if e.location.ends_with("Winlogon") {
        let val = e.command.trim().trim_end_matches(',').to_lowercase();
        let ok = match e.name.as_str() {
            "Shell" => val == "explorer.exe",
            _ => val.ends_with(r"\system32\userinit.exe") || val == "userinit.exe",
        };
        if !ok {
            raise(&mut a, Verdict::Suspicious);
            a.notes.push(format!("Winlogon {} value was modified (hijack technique)", e.name));
        }
        return a;
    }

    let Some(path) = command_to_path(&e.command) else {
        raise(&mut a, Verdict::Info);
        a.notes.push("Could not determine target program".into());
        return a;
    };
    let fname = path.file_name().map(|f| f.to_string_lossy().to_lowercase()).unwrap_or_default();
    if LOLBINS.contains(&fname.as_str()) {
        let r = heuristics::analyze_command_line(&e.command);
        let (_, med) = heuristics::thresholds(false);
        if r.score >= med {
            raise(&mut a, Verdict::Suspicious);
            a.notes.push(format!("System tool launched with a suspicious command line (score {})", r.score));
            a.notes.extend(r.reasons);
        } else if e.command.to_lowercase().contains("http") {
            raise(&mut a, Verdict::Suspicious);
            a.notes.push(format!("{fname} started with a remote URL"));
        }
    }
    let n = util::norm(&path);
    if n.contains("\\temp\\") || n.contains("\\appdata\\local\\temp") {
        raise(&mut a, Verdict::Suspicious);
        a.notes.push("Runs from a temporary folder".into());
    }
    if path.is_file() {
        if let Ok((_, dets)) = engine.scan_file(&path) {
            if !dets.is_empty() {
                raise(&mut a, Verdict::Malicious);
                a.detections = dets;
            }
        }
    } else {
        raise(&mut a, Verdict::Info);
        a.notes.push(format!("Target not found: {} (orphaned entry)", path.display()));
    }
    a
}

pub fn hosts_path() -> PathBuf {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(root).join(r"System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

const PROTECTED_DOMAINS: &[&str] = &[
    "google.com", "microsoft.com", "windowsupdate.com", "windows.com", "live.com", "office.com", "microsoftonline.com",
    "apple.com", "facebook.com", "paypal.com", "amazon.com", "github.com", "eset.com", "kaspersky.com", "avast.com",
    "avg.com", "mcafee.com", "norton.com", "symantec.com", "malwarebytes.com", "bitdefender.com", "sophos.com",
    "virustotal.com", "trendmicro.com",
];

/// Returns (line number, line, reason) for hosts entries that redirect or
/// block security, update, banking or major web sites.
pub fn hosts_check() -> std::io::Result<Vec<(usize, String, String)>> {
    let content = std::fs::read_to_string(hosts_path())?;
    let mut findings = Vec::new();
    let mut in_block = false;
    for (i, line) in content.lines().enumerate() {
        let t = line.trim();
        if t == crate::web::HOSTS_BEGIN {
            in_block = true;
            continue;
        }
        if t == crate::web::HOSTS_END {
            in_block = false;
            continue;
        }
        if in_block || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let t = t.split('#').next().unwrap_or("");
        let mut parts = t.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        for host in parts {
            let h = host.to_lowercase();
            if let Some(d) = PROTECTED_DOMAINS.iter().find(|d| h == **d || h.ends_with(&format!(".{d}"))) {
                let what = if ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::1" { "blocks" } else { "redirects" };
                findings.push((i + 1, line.to_string(), format!("{what} {h} ({d})")));
            }
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_parsing() {
        assert_eq!(parse_csv_line(r#""a","b ""q""",c"#), vec!["a", "b \"q\"", "c"]);
    }

    #[test]
    fn command_paths() {
        assert_eq!(
            command_to_path(r#""C:\Program Files\App\app.exe" --min"#).unwrap(),
            PathBuf::from(r"C:\Program Files\App\app.exe")
        );
        assert_eq!(
            command_to_path(r"C:\Tools\x.exe /silent").unwrap(),
            PathBuf::from(r"C:\Tools\x.exe")
        );
    }
}
