//! User configuration, stored as JSON in the data folder.

use crate::util;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Files/folders that are never scanned.
    pub exclusions: Vec<String>,
    /// File extensions that are never scanned (without dot).
    pub excluded_extensions: Vec<String>,
    /// SHA-256 hashes the user marked as safe (false positives).
    pub allowed_hashes: Vec<String>,
    /// Files bigger than this are only hash-checked.
    pub max_file_size_mb: u64,
    pub scan_archives: bool,
    pub archive_max_depth: u32,
    pub heuristics: bool,
    pub aggressive_heuristics: bool,
    /// Detect potentially unwanted applications (miners, hacktools...).
    pub detect_pua: bool,
    /// Quarantine high/critical threats automatically.
    pub auto_quarantine: bool,
    /// Folders watched by real-time protection.
    pub realtime_paths: Vec<String>,
    pub ransomware_shield: bool,
    /// Number of modified files inside the window that triggers analysis.
    pub ransomware_threshold: usize,
    pub ransomware_window_secs: u64,
    /// Worker threads for scanning (0 = all cores).
    pub threads: usize,
    /// URL or file path of an extra signature database (optional).
    pub update_url: String,
    /// Real-time protection should be running (desktop app).
    pub realtime_enabled: bool,
    /// Terminate non-system processes started right before a ransomware alert.
    pub kill_suspects: bool,
    /// Closing the window keeps Adatech running in the system tray.
    pub close_to_tray: bool,
    /// Show Windows notifications.
    pub notifications: bool,
    /// Automatic threat-feed update interval (0 = off).
    pub auto_update_hours: u64,
    /// Free abuse.ch Auth-Key (https://auth.abuse.ch/) enabling the
    /// MalwareBazaar feed with malware family names.
    pub abusech_auth_key: String,
    /// License activation server (your Google Apps Script web-app URL). Empty
    /// uses the compiled-in default; licensing stays off until a real URL is set.
    pub activation_url: String,
    /// Use the dark colour theme in the desktop app.
    pub dark_mode: bool,
    /// GitHub `owner/repo` used by the in-app updater for new releases.
    pub update_repo: String,
}

impl Default for Config {
    fn default() -> Self {
        let mut realtime_paths = Vec::new();
        if let Some(h) = util::user_home() {
            for d in ["Downloads", "Desktop", "Documents"] {
                let p = h.join(d);
                if p.exists() {
                    realtime_paths.push(p.to_string_lossy().into_owned());
                }
            }
        }
        if let Ok(t) = std::env::var("TEMP") {
            realtime_paths.push(t);
        }
        Self {
            exclusions: Vec::new(),
            excluded_extensions: Vec::new(),
            allowed_hashes: Vec::new(),
            max_file_size_mb: 100,
            scan_archives: true,
            archive_max_depth: 3,
            heuristics: true,
            aggressive_heuristics: false,
            detect_pua: true,
            auto_quarantine: true,
            realtime_paths,
            ransomware_shield: true,
            ransomware_threshold: 40,
            ransomware_window_secs: 10,
            threads: 0,
            update_url: String::new(),
            realtime_enabled: true,
            kill_suspects: false,
            close_to_tray: true,
            notifications: true,
            auto_update_hours: 6,
            abusech_auth_key: String::new(),
            activation_url: String::new(),
            dark_mode: false,
            update_repo: String::from("adamu3k/adatech-antivirus"),
        }
    }
}

impl Config {
    pub fn path() -> PathBuf {
        util::data_dir().join("config.json")
    }

    pub fn load() -> Self {
        match std::fs::read_to_string(Self::path()) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                eprintln!("warning: config.json is invalid ({e}); using defaults");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        util::ensure_dirs()?;
        std::fs::write(Self::path(), serde_json::to_string_pretty(self)?)
            .context("could not write config.json")
    }

    /// Set a single key from the command line. The value is parsed as JSON
    /// when possible (numbers, booleans, arrays), otherwise used as a string.
    pub fn set_key(&mut self, key: &str, value: &str) -> Result<()> {
        let mut v = serde_json::to_value(&*self)?;
        let obj = v.as_object_mut().context("config is not an object")?;
        if !obj.contains_key(key) {
            let keys: Vec<&String> = obj.keys().collect();
            anyhow::bail!("unknown key '{key}'. Valid keys: {keys:?}");
        }
        let parsed = serde_json::from_str::<serde_json::Value>(value)
            .unwrap_or_else(|_| serde_json::Value::String(value.to_string()));
        obj.insert(key.to_string(), parsed);
        *self = serde_json::from_value(v).with_context(|| format!("invalid value for '{key}'"))?;
        Ok(())
    }
}
