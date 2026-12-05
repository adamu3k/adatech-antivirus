//! Event log (JSON lines) and persistent status.

use crate::util;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub time: String,
    pub kind: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

fn events_path() -> PathBuf {
    util::data_dir().join("logs").join("events.jsonl")
}

pub fn log(kind: &str, message: &str, path: Option<&str>) {
    let ev = Event {
        time: util::now_iso(),
        kind: kind.to_string(),
        message: message.to_string(),
        path: path.map(str::to_string),
    };
    let _ = std::fs::create_dir_all(util::data_dir().join("logs"));
    if let Ok(line) = serde_json::to_string(&ev) {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(events_path()) {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub fn tail(n: usize) -> Vec<Event> {
    let s = std::fs::read_to_string(events_path()).unwrap_or_default();
    let all: Vec<Event> = s.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let skip = all.len().saturating_sub(n);
    all.into_iter().skip(skip).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct State {
    pub last_scan: Option<String>,
    pub last_scan_summary: Option<String>,
    pub last_update: Option<String>,
}

impl State {
    fn path() -> PathBuf {
        util::data_dir().join("state.json")
    }
    pub fn load() -> Self {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
    pub fn save(&self) {
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(Self::path(), s);
        }
    }
}
