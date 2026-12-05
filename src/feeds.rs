//! Threat-intelligence feeds: public malware hash lists and malicious /
//! phishing domain lists, downloaded and compiled into a compact index.

use crate::config::Config;
use crate::{logger, util, web};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FeedKind {
    /// One SHA-256 per line.
    Sha256List,
    /// `hash;comment` lines (signature-base format).
    NamedHashes,
    /// MalwareBazaar CSV export (with malware family names).
    BazaarCsv,
    /// Hosts-file / domain list.
    Hosts,
}

#[derive(Clone, Debug)]
pub struct FeedDef {
    pub id: &'static str,
    pub title: &'static str,
    pub kind: FeedKind,
    pub url: String,
    pub default_name: &'static str,
    pub source: &'static str,
    /// Keep entries from previous downloads (for "recent" style feeds).
    pub accumulate: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct FeedStatus {
    pub id: String,
    pub title: String,
    pub source: String,
    pub ok: bool,
    pub entries: usize,
    pub message: String,
    pub updated: Option<String>,
}

pub const ABUSE_CH_KEY_URL: &str = "https://auth.abuse.ch/";

pub fn feed_list(cfg: &Config) -> Vec<FeedDef> {
    let mut v = vec![
        FeedDef {
            id: "malicious-hash-a",
            title: "Community malware hashes (part 1)",
            kind: FeedKind::Sha256List,
            url: "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt".into(),
            default_name: "Malware.Generic.Hash",
            source: "github.com/romainmarcoux/malicious-hash (MIT) - MalwareBazaar, URLhaus, AlienVault",
            accumulate: false,
        },
        FeedDef {
            id: "malicious-hash-b",
            title: "Community malware hashes (part 2)",
            kind: FeedKind::Sha256List,
            url: "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt".into(),
            default_name: "Malware.Generic.Hash",
            source: "github.com/romainmarcoux/malicious-hash (MIT) - MalwareBazaar, URLhaus, AlienVault",
            accumulate: false,
        },
        FeedDef {
            id: "signature-base",
            title: "APT & malware hashes with names",
            kind: FeedKind::NamedHashes,
            url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt".into(),
            default_name: "Malware.SignatureBase",
            source: "github.com/Neo23x0/signature-base (Detection Rule License 1.1)",
            accumulate: false,
        },
        FeedDef {
            id: "urlhaus-hosts",
            title: "Malware distribution sites",
            kind: FeedKind::Hosts,
            url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt".into(),
            default_name: "",
            source: "malware-filter/urlhaus-filter (CC0) - abuse.ch URLhaus",
            accumulate: false,
        },
        FeedDef {
            id: "phishing-hosts",
            title: "Phishing sites",
            kind: FeedKind::Hosts,
            url: "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt".into(),
            default_name: "",
            source: "malware-filter/phishing-filter (CC0) - OpenPhish, PhishTank, IPThreat",
            accumulate: false,
        },
    ];
    let key = cfg.abusech_auth_key.trim();
    if !key.is_empty() {
        v.insert(
            0,
            FeedDef {
                id: "malwarebazaar-recent",
                title: "MalwareBazaar (named families)",
                kind: FeedKind::BazaarCsv,
                url: format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"),
                default_name: "Malware.MalwareBazaar",
                source: "abuse.ch MalwareBazaar (CC0, requires free Auth-Key)",
                accumulate: true,
            },
        );
    }
    v
}

pub fn feeds_dir() -> PathBuf {
    util::data_dir().join("signatures").join("feeds")
}

fn status_path() -> PathBuf {
    feeds_dir().join("status.json")
}

pub fn load_status() -> Vec<FeedStatus> {
    std::fs::read_to_string(status_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

// ---------------------------------------------------------------- index --

/// Sorted SHA-256 index with family names.
#[derive(Default)]
pub struct FeedHashes {
    keys: Vec<[u8; 32]>,
    name_idx: Vec<u16>,
    names: Vec<String>,
}

impl FeedHashes {
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    pub fn lookup(&self, key: &[u8; 32]) -> Option<&str> {
        let i = self.keys.binary_search(key).ok()?;
        Some(self.names.get(self.name_idx[i] as usize).map(String::as_str).unwrap_or("Malware.Generic.Hash"))
    }
}

#[derive(Default)]
pub struct FeedStore {
    pub hashes: FeedHashes,
    pub domains: Vec<String>,
}

const MAGIC: &[u8; 6] = b"ADHB1\n";

impl FeedStore {
    pub fn load() -> Self {
        let dir = feeds_dir();
        let mut store = FeedStore::default();
        if let Ok(bin) = std::fs::read(dir.join("hashes.bin")) {
            if bin.len() >= 10 && &bin[..6] == MAGIC {
                let n = u32::from_le_bytes(bin[6..10].try_into().unwrap()) as usize;
                let body = &bin[10..];
                if body.len() >= n * 34 {
                    store.hashes.keys.reserve(n);
                    store.hashes.name_idx.reserve(n);
                    for rec in body[..n * 34].chunks_exact(34) {
                        store.hashes.keys.push(rec[..32].try_into().unwrap());
                        store.hashes.name_idx.push(u16::from_le_bytes([rec[32], rec[33]]));
                    }
                }
            }
        }
        store.hashes.names = std::fs::read_to_string(dir.join("names.txt"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect();
        store.domains = std::fs::read_to_string(dir.join("domains.txt"))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        store
    }
}

// -------------------------------------------------------------- parsing --

fn first_sha256(line: &str) -> Option<String> {
    line.split(|c: char| !c.is_ascii_hexdigit())
        .find(|t| t.len() == 64)
        .map(|t| t.to_lowercase())
}

fn clean_name(s: &str) -> String {
    let s = s.split(" http").next().unwrap_or(s);
    let s: String = s
        .chars()
        .filter(|c| !c.is_control() && *c != '\t')
        .take(60)
        .collect();
    s.trim().trim_end_matches(['-', ' ', ',']).to_string()
}

fn parse_hashes(kind: FeedKind, text: &str, default_name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match kind {
        FeedKind::Sha256List => {
            for line in text.lines() {
                if line.trim_start().starts_with('#') {
                    continue;
                }
                if let Some(h) = first_sha256(line) {
                    out.push((h, default_name.to_string()));
                }
            }
        }
        FeedKind::NamedHashes => {
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with('#') || t.is_empty() {
                    continue;
                }
                let (hash, comment) = t.split_once(';').unwrap_or((t, ""));
                let hash = hash.trim();
                if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                    let name = clean_name(comment);
                    let name = if name.is_empty() { default_name.to_string() } else { name };
                    out.push((hash.to_lowercase(), name));
                }
            }
        }
        FeedKind::BazaarCsv => {
            let mut sig_col: Option<usize> = None;
            let mut hash_col: Option<usize> = None;
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let is_header = t.contains("sha256_hash");
                if is_header {
                    let cols = util::parse_csv_line(t.trim_start_matches('#').trim());
                    let cols: Vec<String> = cols.iter().map(|c| c.trim().to_lowercase()).collect();
                    sig_col = cols.iter().position(|c| c == "signature");
                    hash_col = cols.iter().position(|c| c == "sha256_hash");
                    continue;
                }
                if t.starts_with('#') {
                    continue;
                }
                let f = util::parse_csv_line(t);
                let hash = hash_col
                    .and_then(|i| f.get(i))
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| s.len() == 64)
                    .or_else(|| f.iter().map(|s| s.trim()).find(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())).map(str::to_lowercase));
                let Some(hash) = hash else { continue };
                let sig = sig_col.and_then(|i| f.get(i)).map(|s| s.trim()).unwrap_or("");
                let name = if sig.is_empty() || sig.eq_ignore_ascii_case("n/a") {
                    default_name.to_string()
                } else {
                    format!("Malware.{}", clean_name(sig).replace(' ', "_"))
                };
                out.push((hash, name));
            }
        }
        FeedKind::Hosts => {}
    }
    out
}

fn download(url: &str, dest: &Path) -> Result<Vec<u8>> {
    let status = util::command("curl")
        .args(["-fsSL", "--retry", "2", "--connect-timeout", "20", "--max-time", "900", "-A", "AdatechAntivirus/1.1", "-o"])
        .arg(dest)
        .arg(url)
        .status()
        .context("curl.exe was not found (it ships with Windows 10/11)")?;
    if !status.success() {
        let _ = std::fs::remove_file(dest);
        bail!("download failed (curl exit code {})", status.code().unwrap_or(-1));
    }
    let data = std::fs::read(dest)?;
    let _ = std::fs::remove_file(dest);
    // Some exports are delivered zipped.
    if data.starts_with(b"PK\x03\x04") {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(data))?;
        let mut f = z.by_index(0)?;
        let mut out = Vec::new();
        f.read_to_end(&mut out)?;
        return Ok(out);
    }
    Ok(data)
}

fn update_feed(def: &FeedDef) -> Result<usize> {
    let dir = feeds_dir();
    std::fs::create_dir_all(&dir)?;
    let bytes = download(&def.url, &dir.join(format!("{}.download", def.id)))?;
    let text = String::from_utf8_lossy(&bytes);
    if text.trim_start().starts_with('{') && text.contains("\"status\"") {
        bail!("server refused the request: {}", text.chars().take(120).collect::<String>());
    }
    match def.kind {
        FeedKind::Hosts => {
            let domains = web::parse_domain_list(&text);
            if domains.is_empty() {
                bail!("no domains found in the download");
            }
            std::fs::write(dir.join(format!("{}.domains", def.id)), domains.join("\n"))?;
            Ok(domains.len())
        }
        kind => {
            let fresh = parse_hashes(kind, &text, def.default_name);
            if fresh.is_empty() {
                bail!("no hashes found in the download");
            }
            let path = dir.join(format!("{}.hashes", def.id));
            let mut map: HashMap<String, String> = HashMap::new();
            if def.accumulate {
                for line in std::fs::read_to_string(&path).unwrap_or_default().lines() {
                    if let Some((h, n)) = line.split_once('\t') {
                        map.insert(h.to_string(), n.to_string());
                    }
                }
            }
            for (h, n) in fresh {
                map.insert(h, n);
            }
            let mut lines: Vec<String> = map.into_iter().map(|(h, n)| format!("{h}\t{n}")).collect();
            lines.sort();
            lines.truncate(2_000_000);
            std::fs::write(&path, lines.join("\n"))?;
            Ok(lines.len())
        }
    }
}

/// Compiles every downloaded feed into `hashes.bin`, `names.txt` and `domains.txt`.
pub fn rebuild_index() -> Result<(usize, usize)> {
    let dir = feeds_dir();
    std::fs::create_dir_all(&dir)?;
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)?.flatten().map(|e| e.path()).collect();
    // Named feeds first so that their family names win over generic ones.
    entries.sort_by_key(|p| {
        let n = p.file_name().unwrap_or_default().to_string_lossy().to_string();
        (n.starts_with("malicious-hash"), n)
    });
    let mut index: BTreeMap<[u8; 32], String> = BTreeMap::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();
    for p in &entries {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        if ext == "hashes" {
            for line in text.lines() {
                let (h, n) = line.split_once('\t').unwrap_or((line, "Malware.Generic.Hash"));
                let mut key = [0u8; 32];
                if hex::decode_to_slice(h, &mut key).is_ok() {
                    index.entry(key).or_insert_with(|| n.to_string());
                }
            }
        } else if ext == "domains" {
            domains.extend(text.lines().filter(|l| !l.is_empty()).map(str::to_string));
        }
    }
    let mut names: Vec<String> = Vec::new();
    let mut name_ids: HashMap<String, u16> = HashMap::new();
    let mut bin = Vec::with_capacity(10 + index.len() * 34);
    bin.extend_from_slice(MAGIC);
    bin.extend_from_slice(&(index.len() as u32).to_le_bytes());
    for (k, n) in &index {
        let id = match name_ids.get(n) {
            Some(i) => *i,
            None if names.len() < u16::MAX as usize => {
                names.push(n.clone());
                let i = (names.len() - 1) as u16;
                name_ids.insert(n.clone(), i);
                i
            }
            None => 0,
        };
        bin.extend_from_slice(k);
        bin.extend_from_slice(&id.to_le_bytes());
    }
    std::fs::write(dir.join("hashes.bin"), bin)?;
    std::fs::write(dir.join("names.txt"), names.join("\n"))?;
    std::fs::write(dir.join("domains.txt"), domains.iter().cloned().collect::<Vec<_>>().join("\n"))?;
    Ok((index.len(), domains.len()))
}

pub struct UpdateSummary {
    pub statuses: Vec<FeedStatus>,
    pub total_hashes: usize,
    pub total_domains: usize,
}

/// Downloads all feeds, rebuilds the index and records the update time.
/// `progress` receives human-readable status messages.
pub fn update_all(cfg: &Config, progress: &dyn Fn(&str)) -> Result<UpdateSummary> {
    let feeds = feed_list(cfg);
    let old: HashMap<String, FeedStatus> = load_status().into_iter().map(|s| (s.id.clone(), s)).collect();
    let mut statuses = Vec::new();
    for (i, f) in feeds.iter().enumerate() {
        progress(&format!("Downloading {} ({}/{})...", f.title, i + 1, feeds.len()));
        let st = match update_feed(f) {
            Ok(n) => FeedStatus {
                id: f.id.into(),
                title: f.title.into(),
                source: f.source.into(),
                ok: true,
                entries: n,
                message: "Up to date".into(),
                updated: Some(util::now_iso()),
            },
            Err(e) => {
                let prev = old.get(f.id);
                FeedStatus {
                    id: f.id.into(),
                    title: f.title.into(),
                    source: f.source.into(),
                    ok: false,
                    entries: prev.map(|p| p.entries).unwrap_or(0),
                    message: format!("{e:#}"),
                    updated: prev.and_then(|p| p.updated.clone()),
                }
            }
        };
        statuses.push(st);
    }
    progress("Building the signature index...");
    let (total_hashes, total_domains) = rebuild_index()?;
    std::fs::write(status_path(), serde_json::to_string_pretty(&statuses)?)?;
    let ok = statuses.iter().filter(|s| s.ok).count();
    if ok == 0 {
        bail!("all feeds failed - check your Internet connection ({})", statuses[0].message);
    }
    let mut state = logger::State::load();
    state.last_update = Some(util::now_iso());
    state.save();
    logger::log(
        "update",
        &format!("threat feeds updated: {total_hashes} hashes, {total_domains} domains ({ok}/{} feeds ok)", statuses.len()),
        None,
    );
    Ok(UpdateSummary { statuses, total_hashes, total_domains })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_hashes() {
        let t = "# comment\nce583821191345274cd954b2db7da9742c239fe413fc17dcb97ffdd7b51cb072;Dark Caracal - PE32 http://x\n0c2674c3a97c53082187d930efb645c2;md5 ignored\n";
        let v = parse_hashes(FeedKind::NamedHashes, t, "D");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].1, "Dark Caracal - PE32");
    }

    #[test]
    fn parses_bazaar_csv() {
        let t = "# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"signature\"\n\"2026-12-01 00:00:00\",\"ce583821191345274cd954b2db7da9742c239fe413fc17dcb97ffdd7b51cb072\",\"abc\",\"AgentTesla\"\n";
        let v = parse_hashes(FeedKind::BazaarCsv, t, "D");
        assert_eq!(v, vec![("ce583821191345274cd954b2db7da9742c239fe413fc17dcb97ffdd7b51cb072".to_string(), "Malware.AgentTesla".to_string())]);
    }
}
