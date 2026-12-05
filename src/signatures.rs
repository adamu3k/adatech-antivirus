//! Signature database: SHA-256 hash signatures, byte-pattern signatures
//! (hex with `??` wildcards) matched with an Aho-Corasick pre-filter, and
//! the web-protection domain blocklist.

use crate::feeds::{FeedHashes, FeedStore};
use crate::util;
use aho_corasick::AhoCorasick;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

pub const DEFAULT_DB: &str = include_str!("../signatures/default.json");

/// The 68-byte EICAR anti-malware test string, hex encoded so that the
/// Adatech binary itself never contains it verbatim.
pub const EICAR_HEX: &str = "58354F2150254041505B345C505A58353428505E2937434329377D2445494341522D5354414E444152442D414E544956495255532D544553542D46494C452124482B482A";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    #[default]
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        };
        write!(f, "{s}")
    }
}

impl std::str::FromStr for Severity {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s.to_lowercase().as_str() {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => bail!("severity must be low, medium, high or critical"),
        })
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    #[default]
    Malware,
    Pua,
    Suspicious,
    Test,
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Category::Malware => "malware",
            Category::Pua => "potentially unwanted",
            Category::Suspicious => "suspicious",
            Category::Test => "test file",
        };
        write!(f, "{s}")
    }
}

/// Which kind of file a pattern applies to.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    #[default]
    Any,
    Pe,
    Script,
    Document,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashSig {
    pub sha256: String,
    pub name: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub category: Category,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternSig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub category: Category,
    #[serde(default)]
    pub target: Target,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignatureDb {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub hashes: Vec<HashSig>,
    #[serde(default)]
    pub patterns: Vec<PatternSig>,
    #[serde(default)]
    pub domains: Vec<String>,
}

impl SignatureDb {
    pub fn main_path() -> PathBuf {
        util::data_dir().join("signatures").join("main.json")
    }

    pub fn custom_path() -> PathBuf {
        util::data_dir().join("signatures").join("custom.json")
    }

    pub fn from_json(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }

    pub fn load_file(p: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
        Self::from_json(&s).with_context(|| format!("invalid signature database {}", p.display()))
    }

    pub fn builtin() -> Self {
        Self::from_json(DEFAULT_DB).expect("built-in signature database is valid JSON")
    }

    /// Main (updatable) database, falling back to the built-in one.
    pub fn load_main() -> Self {
        let p = Self::main_path();
        if p.exists() {
            match Self::load_file(&p) {
                Ok(db) => return db,
                Err(e) => eprintln!("warning: {e:#}; using built-in database"),
            }
        }
        Self::builtin()
    }

    /// User-defined signatures and blocklist (never overwritten by updates).
    pub fn load_custom() -> Self {
        Self::load_file(&Self::custom_path()).unwrap_or_else(|_| SignatureDb {
            version: "custom".into(),
            ..Default::default()
        })
    }

    pub fn save(&self, p: &Path) -> Result<()> {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(p, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    pub fn merged() -> Self {
        let mut m = Self::load_main();
        let c = Self::load_custom();
        m.hashes.extend(c.hashes);
        m.patterns.extend(c.patterns);
        m.domains.extend(c.domains);
        m
    }

    pub fn validate(&self) -> Result<()> {
        for h in &self.hashes {
            if !is_sha256(&h.sha256) {
                bail!("hash signature '{}' is not a valid SHA-256", h.name);
            }
        }
        for p in &self.patterns {
            pattern_bytes(p).with_context(|| format!("pattern '{}'", p.name))?;
        }
        Ok(())
    }
}

pub fn is_sha256(s: &str) -> bool {
    let s = s.trim();
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Parses `"4D 5A ?? 00"` / `"4D5A??00"` into bytes with wildcards.
pub fn parse_hex_pattern(s: &str) -> Result<Vec<Option<u8>>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.is_ascii() || cleaned.len() % 2 != 0 || cleaned.is_empty() {
        bail!("hex pattern must contain an even number of hex digits");
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| {
            let t = &cleaned[i..i + 2];
            if t == "??" {
                Ok(None)
            } else {
                u8::from_str_radix(t, 16).map(Some).with_context(|| format!("bad hex byte '{t}'"))
            }
        })
        .collect()
}

pub fn encode_text(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

fn pattern_bytes(p: &PatternSig) -> Result<Vec<Option<u8>>> {
    if let Some(h) = &p.hex {
        parse_hex_pattern(h)
    } else if let Some(t) = &p.text {
        if t.is_empty() {
            bail!("empty text pattern");
        }
        Ok(t.bytes().map(Some).collect())
    } else {
        bail!("pattern needs a 'hex' or 'text' field")
    }
}

fn longest_fixed_run(b: &[Option<u8>]) -> (usize, usize) {
    let (mut best, mut start, mut len) = ((0, 0), 0, 0);
    for (i, x) in b.iter().enumerate() {
        if x.is_some() {
            if len == 0 {
                start = i;
            }
            len += 1;
            if len > best.1 {
                best = (start, len);
            }
        } else {
            len = 0;
        }
    }
    best
}

#[derive(Clone)]
pub struct HashEntry {
    pub name: String,
    pub severity: Severity,
    pub category: Category,
}

pub struct CompiledPattern {
    pub name: String,
    pub severity: Severity,
    pub category: Category,
    pub target: Target,
    bytes: Vec<Option<u8>>,
    anchor_off: usize,
}

/// Compiled, ready-to-scan form of a [`SignatureDb`].
pub struct Matcher {
    hashes: HashMap<String, HashEntry>,
    feed: FeedHashes,
    patterns: Vec<CompiledPattern>,
    ac: Option<AhoCorasick>,
    pub domains: HashSet<String>,
}

impl Matcher {
    /// Built-in + main + custom signatures only (no downloaded feeds).
    pub fn new(db: &SignatureDb) -> Self {
        Self::with_feeds(db, FeedStore::default())
    }

    /// Everything: databases plus the downloaded threat feeds.
    pub fn load_all() -> Self {
        Self::with_feeds(&SignatureDb::merged(), FeedStore::load())
    }

    pub fn with_feeds(db: &SignatureDb, store: FeedStore) -> Self {
        let mut hashes = HashMap::new();
        for h in &db.hashes {
            if is_sha256(&h.sha256) {
                hashes.insert(
                    h.sha256.trim().to_lowercase(),
                    HashEntry { name: h.name.clone(), severity: h.severity, category: h.category },
                );
            }
        }
        let mut patterns = Vec::new();
        let mut anchors: Vec<Vec<u8>> = Vec::new();
        for p in &db.patterns {
            let bytes = match pattern_bytes(p) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("warning: skipping signature '{}': {e}", p.name);
                    continue;
                }
            };
            let (off, len) = longest_fixed_run(&bytes);
            if len < 3 {
                eprintln!("warning: skipping signature '{}': needs 3+ consecutive fixed bytes", p.name);
                continue;
            }
            anchors.push(bytes[off..off + len].iter().map(|b| b.unwrap()).collect());
            patterns.push(CompiledPattern {
                name: p.name.clone(),
                severity: p.severity,
                category: p.category,
                target: p.target,
                bytes,
                anchor_off: off,
            });
        }
        let ac = if anchors.is_empty() { None } else { AhoCorasick::new(&anchors).ok() };
        let domains: HashSet<String> = db
            .domains
            .iter()
            .chain(store.domains.iter())
            .map(|d| d.trim().trim_start_matches("*.").trim_end_matches('.').to_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        Self { hashes, feed: store.hashes, patterns, ac, domains }
    }

    pub fn hash_count(&self) -> usize {
        self.hashes.len() + self.feed.len()
    }

    pub fn feed_hash_count(&self) -> usize {
        self.feed.len()
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    pub fn lookup_hash(&self, sha: &str) -> Option<HashEntry> {
        if let Some(h) = self.hashes.get(sha) {
            return Some(h.clone());
        }
        let mut key = [0u8; 32];
        hex::decode_to_slice(sha, &mut key).ok()?;
        self.feed.lookup(&key).map(|name| HashEntry {
            name: name.to_string(),
            severity: Severity::High,
            category: Category::Malware,
        })
    }

    /// Returns the blocklisted domain covering `host` (itself or a parent).
    pub fn blocked_domain(&self, host: &str) -> Option<String> {
        let mut h = host.trim_end_matches('.').to_lowercase();
        loop {
            if self.domains.contains(&h) {
                return Some(h);
            }
            match h.split_once('.') {
                Some((_, rest)) if rest.contains('.') => h = rest.to_string(),
                _ => return None,
            }
        }
    }

    pub fn match_bytes(&self, data: &[u8], target: Target) -> Vec<&CompiledPattern> {
        let Some(ac) = &self.ac else { return Vec::new() };
        let mut hit = vec![false; self.patterns.len()];
        for m in ac.find_overlapping_iter(data) {
            let i = m.pattern().as_usize();
            if hit[i] {
                continue;
            }
            let p = &self.patterns[i];
            if p.target != Target::Any && p.target != target {
                continue;
            }
            if m.start() < p.anchor_off {
                continue;
            }
            let start = m.start() - p.anchor_off;
            let Some(window) = data.get(start..start + p.bytes.len()) else { continue };
            if p.bytes.iter().zip(window).all(|(b, d)| b.map_or(true, |b| b == *d)) {
                hit[i] = true;
            }
        }
        self.patterns.iter().zip(hit).filter(|(_, h)| *h).map(|(p, _)| p).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_db_is_valid() {
        SignatureDb::builtin().validate().unwrap();
    }

    #[test]
    fn eicar_hash_and_pattern() {
        let eicar = hex::decode(EICAR_HEX).unwrap();
        assert_eq!(eicar.len(), 68);
        let m = Matcher::new(&SignatureDb::builtin());
        assert!(m.lookup_hash(&util::sha256_hex(&eicar)).is_some(), "EICAR hash signature");
        let mut padded = b"some prefix bytes ".to_vec();
        padded.extend_from_slice(&eicar);
        padded.extend_from_slice(b" trailing");
        assert_eq!(m.match_bytes(&padded, Target::Any).len(), 1);
        assert!(m.match_bytes(b"clean file content", Target::Any).is_empty());
    }

    #[test]
    fn wildcard_patterns() {
        let db = SignatureDb {
            version: "t".into(),
            patterns: vec![PatternSig {
                name: "T".into(),
                hex: Some("41 ?? 43 44 45".into()),
                text: None,
                severity: Severity::High,
                category: Category::Malware,
                target: Target::Any,
            }],
            ..Default::default()
        };
        let m = Matcher::new(&db);
        assert_eq!(m.match_bytes(b"xxAZCDEyy", Target::Any).len(), 1);
        assert!(m.match_bytes(b"xxAZCDFyy", Target::Any).is_empty());
        assert!(m.match_bytes(b"ZCDE", Target::Any).is_empty());
    }
}
