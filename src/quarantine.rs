//! Quarantine: threats are moved into an obfuscated vault so they can no
//! longer run, and can be restored if they turn out to be false positives.

use crate::signatures::Severity;
use crate::util;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QItem {
    pub id: String,
    pub original_path: String,
    pub threat: String,
    pub severity: Severity,
    pub quarantined_at: String,
    pub sha256: String,
    pub size: u64,
}

const KEY: &[u8] = b"ADATECH::quarantine::v1::7f3a9c";

/// Symmetric transform: applying it twice restores the original bytes.
fn transform(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()] ^ (i as u8).wrapping_mul(31);
    }
}

pub fn dir() -> PathBuf {
    util::data_dir().join("quarantine")
}

pub fn quarantine_file(path: &Path, threat: &str, severity: Severity) -> Result<QItem> {
    let mut data = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let sha = util::sha256_hex(&data);
    let d = dir();
    fs::create_dir_all(&d)?;
    let base = format!("{}-{}", chrono::Local::now().format("%Y%m%d%H%M%S"), &sha[..8]);
    let mut id = base.clone();
    let mut n = 1;
    while d.join(format!("{id}.json")).exists() {
        n += 1;
        id = format!("{base}-{n}");
    }
    let size = data.len() as u64;
    transform(&mut data);
    let qtn = d.join(format!("{id}.qtn"));
    let meta = d.join(format!("{id}.json"));
    fs::write(&qtn, &data)?;
    let item = QItem {
        id: id.clone(),
        original_path: path.display().to_string(),
        threat: threat.to_string(),
        severity,
        quarantined_at: util::now_iso(),
        sha256: sha,
        size,
    };
    fs::write(&meta, serde_json::to_string_pretty(&item)?)?;

    if let Ok(m) = fs::metadata(path) {
        let mut perm = m.permissions();
        if perm.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            let _ = fs::set_permissions(path, perm);
        }
    }
    if let Err(e) = fs::remove_file(path) {
        let _ = fs::remove_file(&qtn);
        let _ = fs::remove_file(&meta);
        bail!("could not remove the original file (is it running or locked?): {e}");
    }
    Ok(item)
}

pub fn list() -> Vec<QItem> {
    let mut v: Vec<QItem> = fs::read_dir(dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| fs::read_to_string(e.path()).ok())
        .filter_map(|s| serde_json::from_str(&s).ok())
        .collect();
    v.sort_by(|a, b| a.id.cmp(&b.id));
    v
}

fn find(id: &str) -> Result<QItem> {
    let matches: Vec<QItem> = list().into_iter().filter(|q| q.id.starts_with(id)).collect();
    match matches.len() {
        0 => bail!("no quarantined item with id '{id}'"),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => bail!("id '{id}' is ambiguous; use more characters"),
    }
}

pub fn restore(id: &str, force: bool) -> Result<QItem> {
    let item = find(id)?;
    let target = PathBuf::from(&item.original_path);
    if target.exists() && !force {
        bail!("{} already exists (use --force to overwrite)", target.display());
    }
    let qtn = dir().join(format!("{}.qtn", item.id));
    let mut data = fs::read(&qtn)?;
    transform(&mut data);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target, &data).with_context(|| format!("cannot write {}", target.display()))?;
    fs::remove_file(&qtn)?;
    fs::remove_file(dir().join(format!("{}.json", item.id)))?;
    Ok(item)
}

pub fn delete(id: &str) -> Result<QItem> {
    let item = find(id)?;
    let _ = fs::remove_file(dir().join(format!("{}.qtn", item.id)));
    fs::remove_file(dir().join(format!("{}.json", item.id)))?;
    Ok(item)
}

pub fn purge() -> Result<usize> {
    let items = list();
    for q in &items {
        let _ = fs::remove_file(dir().join(format!("{}.qtn", q.id)));
        let _ = fs::remove_file(dir().join(format!("{}.json", q.id)));
    }
    Ok(items.len())
}

#[cfg(test)]
mod tests {
    #[test]
    fn transform_roundtrip() {
        let orig: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let mut d = orig.clone();
        super::transform(&mut d);
        assert_ne!(d, orig);
        super::transform(&mut d);
        assert_eq!(d, orig);
    }
}
