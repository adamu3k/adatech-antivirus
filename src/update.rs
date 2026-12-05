//! In-app software updates from GitHub Releases.
//!
//! The app checks `https://api.github.com/repos/<owner>/<repo>/releases/latest`,
//! compares the release tag with the running version, and (optionally) downloads
//! the release's `adatech-update.zip` asset, extracts the new executables, and
//! relaunches via a small detached helper (so the running `.exe` can be replaced).

use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use std::io::Write;
use std::path::PathBuf;

/// A newer release found on GitHub.
#[derive(Debug, Clone)]
pub struct Release {
    pub version: String,
    pub notes: String,
    pub zip_url: Option<String>,
    pub page_url: String,
}

fn curl_text(url: &str) -> Result<String> {
    let out = util::command("curl")
        .args([
            "-fsSL",
            "--max-time",
            "30",
            "-H",
            "User-Agent: adatech-updater",
            "-H",
            "Accept: application/vnd.github+json",
            url,
        ])
        .output()
        .context("could not run curl")?;
    if !out.status.success() {
        bail!("could not reach GitHub (check your internet connection)");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parse "v1.2.3" / "1.2.3" into comparable numbers.
fn parse_version(s: &str) -> Vec<u64> {
    s.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-', '+'])
        .map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>())
        .map(|d| d.parse::<u64>().unwrap_or(0))
        .collect()
}

/// True if `candidate` is strictly newer than `current`.
fn is_newer(candidate: &str, current: &str) -> bool {
    let (a, b) = (parse_version(candidate), parse_version(current));
    let n = a.len().max(b.len());
    for i in 0..n {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

/// Check GitHub for a newer release. `repo` is "owner/name".
/// Returns `Ok(None)` when already up to date.
pub fn check(repo: &str) -> Result<Option<Release>> {
    let repo = repo.trim().trim_matches('/');
    if repo.is_empty() || !repo.contains('/') {
        bail!("set a GitHub repository first (owner/name)");
    }
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let body = curl_text(&url)?;
    let v: serde_json::Value =
        serde_json::from_str(&body).context("GitHub returned an unexpected response")?;

    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
        if v.get("tag_name").is_none() {
            bail!("GitHub: {msg}");
        }
    }

    let tag = v.get("tag_name").and_then(|t| t.as_str()).ok_or_else(|| anyhow!("no releases found"))?;
    if !is_newer(tag, crate::VERSION) {
        return Ok(None);
    }

    let notes = v.get("body").and_then(|b| b.as_str()).unwrap_or("").to_string();
    let page_url = v
        .get("html_url")
        .and_then(|u| u.as_str())
        .unwrap_or(&format!("https://github.com/{repo}/releases"))
        .to_string();

    let zip_url = v
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|asset| {
                let name = asset.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if name.eq_ignore_ascii_case("adatech-update.zip") {
                    asset.get("browser_download_url").and_then(|u| u.as_str()).map(String::from)
                } else {
                    None
                }
            })
        });

    Ok(Some(Release { version: tag.trim_start_matches(['v', 'V']).to_string(), notes, zip_url, page_url }))
}

/// Download the release zip, extract the new executables, and launch a detached
/// helper that waits for this app to exit, swaps the files in, and relaunches.
/// Returns once the helper is spawned; the caller should then quit the app.
pub fn download_and_apply(rel: &Release) -> Result<()> {
    let zip_url = rel.zip_url.clone().ok_or_else(|| {
        anyhow!("this release has no 'adatech-update.zip' asset; download it from the releases page")
    })?;

    let tmp = std::env::temp_dir().join(format!("adatech-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let zip_path = tmp.join("adatech-update.zip");

    let status = util::command("curl")
        .args(["-fsSL", "--max-time", "180", "-H", "User-Agent: adatech-updater", "-o"])
        .arg(&zip_path)
        .arg(&zip_url)
        .status()
        .context("could not download the update")?;
    if !status.success() {
        bail!("download failed");
    }

    // Extract into tmp/new.
    let newdir = tmp.join("new");
    std::fs::create_dir_all(&newdir)?;
    extract_zip(&zip_path, &newdir)?;

    let install_dir = crate::install::install_dir();
    let gui = crate::install::gui_exe().unwrap_or_else(|| install_dir.join("adatech-gui.exe"));

    write_and_run_helper(&newdir, &install_dir, &gui)?;
    Ok(())
}

fn extract_zip(zip_path: &PathBuf, dest: &PathBuf) -> Result<()> {
    let f = std::fs::File::open(zip_path).context("could not open the downloaded update")?;
    let mut zip = zip::ZipArchive::new(f).context("the update file is not a valid zip")?;
    for i in 0..zip.len() {
        let mut file = zip.by_index(i)?;
        let name = file.enclosed_name().ok_or_else(|| anyhow!("unsafe path in update zip"))?;
        // Flatten: we only care about the exe files by their base name.
        let base = match name.file_name() {
            Some(b) => b,
            None => continue,
        };
        if file.is_dir() {
            continue;
        }
        let out = dest.join(base);
        let mut w = std::fs::File::create(&out)?;
        std::io::copy(&mut file, &mut w)?;
    }
    Ok(())
}

/// Write a PowerShell helper that waits for the GUI to close, copies the new
/// files over the installed ones, and relaunches. Spawned detached.
fn write_and_run_helper(newdir: &PathBuf, install_dir: &PathBuf, gui: &PathBuf) -> Result<()> {
    let ps = newdir.join("apply_update.ps1");
    let script = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
# Wait for the running app to exit (up to ~30s).
for ($i = 0; $i -lt 60; $i++) {{
    if (-not (Get-Process -Name adatech-gui -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 500
}}
Start-Sleep -Milliseconds 500
Copy-Item -Path '{new}\*.exe' -Destination '{dst}' -Force
Start-Process -FilePath '{gui}'
"#,
        new = newdir.display().to_string().replace('\'', "''"),
        dst = install_dir.display().to_string().replace('\'', "''"),
        gui = gui.display().to_string().replace('\'', "''"),
    );
    let mut f = std::fs::File::create(&ps)?;
    f.write_all(script.as_bytes())?;

    util::command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
        .arg(&ps)
        .spawn()
        .context("could not start the update helper")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(is_newer("1.2.0", "1.1.0"));
        assert!(is_newer("v2.0.0", "1.9.9"));
        assert!(is_newer("1.1.1", "1.1.0"));
        assert!(!is_newer("1.1.0", "1.1.0"));
        assert!(!is_newer("1.0.0", "1.1.0"));
        assert!(!is_newer("1.1.0", "1.2.0"));
    }
}
