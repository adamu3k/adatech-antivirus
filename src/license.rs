//! License activation and verification (hybrid online + offline).
//!
//! * The server (your Google Apps Script web app) holds the RSA **private** key
//!   and signs a short license token after checking the key, plan, expiry and
//!   device binding in your Google Sheet.
//! * This app embeds the matching RSA **public** key and only ever *verifies*
//!   tokens, so a shipped `.exe` cannot forge or mint a license.
//! * After a successful online activation the signed token is cached in
//!   `license.json`; the app then opens offline by verifying the cached token,
//!   and re-checks online periodically to pick up renewals or revocations.

use crate::config::Config;
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// RSA public key (SPKI PEM). Matches the private key you paste into Apps Script.
const LICENSE_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzjD07sfzwTE9hfO6q1ov\n\
xucdg5+oVuiceyZyYnufKWhfj6MFZ3str8eL2Z+4QMpayU1OmdzhSeFLbG+ml45Y\n\
YDDoFH2Ito2SEa35OXHwHMrOpAnhx+ygCg82KrKYl7R0347vyd99WWaezqLH0yXu\n\
L/fUF4LvZH6WDIjoKXmut4SoUpThdIMjktU4lj5/WQ6gCbcv9x4hM0DZoCBNi14v\n\
ynUF/UMtFJljh2EwmrdVfTe2+/q1jecgp1BqoJ5g5xog7r2i6zA9wFCqSXf5uw8W\n\
d/X+k4aZF3U45+4TDbfuEMlBsAGk+C7Y1h0a8+kEAPdVcFw9YbVoX4NgZJk6iuPv\n\
6QIDAQAB\n\
-----END PUBLIC KEY-----\n";

/// Fallback activation URL used when the config does not set one.
/// This is the live Adatech license server (a Cloudflare Worker that proxies to
/// the Google Apps Script backend). Override at runtime if needed with
/// `adatech config set activation_url <url>`.
pub const DEFAULT_ACTIVATION_URL: &str = "https://antivirus.adamun8n.online/";

/// Days the app keeps working offline after the last successful online check.
const OFFLINE_GRACE_DAYS: i64 = 7;

/// A license token's fields. The server signs the *exact JSON string* of this,
/// and returns both that string (`payload`) and its signature, so the client
/// never has to reproduce a canonical encoding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub key: String,
    /// "trial" | "monthly" | "yearly" | "lifetime" | any custom plan id.
    pub plan: String,
    /// Device this token is bound to.
    pub device: String,
    /// Unix seconds the token was issued.
    #[serde(default)]
    pub issued: i64,
    /// Unix seconds the license expires. `0` means never (lifetime).
    pub expires: i64,
    /// Optional human label for the plan (shown in the app).
    #[serde(default)]
    pub name: String,
    /// Optional feature flags for future tiering.
    #[serde(default)]
    pub features: Vec<String>,
}

/// What the app persists locally after activation.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cache {
    payload: String,
    sig: String,
    /// Timestamp of the last successful online verification (`util::now_iso`).
    checked: String,
}

#[derive(Debug, Deserialize)]
struct ServerResponse {
    ok: bool,
    #[serde(default)]
    payload: Option<String>,
    #[serde(default)]
    sig: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    revoked: bool,
}

/// The licensing state the UI acts on.
#[derive(Debug, Clone)]
pub enum LicenseStatus {
    /// No activation URL configured yet — licensing is off, the app runs fully.
    Unconfigured,
    /// Valid license; `days_left` is `None` for lifetime.
    Active { plan: String, name: String, days_left: Option<i64> },
    /// Valid but expiring within the next few days (renewal reminder).
    Expiring { plan: String, name: String, days_left: i64 },
    /// Past its expiry date — the app should prompt to renew.
    Expired { plan: String, name: String },
    /// No license stored — the app should prompt to activate.
    Unlicensed,
    /// Stored license is corrupt, forged, or for another device.
    Invalid(String),
}

impl LicenseStatus {
    /// Whether the app should be unlocked for use.
    pub fn unlocked(&self) -> bool {
        matches!(
            self,
            LicenseStatus::Unconfigured
                | LicenseStatus::Active { .. }
                | LicenseStatus::Expiring { .. }
        )
    }
}

pub fn license_path() -> PathBuf {
    util::data_dir().join("license.json")
}

/// The effective activation URL (config overrides the compiled default).
pub fn activation_url(cfg: &Config) -> String {
    let u = cfg.activation_url.trim();
    if u.is_empty() {
        DEFAULT_ACTIVATION_URL.to_string()
    } else {
        u.to_string()
    }
}

/// Whether a real backend URL has been set (not the `REPLACE_ME` placeholder).
pub fn configured(cfg: &Config) -> bool {
    let u = activation_url(cfg);
    !u.is_empty() && !u.contains("REPLACE_ME")
}

/// Stable per-machine device id (hashed, not personally identifying).
pub fn device_id() -> String {
    let raw = machine_guid().unwrap_or_else(fallback_id);
    let h = util::sha256_hex(format!("adatech-device-v1|{raw}").as_bytes());
    h[..32].to_string()
}

/// A friendly device label (computer name) so the admin can tell devices apart.
pub fn device_name() -> String {
    // Windows sets COMPUTERNAME; Unix shells usually export HOSTNAME.
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(s) = std::env::var(var) {
            if !s.is_empty() {
                return s;
            }
        }
    }
    #[cfg(unix)]
    {
        // Fall back to the kernel hostname via /etc/hostname or `hostname`.
        if let Ok(s) = std::fs::read_to_string("/etc/hostname") {
            let s = s.trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
        if let Ok(out) = util::command("hostname").output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "PC".to_string()
}

#[cfg(windows)]
fn machine_guid() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ | KEY_WOW64_64KEY)
        .ok()?;
    key.get_value::<String, _>("MachineGuid").ok()
}

#[cfg(target_os = "linux")]
fn machine_guid() -> Option<String> {
    // Stable per-install machine id maintained by systemd / dbus.
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let s = s.trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn machine_guid() -> Option<String> {
    // Hardware UUID from IOKit, parsed out of ioreg output.
    let out = util::command("ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains("IOPlatformUUID") {
            if let Some(start) = line.find('"').and_then(|_| line.rfind("= \"")) {
                let rest = &line[start + 3..];
                if let Some(end) = rest.find('"') {
                    return Some(rest[..end].to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn machine_guid() -> Option<String> {
    None
}

/// A persistent random id used if the machine GUID is unavailable.
fn fallback_id() -> String {
    let p = util::data_dir().join("device.id");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    let id = util::sha256_hex(format!("{}-{}", util::now_iso(), std::process::id()).as_bytes());
    let _ = util::ensure_dirs();
    let _ = std::fs::write(&p, &id);
    id
}

fn verify_sig(payload: &str, sig_b64: &str) -> Result<()> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier;
    use rsa::RsaPublicKey;
    use sha2::Sha256;

    let pk = RsaPublicKey::from_public_key_pem(LICENSE_PUBLIC_KEY_PEM)
        .context("embedded license public key is invalid")?;
    let vk = VerifyingKey::<Sha256>::new(pk);
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .context("license signature is not valid base64")?;
    let sig = Signature::try_from(sig_bytes.as_slice()).context("license signature is malformed")?;
    vk.verify(payload.as_bytes(), &sig)
        .map_err(|_| anyhow!("license signature does not match"))
}

fn load_cache() -> Option<Cache> {
    let s = std::fs::read_to_string(license_path()).ok()?;
    serde_json::from_str(&s).ok()
}

fn save_cache(c: &Cache) -> Result<()> {
    util::ensure_dirs()?;
    std::fs::write(license_path(), serde_json::to_string_pretty(c)?)
        .context("could not save license.json")
}

/// Remove the stored license (used when revoked or on user request).
pub fn clear() {
    let _ = std::fs::remove_file(license_path());
}

fn post_json(url: &str, body: &str) -> Result<String> {
    let out = util::command("curl")
        .args([
            "-fsSL",
            "--max-time",
            "25",
            "-L",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            body,
            url,
        ])
        .output()
        .context("could not run curl to reach the activation server")?;
    if !out.status.success() {
        bail!("could not reach the activation server (check your internet connection)");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Activate (or re-activate) a key against the backend and cache the result.
pub fn activate(cfg: &Config, key: &str) -> Result<LicensePayload> {
    let url = activation_url(cfg);
    if !configured(cfg) {
        bail!("no activation server is configured yet (set activation_url)");
    }
    let device = device_id();
    let body = serde_json::json!({
        "action": "activate",
        "key": key.trim(),
        "device": device,
        "device_name": device_name(),
        "app_version": crate::VERSION,
    })
    .to_string();

    let resp = post_json(&url, &body)?;
    let parsed: ServerResponse = serde_json::from_str(&resp)
        .with_context(|| format!("unexpected reply from activation server: {}", truncate(&resp, 200)))?;

    if !parsed.ok {
        if parsed.revoked {
            clear();
        }
        bail!("{}", parsed.error.unwrap_or_else(|| "activation was refused".into()));
    }

    let payload = parsed.payload.ok_or_else(|| anyhow!("server did not return a license"))?;
    let sig = parsed.sig.ok_or_else(|| anyhow!("server did not sign the license"))?;
    verify_sig(&payload, &sig)?;

    let lp: LicensePayload = serde_json::from_str(&payload).context("server sent a malformed license")?;
    if lp.device != device {
        bail!("this license is registered to a different device");
    }
    save_cache(&Cache { payload, sig, checked: util::now_iso() })?;
    Ok(lp)
}

/// Re-check the stored license online (renewals, revocation). Returns the fresh
/// payload, or clears the cache and errors if the server revoked it.
pub fn refresh(cfg: &Config) -> Result<LicensePayload> {
    let cache = load_cache().ok_or_else(|| anyhow!("no stored license to refresh"))?;
    let lp: LicensePayload = serde_json::from_str(&cache.payload).context("stored license is corrupt")?;
    activate(cfg, &lp.key)
}

/// The current licensing status, using the local cache only (no network).
pub fn status(cfg: &Config) -> LicenseStatus {
    if !configured(cfg) {
        return LicenseStatus::Unconfigured;
    }
    let cache = match load_cache() {
        Some(c) => c,
        None => return LicenseStatus::Unlicensed,
    };
    if verify_sig(&cache.payload, &cache.sig).is_err() {
        return LicenseStatus::Invalid("the stored license could not be verified".into());
    }
    let lp: LicensePayload = match serde_json::from_str(&cache.payload) {
        Ok(v) => v,
        Err(_) => return LicenseStatus::Invalid("the stored license is corrupt".into()),
    };
    if lp.device != device_id() {
        return LicenseStatus::Invalid("this license belongs to another device".into());
    }

    let now = chrono::Utc::now().timestamp();
    let label = if lp.name.is_empty() { lp.plan.clone() } else { lp.name.clone() };

    // Lifetime license (never expires).
    if lp.expires == 0 {
        return LicenseStatus::Active { plan: lp.plan, name: label, days_left: None };
    }

    if now > lp.expires {
        // Allow a short offline grace window in case the clock/last check is stale,
        // but only if we verified online recently.
        if let Some(h) = util::hours_since(&cache.checked) {
            if h < (OFFLINE_GRACE_DAYS * 24) as f64 && now - lp.expires < OFFLINE_GRACE_DAYS * 86400 {
                let days_left = ((lp.expires + OFFLINE_GRACE_DAYS * 86400 - now) / 86400).max(0);
                return LicenseStatus::Expiring { plan: lp.plan, name: label, days_left };
            }
        }
        return LicenseStatus::Expired { plan: lp.plan, name: label };
    }

    let days_left = ((lp.expires - now) / 86400).max(0);
    if days_left <= 7 {
        LicenseStatus::Expiring { plan: lp.plan, name: label, days_left }
    } else {
        LicenseStatus::Active { plan: lp.plan, name: label, days_left: Some(days_left) }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_stable_and_hashed() {
        let a = device_id();
        let b = device_id();
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn rejects_garbage_signature() {
        assert!(verify_sig("{\"key\":\"x\"}", "bm90YXNpZw==").is_err());
    }

    #[test]
    fn configured_by_default() {
        // The app now ships with a real license server baked in, so a fresh
        // install (empty activation_url -> DEFAULT_ACTIVATION_URL) is configured.
        assert!(configured(&Config::default()));
    }

    #[test]
    fn unconfigured_when_placeholder_url() {
        let mut cfg = Config::default();
        cfg.activation_url = "https://script.google.com/macros/s/REPLACE_ME/exec".into();
        assert!(!configured(&cfg));
        assert!(matches!(status(&cfg), LicenseStatus::Unconfigured));
    }
}
