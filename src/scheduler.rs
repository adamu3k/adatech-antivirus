//! Scheduled scans and protection at logon via Windows Task Scheduler.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;

pub const TASK_SCAN: &str = "Adatech Antivirus\\Scheduled Scan";
pub const TASK_PROTECT: &str = "Adatech Antivirus\\Real-time Protection";

fn exe() -> Result<String> {
    Ok(std::env::current_exe().context("cannot locate adatech.exe")?.display().to_string())
}

fn schtasks(args: &[&str]) -> Result<String> {
    if !cfg!(windows) {
        bail!("scheduling uses Windows Task Scheduler; on other systems add a cron job instead");
    }
    let out = crate::util::command("schtasks").args(args).output().context("could not run schtasks")?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        bail!("schtasks failed: {}", text.trim());
    }
    Ok(text)
}

pub fn add_scan(time: &str, weekly_day: Option<&str>, full: bool, paths: &[PathBuf]) -> Result<()> {
    let ok_time = time.len() == 5
        && time.as_bytes()[2] == b':'
        && time[..2].parse::<u8>().is_ok_and(|h| h < 24)
        && time[3..].parse::<u8>().is_ok_and(|m| m < 60);
    if !ok_time {
        bail!("time must be HH:MM (24h), e.g. 02:30");
    }
    let mut tr = format!("\"{}\" --no-banner scan --quiet", exe()?);
    if full {
        tr.push_str(" --full");
    } else if paths.is_empty() {
        tr.push_str(" --quick");
    } else {
        for p in paths {
            tr.push_str(&format!(" \"{}\"", p.display()));
        }
    }
    let mut args = vec!["/Create", "/F", "/TN", TASK_SCAN, "/TR", &tr, "/ST", time];
    match weekly_day {
        Some(d) => args.extend(["/SC", "WEEKLY", "/D", d]),
        None => args.extend(["/SC", "DAILY"]),
    }
    schtasks(&args)?;
    Ok(())
}

pub fn add_logon_protection() -> Result<()> {
    let tr = format!("\"{}\" --no-banner protect", exe()?);
    schtasks(&["/Create", "/F", "/TN", TASK_PROTECT, "/TR", &tr, "/SC", "ONLOGON"])
        .context("creating a logon task usually requires an Administrator terminal")?;
    Ok(())
}

pub fn remove_all() -> Vec<(String, Result<()>)> {
    [TASK_SCAN, TASK_PROTECT]
        .iter()
        .map(|t| (t.to_string(), schtasks(&["/Delete", "/F", "/TN", t]).map(|_| ())))
        .collect()
}

pub fn show() -> Vec<(String, Result<String>)> {
    [TASK_SCAN, TASK_PROTECT]
        .iter()
        .map(|t| (t.to_string(), schtasks(&["/Query", "/TN", t, "/FO", "LIST"])))
        .collect()
}
