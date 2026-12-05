//! Per-user installation (no administrator rights needed): program folder,
//! Start Menu / Desktop shortcuts, start with Windows, notification identity.

use crate::icon;
use crate::util;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub const AUMID: &str = "Adatech.Antivirus";
pub const RUN_VALUE: &str = "Adatech Antivirus";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

pub fn install_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(util::data_dir);
    base.join("Programs").join("Adatech Antivirus")
}

/// The desktop app to launch: installed copy if present, else next to us.
pub fn gui_exe() -> Option<PathBuf> {
    let installed = install_dir().join("adatech-gui.exe");
    if installed.exists() {
        return Some(installed);
    }
    util::sibling_exe("adatech-gui")
}

pub fn icon_path() -> PathBuf {
    util::data_dir().join("adatech.ico")
}

pub fn write_icon() -> Result<PathBuf> {
    let p = icon_path();
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, icon::ico_bytes(&[16, 24, 32, 48, 64, 256], icon::COLOR_BRAND, icon::Glyph::Check))?;
    Ok(p)
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn powershell(script: &str) -> Result<()> {
    let out = util::command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .output()
        .context("could not start PowerShell")?;
    if !out.status.success() {
        bail!("PowerShell failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

pub fn create_shortcuts(target: &Path, icon: &Path) -> Result<()> {
    let script = format!(
        "$s = New-Object -ComObject WScript.Shell; \
         foreach ($d in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop'))) {{ \
           $l = $s.CreateShortcut((Join-Path $d 'Adatech Antivirus.lnk')); \
           $l.TargetPath = {t}; $l.WorkingDirectory = {w}; $l.IconLocation = {i}; \
           $l.Description = 'Adatech Antivirus'; $l.Save() }}",
        t = ps_quote(&target.display().to_string()),
        w = ps_quote(&target.parent().unwrap_or(Path::new(".")).display().to_string()),
        i = ps_quote(&format!("{},0", icon.display())),
    );
    powershell(&script)
}

pub fn remove_shortcuts() -> Result<()> {
    powershell(
        "foreach ($d in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop'))) { \
           Remove-Item -LiteralPath (Join-Path $d 'Adatech Antivirus.lnk') -ErrorAction SilentlyContinue }",
    )
}

#[cfg(windows)]
pub fn set_autostart(enable: bool, gui: &Path) -> Result<()> {
    use winreg::enums::HKEY_CURRENT_USER;
    let (key, _) = winreg::RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEY)?;
    if enable {
        key.set_value(RUN_VALUE, &format!("\"{}\" --minimized", gui.display()))?;
    } else {
        let _ = key.delete_value(RUN_VALUE);
    }
    Ok(())
}

#[cfg(windows)]
pub fn autostart_enabled() -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    winreg::RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .and_then(|k| k.get_value::<String, _>(RUN_VALUE))
        .is_ok()
}

/// Registers a display name/icon so notifications say "Adatech Antivirus".
#[cfg(windows)]
pub fn register_notifications(icon: &Path) -> Result<()> {
    use winreg::enums::HKEY_CURRENT_USER;
    let (key, _) = winreg::RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(format!(r"Software\Classes\AppUserModelId\{AUMID}"))?;
    key.set_value("DisplayName", &crate::APP_NAME)?;
    key.set_value("IconUri", &icon.display().to_string())?;
    Ok(())
}

#[cfg(not(windows))]
pub fn set_autostart(_: bool, _: &Path) -> Result<()> {
    bail!("start with system is only supported on Windows")
}
#[cfg(not(windows))]
pub fn autostart_enabled() -> bool {
    false
}
#[cfg(not(windows))]
pub fn register_notifications(_: &Path) -> Result<()> {
    Ok(())
}

/// Copies both executables into the per-user program folder, creates
/// shortcuts and enables start with Windows. Returns the installed GUI path.
pub fn install() -> Result<PathBuf> {
    let src_dir = std::env::current_exe()?.parent().context("no exe folder")?.to_path_buf();
    let dst = install_dir();
    std::fs::create_dir_all(&dst)?;
    for name in ["adatech.exe", "adatech-gui.exe"] {
        let src = src_dir.join(name);
        if !src.exists() {
            bail!("{} is missing next to this program", src.display());
        }
        let target = dst.join(name);
        if util::norm(&src) != util::norm(&target) {
            std::fs::copy(&src, &target).with_context(|| {
                format!("cannot copy {name} - close Adatech Antivirus (tray icon > Exit) and try again")
            })?;
        }
    }
    let gui = dst.join("adatech-gui.exe");
    let icon = write_icon()?;
    create_shortcuts(&gui, &icon)?;
    set_autostart(true, &gui)?;
    let _ = register_notifications(&icon);
    crate::logger::log("install", &format!("installed to {}", dst.display()), None);
    Ok(gui)
}

pub fn uninstall() -> Result<()> {
    if let Some(g) = gui_exe() {
        let _ = set_autostart(false, &g);
    }
    let _ = remove_shortcuts();
    let _ = crate::scheduler::remove_all();
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        let _ = winreg::RegKey::predef(HKEY_CURRENT_USER)
            .delete_subkey_all(format!(r"Software\Classes\AppUserModelId\{AUMID}"));
    }
    // Remove the program folder after we exit (files in use cannot be deleted now).
    let dir = install_dir();
    if dir.exists() {
        let _ = util::command("cmd")
            .args(["/C", "ping -n 4 127.0.0.1 >nul & rmdir /S /Q"])
            .arg(&dir)
            .spawn();
    }
    crate::logger::log("uninstall", "Adatech Antivirus uninstalled", None);
    Ok(())
}
