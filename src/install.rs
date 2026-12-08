//! Per-user installation (no administrator rights needed): program folder,
//! menu/desktop entry, start at login and notification identity.
//!
//! Works on Windows, Linux and macOS. The engine, CLI and desktop app are the
//! same portable Rust on every platform; only the integration points below
//! (shortcuts, autostart, notification identity) differ per operating system.

use crate::icon;
use crate::util;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub const AUMID: &str = "Adatech.Antivirus";
pub const RUN_VALUE: &str = "Adatech Antivirus";
#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Name of the command-line binary on this platform.
pub fn cli_bin() -> &'static str {
    if cfg!(windows) { "adatech.exe" } else { "adatech" }
}
/// Name of the desktop-app binary on this platform.
pub fn gui_bin() -> &'static str {
    if cfg!(windows) { "adatech-gui.exe" } else { "adatech-gui" }
}

/// Per-user folder the two binaries are copied into.
pub fn install_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(util::data_dir);
        base.join("Programs").join("Adatech Antivirus")
    }
    #[cfg(target_os = "macos")]
    {
        util::user_home()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Library/Application Support/Adatech Antivirus")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        xdg_data_home().join("adatech")
    }
}

/// The desktop app to launch: installed copy if present, else next to us.
pub fn gui_exe() -> Option<PathBuf> {
    let installed = install_dir().join(gui_bin());
    if installed.exists() {
        return Some(installed);
    }
    util::sibling_exe("adatech-gui")
}

pub fn icon_path() -> PathBuf {
    let name = if cfg!(windows) { "adatech.ico" } else { "adatech.png" };
    util::data_dir().join(name)
}

pub fn write_icon() -> Result<PathBuf> {
    let p = icon_path();
    std::fs::create_dir_all(p.parent().unwrap())?;
    #[cfg(windows)]
    let bytes = icon::ico_bytes(&[16, 24, 32, 48, 64, 256], icon::COLOR_BRAND, icon::Glyph::Check);
    #[cfg(not(windows))]
    let bytes = icon::png_bytes(256, icon::COLOR_BRAND, icon::Glyph::Check);
    std::fs::write(&p, bytes)?;
    Ok(p)
}

// ====================================================================
// Windows: Start Menu / Desktop .lnk shortcuts via WScript.Shell.
// ====================================================================
#[cfg(windows)]
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

#[cfg(windows)]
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

#[cfg(windows)]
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

#[cfg(windows)]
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

// ====================================================================
// Linux: freedesktop .desktop launcher + XDG autostart entry.
// ====================================================================
#[cfg(all(unix, not(target_os = "macos")))]
fn xdg_data_home() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| util::user_home().unwrap_or_else(|| PathBuf::from(".")).join(".local/share"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn xdg_config_home() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| util::user_home().unwrap_or_else(|| PathBuf::from(".")).join(".config"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn desktop_entry(target: &Path, icon: &Path, autostart: bool) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Adatech Antivirus\n\
         Comment=Fast, modern malware protection\n\
         Exec=\"{exec}\"{args}\n\
         Icon={icon}\n\
         Terminal=false\n\
         Categories=System;Security;Utility;\n\
         StartupNotify=false\n\
         {autostart}",
        exec = target.display(),
        args = if autostart { " --minimized" } else { "" },
        icon = icon.display(),
        autostart = if autostart { "X-GNOME-Autostart-enabled=true\n" } else { "" },
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn create_shortcuts(target: &Path, icon: &Path) -> Result<()> {
    let apps = xdg_data_home().join("applications");
    std::fs::create_dir_all(&apps)?;
    std::fs::write(apps.join("adatech-antivirus.desktop"), desktop_entry(target, icon, false))?;
    // Make the CLI reachable on PATH via ~/.local/bin.
    if let Some(home) = util::user_home() {
        let bindir = home.join(".local/bin");
        if std::fs::create_dir_all(&bindir).is_ok() {
            let link = bindir.join("adatech");
            let cli = install_dir().join(cli_bin());
            let _ = std::fs::remove_file(&link);
            let _ = std::os::unix::fs::symlink(&cli, &link);
        }
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn remove_shortcuts() -> Result<()> {
    let _ = std::fs::remove_file(xdg_data_home().join("applications/adatech-antivirus.desktop"));
    if let Some(home) = util::user_home() {
        let _ = std::fs::remove_file(home.join(".local/bin/adatech"));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn set_autostart(enable: bool, gui: &Path) -> Result<()> {
    let dir = xdg_config_home().join("autostart");
    let file = dir.join("adatech-antivirus.desktop");
    if enable {
        std::fs::create_dir_all(&dir)?;
        std::fs::write(&file, desktop_entry(gui, &icon_path(), true))?;
    } else {
        let _ = std::fs::remove_file(&file);
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn autostart_enabled() -> bool {
    xdg_config_home().join("autostart/adatech-antivirus.desktop").exists()
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn register_notifications(_: &Path) -> Result<()> {
    Ok(())
}

// ====================================================================
// macOS: LaunchAgent for login start. (A full .app bundle is produced by
// the release pipeline; the CLI install keeps things in Application Support.)
// ====================================================================
#[cfg(target_os = "macos")]
const LAUNCH_LABEL: &str = "com.adatech.antivirus";

#[cfg(target_os = "macos")]
fn launch_agent_path() -> PathBuf {
    util::user_home()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Library/LaunchAgents")
        .join(format!("{LAUNCH_LABEL}.plist"))
}

#[cfg(target_os = "macos")]
pub fn create_shortcuts(_target: &Path, _icon: &Path) -> Result<()> {
    // Expose the CLI on PATH.
    if let Some(home) = util::user_home() {
        let bindir = home.join(".local/bin");
        if std::fs::create_dir_all(&bindir).is_ok() {
            let link = bindir.join("adatech");
            let cli = install_dir().join(cli_bin());
            let _ = std::fs::remove_file(&link);
            let _ = std::os::unix::fs::symlink(&cli, &link);
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn remove_shortcuts() -> Result<()> {
    if let Some(home) = util::user_home() {
        let _ = std::fs::remove_file(home.join(".local/bin/adatech"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn set_autostart(enable: bool, gui: &Path) -> Result<()> {
    let path = launch_agent_path();
    if enable {
        std::fs::create_dir_all(path.parent().unwrap())?;
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n\
             <key>Label</key><string>{label}</string>\n\
             <key>ProgramArguments</key><array><string>{gui}</string><string>--minimized</string></array>\n\
             <key>RunAtLoad</key><true/>\n\
             </dict></plist>\n",
            label = LAUNCH_LABEL,
            gui = gui.display(),
        );
        std::fs::write(&path, plist)?;
        let _ = util::command("launchctl").args(["load", "-w"]).arg(&path).output();
    } else {
        let _ = util::command("launchctl").args(["unload", "-w"]).arg(&path).output();
        let _ = std::fs::remove_file(&path);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn autostart_enabled() -> bool {
    launch_agent_path().exists()
}

#[cfg(target_os = "macos")]
pub fn register_notifications(_: &Path) -> Result<()> {
    Ok(())
}

// ====================================================================
// Shared install / uninstall flow.
// ====================================================================

/// Copies both executables into the per-user program folder, creates
/// shortcuts and enables start at login. Returns the installed GUI path.
pub fn install() -> Result<PathBuf> {
    let src_dir = std::env::current_exe()?.parent().context("no exe folder")?.to_path_buf();
    let dst = install_dir();
    std::fs::create_dir_all(&dst)?;
    for name in [cli_bin(), gui_bin()] {
        let src = src_dir.join(name);
        if !src.exists() {
            bail!("{} is missing next to this program", src.display());
        }
        let target = dst.join(name);
        if util::norm(&src) != util::norm(&target) {
            std::fs::copy(&src, &target).with_context(|| {
                format!("cannot copy {name} - close Adatech Antivirus (tray/menu bar > Exit) and try again")
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    let gui = dst.join(gui_bin());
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
        // Remove the program folder after we exit (files in use cannot be deleted now).
        let dir = install_dir();
        if dir.exists() {
            let _ = util::command("cmd")
                .args(["/C", "ping -n 4 127.0.0.1 >nul & rmdir /S /Q"])
                .arg(&dir)
                .spawn();
        }
    }
    #[cfg(unix)]
    {
        // On Unix a running binary can be unlinked, so remove the folder directly.
        let dir = install_dir();
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    crate::logger::log("uninstall", "Adatech Antivirus uninstalled", None);
    Ok(())
}
