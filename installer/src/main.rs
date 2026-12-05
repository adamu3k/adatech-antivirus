//! Single-file installer for Adatech Antivirus.
//!
//! It embeds `adatech.exe` and `adatech-gui.exe` (built in ../target/release),
//! extracts them to a temp folder, and runs `adatech.exe install`, which copies
//! them into %LOCALAPPDATA%\Programs\Adatech Antivirus, creates Start-Menu and
//! Desktop shortcuts, enables start-with-Windows, and launches the app.
//!
//! Rebuild with:  (from the project root, after `cargo build --release`)
//!   cargo build --release --manifest-path installer/Cargo.toml

use std::io::Write;
use std::path::Path;

const ADATECH: &[u8] = include_bytes!("../../target/release/adatech.exe");
const ADATECH_GUI: &[u8] = include_bytes!("../../target/release/adatech-gui.exe");

fn main() {
    println!("================================================");
    println!("   Adatech Antivirus - Setup (version 1.2.0)");
    println!("================================================\n");

    let tmp = std::env::temp_dir().join("adatech-setup");
    if let Err(e) = std::fs::create_dir_all(&tmp) {
        fail(&format!("Could not create a temporary folder: {e}"));
    }
    let cli = tmp.join("adatech.exe");
    let gui = tmp.join("adatech-gui.exe");

    print!("  Extracting files... ");
    if let Err(e) = write_file(&cli, ADATECH).and_then(|_| write_file(&gui, ADATECH_GUI)) {
        fail(&format!("failed: {e}"));
    }
    println!("done");

    print!("  Installing Adatech Antivirus... ");
    let status = std::process::Command::new(&cli).arg("install").status();
    match status {
        Ok(s) if s.success() => {
            println!("done\n");
            println!("  Adatech Antivirus is installed and running.");
            println!("  Look for the shield icon in your system tray,");
            println!("  and the shortcut on your Desktop / Start Menu.\n");
        }
        Ok(s) => fail(&format!("the installer exited with code {:?}", s.code())),
        Err(e) => fail(&format!("could not run the installer: {e}")),
    }

    // Brief pause so a double-clicked window doesn't vanish instantly.
    println!("  This window will close in a few seconds.");
    std::thread::sleep(std::time::Duration::from_secs(4));
}

fn write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)
}

fn fail(msg: &str) -> ! {
    eprintln!("\n  ERROR: {msg}");
    eprintln!("  Setup could not complete. Press Ctrl+C or close this window.");
    std::thread::sleep(std::time::Duration::from_secs(20));
    std::process::exit(1);
}
