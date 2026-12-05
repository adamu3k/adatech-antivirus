// Embeds the Adatech shield icon into the Windows executables.
// windres cannot handle spaces in paths, so the resource is compiled in a
// space-free temporary folder and linked as an object file.
include!("src/icon.rs");

fn main() {
    println!("cargo:rerun-if-changed=src/icon.rs");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut dir = std::env::temp_dir().join("adatech-build-res");
    if dir.to_string_lossy().contains(' ') {
        dir = std::path::PathBuf::from(r"C:\ProgramData\adatech-build-res");
    }
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("adatech.ico"), ico_bytes(&[16, 24, 32, 48, 64, 256], COLOR_BRAND, Glyph::Check)).unwrap();
    std::fs::write(dir.join("adatech.rc"), "1 ICON \"adatech.ico\"\n").unwrap();

    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let ok = if msvc {
        std::process::Command::new("rc.exe")
            .current_dir(&dir)
            .args(["/nologo", "/fo", "adatech.res", "adatech.rc"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else {
        std::process::Command::new("windres")
            .current_dir(&dir)
            .args(["-i", "adatech.rc", "-O", "coff", "-o", "adatech-res.o"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    if ok {
        let obj = dir.join(if msvc { "adatech.res" } else { "adatech-res.o" });
        println!("cargo:rustc-link-arg-bins={}", obj.display());
    } else {
        println!("cargo:warning=resource compiler not found - building without an embedded icon");
    }
}
