# Building, releasing & extending Adatech

This covers: building the `.exe`, publishing updates on GitHub so users get a
one-click "Update now", and adding new threat signatures / the malware validator.

---

## 1. Build the executables

```powershell
# one-time toolchain (already installed on your PC):
#   rustup toolchain install stable
#   WinLibs MinGW (for the GNU build) — provides windres/dlltool
cargo build --release
```

Outputs in `target\release\`:
- `adatech.exe` — command-line tool (scanning, feeds, licensing, admin).
- `adatech-gui.exe` — the desktop app (dashboard + tray).

Install for the current user (copies both exes, makes shortcuts, starts with Windows):

```powershell
.\target\release\adatech.exe install
```

## 2. Make a distributable installer (optional)

### Ready-made single-file installer (no extra tools)

A self-contained `AdatechSetup.exe` is already wired up. It embeds both binaries
and installs them. Build it after building the app:

```powershell
cargo build --release                                      # builds the two app exes
cargo build --release --manifest-path installer\Cargo.toml  # builds the installer
copy installer\target\release\AdatechSetup.exe .            # -> AdatechSetup.exe (~9 MB)
```

Hand `AdatechSetup.exe` to anyone — they double-click it and Adatech installs and
launches. (Rebuild it whenever you rebuild the app so it carries the new version.)

### Other options

Or use a real installer builder:

- **Inno Setup** (recommended, free): install Inno Setup, then create a script
  that copies `adatech.exe` + `adatech-gui.exe` into
  `{localappdata}\Programs\Adatech Antivirus` and runs
  `adatech.exe install --no-launch` as a post-install step. Compile → you get
  `AdatechSetup.exe` to hand out.
- **Zip + instructions**: ship a zip of both exes and tell users to run
  `adatech.exe install`.

> Code-signing: unsigned exes trigger SmartScreen "unknown publisher" warnings.
> To remove them, buy a code-signing certificate (OV ~$80–200/yr, or EV for
> instant reputation) and sign both exes with `signtool sign /fd sha256 ...`.
> This is also the first step toward the Defender integration in
> `docs/SECURITY_INTEGRATION.md`.

---

## 3. Push to GitHub & enable one-click updates

The in-app updater (Settings → Software updates, or `adatech upgrade`) checks
your GitHub repo's **latest release** and installs its `adatech-update.zip`.

### One-time
1. Create a repo, e.g. `yourname/adatech-antivirus`.
2. From the project folder (needs `git` installed — it isn't yet on this PC;
   install from <https://git-scm.com>):
   ```powershell
   git init
   git add .
   git commit -m "Adatech Antivirus"
   git branch -M main
   git remote add origin https://github.com/yourname/adatech-antivirus.git
   git push -u origin main
   ```
   > `.gitignore` already excludes `target/` and **`backend/keys/`** so your
   > private signing key never leaves your PC. Double-check `backend/keys` is not
   > staged before your first push.
3. In the app: **Settings → Software updates → repository** = `yourname/adatech-antivirus`
   (or `adatech config set update_repo yourname/adatech-antivirus`).

### Each release
1. Bump `version` in `Cargo.toml` (e.g. `1.2.0` → `1.3.0`).
2. Commit, then tag and push the tag:
   ```powershell
   git commit -am "v1.3.0"
   git tag v1.3.0
   git push origin main --tags
   ```
3. GitHub Actions (`.github/workflows/release.yml`) builds Windows binaries and
   publishes a Release with `adatech-update.zip` attached.
4. Users click **Update now** (or the app auto-offers it). The updater downloads
   the zip, waits for the app to close, swaps the exes, and relaunches.

---

## 4. Adding threats (signatures) & the malware validator

Adatech detects malware three ways: **hash signatures**, **byte-pattern
signatures**, and **heuristics**. You extend the first two.

### Your own signatures live in `signatures/custom.json`
```json
{
  "version": "2026.12.04.1",
  "hashes":   [{ "sha256": "<64-hex>", "name": "Trojan.MyFind.A", "severity": "high" }],
  "patterns": [{ "name": "Trojan.MyFind.B", "hex": "4D 5A ?? 00 CA FE", "severity": "high", "category": "malware", "target": "pe" }],
  "domains":  ["bad.example.com"]
}
```
- `severity`: low | medium | high | critical
- `category`: malware | pua | suspicious | test
- `target`: any | pe | script | document
- `hex` patterns support `??` wildcards.

Add a known-bad file's hash quickly:
```powershell
# get a file's SHA-256
.\adatech.exe sig hash .\suspicious.bin           # (or: Get-FileHash)
# import a whole list (one sha256 per line, or CSV)
.\adatech.exe sig import-hashes .\my-hashes.txt
```

### The malware validator (don't ship broken signatures)
Before releasing, validate the database so a typo can't break detection:
```powershell
.\adatech.exe sig validate      # checks hashes are 64-hex, patterns parse, no dups + EICAR self-test
.\adatech.exe sig info          # review what's loaded (built-in + custom + feeds)
.\adatech.exe eicar test.txt    # write the industry-standard EICAR test file
.\adatech.exe scan test.txt     # must detect "EICAR-Test-File" → proves the engine works
```
The GUI shows the live counts on the Update page. Community feeds (125k+ hashes)
refresh automatically every few hours; your custom signatures ship inside the exe
build, so re-release (section 3) to push new built-in detections to everyone.

### Adding scan threads / performance
Scanning is already multi-threaded (Rayon, one task per core). To tune:
```powershell
.\adatech.exe config set threads 8     # 0 = use all CPU cores (default)
```
The real-time watcher and each scan run on their own threads; the GUI stays
responsive because scans, updates and activation all run on background threads.
