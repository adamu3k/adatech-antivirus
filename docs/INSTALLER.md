# AdatechSetup.exe — how the installer works, and moving it to another machine

## What the installer is

`AdatechSetup.exe` (in the project root, ~9 MB) is a **single self-contained file**.
Inside it are both program binaries — `adatech.exe` (the engine/CLI) and
`adatech-gui.exe` (the desktop app). Nobody needs Rust, Python, or any runtime to
use it; it's a normal Windows executable.

## What happens when you run it

1. It **extracts** the two embedded binaries to a temporary folder
   (`%TEMP%\adatech-setup`).
2. It runs `adatech.exe install`, which:
   - copies both binaries to **`%LOCALAPPDATA%\Programs\Adatech Antivirus`**
     (e.g. `C:\Users\<name>\AppData\Local\Programs\Adatech Antivirus`),
   - creates **Start-Menu** and **Desktop** shortcuts,
   - adds a **start-with-Windows** entry (per-user `Run` key) so real-time
     protection comes up at logon,
   - registers Windows notifications and **launches the app** (shield in the tray).
3. It prints progress and closes after a few seconds.

**No administrator rights are required** — everything installs under the current
user's profile. That's deliberate: it means no UAC prompt and it works on locked-down
PCs. (The trade-off: protection runs as a logon app, not a system service. See
`docs/SECURITY_INTEGRATION.md`.)

## Where things end up

| Thing | Location |
|---|---|
| Program files | `%LOCALAPPDATA%\Programs\Adatech Antivirus\` |
| Settings, quarantine, logs, downloaded signatures | `%LOCALAPPDATA%\Adatech\` |
| Desktop shortcut | `%USERPROFILE%\Desktop\Adatech Antivirus.lnk` |
| Start-Menu shortcut | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\` |
| Start-with-Windows | registry `HKCU\...\Run` → "Adatech Antivirus" |

## Moving it to another machine

The installer is fully portable — it carries everything it needs.

1. **Copy `AdatechSetup.exe`** to the other PC (USB stick, email, download link,
   network share — any way you like). It's the only file you need.
2. On that PC, **double-click `AdatechSetup.exe`**.
3. If Windows SmartScreen shows **"Windows protected your PC"** (because the file
   isn't code-signed yet), click **"More info" → "Run anyway"**. This warning
   disappears once you code-sign the exe (see `docs/SECURITY_INTEGRATION.md`).
4. It installs and launches automatically. Done.

> The other machine gets its **own device ID**, so if you've turned licensing on,
> that PC will need its own activation (or, for a lifetime 1-device key, use a
> separate key per PC — or raise the plan's `max_devices`).

## Testing the installer

To verify a clean install on any PC:

1. Run `AdatechSetup.exe`.
2. The Adatech window opens and the tray shield appears.
3. Open **Computer scan → Smart scan** — it should scan and finish.
4. Put the EICAR test file in Downloads to confirm real-time protection:
   - open the app's folder, or run `adatech.exe eicar test.txt` from
     `%LOCALAPPDATA%\Programs\Adatech Antivirus`, then copy `test.txt` into
     Downloads — Adatech should detect and quarantine it within a second.
5. Check **Update** shows the signature count (downloads feeds on first run).

## Rebuilding the installer after code changes

```powershell
cargo build --release
cargo build --release --manifest-path installer\Cargo.toml
copy installer\target\release\AdatechSetup.exe .
```

The new `AdatechSetup.exe` carries the new version. (Users already running Adatech
can instead use **Settings → Software updates** once you've set up GitHub releases —
see `docs/BUILD_AND_RELEASE.md`.)

## Uninstalling

From `%LOCALAPPDATA%\Programs\Adatech Antivirus`, run `adatech.exe uninstall`
(removes shortcuts, autostart, scheduled tasks and the program folder; your
quarantine and logs are kept under `%LOCALAPPDATA%\Adatech`).
