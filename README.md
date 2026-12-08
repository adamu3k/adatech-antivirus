# Adatech Antivirus

Fast, modern malware protection written in Rust.

## Platforms

- **Windows, Linux and macOS** — one portable Rust codebase (CLI `adatech` +
  desktop app `adatech-gui`). Each platform's install integration (shortcuts,
  start-at-login, notifications) is handled natively. Releases for all three are
  built automatically by **GitHub Actions** (`.github/workflows/release.yml`),
  since the binaries can't be cross-compiled from a single machine.
- **Android** — a separate native Kotlin/Jetpack Compose app under
  [`android/`](android/README.md) that shares the same license backend. Built in
  CI (`.github/workflows/android.yml`). Android's sandbox means it scans
  accessible files + installed-app reputation rather than the whole system.

## Build & install (desktop)

```powershell
cargo build --release                      # -> adatech / adatech-gui (.exe on Windows)
cargo test --release                       # unit tests
./target/release/adatech install           # per-user install: shortcuts, start at login, launch
```

On Linux the desktop app needs GTK/X11/app-indicator dev libraries (see the CI
workflow for the exact `apt` list); the install step writes a `.desktop` launcher
and an XDG autostart entry. On macOS it registers a LaunchAgent for login start.

The desktop app (`adatech-gui.exe`) has a dashboard window and a system-tray shield icon (green = protected,
orange = attention, red = threats). Closing the window keeps it protecting in the tray; right-click the tray icon
for Smart scan, Update, real-time on/off and Exit. Real-time protection, the ransomware shield and automatic
threat-feed updates run in the background.

## New in 1.2 — licensing, selling & updates

- **Licensing (hybrid, device-locked).** `ADA-XXXX-XXXX-XXXX-XXXX` keys are
  activated against your own Google Apps Script backend, which signs an
  RSA-verified license the app also checks offline. Lifetime keys lock to one
  device. Licensing stays **off** until you set `activation_url`, so the app runs
  fully until you're ready to sell. See **backend/SETUP.md**.
- **Sales website + admin.** The same Apps Script serves a public storefront and
  a password-protected admin page (create/edit plans, generate keys, revoke,
  reset devices, extend). Connect your Cloudflare domain — steps in
  **backend/SETUP.md**.
- **One-click updates from GitHub.** Set `update_repo` to `owner/name`; push a
  `vX.Y.Z` tag and GitHub Actions publishes an `adatech-update.zip` the app
  installs via **Settings → Software updates** (or `adatech upgrade --apply`).
  See **docs/BUILD_AND_RELEASE.md**.
- **Dark mode** toggle in Settings → General.
- **Malware validator**: `adatech sig validate` checks the database and runs an
  EICAR detection self-test.

> Windows Defender: Adatech **coexists** with Defender rather than disabling it
> (disabling it is malware behaviour and gets your exe flagged). The legitimate
> "take over" path — registering as an antivirus so Windows steps Defender down —
> is documented in **docs/SECURITY_INTEGRATION.md**.

## Threat feeds (`adatech update` / Update page)

| Feed | Content | Key |
|---|---|---|
| github.com/romainmarcoux/malicious-hash (MIT) | ~150k SHA-256 (MalwareBazaar, URLhaus, AlienVault), hourly | none |
| github.com/Neo23x0/signature-base (DRL 1.1) | named APT/malware hashes | none |
| malware-filter urlhaus-filter (CC0) | malware distribution domains | none |
| malware-filter phishing-filter (CC0) | phishing domains | none |
| abuse.ch MalwareBazaar recent.csv | newest samples with family names | free Auth-Key from https://auth.abuse.ch/ |

Note: since 21 Oct 2026 abuse.ch's own export URLs require an Auth-Key; set it with
`adatech config set abusech_auth_key <key>` or on the Update page.

Toolchain used: Rust `stable-x86_64-pc-windows-gnu` + WinLibs MinGW (provides `dlltool`).

## Features

| Area | What it does | Command |
|---|---|---|
| On-demand scanner | Multi-threaded scan of files, folders or all drives | `adatech scan [paths] / --quick / --full` |
| Signature engine | SHA-256 hash signatures + byte patterns with `??` wildcards (Aho-Corasick) | `adatech sig ...` |
| Heuristics | PE analysis (packers, entropy, W+X sections, injection / hollowing / keylogger / ransomware API combos), script analysis (PowerShell, BAT, VBS, JS...), Office macros, PDF actions, malicious shortcuts, double extensions, RTLO spoofing | automatic (`--aggressive` for more) |
| Archive scanning | Nested ZIP / DOCX / XLSX / JAR inspection with zip-bomb protection | automatic |
| Real-time protection | Scans every new or changed file in guarded folders, auto-quarantines | `adatech protect` |
| Ransomware shield | Hidden bait files + detection of mass file encryption, lists or terminates suspect processes | `adatech protect --kill-suspects` |
| Quarantine | Obfuscated vault, restore, mark as safe (false positive), delete | `adatech quarantine list/restore/delete/purge` |
| Process scanner | Scans running programs and can terminate malicious ones | `adatech processes --kill` |
| Startup inspector | Registry Run keys, Winlogon hijacks, startup folders, scheduled tasks | `adatech startup` |
| Hosts file check | Finds redirected or blocked security / banking / update sites | `adatech hosts` |
| Web / anti-phishing | URL risk analysis (brand impersonation, IP hosts, punycode, abused TLDs...) | `adatech url <url>` |
| Web blocklist | Domain blocklist enforced system-wide through the hosts file | `adatech web block/import/apply` |
| Updates | Signature DB from URL or file, optional SHA-256 integrity check | `adatech update --source <url>` |
| Threat intel import | Import SHA-256 lists (e.g. CSV exports from public malware feeds) | `adatech sig import-hashes file.csv` |
| Scheduler | Daily/weekly scans, protection at logon (Task Scheduler) | `adatech schedule scan --time 02:00` |
| Exclusions & settings | Paths, extensions, thresholds, PUA detection, etc. | `adatech exclude ...`, `adatech config set k v` |
| Logs & reports | Event log + JSON report for every scan | `adatech logs` |
| Licensing | Activate / inspect / remove the device license | `adatech license status / activate <key> / deactivate` |
| App updates | Check and install new versions from GitHub | `adatech upgrade [--apply]` |
| Validator | Validate signatures + EICAR detection self-test | `adatech sig validate` |
| Self-test | Writes the standard EICAR test file | `adatech eicar test.txt` |

Exit codes: `0` clean, `1` threats found, `2` error.

## Data

Stored in `%LOCALAPPDATA%\Adatech` (override with `ADATECH_HOME`):
`config.json`, `quarantine\`, `logs\`, `signatures\main.json` (updates), `signatures\custom.json` (your own signatures & blocklist).

## Signature database format

```json
{
  "version": "2026.12.03.2",
  "hashes":   [{ "sha256": "...", "name": "Trojan.X", "severity": "high" }],
  "patterns": [{ "name": "Trojan.Y", "hex": "4D 5A ?? 00 ...", "severity": "high", "category": "malware", "target": "pe" }],
  "domains":  ["bad.example"]
}
```
`severity`: low | medium | high | critical; `category`: malware | pua | suspicious | test; `target`: any | pe | script | document.

## Limitations

Adatech runs in user mode. It scans files right after they are written; it cannot block them before they run, because that needs a signed kernel minifilter driver. Its detections come from the bundled generic signatures, heuristics and whatever threat feeds you import. It ships with no large commercial malware database.
