//! Adatech Antivirus - command-line front end.

use adatech::config::Config;
use adatech::realtime::RtEvent;
use adatech::scanner::{self, Detection, Engine, Progress, ScanAction};
use adatech::signatures::{self, Category, HashSig, Matcher, PatternSig, Severity, SignatureDb, Target};
use adatech::{feeds, install, logger, quarantine, realtime, scheduler, system, util, web, VERSION};
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::*;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "adatech",
    version,
    about = "Adatech Antivirus - fast, modern malware protection written in Rust",
    after_help = "Run `adatech` with no arguments to see the protection dashboard."
)]
struct Cli {
    /// Do not print the banner
    #[arg(long, global = true)]
    no_banner: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show the protection dashboard
    Status,
    /// Scan files and folders (Smart scan when no path is given)
    Scan(ScanArgs),
    /// Start real-time file system protection and the ransomware shield
    Protect {
        /// Folder to guard (repeatable). Defaults to `realtime_paths` in the config.
        #[arg(long)]
        path: Vec<PathBuf>,
        /// Terminate non-system processes started shortly before a ransomware alert
        #[arg(long)]
        kill_suspects: bool,
    },
    /// Manage quarantined threats
    #[command(subcommand)]
    Quarantine(QCmd),
    /// Scan the executables of all running processes
    Processes {
        /// Terminate processes whose executable is malicious
        #[arg(long)]
        kill: bool,
    },
    /// Inspect auto-start locations (registry Run keys, startup folders, scheduled tasks, Winlogon)
    Startup,
    /// Check the hosts file for hijacked entries
    Hosts,
    /// Check a URL for phishing and malicious indicators
    Url { url: String },
    /// Web protection domain blocklist
    #[command(subcommand)]
    Web(WebCmd),
    /// Download the latest threat feeds (or a signature database with --source)
    Update {
        /// URL or file of an Adatech signature database instead of the threat feeds
        #[arg(long)]
        source: Option<String>,
        /// Expected SHA-256 of the downloaded database
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Manage signatures
    #[command(subcommand)]
    Sig(SigCmd),
    /// View or change settings
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Manage scan exclusions
    #[command(subcommand)]
    Exclude(ExcludeCmd),
    /// Scheduled scans and protection at logon
    #[command(subcommand)]
    Schedule(ScheduleCmd),
    /// Show recent security events
    Logs {
        #[arg(short = 'n', long, default_value_t = 30)]
        count: usize,
    },
    /// Write the harmless EICAR test file to check that detection works
    Eicar { path: PathBuf },
    /// Activate, inspect or remove the license on this device
    #[command(subcommand)]
    License(LicenseCmd),
    /// Check for and install app updates from GitHub
    Upgrade {
        /// Download and install the update (otherwise just check)
        #[arg(long)]
        apply: bool,
    },
    /// Open the Adatech desktop app
    Gui,
    /// Install for this user: program folder, shortcuts, start with Windows
    Install {
        /// Do not start the desktop app afterwards
        #[arg(long)]
        no_launch: bool,
    },
    /// Remove shortcuts, autostart, scheduled tasks and the program folder
    Uninstall,
}

#[derive(Args)]
struct ScanArgs {
    /// Files or folders to scan
    paths: Vec<PathBuf>,
    /// Smart scan: Downloads, Desktop, Temp, startup items and running programs
    #[arg(long)]
    quick: bool,
    /// Scan every drive
    #[arg(long)]
    full: bool,
    /// What to do with threats (default: quarantine if auto_quarantine is on)
    #[arg(long, value_enum)]
    action: Option<Action>,
    /// Also act on medium/low severity (suspicious) detections
    #[arg(long)]
    include_suspicious: bool,
    /// Do not look inside archives
    #[arg(long)]
    no_archives: bool,
    /// Use aggressive heuristics (more detections, more false positives)
    #[arg(long)]
    aggressive: bool,
    /// Print the report as JSON
    #[arg(long)]
    json: bool,
    /// Only print a summary
    #[arg(long)]
    quiet: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Action {
    Report,
    Quarantine,
    Delete,
}

#[derive(Subcommand)]
enum LicenseCmd {
    /// Show the current license status and device ID
    Status,
    /// Activate this device with a license key
    Activate { key: String },
    /// Remove the license from this device
    Deactivate,
}

#[derive(Subcommand)]
enum QCmd {
    /// List quarantined items
    List,
    /// Restore an item to its original location
    Restore {
        id: String,
        #[arg(long)]
        force: bool,
        /// Also mark the file as safe so it is not detected again
        #[arg(long)]
        allow: bool,
    },
    /// Permanently delete an item
    Delete { id: String },
    /// Permanently delete all items
    Purge,
}

#[derive(Subcommand)]
enum WebCmd {
    /// Add a domain to the blocklist
    Block { domain: String },
    /// Remove a domain from the blocklist
    Unblock { domain: String },
    /// Show the blocklist
    List,
    /// Import domains from a file (plain, hosts-format or URL lists)
    Import { file: PathBuf },
    /// Enforce the blocklist system-wide via the hosts file (Administrator)
    Apply,
    /// Remove Adatech entries from the hosts file (Administrator)
    Remove,
}

#[derive(Subcommand)]
enum SigCmd {
    /// Database information
    Info,
    /// Import SHA-256 hashes from a text/CSV file (any 64-hex token per line)
    ImportHashes {
        file: PathBuf,
        #[arg(long, default_value = "Malware.Hash.Imported")]
        name: String,
    },
    /// Add one hash signature
    AddHash { sha256: String, name: String },
    /// Add a byte-pattern signature
    AddPattern {
        #[arg(long)]
        name: String,
        /// Hex bytes, `??` = wildcard, e.g. "4D 5A ?? 00"
        #[arg(long)]
        hex: Option<String>,
        /// Plain text (stored hex-encoded)
        #[arg(long)]
        text: Option<String>,
        #[arg(long, default_value = "high")]
        severity: String,
        /// Treat as potentially unwanted application
        #[arg(long)]
        pua: bool,
    },
    /// Hex-encode text for use in a signature
    Encode { text: String },
    /// Print the SHA-256 of a file
    Hash { file: PathBuf },
    /// Validate the signature database (hash format, pattern parsing, duplicates)
    /// and prove detection works against the EICAR test string
    Validate,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print the current settings
    Show,
    /// Change a setting, e.g. `config set aggressive_heuristics true`
    Set { key: String, value: String },
    /// Restore default settings
    Reset,
}

#[derive(Subcommand)]
enum ExcludeCmd {
    Add { path: PathBuf },
    Remove { path: PathBuf },
    List,
}

#[derive(Subcommand)]
enum ScheduleCmd {
    /// Create a daily (or weekly) scan
    Scan {
        /// Time of day, HH:MM
        #[arg(long)]
        time: String,
        /// Weekly on this day instead of daily (MON, TUE, ...)
        #[arg(long)]
        weekly: Option<String>,
        #[arg(long)]
        full: bool,
        /// Folders to scan (default: Smart scan)
        #[arg(long)]
        path: Vec<PathBuf>,
    },
    /// Start real-time protection automatically when you log in
    Logon,
    /// Show scheduled tasks
    Show,
    /// Remove all Adatech scheduled tasks
    Remove,
}

fn main() {
    #[cfg(windows)]
    let _ = colored::control::set_virtual_terminal(true);
    let cli = Cli::parse();
    if let Err(e) = util::ensure_dirs() {
        eprintln!("warning: cannot create data folder {}: {e}", util::data_dir().display());
    }
    let code = match run(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{} {e:#}", "error:".red().bold());
            2
        }
    };
    std::process::exit(code);
}

fn banner() {
    let w = 50;
    let line = "─".repeat(w);
    println!();
    println!("  {}", format!("┌{line}┐").cyan());
    println!("  {}{}{}", "│".cyan(), format!("{:<w$}", "  ▲ ADATECH ANTIVIRUS").bold().white(), "│".cyan());
    println!(
        "  {}{}{}",
        "│".cyan(),
        format!("{:<w$}", format!("    Rust-powered threat protection · v{VERSION}")).dimmed(),
        "│".cyan()
    );
    println!("  {}", format!("└{line}┘").cyan());
    println!();
}

fn engine_with(cfg: Config) -> Engine {
    Engine::new(cfg, Matcher::load_all())
}

fn cmd_license(cmd: LicenseCmd) -> Result<i32> {
    use adatech::license::{self, LicenseStatus};
    let cfg = Config::load();
    match cmd {
        LicenseCmd::Status => {
            println!("  Device ID : {}", license::device_id());
            if !license::configured(&cfg) {
                println!("  Status    : licensing off (no activation server set)");
                println!("  {}", "Set one with: adatech config set activation_url <url>".dimmed());
                return Ok(0);
            }
            match license::status(&cfg) {
                LicenseStatus::Active { name, days_left, .. } => {
                    let left = days_left.map(|d| format!("{d} day(s) left")).unwrap_or_else(|| "lifetime".into());
                    println!("  Status    : {} ({name}, {left})", "ACTIVE".green());
                }
                LicenseStatus::Expiring { name, days_left, .. } => {
                    println!("  Status    : {} ({name}, {days_left} day(s) left)", "EXPIRING".yellow());
                }
                LicenseStatus::Expired { name, .. } => println!("  Status    : {} ({name})", "EXPIRED".red()),
                LicenseStatus::Unlicensed => println!("  Status    : {}", "not activated".yellow()),
                LicenseStatus::Invalid(m) => println!("  Status    : {} ({m})", "invalid".red()),
                LicenseStatus::Unconfigured => println!("  Status    : licensing off"),
            }
            Ok(0)
        }
        LicenseCmd::Activate { key } => {
            if !license::configured(&cfg) {
                anyhow::bail!("no activation server set. Run: adatech config set activation_url <url>");
            }
            println!("  {} Activating...", "▶".cyan());
            let lp = license::activate(&cfg, &key)?;
            let name = if lp.name.is_empty() { lp.plan } else { lp.name };
            println!("  {} Activated — {name}", "✔".green());
            Ok(0)
        }
        LicenseCmd::Deactivate => {
            license::clear();
            println!("  {} License removed from this device", "✔".green());
            Ok(0)
        }
    }
}

fn cmd_upgrade(apply: bool) -> Result<i32> {
    use adatech::update;
    let cfg = Config::load();
    if cfg.update_repo.trim().is_empty() {
        anyhow::bail!("set a GitHub repo first: adatech config set update_repo owner/name");
    }
    println!("  {} Checking {} for updates...", "▶".cyan(), cfg.update_repo);
    match update::check(&cfg.update_repo)? {
        None => {
            println!("  {} You are up to date (version {})", "✔".green(), adatech::VERSION);
            Ok(0)
        }
        Some(rel) => {
            println!("  {} Version {} is available", "●".yellow(), rel.version);
            if apply {
                println!("  {} Downloading and installing...", "▶".cyan());
                update::download_and_apply(&rel)?;
                println!("  {} Update is being applied; the app will restart.", "✔".green());
            } else {
                println!("  Run 'adatech upgrade --apply' to install it, or visit {}", rel.page_url);
            }
            Ok(0)
        }
    }
}

fn launch_gui() -> Result<()> {
    let gui = install::gui_exe().context("adatech-gui.exe was not found next to adatech.exe")?;
    std::process::Command::new(&gui).spawn().with_context(|| format!("cannot start {}", gui.display()))?;
    println!("  {} Adatech Antivirus opened ({})", "✔".green(), gui.display());
    Ok(())
}

fn print_rt_event(ev: RtEvent) {
    let ts = chrono::Local::now().format("%H:%M:%S").to_string();
    match ev {
        RtEvent::Watching { path, error: None } => println!("  {} Guarding {}", "●".green(), path.display()),
        RtEvent::Watching { path, error: Some(e) } => println!("  {} Cannot watch {}: {e}", "●".red(), path.display()),
        RtEvent::Shield { enabled, baits } => println!(
            "  {} Ransomware shield: {}",
            "●".green(),
            if enabled { format!("ON ({baits} bait files)") } else { "off".into() }
        ),
        RtEvent::Started => println!("\n  {}\n", "Real-time protection is active. Press Ctrl+C to stop.".bold()),
        RtEvent::Threat { detection, action } => {
            println!(
                "\x07  {} {} {} {}",
                format!("[{ts}]").dimmed(),
                "THREAT".on_red().white().bold(),
                detection.name.red().bold(),
                detection.object
            );
            println!("           {}", action.trim_start_matches("OK: ").trim_start_matches("FAIL: "));
        }
        RtEvent::Ransomware { reason, processes } => {
            println!("\n  {}", "  RANSOMWARE SHIELD ALERT  ".on_red().white().bold());
            println!("  {}", reason.red().bold());
            println!("  Processes started in the last 3 minutes:");
            for p in processes {
                let st = match p.killed {
                    Some(true) => " -> TERMINATED".red().bold().to_string(),
                    Some(false) => " -> could not terminate".yellow().to_string(),
                    None => String::new(),
                };
                println!("    pid {:<7} {:<28} {}{}", p.pid, p.name, p.exe.dimmed(), st);
            }
            println!();
        }
        RtEvent::Error(e) => eprintln!("  {} {e}", "!".red()),
        RtEvent::Stopped => println!("  Real-time protection stopped."),
    }
}

fn run(cli: Cli) -> Result<i32> {
    let wants_banner = !cli.no_banner
        && !matches!(&cli.cmd, Some(Cmd::Scan(a)) if a.json)
        && !matches!(&cli.cmd, Some(Cmd::Sig(SigCmd::Encode { .. } | SigCmd::Hash { .. })));
    if wants_banner {
        banner();
    }
    match cli.cmd {
        None | Some(Cmd::Status) => cmd_status(),
        Some(Cmd::Scan(a)) => cmd_scan(a),
        Some(Cmd::Protect { path, kill_suspects }) => {
            let cfg = Config::load();
            let paths = if path.is_empty() { cfg.realtime_paths.iter().map(PathBuf::from).collect() } else { path };
            let kill = kill_suspects || cfg.kill_suspects;
            let engine = engine_with(cfg);
            let stop = AtomicBool::new(false);
            realtime::run(&engine, paths, kill, &stop, &print_rt_event)?;
            Ok(0)
        }
        Some(Cmd::License(l)) => cmd_license(l),
        Some(Cmd::Upgrade { apply }) => cmd_upgrade(apply),
        Some(Cmd::Gui) => {
            launch_gui()?;
            Ok(0)
        }
        Some(Cmd::Install { no_launch }) => {
            println!("  {} Installing Adatech Antivirus for this user...", "▶".cyan());
            let gui = install::install()?;
            println!("  {} Installed to {}", "✔".green(), install::install_dir().display());
            println!("  {} Start Menu and Desktop shortcuts created", "✔".green());
            println!("  {} Real-time protection starts automatically when you log in", "✔".green());
            if !no_launch {
                std::process::Command::new(&gui).spawn()?;
                println!("  {} Adatech Antivirus is running - look for the shield in the system tray", "✔".green());
            }
            Ok(0)
        }
        Some(Cmd::Uninstall) => {
            install::uninstall()?;
            println!("  {} Adatech Antivirus was removed (your quarantine and logs stay in {})", "✔".green(), util::data_dir().display());
            Ok(0)
        }
        Some(Cmd::Quarantine(q)) => cmd_quarantine(q),
        Some(Cmd::Processes { kill }) => cmd_processes(kill),
        Some(Cmd::Startup) => cmd_startup(),
        Some(Cmd::Hosts) => cmd_hosts(),
        Some(Cmd::Url { url }) => cmd_url(&url),
        Some(Cmd::Web(w)) => cmd_web(w),
        Some(Cmd::Update { source, sha256 }) => cmd_update(source, sha256),
        Some(Cmd::Sig(s)) => cmd_sig(s),
        Some(Cmd::Config(c)) => cmd_config(c),
        Some(Cmd::Exclude(e)) => cmd_exclude(e),
        Some(Cmd::Schedule(s)) => cmd_schedule(s),
        Some(Cmd::Logs { count }) => {
            let events = logger::tail(count);
            if events.is_empty() {
                println!("  No events recorded yet.");
            }
            for e in events {
                let kind = match e.kind.as_str() {
                    k if k.contains("detection") || k.starts_with("ransomware") => k.red().bold(),
                    "quarantine" => e.kind.yellow(),
                    _ => e.kind.cyan(),
                };
                println!("  {}  {:<20} {}  {}", e.time.dimmed(), kind, e.message, e.path.unwrap_or_default().dimmed());
            }
            Ok(0)
        }
        Some(Cmd::Eicar { path }) => {
            let data = hex::decode(signatures::EICAR_HEX)?;
            std::fs::write(&path, data).with_context(|| format!("cannot write {}", path.display()))?;
            println!("  Wrote the EICAR test file to {}", path.display());
            println!("  Now run: adatech scan \"{}\"", path.display());
            println!("  {}", "(Windows Defender may remove it first - that also proves it works.)".dimmed());
            Ok(0)
        }
    }
}

fn kv(k: &str, v: impl std::fmt::Display) {
    println!("  {:<26} {}", format!("{k}").dimmed(), v);
}

fn cmd_status() -> Result<i32> {
    let cfg = Config::load();
    let db = SignatureDb::merged();
    let m = Matcher::load_all();
    let state = logger::State::load();
    let q = quarantine::list();
    let on = |b: bool| if b { "ON".green().bold() } else { "OFF".red().bold() };

    println!("  {}", "PROTECTION STATUS".bold());
    let protect_running = system::running_processes().iter().any(|p| {
        p.pid != std::process::id() && p.name.to_lowercase().starts_with("adatech")
    });
    kv(
        "Real-time protection",
        if protect_running { "RUNNING".green().bold() } else { "not running (start: adatech protect)".yellow() },
    );
    kv("Ransomware shield", on(cfg.ransomware_shield));
    kv(
        "Heuristics",
        format!("{} ({})", on(cfg.heuristics), if cfg.aggressive_heuristics { "aggressive" } else { "normal" }),
    );
    kv("PUA detection", on(cfg.detect_pua));
    kv("Archive scanning", on(cfg.scan_archives));
    kv("Auto-quarantine", on(cfg.auto_quarantine));
    println!();
    println!("  {}", "ENGINE".bold());
    kv("Engine version", VERSION);
    kv(
        "Signature database",
        format!("{}  ({} hash, {} pattern signatures)", db.version, m.hash_count(), m.pattern_count()),
    );
    kv("Threat-feed hashes", m.feed_hash_count());
    kv("Blocked domains", m.domains.len());
    kv("Last update", state.last_update.unwrap_or_else(|| "never".into()));
    println!();
    println!("  {}", "ACTIVITY".bold());
    kv(
        "Last scan",
        match (state.last_scan, state.last_scan_summary) {
            (Some(t), Some(s)) => format!("{t} - {s}"),
            _ => "never (run: adatech scan)".into(),
        },
    );
    kv("Quarantined items", q.len());
    kv("Data folder", util::data_dir().display());
    println!();
    println!("  {}", "Commands: scan · protect · processes · startup · hosts · url · web · quarantine · update · schedule · config · logs".dimmed());
    println!("  {}", "Use `adatech <command> --help` for details.".dimmed());
    Ok(0)
}

fn sev_badge(s: Severity) -> ColoredString {
    let t = format!(" {:^8} ", s.to_string().to_uppercase());
    match s {
        Severity::Critical => t.on_magenta().white().bold(),
        Severity::High => t.on_red().white().bold(),
        Severity::Medium => t.on_yellow().black().bold(),
        Severity::Low => t.on_blue().white().bold(),
    }
}

fn print_detection(d: &Detection, outcome: Option<&String>) {
    println!("  {} {}  {}", sev_badge(d.severity), d.name.bold(), format!("[{}]", d.category).dimmed());
    println!("             {}", d.object);
    for det in d.details.iter().take(8) {
        println!("             {} {}", "·".dimmed(), det.dimmed());
    }
    if let Some(o) = outcome {
        println!("             {o}");
    }
    println!();
}

fn cmd_scan(a: ScanArgs) -> Result<i32> {
    let mut cfg = Config::load();
    if a.no_archives {
        cfg.scan_archives = false;
    }
    if a.aggressive {
        cfg.aggressive_heuristics = true;
    }
    let action = a.action.unwrap_or(if cfg.auto_quarantine { Action::Quarantine } else { Action::Report });
    let engine = engine_with(cfg);

    let (label, roots) = if a.full {
        ("Full scan", system::all_drives())
    } else if a.quick || a.paths.is_empty() {
        let mut r = system::quick_scan_roots();
        r.extend(a.paths.iter().cloned());
        ("Smart scan", system::dedupe_existing(r))
    } else {
        for p in &a.paths {
            if !p.exists() {
                bail!("path not found: {}", p.display());
            }
        }
        ("Custom scan", system::dedupe_existing(a.paths.clone()))
    };

    let interactive = !a.quiet && !a.json;
    if interactive {
        println!("  {} {}", "▶".cyan(), label.bold());
        for r in roots.iter().take(6) {
            println!("    {}", r.display().to_string().dimmed());
        }
        if roots.len() > 6 {
            println!("    {}", format!("... and {} more locations", roots.len() - 6).dimmed());
        }
        println!();
    }

    let progress = Progress::default();
    let done = AtomicBool::new(false);
    let report = std::thread::scope(|s| {
        if interactive {
            s.spawn(|| {
                let spin = ['|', '/', '-', '\\'];
                let mut i = 0;
                while !done.load(Ordering::Relaxed) {
                    eprint!(
                        "\r  {} Scanned {} files ({})  threats: {}     ",
                        spin[i % 4],
                        progress.files.load(Ordering::Relaxed),
                        util::human_bytes(progress.bytes.load(Ordering::Relaxed)),
                        progress.threats.load(Ordering::Relaxed)
                    );
                    i += 1;
                    std::thread::sleep(Duration::from_millis(150));
                }
                eprint!("\r{}\r", " ".repeat(70));
            });
        }
        let r = engine.scan_paths(&roots, &progress);
        done.store(true, Ordering::Relaxed);
        r
    });

    let scan_action = match action {
        Action::Report => ScanAction::Report,
        Action::Quarantine => ScanAction::Quarantine,
        Action::Delete => ScanAction::Delete,
    };
    let (outcomes, cleaned, failed) = scanner::act_on(&report, scan_action, a.include_suspicious);
    let report_path = scanner::record_report(label, &report);

    if a.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(if report.detections.is_empty() { 0 } else { 1 });
    }

    if !a.quiet {
        for d in &report.detections {
            let o = outcomes.get(&scanner::outcome_key(d)).map(|t| {
                if let Some(ok) = t.strip_prefix("OK: ") {
                    format!("{} {ok}", "✔".green())
                } else {
                    format!("{} Action failed: {}", "✖".red(), t.trim_start_matches("FAIL: "))
                }
            });
            print_detection(d, o.as_ref());
        }
    }

    let line = "─".repeat(52);
    println!("  {}", line.dimmed());
    if report.detections.is_empty() {
        println!("  {}  {}", "✔".green().bold(), "No threats found. Your device is protected.".green().bold());
    } else {
        println!(
            "  {}  {}",
            "!".red().bold(),
            format!("{} threat(s) detected", report.detections.len()).red().bold()
        );
        if action != Action::Report {
            println!("     {cleaned} cleaned, {failed} failed");
        }
        let suspicious = report.detections.iter().filter(|d| d.severity < Severity::High).count();
        if suspicious > 0 && !a.include_suspicious && action != Action::Report {
            println!(
                "     {}",
                format!("{suspicious} suspicious item(s) were only reported (use --include-suspicious to act on them)")
                    .dimmed()
            );
        }
    }
    kv("Files scanned", report.files_scanned);
    kv("Data scanned", util::human_bytes(report.bytes_scanned));
    kv("Unreadable / skipped", report.errors);
    kv("Duration", format!("{:.1}s", report.duration_secs));
    kv("Report", report_path.display());
    println!("  {}", line.dimmed());
    Ok(if report.detections.is_empty() { 0 } else { 1 })
}

fn cmd_quarantine(q: QCmd) -> Result<i32> {
    match q {
        QCmd::List => {
            let items = quarantine::list();
            if items.is_empty() {
                println!("  Quarantine is empty.");
            }
            for i in items {
                println!("  {} {}  {}", sev_badge(i.severity), i.id.bold(), i.threat);
                println!("             {}", i.original_path.dimmed());
                println!("             {} · {}", i.quarantined_at.dimmed(), util::human_bytes(i.size).dimmed());
            }
        }
        QCmd::Restore { id, force, allow } => {
            let item = quarantine::restore(&id, force)?;
            println!("  {} Restored {}", "✔".green(), item.original_path);
            if allow {
                let mut cfg = Config::load();
                if !cfg.allowed_hashes.contains(&item.sha256) {
                    cfg.allowed_hashes.push(item.sha256.clone());
                    cfg.save()?;
                }
                println!("  {} File marked as safe ({}...)", "✔".green(), &item.sha256[..16]);
            } else {
                println!("  {}", "It will be detected again on the next scan unless you use --allow.".dimmed());
            }
            logger::log("restore", &item.threat, Some(&item.original_path));
        }
        QCmd::Delete { id } => {
            let item = quarantine::delete(&id)?;
            println!("  {} Permanently deleted {} ({})", "✔".green(), item.id, item.threat);
        }
        QCmd::Purge => {
            let n = quarantine::purge()?;
            println!("  {} Deleted {n} quarantined item(s)", "✔".green());
        }
    }
    Ok(0)
}

fn cmd_processes(kill: bool) -> Result<i32> {
    let engine = engine_with(Config::load());
    println!("  {} Scanning running processes...\n", "▶".cyan());
    let (total, findings) = system::scan_processes(&engine, kill);
    for f in &findings {
        for d in &f.detections {
            print_detection(d, None);
        }
        for (pid, name) in &f.pids {
            let st = if f.killed.contains(pid) { "terminated".red().bold() } else { "running".yellow() };
            println!("             pid {pid} {name} - {st}");
        }
        println!();
        logger::log("process-detection", &f.detections[0].name, Some(&f.exe.display().to_string()));
    }
    if findings.is_empty() {
        println!("  {} {total} running programs checked - no threats found.", "✔".green().bold());
        Ok(0)
    } else {
        println!("  {} {} malicious program(s) running ({total} checked)", "!".red().bold(), findings.len());
        if !kill {
            println!("  {}", "Run `adatech processes --kill` to terminate them, then scan to quarantine the files.".dimmed());
        }
        Ok(1)
    }
}

fn cmd_startup() -> Result<i32> {
    let engine = engine_with(Config::load());
    let entries = system::startup_entries();
    println!("  {} Checking {} auto-start entries...\n", "▶".cyan(), entries.len());
    let mut bad = 0;
    for e in &entries {
        let a = system::assess_entry(&engine, e);
        let tag = match a.verdict {
            system::Verdict::Ok => " OK ".on_green().black(),
            system::Verdict::Info => "INFO".on_blue().white(),
            system::Verdict::Suspicious => "SUSP".on_yellow().black().bold(),
            system::Verdict::Malicious => "MAL!".on_red().white().bold(),
        };
        if a.verdict >= system::Verdict::Suspicious {
            bad += 1;
        }
        println!("  {} {}  {}", tag, e.name.bold(), e.location.dimmed());
        println!("        {}", e.command);
        for n in &a.notes {
            println!("        {} {}", "·".dimmed(), n.yellow());
        }
        for d in &a.detections {
            println!("        {} {} ({})", "!".red(), d.name.red().bold(), d.severity);
        }
    }
    println!();
    if bad == 0 {
        println!("  {} No malicious or suspicious auto-start entries.", "✔".green().bold());
        Ok(0)
    } else {
        println!("  {} {bad} entr(y/ies) need attention. Remove them with Task Manager > Startup, regedit or Task Scheduler.", "!".red().bold());
        Ok(1)
    }
}

fn cmd_hosts() -> Result<i32> {
    let findings = system::hosts_check().with_context(|| format!("cannot read {}", system::hosts_path().display()))?;
    if findings.is_empty() {
        println!("  {} Hosts file is clean ({})", "✔".green().bold(), system::hosts_path().display());
        return Ok(0);
    }
    println!("  {} Suspicious hosts file entries:\n", "!".red().bold());
    for (n, line, reason) in &findings {
        println!("  line {n:<4} {}", line.trim().yellow());
        println!("            {}", reason.dimmed());
    }
    println!("\n  Edit {} as Administrator to remove them.", system::hosts_path().display());
    Ok(1)
}

fn cmd_url(url: &str) -> Result<i32> {
    let m = Matcher::load_all();
    let v = web::check_url(url, &|h| m.blocked_domain(h));
    let badge = match v.level() {
        "dangerous" => " DANGEROUS ".on_red().white().bold(),
        "suspicious" => " SUSPICIOUS ".on_yellow().black().bold(),
        _ => " SAFE ".on_green().black().bold(),
    };
    println!("  {}  {}", badge, v.host.bold());
    println!("  Risk score: {}", v.score);
    for r in &v.reasons {
        println!("   · {r}");
    }
    if v.reasons.is_empty() {
        println!("   · No phishing or malware indicators found");
    }
    logger::log("url-check", &format!("{} ({})", v.level(), v.score), Some(url));
    Ok(if v.level() == "clean" { 0 } else { 1 })
}

fn cmd_web(w: WebCmd) -> Result<i32> {
    let mut custom = SignatureDb::load_custom();
    match w {
        WebCmd::Block { domain } => {
            let d = web::parse_host(&domain).0;
            if !web::is_valid_domain(&d) {
                bail!("'{domain}' is not a valid domain");
            }
            if !custom.domains.contains(&d) {
                custom.domains.push(d.clone());
                custom.save(&SignatureDb::custom_path())?;
            }
            println!("  {} {d} added to the blocklist", "✔".green());
            println!("  {}", "Run `adatech web apply` as Administrator to enforce it in all browsers.".dimmed());
        }
        WebCmd::Unblock { domain } => {
            let d = web::parse_host(&domain).0;
            let before = custom.domains.len();
            custom.domains.retain(|x| x != &d);
            custom.save(&SignatureDb::custom_path())?;
            if before == custom.domains.len() {
                println!("  {d} was not in your custom blocklist.");
            } else {
                println!("  {} {d} removed. Run `adatech web apply` to update the hosts file.", "✔".green());
            }
        }
        WebCmd::List => {
            let m = Matcher::load_all();
            println!("  {} domains blocked in total (threat feeds + your list)", m.domains.len());
            println!("  Your custom blocklist:");
            if custom.domains.is_empty() {
                println!("    (empty - add with `adatech web block <domain>` or `adatech web import <file>`)");
            }
            for d in &custom.domains {
                println!("    {d}");
            }
        }
        WebCmd::Import { file } => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.display()))?;
            let list = web::parse_domain_list(&text);
            let before = custom.domains.len();
            custom.domains.extend(list);
            custom.domains.sort();
            custom.domains.dedup();
            custom.save(&SignatureDb::custom_path())?;
            println!("  {} Imported {} new domain(s)", "✔".green(), custom.domains.len() - before);
        }
        WebCmd::Apply => {
            let m = Matcher::load_all();
            let mut list: Vec<String> = m.domains.iter().cloned().collect();
            list.sort();
            let n = web::apply_hosts(&list)?;
            println!("  {} Web protection enforced for {n} domain(s) via {}", "✔".green(), system::hosts_path().display());
            logger::log("web", &format!("blocklist applied ({n} domains)"), None);
        }
        WebCmd::Remove => {
            web::remove_hosts()?;
            println!("  {} Adatech entries removed from the hosts file", "✔".green());
        }
    }
    Ok(0)
}

fn cmd_update(source: Option<String>, sha256: Option<String>) -> Result<i32> {
    let cfg = Config::load();
    let src = source.or_else(|| (!cfg.update_url.is_empty()).then(|| cfg.update_url.clone()));
    let Some(src) = src else {
        println!("  {} Updating threat feeds", "▶".cyan());
        let summary = feeds::update_all(&cfg, &|m: &str| println!("    {}", m.dimmed()))?;
        println!();
        for s in &summary.statuses {
            let mark = if s.ok { "✔".green() } else { "✖".red() };
            println!("  {mark} {:<40} {:>9}  {}", s.title, s.entries, if s.ok { String::new() } else { s.message.clone() });
        }
        println!(
            "\n  {} {} malware hashes and {} malicious domains are now active",
            "✔".green().bold(),
            summary.total_hashes,
            summary.total_domains
        );
        if cfg.abusech_auth_key.is_empty() {
            println!(
                "  {}",
                format!("Tip: add a free abuse.ch key for named MalwareBazaar detections: adatech config set abusech_auth_key <key>  ({})", feeds::ABUSE_CH_KEY_URL).dimmed()
            );
        }
        return Ok(0);
    };
    println!("  {} Updating from {src}", "▶".cyan());
    let bytes = if src.starts_with("http://") || src.starts_with("https://") {
        let tmp = std::env::temp_dir().join(format!("adatech-update-{}.json", std::process::id()));
        let status = std::process::Command::new("curl")
            .args(["-fsSL", "--max-time", "120", "-o"])
            .arg(&tmp)
            .arg(&src)
            .status()
            .context("curl is required for downloads (included with Windows 10/11)")?;
        if !status.success() {
            bail!("download failed ({status})");
        }
        let b = std::fs::read(&tmp)?;
        let _ = std::fs::remove_file(&tmp);
        b
    } else {
        std::fs::read(&src).with_context(|| format!("cannot read {src}"))?
    };
    if let Some(expected) = sha256 {
        let got = util::sha256_hex(&bytes);
        if !got.eq_ignore_ascii_case(expected.trim()) {
            bail!("integrity check failed: expected {expected}, got {got}");
        }
        println!("  {} Integrity verified", "✔".green());
    }
    let db = SignatureDb::from_json(&String::from_utf8_lossy(&bytes)).context("downloaded file is not a valid signature database")?;
    db.validate()?;
    let old = SignatureDb::load_main();
    db.save(&SignatureDb::main_path())?;
    let mut state = logger::State::load();
    state.last_update = Some(util::now_iso());
    state.save();
    logger::log("update", &format!("signatures {} -> {}", old.version, db.version), None);
    println!(
        "  {} Signature database updated: {} -> {}  ({} hash, {} pattern signatures, {} domains)",
        "✔".green().bold(),
        old.version,
        db.version.bold(),
        db.hashes.len(),
        db.patterns.len(),
        db.domains.len()
    );
    Ok(0)
}

fn cmd_sig(s: SigCmd) -> Result<i32> {
    match s {
        SigCmd::Info => {
            let main = SignatureDb::load_main();
            let custom = SignatureDb::load_custom();
            println!("  {}", "SIGNATURE DATABASE".bold());
            kv("Main version", &main.version);
            kv("Main file", if SignatureDb::main_path().exists() { SignatureDb::main_path().display().to_string() } else { "built-in".into() });
            kv("Main signatures", format!("{} hash, {} pattern, {} domains", main.hashes.len(), main.patterns.len(), main.domains.len()));
            kv("Custom signatures", format!("{} hash, {} pattern, {} domains", custom.hashes.len(), custom.patterns.len(), custom.domains.len()));
            kv("Custom file", SignatureDb::custom_path().display());
            println!();
            for p in &main.patterns {
                println!("  {} {}  {}", sev_badge(p.severity), p.name, format!("[{}]", p.category).dimmed());
            }
        }
        SigCmd::ImportHashes { file, name } => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.display()))?;
            let mut custom = SignatureDb::load_custom();
            let existing: HashSet<String> = custom.hashes.iter().map(|h| h.sha256.to_lowercase()).collect();
            let mut added = 0;
            let mut seen = HashSet::new();
            for line in text.lines() {
                if line.trim_start().starts_with('#') {
                    continue;
                }
                let token = line
                    .split(|c: char| !c.is_ascii_hexdigit())
                    .find(|t| t.len() == 64)
                    .map(|t| t.to_lowercase());
                if let Some(h) = token {
                    if !existing.contains(&h) && seen.insert(h.clone()) {
                        custom.hashes.push(HashSig { sha256: h, name: name.clone(), severity: Severity::High, category: Category::Malware });
                        added += 1;
                    }
                }
            }
            custom.save(&SignatureDb::custom_path())?;
            println!("  {} Imported {added} new hash signature(s)", "✔".green());
        }
        SigCmd::AddHash { sha256, name } => {
            if !signatures::is_sha256(&sha256) {
                bail!("not a SHA-256 hash");
            }
            let mut custom = SignatureDb::load_custom();
            custom.hashes.push(HashSig { sha256: sha256.to_lowercase(), name: name.clone(), severity: Severity::High, category: Category::Malware });
            custom.save(&SignatureDb::custom_path())?;
            println!("  {} Added hash signature '{name}'", "✔".green());
        }
        SigCmd::AddPattern { name, hex, text, severity, pua } => {
            let hex = match (hex, text) {
                (Some(h), None) => h,
                (None, Some(t)) => signatures::encode_text(&t),
                _ => bail!("give exactly one of --hex or --text"),
            };
            signatures::parse_hex_pattern(&hex)?;
            let mut custom = SignatureDb::load_custom();
            custom.patterns.push(PatternSig {
                name: name.clone(),
                hex: Some(hex),
                text: None,
                severity: severity.parse()?,
                category: if pua { Category::Pua } else { Category::Malware },
                target: Target::Any,
            });
            custom.validate()?;
            custom.save(&SignatureDb::custom_path())?;
            println!("  {} Added pattern signature '{name}'", "✔".green());
        }
        SigCmd::Encode { text } => println!("{}", signatures::encode_text(&text)),
        SigCmd::Hash { file } => println!("{}", util::sha256_file(&file)?),
        SigCmd::Validate => {
            let custom = SignatureDb::load_custom();
            match custom.validate() {
                Ok(()) => println!(
                    "  {} Custom signatures valid ({} hash, {} pattern, {} domains)",
                    "✔".green(),
                    custom.hashes.len(),
                    custom.patterns.len(),
                    custom.domains.len()
                ),
                Err(e) => {
                    println!("  {} Custom signatures INVALID: {e:#}", "✖".red());
                    return Ok(2);
                }
            }
            let main = SignatureDb::load_main();
            match main.validate() {
                Ok(()) => println!(
                    "  {} Main signatures valid ({} hash, {} pattern, {} domains)",
                    "✔".green(),
                    main.hashes.len(),
                    main.patterns.len(),
                    main.domains.len()
                ),
                Err(e) => {
                    println!("  {} Main signatures INVALID: {e:#}", "✖".red());
                    return Ok(2);
                }
            }
            // Prove the engine actually detects something: the EICAR test string.
            let matcher = signatures::Matcher::load_all();
            let eicar = hex::decode(signatures::EICAR_HEX).unwrap_or_default();
            let hits = matcher.match_bytes(&eicar, signatures::Target::Any);
            if let Some(hit) = hits.first() {
                println!("  {} Detection self-test passed — EICAR matched as '{}'", "✔".green(), hit.name);
            } else {
                println!("  {} Detection self-test FAILED (EICAR not matched)", "✖".red());
                return Ok(2);
            }
            println!("\n  {}", "Signature database is valid and detection is working.".bold());
        }
    }
    Ok(0)
}

fn cmd_config(c: ConfigCmd) -> Result<i32> {
    match c {
        ConfigCmd::Show => {
            println!("  {}\n", Config::path().display().to_string().dimmed());
            println!("{}", serde_json::to_string_pretty(&Config::load())?);
        }
        ConfigCmd::Set { key, value } => {
            let mut cfg = Config::load();
            cfg.set_key(&key, &value)?;
            cfg.save()?;
            println!("  {} {key} = {value}", "✔".green());
        }
        ConfigCmd::Reset => {
            Config::default().save()?;
            println!("  {} Settings restored to defaults", "✔".green());
        }
    }
    Ok(0)
}

fn cmd_exclude(e: ExcludeCmd) -> Result<i32> {
    let mut cfg = Config::load();
    match e {
        ExcludeCmd::Add { path } => {
            let p = std::fs::canonicalize(&path).unwrap_or(path);
            let s = p.display().to_string().trim_start_matches(r"\\?\").to_string();
            if !cfg.exclusions.contains(&s) {
                cfg.exclusions.push(s.clone());
                cfg.save()?;
            }
            println!("  {} Excluded {s}", "✔".green());
        }
        ExcludeCmd::Remove { path } => {
            let n = util::norm(&path);
            let before = cfg.exclusions.len();
            cfg.exclusions.retain(|x| util::norm(std::path::Path::new(x)) != n);
            cfg.save()?;
            println!("  {} {} exclusion(s) removed", "✔".green(), before - cfg.exclusions.len());
        }
        ExcludeCmd::List => {
            if cfg.exclusions.is_empty() {
                println!("  No exclusions.");
            }
            for x in &cfg.exclusions {
                println!("  {x}");
            }
        }
    }
    Ok(0)
}

fn cmd_schedule(s: ScheduleCmd) -> Result<i32> {
    match s {
        ScheduleCmd::Scan { time, weekly, full, path } => {
            scheduler::add_scan(&time, weekly.as_deref(), full, &path)?;
            let when = weekly.map(|d| format!("every {d}")).unwrap_or_else(|| "every day".into());
            println!("  {} Scheduled scan created: {when} at {time}", "✔".green());
        }
        ScheduleCmd::Logon => {
            scheduler::add_logon_protection()?;
            println!("  {} Real-time protection will start automatically when you log in", "✔".green());
        }
        ScheduleCmd::Show => {
            for (name, r) in scheduler::show() {
                match r {
                    Ok(t) => println!("{}", t.trim()),
                    Err(_) => println!("  {name}: not scheduled"),
                }
                println!();
            }
        }
        ScheduleCmd::Remove => {
            for (name, r) in scheduler::remove_all() {
                match r {
                    Ok(()) => println!("  {} Removed {name}", "✔".green()),
                    Err(_) => println!("  {name}: not present"),
                }
            }
        }
    }
    Ok(0)
}
