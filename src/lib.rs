//! Adatech Antivirus core library, shared by the command-line tool
//! (`adatech.exe`) and the desktop app (`adatech-gui.exe`).

pub mod config;
pub mod feeds;
pub mod heuristics;
pub mod icon;
pub mod install;
pub mod license;
pub mod logger;
pub mod pe;
pub mod quarantine;
pub mod realtime;
pub mod scanner;
pub mod scheduler;
pub mod signatures;
pub mod system;
pub mod update;
pub mod util;
pub mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_NAME: &str = "Adatech Antivirus";
