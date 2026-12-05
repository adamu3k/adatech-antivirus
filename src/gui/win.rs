//! Window helpers (show/hide from the tray) and single-instance handling.

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const PORT: u16 = 48761;

pub fn try_primary() -> Option<TcpListener> {
    TcpListener::bind(("127.0.0.1", PORT)).ok()
}

pub fn signal_primary() {
    if let Ok(mut s) = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], PORT)), Duration::from_millis(800)) {
        let _ = s.write_all(b"show");
    }
}

#[cfg(windows)]
pub fn show(hwnd: isize) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW};
    if hwnd == 0 {
        return;
    }
    let h = hwnd as windows_sys::Win32::Foundation::HWND;
    unsafe {
        if IsIconic(h) != 0 {
            ShowWindow(h, SW_RESTORE);
        } else {
            ShowWindow(h, SW_SHOW);
        }
        SetForegroundWindow(h);
    }
}

#[cfg(windows)]
pub fn hide(hwnd: isize) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
    if hwnd != 0 {
        unsafe {
            ShowWindow(hwnd as windows_sys::Win32::Foundation::HWND, SW_HIDE);
        }
    }
}

#[cfg(not(windows))]
pub fn show(_: isize) {}
#[cfg(not(windows))]
pub fn hide(_: isize) {}
