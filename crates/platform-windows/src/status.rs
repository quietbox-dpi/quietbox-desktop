//! What the background service is doing, for the app to read.
use crate::service;
use std::{fs, io, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Off,
    On,
    Error(String),
}

pub(crate) fn dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("quietbox")
}

fn file() -> PathBuf {
    dir().join("status")
}

pub fn write(s: &Status) -> io::Result<()> {
    let path = file();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let content = format_status(std::process::id(), s);
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &content)?;
    // Antivirus scanners can briefly hold a handle on rename; fall back to direct write.
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(&path, &content)?;
    }
    Ok(())
}

pub fn clear() {
    let _ = fs::remove_file(file());
}

/// `None` if the service is not running.
pub fn read() -> Option<Status> {
    let text = fs::read_to_string(file()).ok()?;
    let (pid, status) = parse_status(&text)?;
    // SCM is authoritative for the installed service; PID check covers manual `quietboxd run`.
    (service::is_running() || pid_alive(pid)).then_some(status)
}

fn format_status(pid: u32, s: &Status) -> String {
    let text = match s {
        Status::Off => "off",
        Status::On => "on",
        Status::Error(e) => e,
    };
    format!("{pid}\n{text}")
}

fn parse_status(text: &str) -> Option<(u32, Status)> {
    let (pid, state) = text.split_once('\n')?;
    let pid: u32 = pid.trim().parse().ok()?;
    let status = match state.trim_end_matches('\r') {
        "off" => Status::Off,
        "on" => Status::On,
        e => Status::Error(e.into()),
    };
    Some((pid, status))
}

#[allow(unsafe_code)]
fn pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, STILL_ACTIVE},
        System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    // SAFETY: `OpenProcess` returns NULL on failure and a valid handle on success.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return false;
    }
    let mut code = 0u32;
    // SAFETY: `h` is a valid process handle and `code` is a valid out pointer.
    let ok = unsafe { GetExitCodeProcess(h, &mut code) } != 0;
    // SAFETY: `h` is owned by this function and closed once.
    unsafe {
        CloseHandle(h);
    }
    ok && code == STILL_ACTIVE as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_status_text() {
        for s in [Status::Off, Status::On, Status::Error("WinDivert.dll is missing".into())] {
            let text = format_status(4242, &s);
            assert_eq!(parse_status(&text), Some((4242, s)));
        }
        assert!(parse_status("notanumber\non").is_none());
        assert!(parse_status("42").is_none());
    }
}
