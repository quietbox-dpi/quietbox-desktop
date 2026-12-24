//! What the background service is doing, for the app to read.
use std::{io, path::Path};

const FILE: &str = "/run/quietbox.status";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Off,
    On,
    Error(String),
}

pub fn write(s: &Status) -> io::Result<()> {
    let text = match s {
        Status::Off => "off",
        Status::On => "on",
        Status::Error(e) => e,
    };
    let tmp = format!("{FILE}.tmp");
    std::fs::write(&tmp, format!("{}\n{text}", std::process::id()))?;
    std::fs::rename(tmp, FILE)
}

pub fn clear() {
    let _ = std::fs::remove_file(FILE);
}

/// `None` if the service is not running.
pub fn read() -> Option<Status> {
    let text = std::fs::read_to_string(FILE).ok()?;
    let (pid, state) = text.split_once('\n')?;
    // a killed service leaves its file behind
    Path::new("/proc").join(pid).exists().then(|| match state {
        "off" => Status::Off,
        "on" => Status::On,
        e => Status::Error(e.into()),
    })
}
