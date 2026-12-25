//! Windows packet backend: WinDivert capture/injection, transparent DNS relay, UAC helper and Windows Service.
#![deny(unsafe_code)]

#[cfg(target_os = "windows")]
pub const BACKEND_NAME: &str = "WinDivert";

#[cfg(target_os = "windows")]
pub mod daemon;
#[cfg(target_os = "windows")]
pub mod dns;
#[cfg(target_os = "windows")]
mod dns_tcp;
#[cfg(target_os = "windows")]
pub mod helper;
#[cfg(target_os = "windows")]
pub mod queue;
#[cfg(target_os = "windows")]
pub mod service;
#[cfg(target_os = "windows")]
pub mod status;
#[cfg(target_os = "windows")]
pub mod windivert;
