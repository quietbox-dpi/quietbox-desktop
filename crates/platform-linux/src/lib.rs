//! Linux packet backend: firewall rules, NFQUEUE loop, raw sockets, DNS redirect and service installation.
#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
pub const BACKEND_NAME: &str = "nftables ve NFQUEUE";

#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod firewall;
#[cfg(target_os = "linux")]
pub mod helper;
#[cfg(target_os = "linux")]
pub mod queue;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(target_os = "linux")]
pub mod status;
