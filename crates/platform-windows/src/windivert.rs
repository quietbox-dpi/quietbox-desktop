//! Dynamic FFI wrapper for WinDivert 2.2 (`WinDivert.dll` + `WinDivert64.sys`).
//! Loading the DLL at runtime avoids compile-time SDK dependencies and lets us report
//! missing files cleanly instead of failing at process launch.
#![allow(unsafe_code)]

use std::{
    ffi::{CString, OsStr},
    io,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
    sync::{Arc, OnceLock},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, HANDLE, HMODULE, INVALID_HANDLE_VALUE},
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    },
};

const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;
const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;

const BIT_SNIFFED: u64 = 1 << 16;
const BIT_OUTBOUND: u64 = 1 << 17;
const BIT_LOOPBACK: u64 = 1 << 18;
const BIT_IMPOSTOR: u64 = 1 << 19;
const BIT_IPV6: u64 = 1 << 20;
const BIT_IP_CHECKSUM: u64 = 1 << 21;
const BIT_TCP_CHECKSUM: u64 = 1 << 22;
const BIT_UDP_CHECKSUM: u64 = 1 << 23;

pub const DLL_NAME: &str = "WinDivert.dll";
#[cfg(target_pointer_width = "64")]
pub const SYS_NAME: &str = "WinDivert64.sys";
#[cfg(target_pointer_width = "32")]
pub const SYS_NAME: &str = "WinDivert32.sys";

/// WinDivert 2.2 `WINDIVERT_ADDRESS` layout (80 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    pub timestamp: i64,
    pub flags: u64,
    pub data: [u8; 64],
}

impl Default for Address {
    fn default() -> Self {
        Address { timestamp: 0, flags: 0, data: [0; 64] }
    }
}

const _: () = assert!(std::mem::size_of::<Address>() == 80);

impl Address {
    fn bit(&self, mask: u64) -> bool {
        self.flags & mask != 0
    }

    fn set_bit(&mut self, mask: u64, on: bool) {
        if on {
            self.flags |= mask;
        } else {
            self.flags &= !mask;
        }
    }

    pub fn outbound(&self) -> bool {
        self.bit(BIT_OUTBOUND)
    }

    pub fn set_outbound(&mut self, on: bool) {
        self.set_bit(BIT_OUTBOUND, on);
    }

    pub fn set_sniffed(&mut self, on: bool) {
        self.set_bit(BIT_SNIFFED, on);
    }

    pub fn set_loopback(&mut self, on: bool) {
        self.set_bit(BIT_LOOPBACK, on);
    }

    pub fn set_impostor(&mut self, on: bool) {
        self.set_bit(BIT_IMPOSTOR, on);
    }

    pub fn ipv6(&self) -> bool {
        self.bit(BIT_IPV6)
    }

    pub fn set_ipv6(&mut self, on: bool) {
        self.set_bit(BIT_IPV6, on);
    }

    pub fn set_ip_checksum(&mut self, on: bool) {
        self.set_bit(BIT_IP_CHECKSUM, on);
    }

    pub fn set_tcp_checksum(&mut self, on: bool) {
        self.set_bit(BIT_TCP_CHECKSUM, on);
    }

    pub fn set_udp_checksum(&mut self, on: bool) {
        self.set_bit(BIT_UDP_CHECKSUM, on);
    }

    /// Network interface index from `WINDIVERT_DATA_NETWORK`.
    pub fn if_idx(&self) -> u32 {
        u32::from_ne_bytes(self.data[0..4].try_into().unwrap())
    }

    /// Network sub-interface index from `WINDIVERT_DATA_NETWORK`.
    pub fn sub_if_idx(&self) -> u32 {
        u32::from_ne_bytes(self.data[4..8].try_into().unwrap())
    }
}

type OpenFn = unsafe extern "system" fn(*const u8, i32, i16, u64) -> HANDLE;
type RecvFn = unsafe extern "system" fn(HANDLE, *mut u8, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "system" fn(HANDLE, *const u8, u32, *mut u32, *const Address) -> i32;
type SetParamFn = unsafe extern "system" fn(HANDLE, i32, u64) -> i32;
type ShutdownFn = unsafe extern "system" fn(HANDLE, i32) -> i32;
type CloseFn = unsafe extern "system" fn(HANDLE) -> i32;

struct Api {
    _module: HMODULE,
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    set_param: SetParamFn,
    shutdown: ShutdownFn,
    close: CloseFn,
}

// SAFETY: WinDivert DLL function pointers and module handle are process-global and thread-safe.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

static API: OnceLock<Api> = OnceLock::new();

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Checks that `WinDivert.dll` and the matching `.sys` driver exist next to `dir`.
pub fn check_files(dir: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let dll = dir.join(DLL_NAME);
    if !dll.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{DLL_NAME} is missing")));
    }
    let sys = dir.join(SYS_NAME);
    if !sys.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{SYS_NAME} is missing")));
    }
    Ok((dll, sys))
}

fn load_api() -> io::Result<&'static Api> {
    if let Some(api) = API.get() {
        return Ok(api);
    }
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| io::Error::other("cannot locate executable directory"))?;
    let (dll_path, _) = check_files(dir)?;
    let wpath = wide(dll_path.as_os_str());
    // Load only from our own directory or System32 to prevent DLL hijacking under LocalSystem.
    // SAFETY: `wpath` is NUL-terminated UTF-16.
    let module = unsafe {
        LoadLibraryExW(wpath.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    };
    if module.is_null() {
        return Err(io::Error::other(format!("WinDivert driver failed to load: {}", io::Error::last_os_error())));
    }
    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            // SAFETY: `module` is a valid loaded DLL and `$name` is NUL-terminated ASCII.
            let p = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
            match p {
                Some(f) => unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f) },
                None => return Err(io::Error::other(format!("WinDivert.dll is missing export {}", $name))),
            }
        }};
    }
    let api = Api {
        _module: module,
        open: sym!("WinDivertOpen", OpenFn),
        recv: sym!("WinDivertRecv", RecvFn),
        send: sym!("WinDivertSend", SendFn),
        set_param: sym!("WinDivertSetParam", SetParamFn),
        shutdown: sym!("WinDivertShutdown", ShutdownFn),
        close: sym!("WinDivertClose", CloseFn),
    };
    Ok(API.get_or_init(|| api))
}

struct RawHandle {
    api: &'static Api,
    raw: HANDLE,
}

// SAFETY: WinDivert kernel handles support concurrent recv, send and shutdown across threads.
unsafe impl Send for RawHandle {}
unsafe impl Sync for RawHandle {}

impl Drop for RawHandle {
    fn drop(&mut self) {
        // SAFETY: `raw` is a valid open WinDivert handle owned exclusively by this `RawHandle`.
        unsafe {
            (self.api.shutdown)(self.raw, WINDIVERT_SHUTDOWN_BOTH);
            (self.api.close)(self.raw);
        }
    }
}

/// Shared handle to an open WinDivert network-layer filter.
#[derive(Clone)]
pub struct Handle(Arc<RawHandle>);

impl Handle {
    pub fn open(filter: &str, priority: i16) -> io::Result<Self> {
        let api = load_api()?;
        let cfilter = CString::new(filter).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid filter"))?;
        // SAFETY: `cfilter` is a valid NUL-terminated C string.
        let raw = unsafe { (api.open)(cfilter.as_ptr().cast(), WINDIVERT_LAYER_NETWORK, priority, 0) };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Access is denied"));
            }
            return Err(io::Error::other(format!("WinDivert driver failed to load: {err}")));
        }
        let handle = Handle(Arc::new(RawHandle { api, raw }));
        // Match Linux's 4096-packet queue depth and avoid drops during bursts.
        let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 4096);
        let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 2000);
        let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 4 * 1024 * 1024);
        Ok(handle)
    }

    fn set_param(&self, param: i32, value: u64) -> io::Result<()> {
        // SAFETY: `self.0.raw` is a live WinDivert handle.
        let ok = unsafe { (self.0.api.set_param)(self.0.raw, param, value) };
        if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    /// Blocks until a packet arrives, or returns `Ok(None)` after `shutdown`.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, Address)>> {
        let mut len = 0u32;
        let mut addr = Address::default();
        // SAFETY: `buf` is writable for `buf.len()` bytes; `len` and `addr` are valid out pointers.
        let ok = unsafe { (self.0.api.recv)(self.0.raw, buf.as_mut_ptr(), buf.len() as u32, &mut len, &mut addr) };
        if ok != 0 {
            return Ok(Some((len as usize, addr)));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error().map(|c| c as u32) {
            Some(ERROR_NO_DATA | ERROR_OPERATION_ABORTED) => Ok(None),
            _ => Err(err),
        }
    }

    pub fn send(&self, packet: &[u8], addr: &Address) -> io::Result<()> {
        let mut sent = 0u32;
        // SAFETY: `packet` is readable for `packet.len()` bytes and `addr` is initialized.
        let ok = unsafe { (self.0.api.send)(self.0.raw, packet.as_ptr(), packet.len() as u32, &mut sent, addr) };
        if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    /// Unblocks any thread waiting in `recv`. Safe to call multiple times.
    pub fn shutdown(&self) {
        // SAFETY: `self.0.raw` stays open until the last `Arc<RawHandle>` drops.
        unsafe {
            (self.0.api.shutdown)(self.0.raw, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_flags_round_trip() {
        let mut a = Address::default();
        assert!(!a.outbound() && !a.ipv6());
        a.set_outbound(true);
        a.set_impostor(true);
        a.set_ipv6(true);
        a.set_ip_checksum(true);
        a.set_tcp_checksum(true);
        a.set_udp_checksum(true);
        assert!(a.outbound() && a.ipv6());
        assert_eq!(a.flags, BIT_OUTBOUND | BIT_IMPOSTOR | BIT_IPV6 | BIT_IP_CHECKSUM | BIT_TCP_CHECKSUM | BIT_UDP_CHECKSUM);
        a.set_outbound(false);
        assert!(!a.outbound() && a.ipv6());
        a.data[0..4].copy_from_slice(&7u32.to_ne_bytes());
        a.data[4..8].copy_from_slice(&2u32.to_ne_bytes());
        assert_eq!((a.if_idx(), a.sub_if_idx()), (7, 2));
    }
}
