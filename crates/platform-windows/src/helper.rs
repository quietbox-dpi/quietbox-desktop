//! Runs `quietboxd.exe` elevated via UAC (`ShellExecuteExW` `"runas"`) and talks to it over a
//! locked-down Named Pipe, since elevated processes cannot inherit stdio handles on Windows.
use crate::windivert;
use core_engine::strategy::Strategy;
use std::{
    ffi::OsStr,
    io,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::{Path, PathBuf},
    ptr,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines, ReadHalf, WriteHalf},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
};

/// Setup mode: closing the pipe ends the elevated helper and closes its WinDivert handle.
pub struct Helper {
    _child: ChildProcess,
    writer: WriteHalf<NamedPipeServer>,
    lines: Lines<BufReader<ReadHalf<NamedPipeServer>>>,
}

fn daemon_exe() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?.with_file_name("quietboxd.exe");
    if !exe.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} is missing", exe.display())));
    }
    Ok(exe)
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "administrator access was not granted")
}

fn pipe_name(kind: &str) -> String {
    format!(r"\\.\pipe\quietbox-{kind}-{}-{:016x}", std::process::id(), fastrand::u64(..))
}

/// Escapes an argument according to Windows `CommandLineToArgvW` rules.
fn quote_arg(s: &str) -> String {
    if !s.is_empty() && !s.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\x0B' | b'"')) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..backslashes * 2 + 1 {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Creates a Named Pipe server accessible only by SYSTEM, Administrators and the creating user.
#[allow(unsafe_code)]
fn create_pipe(name: &str) -> io::Result<NamedPipeServer> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
    };
    let sddl = wide(OsStr::new("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"));
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated UTF-16 and `sd` receives a LocalAlloc security descriptor.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, ptr::null_mut())
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` for the duration of `CreateNamedPipeW`.
    let res = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast())
    };
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe {
        LocalFree(sd);
    }
    res
}

#[allow(unsafe_code)]
fn verify_client_pid(pipe: &NamedPipeServer, expected: u32) -> io::Result<()> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut actual = 0u32;
    // SAFETY: `pipe` is an open connected Named Pipe handle.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut actual) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if actual != expected {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unexpected helper process"));
    }
    Ok(())
}

struct ChildProcess {
    handle: usize,
    pid: u32,
}

#[allow(unsafe_code)]
impl ChildProcess {
    fn spawn_elevated(exe: &Path, args: &[&str]) -> io::Result<Self> {
        use windows_sys::Win32::{
            Foundation::{ERROR_CANCELLED, HANDLE},
            System::Threading::GetProcessId,
            UI::{
                Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
                WindowsAndMessaging::SW_HIDE,
            },
        };
        let params = args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
        let verb_w = wide(OsStr::new("runas"));
        let file_w = wide(exe.as_os_str());
        let params_w = wide(OsStr::new(&params));
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb_w.as_ptr();
        info.lpFile = file_w.as_ptr();
        info.lpParameters = params_w.as_ptr();
        info.nShow = SW_HIDE;
        // SAFETY: All wide string pointers remain valid until `ShellExecuteExW` returns.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                return Err(denied());
            }
            return Err(io::Error::other(format!("failed to start elevated helper: {err}")));
        }
        let handle: HANDLE = info.hProcess;
        if handle.is_null() {
            return Err(io::Error::other("failed to start elevated helper"));
        }
        // SAFETY: `handle` is a valid process handle returned by `ShellExecuteExW`.
        let pid = unsafe { GetProcessId(handle) };
        Ok(ChildProcess { handle: handle as usize, pid })
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    async fn wait_exit(&self) -> io::Result<u32> {
        use windows_sys::Win32::{
            Foundation::HANDLE,
            System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
        };
        let raw = self.handle;
        tokio::task::spawn_blocking(move || {
            let h = raw as HANDLE;
            // SAFETY: Caller keeps `&self` alive until this blocking task completes.
            unsafe {
                WaitForSingleObject(h, INFINITE);
            }
            let mut code = 1u32;
            // SAFETY: `h` is a valid process handle.
            unsafe {
                GetExitCodeProcess(h, &mut code);
            }
            Ok(code)
        })
        .await
        .map_err(io::Error::other)?
    }
}

#[allow(unsafe_code)]
impl Drop for ChildProcess {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        // SAFETY: `self.handle` is owned exclusively by `ChildProcess` and closed once.
        unsafe {
            CloseHandle(self.handle as HANDLE);
        }
    }
}

async fn connect_helper(server: &NamedPipeServer, child: &ChildProcess) -> io::Result<()> {
    tokio::select! {
        r = server.connect() => {
            r?;
            verify_client_pid(server, child.pid())
        }
        code = child.wait_exit() => {
            let code = code.unwrap_or(1);
            Err(io::Error::other(format!("failed to start elevated helper (exit code {code})")))
        }
    }
}

impl Helper {
    /// Traffic is unchanged until the first `strategy`.
    pub async fn start(config: &Path) -> io::Result<Self> {
        let exe = daemon_exe()?;
        let dir = exe.parent().ok_or_else(|| io::Error::other("cannot locate executable directory"))?;
        // Fail before prompting UAC if WinDivert files are missing.
        windivert::check_files(dir)?;
        let config_str = config.to_str().ok_or_else(|| io::Error::other("config path is not valid UTF-8"))?;
        let pipe = pipe_name("setup");
        let server = create_pipe(&pipe)?;
        let child = ChildProcess::spawn_elevated(&exe, &["setup", "--config", config_str, "--pipe", &pipe])?;
        connect_helper(&server, &child).await?;
        let (read, writer) = tokio::io::split(server);
        let lines = BufReader::new(read).lines();
        let mut h = Helper { _child: child, writer, lines };
        h.reply().await?;
        Ok(h)
    }

    async fn reply(&mut self) -> io::Result<()> {
        match self.lines.next_line().await? {
            Some(l) if l == "ok" => Ok(()),
            Some(l) => Err(io::Error::other(l)),
            None => Err(denied()),
        }
    }

    async fn command(&mut self, line: &str) -> io::Result<()> {
        self.writer.write_all(format!("{line}\n").as_bytes()).await?;
        self.writer.flush().await?;
        self.reply().await
    }

    /// Uses `strategy` for every host.
    pub async fn strategy(&mut self, strategy: &Strategy) -> io::Result<()> {
        self.command(&format!("strategy {strategy}")).await
    }

    pub async fn install(mut self) -> io::Result<()> {
        self.command("install").await
    }
}

pub async fn uninstall() -> io::Result<()> {
    let exe = daemon_exe()?;
    let pipe = pipe_name("uninstall");
    let server = create_pipe(&pipe)?;
    let child = ChildProcess::spawn_elevated(&exe, &["uninstall", "--pipe", &pipe])?;
    connect_helper(&server, &child).await?;
    let mut lines = BufReader::new(server).lines();
    match lines.next_line().await? {
        Some(l) if l == "ok" => Ok(()),
        Some(l) => Err(io::Error::other(l)),
        None => match child.wait_exit().await? {
            0 => Ok(()),
            c => Err(io::Error::other(format!("uninstall failed (exit code {c})"))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_arguments() {
        assert_eq!(quote_arg("--config"), "--config");
        assert_eq!(quote_arg(r"C:\Users\Ali Veli\config.toml"), r#""C:\Users\Ali Veli\config.toml""#);
        assert_eq!(quote_arg(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
    }
}
