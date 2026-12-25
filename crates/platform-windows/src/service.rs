//! Installs `quietboxd.exe` as a Windows Service (SCM). Everything here needs administrator
//! rights, except `installed` and `is_running`.
use crate::{dns, status, windivert};
use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency, ServiceErrorControl,
        ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
        ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};

pub const NAME: &str = "quietbox";
const DISPLAY_NAME: &str = "quietbox DPI bypass";
const DESCRIPTION: &str = "quietbox DPI bypass";

/// LocalSystem must not run a binary from a user-writable folder, so the service gets its own copy.
pub fn install_dir() -> PathBuf {
    let base = std::env::var_os("ProgramFiles")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    base.join("quietbox").join("service")
}

fn daemon_path() -> PathBuf {
    install_dir().join("quietboxd.exe")
}

pub fn installed() -> bool {
    let Ok(scm) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return false;
    };
    scm.open_service(NAME, ServiceAccess::QUERY_STATUS).is_ok() && daemon_path().is_file()
}

pub fn is_running() -> bool {
    let Ok(scm) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return false;
    };
    let Ok(svc) = scm.open_service(NAME, ServiceAccess::QUERY_STATUS) else {
        return false;
    };
    svc.query_status().is_ok_and(|s| s.current_state == ServiceState::Running)
}

fn validate_config(config: &Path) -> io::Result<()> {
    let s = config.to_str().ok_or_else(|| io::Error::other("config path is not valid UTF-8"))?;
    if !config.is_absolute() || s.bytes().any(|b| b < 0x20 || b == b'"') {
        return Err(io::Error::other(format!("'{s}' cannot be used in a service file")));
    }
    Ok(())
}

fn map_scm(e: windows_service::Error) -> io::Error {
    match e {
        windows_service::Error::Winapi(io) => io,
        other => io::Error::other(other.to_string()),
    }
}

fn stop_and_wait(svc: &windows_service::service::Service) -> io::Result<()> {
    let state = svc.query_status().map_err(map_scm)?.current_state;
    if state == ServiceState::Stopped {
        return Ok(());
    }
    if state != ServiceState::StopPending {
        let _ = svc.stop();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if svc.query_status().map_err(map_scm)?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    Err(io::Error::other("the running service did not stop in time"))
}

/// Copies a binary into `dst`, moving an old locked copy aside if Windows still holds a mapping.
fn copy_replace(src: &Path, dst: &Path) -> io::Result<()> {
    if src == dst {
        return Ok(());
    }
    let old = dst.with_extension("old");
    let _ = fs::remove_file(&old);
    if fs::copy(src, dst).is_ok() {
        return Ok(());
    }
    if dst.exists() {
        let _ = fs::rename(dst, &old);
    }
    fs::copy(src, dst).map(|_| ())
}

/// Copies `quietboxd.exe` and WinDivert files into `%ProgramFiles%\quietbox\service\`,
/// registers the Windows Service with auto-start, and starts it.
pub fn install(config: &Path) -> io::Result<()> {
    validate_config(config)?;
    let exe = std::env::current_exe()?;
    let src_dir = exe.parent().ok_or_else(|| io::Error::other("cannot locate executable directory"))?;
    let (src_dll, src_sys) = windivert::check_files(src_dir)?;

    let scm = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(map_scm)?;

    if let Ok(existing) = scm.open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        let _ = stop_and_wait(&existing);
    }

    let dst_dir = install_dir();
    fs::create_dir_all(&dst_dir)?;
    copy_replace(&exe, &dst_dir.join("quietboxd.exe"))?;
    copy_replace(&src_dll, &dst_dir.join(windivert::DLL_NAME))?;
    copy_replace(&src_sys, &dst_dir.join(windivert::SYS_NAME))?;

    let info = ServiceInfo {
        name: OsString::from(NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: daemon_path(),
        launch_arguments: vec![
            OsString::from("service"),
            OsString::from("--config"),
            config.as_os_str().to_os_string(),
        ],
        // BFE (Base Filtering Engine) must be up before WinDivert can open a filter at boot.
        dependencies: vec![
            ServiceDependency::Service(OsString::from("Tcpip")),
            ServiceDependency::Service(OsString::from("BFE")),
        ],
        account_name: None,
        account_password: None,
    };

    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let svc = match scm.open_service(NAME, access) {
        Ok(existing) => {
            existing.change_config(&info).map_err(map_scm)?;
            existing
        }
        Err(_) => scm.create_service(&info, access).map_err(map_scm)?,
    };
    let _ = svc.set_description(DESCRIPTION);
    let _ = svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(2) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) },
        ]),
    });
    // The service reports a failure as a stop with an exit code, which does not count as a crash.
    let _ = svc.set_failure_actions_on_non_crash_failures(true);
    svc.start::<&str>(&[]).map_err(map_scm)?;
    Ok(())
}

pub fn uninstall() -> io::Result<()> {
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(map_scm)?;
    if let Ok(svc) = scm.open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        let _ = stop_and_wait(&svc);
        svc.delete().map_err(map_scm)?;
    }
    dns::flush_cache();
    status::clear();
    let _ = fs::remove_dir(status::dir());

    let dir = install_dir();
    let current = std::env::current_exe().ok();
    for name in ["quietboxd.exe", "quietboxd.old", windivert::DLL_NAME, "WinDivert.old", windivert::SYS_NAME] {
        let p = dir.join(name);
        if current.as_ref() != Some(&p) {
            let _ = fs::remove_file(&p);
        }
    }
    let _ = fs::remove_dir(&dir);
    if let Some(parent) = dir.parent() {
        let _ = fs::remove_dir(parent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_windows_config_paths() {
        assert!(validate_config(Path::new(r"C:\Users\Ömer Çağrı\AppData\Roaming\quietbox\config.toml")).is_ok());
        assert!(validate_config(Path::new(r"relative\config.toml")).is_err());
        assert!(validate_config(Path::new("C:\\bad\"path\\config.toml")).is_err());
        assert!(validate_config(Path::new("C:\\bad\npath\\config.toml")).is_err());
    }
}
