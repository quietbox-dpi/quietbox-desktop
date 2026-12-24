#![forbid(unsafe_code)]

fn main() {
    #[cfg(target_os = "linux")]
    platform_linux::daemon::main();
    #[cfg(target_os = "windows")]
    platform_windows::daemon::main();
}
