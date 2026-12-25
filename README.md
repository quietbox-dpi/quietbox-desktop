# quietbox-desktop

The Linux and Windows desktop app for quietbox, which gets past DPI-based site blocking. It
tests which method works on your connection, then a background service applies it
to outgoing HTTP/HTTPS, QUIC and Discord voice connections and sends DNS through the server you picked.

The UI is in Turkish only.

## What goes where

- `crates/ui-slint`: the app (`quietbox`), written with Slint.
- `crates/quietboxd`: the background service binary (`quietboxd`), delegating to the active OS backend.
- `crates/platform-linux`: Linux firewall rules (nftables/iptables), NFQUEUE loop and init service installation.
- `crates/platform-windows`: Windows WinDivert capture/injection, transparent DNS relay (UDP and TCP port 53), UAC helper and Windows Service (SCM).
- [quietbox-core](https://github.com/quietbox-dpi/quietbox-core): the DPI engine,
  DNS and blockcheck.
- [quietbox-common](https://github.com/quietbox-dpi/quietbox-common): the config
  format and the list of sites to test.

## Build and run

### Linux

Needs pkg-config and the fontconfig headers (`libfontconfig-dev` on Debian/Ubuntu).

    cargo build
    target/debug/quietbox

### Windows

Needs the MSVC Rust toolchain. Place official WinDivert 2.2 binaries (`WinDivert.dll` and `WinDivert64.sys`) next to `quietboxd.exe` before running Setup:

    cargo build
    powershell -ExecutionPolicy Bypass -File scripts/fetch-windivert.ps1 -Profile debug
    target\debug\quietbox.exe

Build the whole workspace. The app starts `quietboxd` from its own folder, so
building only `ui-slint` breaks Setup.

    cargo test
    cargo clippy --all-targets -- -D warnings

After a change in the other repos was pushed:

    cargo update core-engine blockcheck dns-resolver
    cargo update quietbox-common

## Notes

- **Linux**:
  - Setup and removing the service ask for the administrator password through `pkexec`. The app itself runs as a normal user.
  - Needs nftables or iptables, and systemd, OpenRC, runit, s6 or dinit.
  - Setup copies `quietboxd` to `/usr/local/bin`. A rebuild doesn't update that copy; run Setup again.
  - The service follows `~/.config/quietbox/config.toml` live. When testing, set `XDG_CONFIG_HOME` to a temporary folder or you change your real connection.
- **Windows**:
  - Setup and removing the service request administrator elevation once via UAC. The app itself runs as a normal user.
  - Setup copies `quietboxd.exe`, `WinDivert.dll` and `WinDivert64.sys` to `%ProgramFiles%\quietbox\service\` and registers the `quietbox` Windows Service.
  - The service follows `%APPDATA%\quietbox\config.toml` live and intercepts DNS on port 53 (UDP and TCP) transparently without changing network adapter DNS settings.
- The code is not formatted with rustfmt. Don't run `cargo fmt` on it.
