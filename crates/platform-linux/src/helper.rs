//! Runs `quietboxd` as root for the app. The desktop asks for the password.
use core_engine::strategy::Strategy;
use std::{io, path::Path, process::Stdio};
use tokio::{io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines}, process::{Child, ChildStdin, ChildStdout, Command}};

/// Setup mode: closing the pipe ends it and removes its firewall rules.
pub struct Helper {
    _child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

fn pkexec() -> io::Result<Command> {
    let daemon = std::env::current_exe()?.with_file_name("quietboxd");
    if !daemon.exists() {
        return Err(io::Error::other(format!("{} is missing", daemon.display())));
    }
    let mut c = Command::new("pkexec");
    c.arg(daemon);
    Ok(c)
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "administrator access was not granted")
}

impl Helper {
    /// Traffic is unchanged until the first `strategy`.
    pub async fn start(config: &Path) -> io::Result<Self> {
        let mut c = pkexec()?;
        c.arg("setup").arg("--config").arg(config);
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let stdin = child.stdin.take().expect("piped");
        let lines = BufReader::new(child.stdout.take().expect("piped")).lines();
        let mut h = Helper { _child: child, stdin, lines };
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
        self.stdin.write_all(format!("{line}\n").as_bytes()).await?;
        self.reply().await
    }

    /// Uses `strategy` for every host.
    pub async fn strategy(&mut self, strategy: &Strategy) -> io::Result<()> {
        self.command(&format!("strategy {strategy}")).await
    }

    /// Installs and starts the background service.
    pub async fn install(mut self) -> io::Result<()> {
        self.command("install").await
    }
}

pub async fn uninstall() -> io::Result<()> {
    let out = pkexec()?.arg("uninstall").stdin(Stdio::null()).output().await?;
    let err = String::from_utf8_lossy(&out.stderr);
    match out.status.code() {
        Some(0) => Ok(()),
        Some(126 | 127) => Err(denied()), // pkexec's own exit codes
        _ => Err(io::Error::other(err.trim().to_string())),
    }
}
