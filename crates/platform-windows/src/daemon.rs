//! `quietboxd.exe`: Windows Service, foreground runner, and elevated side of app setup.
use crate::{
    dns::{self, DnsRelay},
    queue::{Queue, Shared},
    service,
    status::{self, Status},
};
use core_engine::{config::Profile, engine::Engine};
use dns_resolver::Server;
use quietbox_common::Config;
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::exit,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::ClientOptions,
    sync::watch,
    task::JoinSet,
    time::sleep,
};
use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType},
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const USAGE: &str = "usage: quietboxd service --config FILE\n       quietboxd run --config FILE\n       quietboxd setup --config FILE --pipe PIPE\n       quietboxd uninstall [--pipe PIPE]";

static SERVICE_CONFIG: OnceLock<PathBuf> = OnceLock::new();

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["service", "--config", p] => {
            let _ = SERVICE_CONFIG.set(PathBuf::from(p));
            service_dispatcher::start(service::NAME, ffi_service_main).map_err(io::Error::other)
        }
        ["run", "--config", p] => run_foreground(Path::new(p)),
        ["setup", "--config", p, "--pipe", pipe] => run_setup(Path::new(p), pipe),
        ["uninstall"] => service::uninstall(),
        ["uninstall", "--pipe", pipe] => run_uninstall_pipe(pipe),
        _ => {
            eprintln!("{USAGE}");
            exit(2);
        }
    };
    if let Err(e) = &result {
        eprintln!("quietboxd: {e}");
    }
    exit(result.is_err().into());
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        eprintln!("quietboxd service: {e}");
    }
}

fn service_status(state: ServiceState, exit_code: ServiceExitCode) -> ServiceStatus {
    let controls_accepted = if state == ServiceState::Running {
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
    } else {
        ServiceControlAccept::empty()
    };
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    }
}

fn run_service() -> io::Result<()> {
    let config = SERVICE_CONFIG.get().ok_or_else(|| io::Error::other("missing --config"))?.clone();
    let (stop_tx, stop_rx) = watch::channel(false);
    let stop_tx = Arc::new(stop_tx);
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status_handle = service_control_handler::register(service::NAME, handler).map_err(io::Error::other)?;
    status_handle
        .set_service_status(service_status(ServiceState::StartPending, ServiceExitCode::NO_ERROR))
        .map_err(io::Error::other)?;

    let rt = tokio::runtime::Runtime::new()?;
    status_handle
        .set_service_status(service_status(ServiceState::Running, ServiceExitCode::NO_ERROR))
        .map_err(io::Error::other)?;

    let run_res = rt.block_on(run_loop(&config, stop_rx));
    dns::flush_cache();
    status::clear();

    let exit_code = match &run_res {
        Ok(()) => ServiceExitCode::NO_ERROR,
        Err(_) => ServiceExitCode::ServiceSpecific(1),
    };
    let _ = status_handle.set_service_status(service_status(ServiceState::Stopped, exit_code));
    run_res
}

fn run_foreground(config: &Path) -> io::Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let (stop_tx, stop_rx) = watch::channel(false);
        let ctrl_c = tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = stop_tx.send(true);
        });
        let r = run_loop(config, stop_rx).await;
        ctrl_c.abort();
        dns::flush_cache();
        status::clear();
        r
    })
}

/// The part of the configuration that matters here.
type Wanted = (bool, String, Option<Profile>);

/// Follows the configuration file, so the app needs no rights to change anything.
async fn run_loop(path: &Path, mut stop: watch::Receiver<bool>) -> io::Result<()> {
    let mut tasks: JoinSet<io::Result<()>> = JoinSet::new();
    let mut current: Option<Wanted> = None;
    loop {
        if *stop.borrow() {
            tasks.shutdown().await;
            return Ok(());
        }
        let wanted = Config::load(path).map(|c| (c.enabled, c.dns_server.clone(), c.active_profile().cloned()));
        let mut pause = Duration::from_secs(1);
        let result = match wanted {
            Ok(w) if current.as_ref() == Some(&w) => Ok(()),
            Ok(w) => {
                tasks.shutdown().await;
                let r = if w.0 { activate(&w, &mut tasks) } else { dns::flush_cache(); Ok(()) };
                if r.is_ok() {
                    status::write(if w.0 { &Status::On } else { &Status::Off })?;
                    current = Some(w);
                }
                r
            }
            Err(e) => Err(io::Error::new(e.kind(), format!("settings: {e}"))),
        };
        if let Err(e) = result {
            tasks.shutdown().await;
            eprintln!("quietboxd: {e}");
            let _ = status::write(&Status::Error(e.to_string()));
            current = None;
            pause = Duration::from_secs(3);
        }
        tokio::select! {
            _ = stop.changed() => {
                tasks.shutdown().await;
                return Ok(());
            }
            _ = sleep(pause) => {}
            Some(r) = tasks.join_next() => {
                r.map_err(io::Error::other)??;
                return Err(io::Error::other("a part of the service stopped"));
            }
        }
    }
}

fn activate((_, dns_spec, profile): &Wanted, tasks: &mut JoinSet<io::Result<()>>) -> io::Result<()> {
    if let Some(p) = profile {
        let engine = Engine::new(p.clone())
            .ok_or_else(|| io::Error::other(format!("the strategy of \"{}\" is not for packets", p.name)))?;
        tasks.spawn(Queue::open()?.run(Arc::new(Mutex::new(Some(engine)))));
    }
    let server: Arc<Server> = Arc::new(dns_spec.parse().map_err(io::Error::other)?);
    tasks.spawn(DnsRelay::open(server)?.run());
    dns::flush_cache();
    Ok(())
}

fn run_setup(config: &Path, pipe: &str) -> io::Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(setup(config, pipe))
}

/// Connects to the app's Named Pipe and serves setup commands until the pipe closes.
async fn setup(config: &Path, pipe: &str) -> io::Result<()> {
    let client = ClientOptions::new().open(pipe)?;
    let (read, mut write) = tokio::io::split(client);
    let mut lines = BufReader::new(read).lines();

    let engine: Shared = Arc::default();
    let queue = match Queue::open() {
        Ok(q) => q,
        Err(e) => {
            let _ = write.write_all(format!("{e}\n").as_bytes()).await;
            let _ = write.flush().await;
            return Err(e);
        }
    };
    let mut queue_task = tokio::spawn(queue.run(engine.clone()));
    write.write_all(b"ok\n").await?;
    write.flush().await?;

    loop {
        let line = tokio::select! {
            l = lines.next_line() => l,
            r = &mut queue_task => return r.map_err(io::Error::other)?,
        };
        match line? {
            Some(l) if l == "install" => {
                // Close our WinDivert handle before the Windows Service opens its own.
                queue_task.abort();
                let _ = queue_task.await;
                match service::install(config) {
                    Ok(()) => {
                        let _ = write.write_all(b"ok\n").await;
                        let _ = write.flush().await;
                        return Ok(());
                    }
                    Err(e) => {
                        let _ = write.write_all(format!("{e}\n").as_bytes()).await;
                        let _ = write.flush().await;
                        return Err(e);
                    }
                }
            }
            Some(l) => match parse_strategy(&l) {
                Ok(e) => {
                    *engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
                    write.write_all(b"ok\n").await?;
                    write.flush().await?;
                }
                Err(e) => {
                    write.write_all(format!("{e}\n").as_bytes()).await?;
                    write.flush().await?;
                }
            },
            None => {
                queue_task.abort();
                let _ = queue_task.await;
                return Ok(());
            }
        }
    }
}

fn run_uninstall_pipe(pipe: &str) -> io::Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let mut client = ClientOptions::new().open(pipe)?;
        let res = service::uninstall();
        let msg = match &res {
            Ok(()) => "ok\n".to_string(),
            Err(e) => format!("{e}\n"),
        };
        let _ = client.write_all(msg.as_bytes()).await;
        let _ = client.flush().await;
        res
    })
}

fn parse_strategy(line: &str) -> io::Result<Engine> {
    let s = line.strip_prefix("strategy ").ok_or_else(|| io::Error::other("unknown command"))?;
    let strategy = s.parse().map_err(io::Error::other)?;
    Engine::new(Profile { name: String::new(), strategy, domains: vec![] })
        .ok_or_else(|| io::Error::other("not a packet strategy"))
}
