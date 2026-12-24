//! `quietboxd`: the background service, and the root side of the app's setup.
use core_engine::{config::Profile, engine::Engine};
use dns_resolver::{Server, Stub};
use platform_linux::{firewall::{self, Dns}, queue::{Queue, Shared}, service, status::{self, Status}};
use quietbox_common::Config;
use std::{io, net::Ipv6Addr, path::Path, process::{Command, exit}, sync::{Arc, Mutex}, time::Duration};
use tokio::{io::{AsyncBufReadExt, BufReader}, signal::unix::{SignalKind, signal}, task::JoinSet, time::sleep};

const USAGE: &str = "usage: quietboxd run --config FILE\n       quietboxd setup --config FILE\n       quietboxd uninstall";

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["run", "--config", p] => {
            let r = until_signal(run(Path::new(p))).await;
            firewall::remove();
            status::clear();
            r
        }
        ["setup", "--config", p] => {
            let r = until_signal(setup(p)).await;
            firewall::remove();
            if let Err(e) = &r {
                println!("{e}");
            }
            r
        }
        ["uninstall"] => service::uninstall(),
        _ => {
            eprintln!("{USAGE}");
            exit(2);
        }
    };
    if let Err(e) = &result {
        eprintln!("quietboxd: {e}");
    }
    // returning would wait for a pending read of stdin
    exit(result.is_err().into());
}

async fn until_signal(work: impl Future<Output = io::Result<()>>) -> io::Result<()> {
    let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    tokio::select! {
        r = work => r,
        _ = term.recv() => Ok(()),
        _ = int.recv() => Ok(()),
    }
}

/// The part of the configuration that matters here.
type Wanted = (bool, String, Option<Profile>);

/// Follows the configuration file, so the app needs no rights to change anything.
async fn run(path: &Path) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    let mut current: Option<Wanted> = None;
    loop {
        let wanted = Config::load(path).map(|c| (c.enabled, c.dns_server.clone(), c.active_profile().cloned()));
        let mut pause = Duration::from_secs(1);
        let result = match wanted {
            Ok(w) if current.as_ref() == Some(&w) => Ok(()),
            Ok(w) => {
                tasks.shutdown().await;
                firewall::remove();
                let r = if w.0 { activate(&w, &mut tasks).await } else { Ok(()) };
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
            firewall::remove();
            eprintln!("quietboxd: {e}");
            status::write(&Status::Error(e.to_string()))?;
            current = None;
            pause = Duration::from_secs(3); // then try again
        }
        tokio::select! {
            _ = sleep(pause) => {}
            Some(r) = tasks.join_next() => {
                r.map_err(io::Error::other)??;
                return Err(io::Error::other("a part of the service stopped"));
            }
        }
    }
}

async fn activate((_, dns, profile): &Wanted, tasks: &mut JoinSet<io::Result<()>>) -> io::Result<()> {
    if let Some(p) = profile {
        let engine = Engine::new(p.clone()).ok_or_else(|| io::Error::other(format!("the strategy of \"{}\" is not for packets", p.name)))?;
        tasks.spawn(Queue::open()?.run(Arc::new(Mutex::new(Some(engine)))));
    }
    let server: Arc<Server> = Arc::new(dns.parse().map_err(io::Error::other)?);
    let v4 = Stub::bind(([127, 0, 0, 1], 0).into(), server.clone()).await?;
    let v6 = Stub::bind((Ipv6Addr::LOCALHOST, 0).into(), server.clone()).await.ok(); // IPv6 may be off
    let ports = Dns {
        v4: v4.local_addr()?.port(),
        v6: v6.as_ref().and_then(|s| s.local_addr().ok()).map(|a| a.port()),
        except: server.plain_addr(),
    };
    for stub in [Some(v4), v6].into_iter().flatten() {
        tasks.spawn(async move {
            stub.run().await;
            Ok(())
        });
    }
    firewall::install(Some(ports))?;
    // forget poisoned answers; not every system has this
    let _ = Command::new("resolvectl").arg("flush-caches").output();
    Ok(())
}

/// Takes commands from the app on stdin until it closes the pipe.
async fn setup(config: &str) -> io::Result<()> {
    let engine: Shared = Arc::default();
    let mut queue = tokio::spawn(Queue::open()?.run(engine.clone()));
    firewall::install(None)?;
    println!("ok");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        let line = tokio::select! {
            l = lines.next_line() => l,
            r = &mut queue => return r.map_err(io::Error::other)?,
        };
        match line? {
            Some(l) if l == "install" => {
                // the service needs the queue and the rules
                queue.abort();
                let _ = queue.await;
                firewall::remove();
                service::install(config)?;
                println!("ok");
                exit(0); // the rules now belong to the service
            }
            Some(l) => match strategy(&l) {
                Ok(e) => {
                    *engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
                    println!("ok");
                }
                Err(e) => println!("{e}"),
            },
            None => return Ok(()),
        }
    }
}

fn strategy(line: &str) -> io::Result<Engine> {
    let s = line.strip_prefix("strategy ").ok_or_else(|| io::Error::other("unknown command"))?;
    let strategy = s.parse().map_err(io::Error::other)?;
    Engine::new(Profile { name: String::new(), strategy, domains: vec![] }).ok_or_else(|| io::Error::other("not a packet strategy"))
}
