//! Owns the configuration, which the background service follows. The UI sends commands and gets
//! properties back.
use crate::{App, DnsRow, Link, MainWindow, Phase, ProfileRow, SiteRow, Theme, palette};
use blockcheck::{Event, Report, Route, Runner, Status};
use core_engine::{config::{Config, Profile, clean_domain}, strategy::{Kind, Strategy}};
use dns_resolver::{BenchResult, Protocol, Server};
use platform_linux::{helper::{self, Helper}, service, status};
use slint::{ComponentHandle, ModelRc, VecModel, Weak};
use std::{io, path::PathBuf, sync::Arc, time::{Duration, Instant}};
use tokio::{sync::mpsc::{UnboundedReceiver, UnboundedSender}, task::AbortHandle};

const SCAN_PROFILE: &str = "Automatic";
/// How long the service gets to notice a change before its state is taken as the answer.
const SETTLE: Duration = Duration::from_secs(4);

struct PacketRunner(Helper);

impl Runner for PacketRunner {
    async fn start(&mut self, s: &Strategy) -> io::Result<Route> {
        self.0.strategy(s).await.map(|_| Route::Direct)
    }
}

pub enum Cmd {
    Toggle,
    OpenSetup,
    Uninstall,
    Dismiss,
    SelectProfile(usize),
    /// Index (`None` adds one), name, strategy, domains.
    SaveProfile(Option<usize>, String, String, String),
    DeleteProfile(usize),
    Benchmark,
    UseDns(String),
    AddDns(String),
    RemoveDns(String),
    Scan,
    CancelScan,
    AddSite(String),
    RemoveSite(String),
    SetAccent(String),
    // From background tasks. The number tells results of an abandoned task apart.
    Health(u64, Option<Duration>, bool),
    Benchmarked(Vec<BenchResult>),
    ScanDns(u64, Vec<BenchResult>),
    ScanEvent(u64, Event),
    ScanDone(u64, io::Result<(Report, Helper)>),
    /// The text describes what the setup found.
    Installed(io::Result<String>),
    Uninstalled(io::Result<()>),
}

pub struct Controller {
    config: Config,
    path: PathBuf,
    ui: Weak<MainWindow>,
    tx: UnboundedSender<Cmd>,
    link: Link,
    /// Last change of the configuration.
    changed: Instant,
    complaint: String,
    health_id: u64,
    health_due: Instant,
    /// Whether the bypass was on before the setup switched it off.
    was_enabled: bool,
    scan: Option<AbortHandle>,
    scan_id: u64,
    phase: Phase,
    results: Vec<BenchResult>,
    sites: Vec<SiteRow>,
}

impl Controller {
    pub fn new(config: Config, path: PathBuf, ui: Weak<MainWindow>, tx: UnboundedSender<Cmd>) -> Self {
        let sites = config.test_domains.iter().map(|d| site(d, "", 0)).collect();
        Controller {
            config, path, ui, tx, sites,
            link: Link::Disconnected, changed: Instant::now(), complaint: String::new(),
            health_id: 0, health_due: Instant::now(), was_enabled: false,
            scan: None, scan_id: 0, phase: Phase::Idle, results: vec![],
        }
    }

    pub async fn run(mut self, mut rx: UnboundedReceiver<Cmd>) {
        let installed = service::installed();
        self.update(move |a| a.set_installed(installed));
        self.show();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(c) => self.handle(c),
                    None => return,
                },
                _ = tick.tick() => self.refresh(),
            }
        }
    }

    fn update(&self, f: impl FnOnce(App) + Send + 'static) {
        // fails only when the window is gone
        let _ = self.ui.upgrade_in_event_loop(move |ui| f(ui.global::<App>()));
    }

    fn notice(&self, text: impl Into<String>) {
        let text = text.into();
        self.update(move |a| a.set_notice(text.into()));
    }

    fn save(&mut self) {
        self.changed = Instant::now();
        self.health_due = self.changed + Duration::from_secs(2);
        self.health_id += 1;
        self.complaint.clear();
        if let Err(e) = self.config.save(&self.path) {
            self.notice(format!("Settings could not be saved: {e}"));
        }
        self.show();
    }

    /// Sends everything derived from the configuration to the UI.
    fn show(&self) {
        let c = &self.config;
        let accent = palette::parse(&c.accent);
        let _ = self.ui.upgrade_in_event_loop(move |ui| ui.global::<Theme>().set_p(palette::palette(accent)));
        let profiles: Vec<ProfileRow> = c.profiles.iter().map(|p| ProfileRow {
            name: (&p.name).into(),
            strategy: p.strategy.to_string().into(),
            domains: p.domains.join(" ").into(),
            active: p.name == c.active,
        }).collect();
        let servers = self.dns_rows();
        let sites = self.sites.clone();
        let active = c.active.clone();
        let strategy = c.active_profile().map(|p| p.strategy.to_string()).unwrap_or_default();
        let dns = c.dns_server.parse::<Server>().map_or(c.dns_server.clone(), |s| format!("{} ({})", s.name(), protocol(s.protocol())));
        self.update(move |a| {
            // Replacing the model rebuilds the editors, so unrelated changes must not do it.
            if !slint::Model::iter(&a.get_profiles()).eq(profiles.iter().cloned()) {
                a.set_profiles(model(profiles));
            }
            a.set_servers(model(servers));
            a.set_sites(model(sites));
            a.set_profile(active.into());
            a.set_strategy(strategy.into());
            a.set_dns_name(dns.into());
        });
    }

    fn dns_specs(&self) -> Vec<String> {
        let mut v = dns_resolver::preset_specs();
        v.extend(self.config.dns_custom.iter().cloned());
        v
    }

    fn dns_rows(&self) -> Vec<DnsRow> {
        let best = dns_resolver::recommend(&self.results).map(|r| r.spec.clone());
        let slowest = self.results.iter().filter_map(|r| r.latency).max().unwrap_or(Duration::ZERO).as_secs_f32();
        let mut rows: Vec<(bool, Option<Duration>, DnsRow)> = self.dns_specs().into_iter().filter_map(|spec| {
            let server: Server = spec.parse().ok()?;
            let r = self.results.iter().find(|r| r.spec == spec);
            let latency = r.and_then(|r| r.latency);
            let poisoned = r.is_some_and(|r| r.poisoned);
            let row = DnsRow {
                name: server.name().into(),
                protocol: protocol(server.protocol()).into(),
                latency: latency.map(ms).unwrap_or_default().into(),
                bar: latency.map_or(0.0, |l| l.as_secs_f32() / slowest.max(f32::EPSILON)),
                poisoned,
                failed: r.is_some() && latency.is_none(),
                selected: self.config.dns_server == spec,
                best: best.as_ref() == Some(&spec),
                custom: self.config.dns_custom.contains(&spec),
                spec: spec.into(),
            };
            Some((poisoned || latency.is_none(), latency, row))
        }).collect();
        if !self.results.is_empty() {
            rows.sort_by_key(|r| (r.0, r.1));
        }
        rows.into_iter().map(|r| r.2).collect()
    }

    fn set_link(&mut self, link: Link) {
        self.link = link;
        self.update(move |a| a.set_link(link));
    }

    /// Compares what the service does with what the configuration asks for.
    fn refresh(&mut self) {
        let state = status::read();
        let running = matches!(self.link, Link::Connected | Link::Bypassing);
        let link = match &state {
            _ if !self.config.enabled => Link::Disconnected,
            Some(status::Status::On) if running => self.link,
            Some(status::Status::On) => Link::Connected,
            _ if self.changed.elapsed() < SETTLE => Link::Connecting,
            _ => {
                let text = match state {
                    Some(status::Status::Error(e)) => format!("The background service has a problem: {e}"),
                    _ => "The background service is not running. Run setup again in Settings.".into(),
                };
                if self.scan.is_none() && text != self.complaint {
                    self.notice(&text);
                    self.complaint = text;
                }
                Link::Disconnected
            }
        };
        if link != self.link {
            self.set_link(link);
            if link == Link::Disconnected {
                self.update(|a| a.set_dns_latency("".into()));
            }
        }
        if matches!(link, Link::Connected | Link::Bypassing) && self.health_due <= Instant::now() {
            self.health_due = Instant::now() + Duration::from_secs(30);
            self.check_health();
        }
    }

    /// Measures DNS and tries a site the active profile is for.
    fn check_health(&self) {
        let (id, tx) = (self.health_id, self.tx.clone());
        let Ok(server) = self.config.dns_server.parse::<Server>() else { return };
        let site = self.config.active_profile().and_then(|p| {
            self.config.test_domains.iter().find(|d| p.matches(d)).or(p.domains.first()).cloned()
        });
        tokio::spawn(async move {
            let _ = server.lookup("example.com").await; // connection setup
            let t = Instant::now();
            let latency = server.lookup("example.com").await.ok().map(|_| t.elapsed());
            let mut open = false;
            if let Some(site) = site
                && let Ok(ips) = server.lookup(&site).await
            {
                open = blockcheck::probe(&site, &ips, Route::Direct).await == Status::Ok;
            }
            let _ = tx.send(Cmd::Health(id, latency, open));
        });
    }

    /// Without plain servers while the bypass is on: those queries would reach our own service.
    fn servers(&self) -> Vec<Arc<Server>> {
        let all = self.dns_specs().into_iter().filter_map(|s| s.parse::<Server>().ok());
        all.filter(|s| !self.config.enabled || s.plain_addr().is_none()).map(Arc::new).collect()
    }

    fn set_phase(&mut self, phase: Phase) {
        self.phase = phase;
        self.update(move |a| a.set_phase(phase));
    }

    fn start_scan(&mut self) {
        if self.scan.is_some() {
            return;
        }
        if self.config.test_domains.is_empty() {
            return self.notice("Add a site first.");
        }
        // The first check must see the network without a bypass, and only one can use the packet queue.
        self.was_enabled = self.config.enabled;
        self.config.enabled = false;
        self.save();
        self.scan_id += 1;
        for s in &mut self.sites {
            *s = site(&s.domain, "Waiting", 0);
        }
        self.show();
        self.set_phase(Phase::Dns);
        let (id, tx, sites, path, servers) = (self.scan_id, self.tx.clone(), self.config.test_domains.clone(), self.path.clone(), self.servers());
        self.scan = Some(tokio::spawn(async move {
            let work = async {
                let stopped = async {
                    while status::read() == Some(status::Status::On) {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(10), stopped).await.map_err(|_| io::Error::other("the running service does not stop"))?;
                let mut runner = PacketRunner(Helper::start(&path).await?);
                let results = dns_resolver::benchmark(servers, &sites).await;
                let best = dns_resolver::recommend(&results).map(|r| r.spec.clone());
                let _ = tx.send(Cmd::ScanDns(id, results));
                let best = best.ok_or_else(|| io::Error::other("no DNS server gave usable answers; check the internet connection"))?;
                let server = Arc::new(best.parse().map_err(io::Error::other)?);
                let events = tx.clone();
                let report = blockcheck::scan(&sites, server, &blockcheck::packet_candidates(), &mut runner, |e| { let _ = events.send(Cmd::ScanEvent(id, e)); }).await?;
                Ok((report, runner.0))
            };
            let r = work.await;
            let _ = tx.send(Cmd::ScanDone(id, r));
        }).abort_handle());
    }

    /// Ends the setup without installing anything.
    fn abandon_scan(&mut self) {
        self.end_scan(Phase::Idle);
        self.config.enabled = self.was_enabled;
        self.save();
    }

    fn end_scan(&mut self, phase: Phase) {
        self.scan_id += 1;
        if let Some(s) = self.scan.take() {
            s.abort();
        }
        self.set_phase(phase);
    }

    fn scan_event(&mut self, e: Event) {
        match e {
            Event::Baseline(d, status) => {
                self.set_phase(Phase::Sites);
                self.set_site(&d, status);
            }
            Event::Probe(d, status) => self.set_site(&d, status),
            Event::Trying { index, total, strategy } => {
                self.set_phase(Phase::Strategies);
                self.update(move |a| {
                    a.set_progress(index as f32 / total as f32);
                    a.set_trying(format!("{} of {total}: {strategy}", index + 1).into());
                });
            }
        }
    }

    fn set_site(&mut self, domain: &str, status: Status) {
        let state = if status == Status::Ok { 1 } else if status.is_dpi() { 2 } else { 3 };
        if let Some(s) = self.sites.iter_mut().find(|s| s.domain == domain) {
            *s = site(domain, &status.to_string(), state);
        }
        let sites = self.sites.clone();
        self.update(move |a| a.set_sites(model(sites)));
    }

    fn scan_done(&mut self, report: io::Result<(Report, Helper)>) {
        let (report, helper) = match report {
            Ok(r) => r,
            Err(e) => {
                self.abandon_scan();
                return self.notice(format!("Setup stopped: {e}"));
            }
        };
        self.end_scan(Phase::Service);
        // show the final state, not that of the last strategy tried
        let opened = report.winner.as_ref().map(|w| w.1.clone()).unwrap_or_default();
        for (d, status) in &report.baseline {
            self.set_site(d, if opened.contains(d) { Status::Ok } else { *status });
        }
        let blocked = report.blocked();
        let unfixable = report.baseline.iter().filter(|b| b.1 != Status::Ok && !b.1.is_dpi()).count();
        let mut text = match report.profile(SCAN_PROFILE) {
            Some(p) => {
                let text = format!("{}\nOpens {} of {blocked} blocked sites. Saved as the profile \"{SCAN_PROFILE}\".", p.strategy, opened.len());
                self.config.active = p.name.clone();
                match self.config.profiles.iter_mut().find(|x| x.name == p.name) {
                    Some(old) => *old = p,
                    None => self.config.profiles.push(p),
                }
                text
            }
            None if blocked == 0 => "No site is blocked by packet inspection, so only the DNS is changed.".into(),
            None => format!("No strategy opened any of the {blocked} blocked sites. Only the DNS is changed."),
        };
        if unfixable > 0 {
            text += &format!("\n{unfixable} failed before any inspection (DNS or address). A strategy cannot fix that.");
        }
        self.config.enabled = true;
        self.save();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(Cmd::Installed(helper.install().await.map(|_| text)));
        });
    }

    fn save_profile(&mut self, i: Option<usize>, name: String, strategy: String, domains: String) -> Result<(), String> {
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err("Give the profile a name.".into());
        }
        let strategy: Strategy = strategy.trim().parse().map_err(|e| format!("Strategy: {e}"))?;
        if !matches!(strategy.kind, Kind::Packet(_)) {
            return Err("Strategy: use the --dpi-desync options.".into());
        }
        let domains = domains
            .split([' ', ',', '\n'])
            .filter(|d| !d.is_empty())
            .map(|d| clean_domain(d).ok_or(format!("'{d}' is not a domain.")))
            .collect::<Result<_, _>>()?;
        if self.config.profiles.iter().enumerate().any(|(j, p)| p.name == name && Some(j) != i) {
            return Err(format!("There already is a profile \"{name}\"."));
        }
        let new = Profile { name, strategy, domains };
        match i.and_then(|i| self.config.profiles.get_mut(i)) {
            Some(p) => {
                if p.name == self.config.active {
                    self.config.active = new.name.clone();
                }
                *p = new;
            }
            None => {
                if self.config.active_profile().is_none() {
                    self.config.active = new.name.clone();
                }
                self.config.profiles.push(new);
            }
        }
        Ok(())
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Toggle => {
                self.config.enabled = self.link == Link::Disconnected;
                self.save();
                self.refresh();
            }
            Cmd::OpenSetup => {
                self.set_phase(Phase::Idle);
                self.update(|a| a.set_setup(true));
            }
            Cmd::Uninstall => {
                let tx = self.tx.clone();
                tokio::spawn(async move { let _ = tx.send(Cmd::Uninstalled(helper::uninstall().await)); });
            }
            Cmd::Uninstalled(Err(e)) => self.notice(format!("The service was not removed: {e}")),
            Cmd::Uninstalled(Ok(())) => {
                self.config.enabled = false;
                self.save();
                self.set_phase(Phase::Idle);
                self.update(|a| {
                    a.set_installed(false);
                    a.set_setup(true);
                });
            }
            Cmd::Installed(Ok(text)) => {
                self.changed = Instant::now();
                self.set_phase(Phase::Done);
                self.update(move |a| {
                    a.set_result(text.into());
                    a.set_installed(true);
                });
            }
            Cmd::Installed(Err(e)) => {
                self.abandon_scan();
                self.notice(format!("The service was not installed: {e}"));
            }
            Cmd::Dismiss => self.notice(""),
            Cmd::SelectProfile(i) => {
                if let Some(p) = self.config.profiles.get(i) {
                    self.config.active = p.name.clone();
                    self.save();
                }
            }
            Cmd::SaveProfile(i, name, strategy, domains) => match self.save_profile(i, name, strategy, domains) {
                Ok(()) => {
                    self.notice("Profile saved.");
                    self.save();
                }
                Err(e) => self.notice(e),
            },
            Cmd::DeleteProfile(i) => {
                if i < self.config.profiles.len() {
                    let p = self.config.profiles.remove(i);
                    if p.name == self.config.active {
                        self.config.active = self.config.profiles.first().map(|p| p.name.clone()).unwrap_or_default();
                    }
                    self.save();
                }
            }
            Cmd::Benchmark => {
                self.update(|a| a.set_benchmarking(true));
                let (tx, servers, sites) = (self.tx.clone(), self.servers(), self.config.test_domains.clone());
                tokio::spawn(async move { let _ = tx.send(Cmd::Benchmarked(dns_resolver::benchmark(servers, &sites).await)); });
            }
            Cmd::Benchmarked(r) => {
                self.results = r;
                self.update(|a| a.set_benchmarking(false));
                self.show();
            }
            Cmd::UseDns(spec) => {
                self.config.dns_server = spec;
                self.save();
            }
            Cmd::AddDns(spec) => match spec.parse::<Server>() {
                Ok(s) if self.dns_specs().iter().any(|x| x == s.spec()) => self.notice("That server is already listed."),
                Ok(s) => {
                    self.config.dns_custom.push(s.spec().into());
                    self.save();
                }
                Err(e) => self.notice(e),
            },
            Cmd::RemoveDns(spec) => {
                self.config.dns_custom.retain(|s| *s != spec);
                if self.config.dns_server == spec {
                    self.config.dns_server = Config::default().dns_server;
                    self.save();
                } else {
                    self.save();
                }
            }
            Cmd::Scan => self.start_scan(),
            Cmd::CancelScan => {
                self.sites.iter_mut().for_each(|s| *s = site(&s.domain, "", 0));
                self.abandon_scan();
            }
            Cmd::AddSite(s) => match clean_domain(&s) {
                Some(d) if !self.config.test_domains.contains(&d) => {
                    self.sites.push(site(&d, "", 0));
                    self.config.test_domains.push(d);
                    self.save();
                }
                Some(_) => {}
                None => self.notice(format!("'{s}' is not a domain.")),
            },
            Cmd::RemoveSite(d) => {
                self.sites.retain(|s| s.domain != d);
                self.config.test_domains.retain(|x| *x != d);
                self.save();
            }
            Cmd::SetAccent(c) => {
                self.config.accent = c;
                self.save();
            }
            Cmd::Health(id, latency, open) if id == self.health_id => {
                self.set_link(if open { Link::Bypassing } else { Link::Connected });
                let text = latency.map(ms).unwrap_or_default();
                self.update(move |a| a.set_dns_latency(text.into()));
            }
            Cmd::ScanDns(id, r) if id == self.scan_id => {
                if let Some(best) = dns_resolver::recommend(&r) {
                    self.config.dns_server = best.spec.clone();
                }
                self.results = r;
                self.save();
                self.set_phase(Phase::Sites);
            }
            Cmd::ScanEvent(id, e) if id == self.scan_id => self.scan_event(e),
            Cmd::ScanDone(id, r) if id == self.scan_id => self.scan_done(r),
            // from something already stopped
            Cmd::Health(..) | Cmd::ScanDns(..) | Cmd::ScanEvent(..) | Cmd::ScanDone(..) => {}
        }
    }
}

fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn site(domain: &str, status: &str, state: i32) -> SiteRow {
    SiteRow { domain: domain.into(), status: status.into(), state }
}

fn protocol(p: Protocol) -> &'static str {
    match p {
        Protocol::DoH => "DoH",
        Protocol::DoT => "DoT",
        Protocol::Plain => "Plain",
    }
}

fn ms(d: Duration) -> String {
    format!("{} ms", d.as_millis().max(1))
}
