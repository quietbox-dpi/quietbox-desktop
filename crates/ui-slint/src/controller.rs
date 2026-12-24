//! Owns the configuration, which the background service follows. The UI sends commands and gets
//! properties back.
use crate::{App, CategoryRow, DnsOption, DnsRow, Link, MainWindow, Phase, ProfileRow, SiteRow, Theme, palette, turkish::{self, SCAN_PROFILE}};
use blockcheck::{Event, Report, Route, Runner, Status};
use core_engine::{config::Profile, strategy::{Kind, Split, Strategy, UdpMode}};
use dns_resolver::{BenchResult, Protocol, Server};
use crate::platform::{helper::{self, Helper}, service, status};
use quietbox_common::{CUSTOM, Config, clean_domain};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use std::{collections::HashMap, io, path::PathBuf, sync::Arc, time::{Duration, Instant}};
use tokio::{sync::mpsc::{UnboundedReceiver, UnboundedSender}, task::AbortHandle};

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
    ToggleCategory(usize),
    ToggleSite(String),
    SetAccent(String),
    // From background tasks. The number tells results of an abandoned task apart.
    Health(u64, Option<Duration>, bool),
    Benchmarked(Vec<BenchResult>),
    ScanDns(u64, Vec<BenchResult>),
    ScanEvent(u64, Event),
    ScanDone(u64, Box<io::Result<(Report, Helper)>>),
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
    /// What the setup found out about a site, and the `state` of its row.
    checks: HashMap<String, (String, i32)>,
    /// Sites that every strategy is tried on.
    blocked: Vec<String>,
}

impl Controller {
    pub fn new(config: Config, path: PathBuf, ui: Weak<MainWindow>, tx: UnboundedSender<Cmd>) -> Self {
        Controller {
            config, path, ui, tx, checks: HashMap::new(), blocked: vec![],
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
            self.notice(format!("Ayarlar kaydedilemedi: {}", turkish::error(e)));
        }
        self.show();
    }

    fn show(&self) {
        let c = &self.config;
        let accent = palette::parse(&c.accent);
        let _ = self.ui.upgrade_in_event_loop(move |ui| ui.global::<Theme>().set_p(palette::palette(accent)));
        let profiles: Vec<ProfileRow> = c.profiles.iter().map(|p| ProfileRow {
            name: turkish::shown_profile(&p.name).into(),
            strategy: p.strategy.to_string().into(),
            domains: p.domains.join(" ").into(),
            active: p.name == c.active,
        }).collect();
        let (servers, options): (Vec<_>, Vec<_>) = self.dns_rows().into_iter().unzip();
        self.show_sites();
        let active = SharedString::from(turkish::shown_profile(&c.active));
        let (strategy, mode, count) = c.active_profile()
            .map(|p| (p.strategy.to_string(), mode(p), p.domains.len() as i32))
            .unwrap_or_default();
        let hex = palette::to_hex(accent);
        let dns = c.dns_server.parse::<Server>().map_or(c.dns_server.clone(), |s| format!("{} {}", s.name(), protocol(s.protocol())));
        self.update(move |a| {
            // Replacing the model rebuilds the editors, so unrelated changes must not do it.
            if !a.get_profiles().iter().eq(profiles.iter().cloned()) {
                a.set_profiles(model(profiles));
            }
            // first, because a row looks up its options
            a.set_dns_options(model(options.into_iter().map(model).collect()));
            a.set_servers(model(servers));
            a.set_profile(active);
            a.set_strategy(strategy.into());
            a.set_mode(mode.into());
            a.set_domain_count(count);
            a.set_accent_hex(hex.into());
            a.set_dns_name(dns.into());
        });
    }

    fn show_sites(&self) {
        let categories: Vec<CategoryRow> = self.config.categories.iter().map(|c| CategoryRow {
            name: turkish::category(&c.name).into(),
            enabled: c.enabled,
            active: c.active().count() as i32,
            total: c.probes.len() as i32,
            custom: c.name == CUSTOM,
        }).collect();
        let sites: Vec<SiteRow> = self.config.categories.iter().enumerate().flat_map(|(i, c)| c.probes.iter().map(move |p| (i, c, p))).map(|(i, c, p)| {
            let (status, state) = self.checks.get(&p.domain).cloned().unwrap_or_default();
            SiteRow { category: i as i32, domain: (&p.domain).into(), enabled: c.enabled && p.enabled, status: status.into(), state }
        }).collect();
        self.update(move |a| {
            // Replacing a model rebuilds its rows, which would close the open categories.
            if let Some(m) = changed(a.get_categories(), categories) {
                a.set_categories(m);
            }
            if let Some(m) = changed(a.get_sites(), sites) {
                a.set_sites(m);
            }
        });
    }

    fn dns_specs(&self) -> Vec<String> {
        let mut v = dns_resolver::preset_specs();
        v.extend(self.config.dns_custom.iter().cloned());
        v
    }

    /// One row per provider, and one per custom server.
    fn dns_rows(&self) -> Vec<(DnsRow, Vec<DnsOption>)> {
        let best = dns_resolver::recommend(&self.results).map(|r| &r.spec);
        let slowest = self.results.iter().filter_map(|r| r.latency).max().unwrap_or(Duration::ZERO).as_secs_f32();
        let mut groups: Vec<(String, Vec<DnsOption>)> = vec![];
        for spec in self.dns_specs() {
            let Ok(server) = spec.parse::<Server>() else { continue };
            let r = self.results.iter().find(|r| r.spec == spec);
            let name = if self.config.dns_custom.contains(&spec) { spec.clone() } else { server.name().to_string() };
            let option = DnsOption {
                protocol: protocol(server.protocol()).into(),
                latency: r.and_then(|r| r.latency).map(ms).unwrap_or_default().into(),
                poisoned: r.is_some_and(|r| r.poisoned),
                failed: r.is_some_and(|r| r.latency.is_none()),
                selected: self.config.dns_server == spec,
                spec: spec.into(),
            };
            match groups.iter_mut().find(|g| g.0 == name) {
                Some(g) => g.1.push(option),
                None => groups.push((name, vec![option])),
            }
        }
        // servers without a usable answer last
        let rank = |o: &DnsOption| {
            let latency = self.results.iter().find(|r| o.spec == r.spec).and_then(|r| r.latency);
            (o.poisoned || latency.is_none(), latency)
        };
        let mut rows: Vec<_> = groups.into_iter().filter_map(|(name, options)| {
            let shown = options.iter().find(|o| o.selected).or(options.iter().min_by_key(|o| rank(o)))?.clone();
            let rank = rank(&shown);
            let detail: Vec<_> = options.iter().filter(|o| o.failed || !o.latency.is_empty()).map(|o| {
                if o.poisoned {
                    format!("{}: müdahale var", o.protocol)
                } else if o.failed {
                    format!("{}: yanıt yok", o.protocol)
                } else {
                    format!("{} {}", o.protocol, o.latency)
                }
            }).collect();
            let row = DnsRow {
                bar: rank.1.map_or(0.0, |l| l.as_secs_f32() / slowest.max(f32::EPSILON)),
                best: options.iter().any(|o| best.is_some_and(|b| o.spec == b)),
                custom: self.config.dns_custom.iter().any(|s| shown.spec == s),
                detail: detail.join(" · ").into(),
                name: name.into(),
                spec: shown.spec,
                latency: shown.latency,
                poisoned: shown.poisoned,
                failed: shown.failed,
                selected: shown.selected,
            };
            Some((rank, (row, options)))
        }).collect();
        if !self.results.is_empty() {
            rows.sort_by_key(|r| r.0);
        }
        rows.into_iter().map(|r| r.1).collect()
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
                    Some(status::Status::Error(e)) => format!("Arka plan servisinde sorun var: {}", turkish::error(e)),
                    _ => "Arka plan servisi çalışmıyor. Ayarlar'dan kurulumu yeniden başlatın.".into(),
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
            let sites: Vec<_> = self.config.probe_domains().into_iter().filter(|d| p.matches(d)).collect();
            sites.iter().find(|d| **d == self.config.health_site).or(sites.first()).or(p.domains.first()).cloned()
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
        let sites = self.config.probe_domains();
        if sites.is_empty() {
            return self.notice("Önce en az bir site açın.");
        }
        // The first check must see the network without a bypass, and only one can use the packet queue.
        self.was_enabled = self.config.enabled;
        self.config.enabled = false;
        self.save();
        self.scan_id += 1;
        self.blocked.clear();
        self.checks = sites.iter().map(|d| (d.clone(), ("Bekliyor".into(), 0))).collect();
        self.show();
        self.set_phase(Phase::Dns);
        let (id, tx, path, servers) = (self.scan_id, self.tx.clone(), self.path.clone(), self.servers());
        self.scan = Some(tokio::spawn(async move {
            let work = async {
                let stopped = async {
                    while status::read() == Some(status::Status::On) {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(10), stopped).await.map_err(|_| io::Error::other("çalışan servis durmuyor"))?;
                let mut runner = PacketRunner(Helper::start(&path).await?);
                let results = dns_resolver::benchmark(servers, &sites).await;
                let best = dns_resolver::recommend(&results).map(|r| r.spec.clone());
                let _ = tx.send(Cmd::ScanDns(id, results));
                let best = best.ok_or_else(|| io::Error::other("hiçbir DNS sunucusundan düzgün yanıt alınamadı; internet bağlantınızı kontrol edin"))?;
                let server = Arc::new(best.parse().map_err(io::Error::other)?);
                let events = tx.clone();
                let report = blockcheck::scan(&sites, server, &blockcheck::packet_candidates(), &mut runner, |e| { let _ = events.send(Cmd::ScanEvent(id, e)); }).await?;
                Ok((report, runner.0))
            };
            let r = work.await;
            let _ = tx.send(Cmd::ScanDone(id, Box::new(r)));
        }).abort_handle());
    }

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
                self.set_site(&d, status);
                if status.is_dpi() {
                    self.blocked.push(d);
                }
            }
            Event::Probe(d, status) => self.set_site(&d, status),
            Event::Trying { index, total, .. } => {
                self.set_phase(Phase::Strategies);
                self.checking(self.blocked.clone());
                self.update(move |a| {
                    a.set_progress(index as f32 / total as f32);
                    a.set_trying(format!("Strateji deneniyor: {} / {total}", index + 1).into());
                });
            }
        }
    }

    fn set_site(&mut self, domain: &str, status: Status) {
        let (text, state) = match status {
            Status::Ok => ("Erişilebilir", 1),
            _ if status.is_dpi() => ("Engelli", 2),
            // a strategy cannot fix these, so say what it is
            Status::DnsFailed => ("DNS yanıtı yok", 3),
            _ => ("IP engelli", 3),
        };
        self.checks.insert(domain.into(), (text.into(), state));
        self.show_sites();
    }

    fn checking(&mut self, domains: Vec<String>) {
        self.checks.extend(domains.into_iter().map(|d| (d, ("Kontrol ediliyor".into(), 0))));
        self.show_sites();
    }

    fn scan_done(&mut self, report: io::Result<(Report, Helper)>) {
        let (report, helper) = match report {
            Ok(r) => r,
            Err(e) => {
                self.abandon_scan();
                return self.notice(format!("Kurulum durdu: {}", turkish::error(e)));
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
        // Without domains, for all sites: the tested ones only show what gets past the inspection.
        let profile = report.winner.map(|(strategy, _)| Profile { name: SCAN_PROFILE.into(), strategy, domains: vec![] });
        let flags = profile.as_ref().map(|p| p.strategy.to_string()).unwrap_or_default();
        self.update(move |a| a.set_result_strategy(flags.into()));
        let mut text = match profile {
            Some(p) => {
                self.config.health_site = opened.first().cloned().unwrap_or_default();
                let text = format!("Açılan engelli site: {} / {blocked}. \"{}\" profili olarak kaydedildi.", opened.len(), turkish::shown_profile(SCAN_PROFILE));
                self.config.active = p.name.clone();
                match self.config.profiles.iter_mut().find(|x| x.name == p.name) {
                    Some(old) => *old = p,
                    None => self.config.profiles.push(p),
                }
                text
            }
            None if blocked == 0 => "Paket incelemesiyle engellenen site yok, bu yüzden yalnızca DNS değiştirildi.".into(),
            None => format!("{blocked} engelli sitenin hiçbiri açılamadı. Yalnızca DNS değiştirildi."),
        };
        if unfixable > 0 {
            text += &format!("\n{unfixable} siteye DNS veya IP engeli yüzünden ulaşılamadı. Stratejiler bunu çözemez.");
        }
        self.config.enabled = true;
        self.save();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(Cmd::Installed(helper.install().await.map(|_| text)));
        });
    }

    fn save_profile(&mut self, i: Option<usize>, name: String, strategy: String, domains: String) -> Result<(), String> {
        let name = turkish::stored_profile(name.trim()).to_string();
        if name.is_empty() {
            return Err("Profile bir ad verin.".into());
        }
        let strategy: Strategy = strategy.trim().parse().map_err(|e: String| format!("Strateji: {}", turkish::error(e)))?;
        if !matches!(strategy.kind, Kind::Packet(_)) {
            return Err("Strateji: --dpi-desync seçeneklerini kullanın.".into());
        }
        let domains = domains
            .split([' ', ',', '\n'])
            .filter(|d| !d.is_empty())
            .map(|d| clean_domain(d).ok_or(format!("'{d}' geçerli bir alan adı değil.")))
            .collect::<Result<_, _>>()?;
        if self.config.profiles.iter().enumerate().any(|(j, p)| p.name == name && Some(j) != i) {
            return Err(format!("\"{}\" adlı bir profil zaten var.", turkish::shown_profile(&name)));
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
            Cmd::Uninstalled(Err(e)) => self.notice(format!("Servis kaldırılamadı: {}", turkish::error(e))),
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
                self.notice(format!("Servis kurulamadı: {}", turkish::error(e)));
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
                    self.notice("Profil kaydedildi.");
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
                let (tx, servers, mut sites) = (self.tx.clone(), self.servers(), self.config.probe_domains());
                if sites.is_empty() {
                    sites.push("example.com".into()); // enough to measure the latency
                }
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
                Ok(s) if self.dns_specs().iter().any(|x| x == s.spec()) => self.notice("Bu sunucu zaten listede."),
                Ok(s) => {
                    self.config.dns_custom.push(s.spec().into());
                    self.save();
                }
                Err(e) => self.notice(turkish::error(e)),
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
                self.checks.clear();
                self.abandon_scan();
            }
            Cmd::AddSite(s) => match clean_domain(&s) {
                Some(d) if self.config.add_probe(d.clone()) => self.save(),
                Some(d) => self.notice(format!("{d} zaten listede.")),
                None => self.notice(format!("'{s}' geçerli bir alan adı değil.")),
            },
            Cmd::RemoveSite(d) => {
                self.config.remove_probe(&d);
                self.checks.remove(&d);
                self.save();
            }
            Cmd::ToggleCategory(i) => {
                self.config.toggle_category(i);
                self.save();
            }
            Cmd::ToggleSite(d) => {
                self.config.toggle_probe(&d);
                self.save();
            }
            Cmd::SetAccent(c) => match palette::parse_hex(&c) {
                Some(c) => {
                    self.config.accent = palette::to_hex(c);
                    self.save();
                }
                None => self.notice(format!("'{c}' geçerli bir renk değil. #9BD48A gibi altı haneli bir kod girin.")),
            },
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
                self.checking(self.checks.keys().cloned().collect());
            }
            Cmd::ScanEvent(id, e) if id == self.scan_id => self.scan_event(e),
            Cmd::ScanDone(id, r) if id == self.scan_id => self.scan_done(*r),
            // from something already stopped
            Cmd::Health(..) | Cmd::ScanDns(..) | Cmd::ScanEvent(..) | Cmd::ScanDone(..) => {}
        }
    }
}

fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

/// Puts the rows that differ into `old`, or returns a new model if the number of rows does.
fn changed<T: Clone + PartialEq + 'static>(old: ModelRc<T>, new: Vec<T>) -> Option<ModelRc<T>> {
    if old.row_count() != new.len() {
        return Some(model(new));
    }
    for (i, row) in new.into_iter().enumerate() {
        if old.row_data(i).as_ref() != Some(&row) {
            old.set_row_data(i, row);
        }
    }
    None
}

fn protocol(p: Protocol) -> &'static str {
    match p {
        Protocol::DoH => "DoH",
        Protocol::DoT => "DoT",
        Protocol::Plain => "Düz DNS",
    }
}

/// Where the strategy comes from and what it does, such as "Otomatik · Fake + Multidisorder".
fn mode(p: &Profile) -> String {
    let split = |s| match s {
        Split::Multi => "Multisplit",
        Split::MultiDisorder => "Multidisorder",
        Split::Faked => "Fakedsplit",
        Split::FakedDisorder => "Fakeddisorder",
        Split::HostFake => "Hostfakesplit",
    };
    let udp = |u| match u {
        UdpMode::IpFrag => "Ipfrag2",
        UdpMode::Tamper => "Tamper",
    };
    let kind = match &p.strategy.kind {
        Kind::Packet(s) => s.fake.then_some("Fake").into_iter().chain(s.split.map(split)).chain(s.udp.map(udp)).collect::<Vec<_>>().join(" + "),
        Kind::Stream(_) => "Stream split".into(),
    };
    format!("{} · {kind}", if p.name == SCAN_PROFILE { "Otomatik" } else { "Özel" })
}

/// Adds the domains in `text`. What is not a domain stays as typed, for saving to complain about.
pub fn with_domains(mut list: Vec<SharedString>, text: &str) -> Vec<SharedString> {
    for d in text.split([' ', ',', '\n']).filter(|d| !d.is_empty()) {
        let d = clean_domain(d).unwrap_or(d.into()).into();
        if !list.contains(&d) {
            list.push(d);
        }
    }
    list
}

fn ms(d: Duration) -> String {
    format!("{} ms", d.as_millis().max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_the_mode() {
        let p = |name: &str, s: &str| Profile { name: name.into(), strategy: s.parse().unwrap(), domains: vec![] };
        assert_eq!(mode(&p(SCAN_PROFILE, "--dpi-desync=multidisorder")), "Otomatik · Multidisorder");
        assert_eq!(mode(&p("x", "--dpi-desync=fake,multisplit --dpi-desync-ttl=3")), "Özel · Fake + Multisplit");
        assert_eq!(mode(&p("x", "--dpi-desync=multisplit,ipfrag2")), "Özel · Multisplit + Ipfrag2");
    }

    #[test]
    fn adds_domains_once() {
        let v = with_domains(vec!["itch.io".into()], "https://Itch.io/x, discord.com  oops");
        assert_eq!(v, ["itch.io", "discord.com", "oops"]);
    }

    #[test]
    fn keeps_a_model_of_the_same_length() {
        let old = model(vec![1, 2]);
        assert!(changed(old.clone(), vec![1, 3]).is_none() && old.iter().eq([1, 3]));
        assert!(changed(old, vec![1]).unwrap().iter().eq([1]));
    }

    #[test]
    fn groups_dns_servers() {
        let custom = "https://1.1.1.1/other";
        let config = Config { dns_server: "tls://9.9.9.9".into(), dns_custom: vec![custom.into()], ..Default::default() };
        let mut c = Controller::new(config, PathBuf::new(), Weak::default(), tokio::sync::mpsc::unbounded_channel().0);
        let rows: Vec<_> = c.dns_rows().into_iter().map(|r| r.0).collect();
        assert_eq!(rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["Cloudflare", "Quad9", "AdGuard", "Google", custom]);
        // the option in use, or else the first
        assert_eq!((rows[1].spec.as_str(), rows[1].selected, rows[0].spec.as_str()), ("tls://9.9.9.9", true, "https://1.1.1.1/dns-query"));
        assert!(rows[4].custom && !rows[0].custom);

        let result = |spec: &str, ms, poisoned| {
            let s: Server = spec.parse().unwrap();
            BenchResult { spec: spec.into(), name: s.name().into(), protocol: s.protocol(), latency: Some(Duration::from_millis(ms)), poisoned }
        };
        c.results = vec![result("8.8.8.8", 2, true), result("tls://8.8.8.8", 9, false), result("tls://9.9.9.9", 20, false)];
        let rows: Vec<_> = c.dns_rows().into_iter().map(|r| r.0).collect();
        // a poisoned answer is not the fastest one
        assert_eq!((rows[0].name.as_str(), rows[0].spec.as_str(), rows[1].name.as_str()), ("Google", "tls://8.8.8.8", "Quad9"));
        assert_eq!(rows[0].detail, "DoT 9 ms · Düz DNS: müdahale var");
    }
}
