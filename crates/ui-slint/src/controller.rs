//! Owns the configuration, which the background service follows. The UI sends commands and gets
//! properties back.
use crate::{App, CategoryRow, DnsOption, DnsRow, Link, MainWindow, Motion, Phase, ProfileRow, SiteRow, Theme, palette, reveal, i18n::{self, SCAN_PROFILE, tr}, update::{self, Latest, Updates}};
use blockcheck::{Event, Report, Route, Runner, Status, Summary};
use core_engine::{config::{CUSTOM, Config, Profile, clean_domain}, sites, strategy::{Kind, Split, Strategy, UdpMode}};
use dns_resolver::{BenchResult, Protocol, Server};
use crate::platform::{helper::{self, Helper}, service, status};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use std::{collections::HashMap, io, path::{Path, PathBuf}, sync::Arc, time::{Duration, Instant}};
use tokio::{sync::mpsc::{UnboundedReceiver, UnboundedSender}, task::AbortHandle};

/// How long the service gets to notice a change before its state is taken as the answer.
const SETTLE: Duration = Duration::from_secs(4);

struct PacketRunner(Helper);

impl Runner for PacketRunner {
    async fn start(&mut self, s: &Strategy) -> io::Result<Route> {
        self.0.strategy(s).await.map(|_| Route::Direct)
    }
}

/// What the setup found; the TTL for UDP and the sites it does not open.
type Scanned = (Report, (u8, Vec<String>), Helper);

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
    SetTheme(String),
    SetMotion(bool),
    SetUpdates(bool),
    CheckNow,
    HideUpdate,
    // From background tasks. The number tells results of an abandoned task apart.
    Benchmarked(Vec<BenchResult>),
    ScanDns(u64, Vec<BenchResult>),
    ScanEvent(u64, Event),
    ScanDone(u64, Box<io::Result<Scanned>>),
    /// The text describes what the setup found.
    Installed(io::Result<String>),
    Uninstalled(io::Result<()>),
    Checked(Latest),
    /// The user asked for it, so there is always an answer.
    CheckedNow(Option<Latest>),
}

pub struct Controller {
    config: Config,
    path: PathBuf,
    ui: Weak<MainWindow>,
    tx: UnboundedSender<Cmd>,
    link: Link,
    changed: Instant,
    complaint: String,
    was_enabled: bool,
    scan: Option<AbortHandle>,
    scan_id: u64,
    phase: Phase,
    results: Vec<BenchResult>,
    checks: HashMap<String, (String, i32)>,
    blocked: Vec<String>,
    updates: Updates,
    /// The newer version the user is told about.
    update: String,
}

impl Controller {
    pub fn new(config: Config, path: PathBuf, ui: Weak<MainWindow>, tx: UnboundedSender<Cmd>) -> Self {
        Controller {
            updates: Updates::load(&path), update: String::new(),
            config, path, ui, tx, checks: HashMap::new(), blocked: vec![],
            link: Link::Disconnected, changed: Instant::now(), complaint: String::new(),
            was_enabled: false,
            scan: None, scan_id: 0, phase: Phase::Idle, results: vec![],
        }
    }

    pub async fn run(mut self, mut rx: UnboundedReceiver<Cmd>) {
        let installed = service::installed();
        let updates = self.updates.on;
        self.update(move |a| {
            a.set_installed(installed);
            a.set_updates(updates);
        });
        self.show();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        // more often than once a day, for when the last try failed or the computer slept
        let mut hour = tokio::time::interval(Duration::from_secs(60 * 60));
        hour.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(c) => self.handle(c),
                    None => return,
                },
                _ = tick.tick() => self.refresh(),
                _ = hour.tick() => self.check_for_update(),
            }
        }
    }

    fn update(&self, f: impl FnOnce(App) + Send + 'static) {
        let _ = self.ui.upgrade_in_event_loop(move |ui| f(ui.global::<App>()));
    }

    fn notice(&self, text: impl Into<String>) {
        let text = text.into();
        self.update(move |a| a.set_notice(text.into()));
    }

    fn check_for_update(&self) {
        if self.updates.due() {
            let tx = self.tx.clone();
            tokio::spawn(async move {
                if let Some(latest) = update::fetch().await {
                    let _ = tx.send(Cmd::Checked(latest));
                }
            });
        }
    }

    fn tell_about(&mut self, latest: Latest) {
        self.update = latest.version.clone();
        self.update(move |a| {
            a.set_changes(model(latest.changes.into_iter().map(Into::into).collect()));
            a.set_update(latest.version.into());
        });
    }

    fn save_updates(&self) {
        if let Err(e) = self.updates.save() {
            self.notice(tr!("Ayarlar kaydedilemedi: {}", "Could not save the settings: {}", "Не удалось сохранить настройки: {}", i18n::error(e)));
        }
    }

    fn save(&mut self) {
        self.changed = Instant::now();
        self.complaint.clear();
        if let Err(e) = self.config.save(&self.path) {
            self.notice(tr!("Ayarlar kaydedilemedi: {}", "Could not save the settings: {}", "Не удалось сохранить настройки: {}", i18n::error(e)));
        }
        self.show();
    }

    fn show(&self) {
        let c = &self.config;
        let accent = palette::parse(&c.accent);
        let theme = c.theme.clone();
        let _ = self.ui.upgrade_in_event_loop(move |ui| reveal::set_theme(&ui, accent, &theme));
        let profiles: Vec<ProfileRow> = c.profiles.iter().map(|p| ProfileRow {
            name: i18n::shown_profile(&p.name).into(),
            strategy: p.strategy.to_string().into(),
            domains: p.domains.join(" ").into(),
            active: p.name == c.active,
        }).collect();
        let (servers, options): (Vec<_>, Vec<_>) = self.dns_rows().into_iter().unzip();
        self.show_sites();
        let active = SharedString::from(i18n::shown_profile(&c.active));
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
            a.set_dns_options(model(options.into_iter().map(model).collect()));
            // in place, so that the bars and numbers of a speed test move from their old value
            if let Some(m) = changed(a.get_servers(), servers) {
                a.set_servers(m);
            }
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
            name: i18n::category(&c.name).into(),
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
                    tr!("{}: müdahale var", "{}: tampered", "{}: подмена", o.protocol)
                } else if o.failed {
                    tr!("{}: yanıt yok", "{}: no answer", "{}: нет ответа", o.protocol)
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
                ms: rank.1.map_or(0, |l| l.as_millis().max(1) as i32),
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
        let link = match &state {
            _ if !self.config.enabled => Link::Disconnected,
            Some(status::Status::On) => Link::Connected,
            _ if self.changed.elapsed() < SETTLE => Link::Connecting,
            _ => {
                let text = match state {
                    Some(status::Status::Error(e)) => tr!("Arka plan servisinde sorun var: {}", "The background service has a problem: {}", "Проблема с фоновой службой: {}", i18n::error(e)),
                    _ => tr!(
                        "Arka plan servisi çalışmıyor. Ayarlar'dan kurulumu yeniden başlatın.",
                        "The background service is not running. Start the setup again from Settings.",
                        "Фоновая служба не работает. Запустите настройку заново в разделе «Настройки».",
                    ),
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
        }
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
            return self.notice(tr!("Önce en az bir site açın.", "Turn on at least one site first.", "Сначала включите хотя бы один сайт."));
        }
        // The first check must see the network without a bypass, and only one can use the packet queue.
        self.was_enabled = self.config.enabled;
        self.config.enabled = false;
        self.save();
        self.scan_id += 1;
        self.blocked.clear();
        self.checks = sites.iter().map(|d| (d.clone(), (tr!("Bekliyor", "Waiting", "Ожидает"), 0))).collect();
        self.show();
        self.set_phase(Phase::Dns);
        let (id, tx, path, servers, udp_ttl) = (self.scan_id, self.tx.clone(), self.path.clone(), self.servers(), self.config.udp_ttl);
        self.scan = Some(tokio::spawn(async move {
            let work = async {
                let stopped = async {
                    while status::read() == Some(status::Status::On) {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(10), stopped).await.map_err(|_| io::Error::other("the running service did not stop in time"))?;
                let mut runner = PacketRunner(Helper::start(&path).await?);
                let results = dns_resolver::benchmark(servers, &sites).await;
                let best = dns_resolver::recommend(&results).map(|r| r.spec.clone());
                let _ = tx.send(Cmd::ScanDns(id, results));
                let best = best.ok_or_else(|| io::Error::other("no usable DNS server answered"))?;
                let server = Arc::new(best.parse().map_err(io::Error::other)?);
                let events = tx.clone();
                let udp = blockcheck::find_udp_ttl(udp_ttl, sites::udp_checks(&sites)).await;
                let report = blockcheck::scan(&sites::scan_hosts(&sites), server, &blockcheck::packet_candidates(), &mut runner, |e| { let _ = events.send(Cmd::ScanEvent(id, e)); }).await?;
                Ok((report, udp, runner.0))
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
                    a.set_trying(tr!("Strateji deneniyor: {} / {total}", "Trying strategy: {} / {total}", "Проверка стратегии: {} / {total}", index + 1).into());
                });
            }
        }
    }

    fn set_site(&mut self, domain: &str, status: Status) {
        let (text, state) = match status {
            Status::Ok => (tr!("Erişilebilir", "Reachable", "Доступен"), 1),
            _ if status.is_dpi() => (tr!("Engelli", "Blocked", "Заблокирован"), 2),
            // a strategy cannot fix these, so say what it is
            Status::DnsFailed => (tr!("DNS yanıtı yok", "No DNS answer", "Нет ответа DNS"), 3),
            _ => (tr!("IP engelli", "IP blocked", "Блокировка по IP"), 3),
        };
        self.checks.insert(domain.into(), (text, state));
        self.show_sites();
    }

    fn checking(&mut self, domains: Vec<String>) {
        self.checks.extend(domains.into_iter().map(|d| (d, (tr!("Kontrol ediliyor", "Checking", "Проверка"), 0))));
        self.show_sites();
    }

    fn scan_done(&mut self, report: io::Result<Scanned>) {
        let (report, (udp_ttl, udp_blocked), helper) = match report {
            Ok(r) => r,
            Err(e) => {
                self.abandon_scan();
                return self.notice(tr!("Kurulum durdu: {}", "Setup stopped: {}", "Настройка остановлена: {}", i18n::error(e)));
            }
        };
        self.end_scan(Phase::Service);
        self.config.udp_ttl = udp_ttl;
        // show the final state, not that of the last strategy tried
        let Summary { sites, blocked, opened, unfixable, ip_blocked } = report.summary(&self.config.probe_domains());
        for (d, status) in &sites {
            self.set_site(d, *status);
        }
        // Without domains, for all sites: the tested ones only show what gets past the inspection.
        let profile = report.winner.map(|(strategy, _)| Profile { name: SCAN_PROFILE.into(), strategy, domains: vec![] });
        let flags = profile.as_ref().map(|p| p.strategy.to_string()).unwrap_or_default();
        self.update(move |a| a.set_result_strategy(flags.into()));
        let mut text = match profile {
            Some(p) => {
                let text = tr!(
                    "Açılan engelli site: {} / {blocked}. \"{}\" profili olarak kaydedildi.",
                    "Blocked sites opened: {} / {blocked}. Saved as the profile \"{}\".",
                    "Открыто заблокированных сайтов: {} / {blocked}. Сохранено как профиль «{}».",
                    opened.len(), i18n::shown_profile(SCAN_PROFILE),
                );
                self.config.activate(p);
                text
            }
            None if blocked == 0 => tr!(
                "Paket incelemesiyle engellenen site yok, bu yüzden yalnızca DNS değiştirildi.",
                "No site is blocked by packet inspection, so only the DNS was changed.",
                "Нет сайтов, заблокированных анализом пакетов, поэтому изменён только DNS.",
            ),
            None => tr!(
                "{blocked} engelli sitenin hiçbiri açılamadı. Yalnızca DNS değiştirildi.",
                "Blocked sites opened: 0 / {blocked}. Only the DNS was changed.",
                "Открыто заблокированных сайтов: 0 / {blocked}. Изменён только DNS.",
            ),
        };
        if unfixable > 0 {
            text += &tr!(
                "\n{unfixable} siteye DNS veya IP engeli yüzünden ulaşılamadı. Stratejiler bunu çözemez.",
                "\nSites unreachable because of a DNS or IP block: {unfixable}. Strategies cannot fix this.",
                "\nСайты, недоступные из-за блокировки DNS или IP: {unfixable}. Стратегии здесь не помогут.",
            );
        }
        if !ip_blocked.is_empty() {
            self.config.disable_probes(&ip_blocked);
            text += &tr!(
                "\nIP engeli olan siteler kapatıldı, bir sonraki kurulumda denenmeyecek: {}",
                "\nSites blocked by IP were turned off and will not be tested in the next setup: {}",
                "\nСайты, заблокированные по IP, отключены и не будут проверяться при следующей настройке: {}",
                ip_blocked.join(", "),
            );
        }
        if !udp_blocked.is_empty() {
            text += &tr!(
                "\n{} için UDP sunucularına ulaşılamadı. Siteler açılsa bile oyunlar ve sesli sohbet çalışmayabilir.",
                "\nCould not reach the UDP servers of {}. Games and voice chat may not work even if the sites open.",
                "\nUDP-серверы недоступны: {}. Игры и голосовой чат могут не работать, даже если сайты открываются.",
                udp_blocked.join(", "),
            );
        }
        self.config.enabled = true;
        self.save();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(Cmd::Installed(helper.install().await.map(|_| text)));
        });
    }

    fn save_profile(&mut self, i: Option<usize>, name: String, strategy: String, domains: String) -> Result<(), String> {
        let name = i18n::stored_profile(name.trim()).to_string();
        if name.is_empty() {
            return Err(tr!("Profile bir ad verin.", "Give the profile a name.", "Укажите имя профиля."));
        }
        let strategy: Strategy = strategy.trim().parse().map_err(|e: String| tr!("Strateji: {}", "Strategy: {}", "Стратегия: {}", i18n::error(e)))?;
        if !matches!(strategy.kind, Kind::Packet(_)) {
            return Err(tr!("Strateji: --dpi-desync seçeneklerini kullanın.", "Strategy: use the --dpi-desync options.", "Стратегия: используйте параметры --dpi-desync."));
        }
        let domains = domains
            .split([' ', ',', '\n'])
            .filter(|d| !d.is_empty())
            .map(|d| clean_domain(d).ok_or_else(|| tr!("'{d}' geçerli bir alan adı değil.", "'{d}' is not a valid domain.", "'{d}' — недопустимый домен.")))
            .collect::<Result<_, _>>()?;
        if self.config.profiles.iter().enumerate().any(|(j, p)| p.name == name && Some(j) != i) {
            return Err(tr!("\"{}\" adlı bir profil zaten var.", "There is already a profile named \"{}\".", "Профиль «{}» уже существует.", i18n::shown_profile(&name)));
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
            Cmd::Uninstalled(Err(e)) => self.notice(tr!("Servis kaldırılamadı: {}", "Could not remove the service: {}", "Не удалось удалить службу: {}", i18n::error(e))),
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
                self.notice(tr!("Servis kurulamadı: {}", "Could not install the service: {}", "Не удалось установить службу: {}", i18n::error(e)));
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
                    self.notice(tr!("Profil kaydedildi.", "Profile saved.", "Профиль сохранён."));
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
                Ok(s) if self.dns_specs().iter().any(|x| x == s.spec()) => self.notice(tr!("Bu sunucu zaten listede.", "This server is already in the list.", "Этот сервер уже есть в списке.")),
                Ok(s) => {
                    self.config.dns_custom.push(s.spec().into());
                    self.save();
                }
                Err(e) => self.notice(i18n::error(e)),
            },
            Cmd::RemoveDns(spec) => {
                self.config.dns_custom.retain(|s| *s != spec);
                if self.config.dns_server == spec {
                    self.config.dns_server = Config::default().dns_server;
                }
                self.save();
            }
            Cmd::Scan => self.start_scan(),
            Cmd::CancelScan => {
                self.checks.clear();
                self.abandon_scan();
            }
            Cmd::AddSite(s) => match clean_domain(&s) {
                Some(d) if self.config.add_probe(d.clone()) => self.save(),
                Some(d) => self.notice(tr!("{d} zaten listede.", "{d} is already in the list.", "{d} уже есть в списке.")),
                None => self.notice(tr!("'{s}' geçerli bir alan adı değil.", "'{s}' is not a valid domain.", "'{s}' — недопустимый домен.")),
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
            Cmd::SetTheme(t) => {
                self.config.theme = t;
                self.save();
            }
            Cmd::SetMotion(on) => {
                let file = no_motion(&self.path);
                let done = if on { std::fs::remove_file(file) } else { std::fs::create_dir_all(file.parent().unwrap_or(&file)).and_then(|_| std::fs::write(file, "")) };
                match done {
                    Ok(()) => drop(self.ui.upgrade_in_event_loop(move |ui| ui.global::<Motion>().set_on(on))),
                    Err(e) => self.notice(tr!("Ayarlar kaydedilemedi: {}", "Could not save the settings: {}", "Не удалось сохранить настройки: {}", i18n::error(e))),
                }
            }
            Cmd::SetUpdates(on) => {
                self.updates.on = on;
                self.save_updates();
                self.update(move |a| a.set_updates(on));
                self.check_for_update();
            }
            Cmd::Checked(latest) => {
                self.updates.checked_now();
                self.save_updates();
                if self.updates.on && latest.is_new() && latest.version != self.updates.hidden {
                    self.tell_about(latest);
                }
            }
            Cmd::CheckNow => {
                self.notice(tr!("Yeni sürüm aranıyor…", "Looking for a new version…", "Поиск новой версии…"));
                let tx = self.tx.clone();
                tokio::spawn(async move { let _ = tx.send(Cmd::CheckedNow(update::fetch().await)); });
            }
            Cmd::CheckedNow(None) => self.notice(tr!(
                "Web sitesine ulaşılamadı. Bağlantınızı kontrol edip yeniden deneyin.",
                "Could not reach the website. Check your connection and try again.",
                "Не удалось связаться с сайтом. Проверьте подключение и попробуйте ещё раз.",
            )),
            Cmd::CheckedNow(Some(latest)) => {
                self.updates.checked_now();
                self.save_updates();
                if latest.is_new() {
                    self.notice("");
                    self.tell_about(latest);
                } else {
                    self.notice(tr!("En yeni sürümü kullanıyorsunuz.", "You have the newest version.", "У вас новейшая версия."));
                }
            }
            Cmd::HideUpdate => {
                self.updates.hidden = std::mem::take(&mut self.update);
                self.save_updates();
                self.update(|a| a.set_update("".into()));
            }
            Cmd::SetAccent(c) => match palette::parse_hex(&c) {
                Some(c) => {
                    self.config.accent = palette::to_hex(c);
                    self.save();
                }
                None => self.notice(tr!(
                    "'{c}' geçerli bir renk değil. #9BD48A gibi altı haneli bir kod girin.",
                    "'{c}' is not a valid colour. Enter a six-digit code such as #9BD48A.",
                    "'{c}' — недопустимый цвет. Введите шестизначный код, например #9BD48A.",
                )),
            },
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
            Cmd::ScanDns(..) | Cmd::ScanEvent(..) | Cmd::ScanDone(..) => {}
        }
    }
}

pub fn apply_theme(ui: &MainWindow, accent: slint::Color, mode: &str) {
    let t = ui.global::<Theme>();
    t.set_dark_p(palette::palette(accent, false));
    t.set_light_p(palette::palette(accent, true));
    t.set_mode(mode.into());
}

/// This file next to the configuration turns the animations off. Not in the configuration itself: that belongs to the
/// engine, and the apps on phones keep their own switch too.
pub fn no_motion(config: &Path) -> PathBuf {
    config.with_file_name("no-animations")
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

fn protocol(p: Protocol) -> String {
    match p {
        Protocol::DoH => "DoH".into(),
        Protocol::DoT => "DoT".into(),
        Protocol::Plain => tr!("Düz DNS", "DNS", "DNS"),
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
    let origin = if p.name == SCAN_PROFILE { i18n::shown_profile(&p.name).into() } else { tr!("Özel", "Custom", "Свой") };
    format!("{origin} · {kind}")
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
    fn remembers_the_animation_switch() {
        let dir = std::env::temp_dir().join(format!("quietbox-motion-{}", std::process::id()));
        let path = dir.join("config.toml");
        let mut c = Controller::new(Config::default(), path.clone(), Weak::default(), tokio::sync::mpsc::unbounded_channel().0);
        for on in [false, true, false] {
            c.handle(Cmd::SetMotion(on));
            assert_eq!(no_motion(&path).exists(), !on);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn remembers_updates() {
        let dir = std::env::temp_dir().join(format!("quietbox-updates-{}", std::process::id()));
        let path = dir.join("config.toml");
        let new = || Controller::new(Config::default(), path.clone(), Weak::default(), tokio::sync::mpsc::unbounded_channel().0);
        let latest = |version: &str| Cmd::Checked(Latest { version: version.into(), changes: vec![] });
        let mut c = new();
        assert!(c.updates.due());
        c.handle(latest(update::VERSION));
        assert_eq!((c.update.as_str(), c.updates.due()), ("", false));
        c.handle(latest("v98"));
        assert_eq!(c.update, "v98");
        c.handle(Cmd::HideUpdate);
        // after a restart
        let mut c = new();
        assert!(!c.updates.due());
        c.handle(latest("v98"));
        assert_eq!(c.update, "");
        c.handle(latest("v99"));
        assert_eq!(c.update, "v99");
        c.handle(Cmd::HideUpdate);
        c.handle(Cmd::SetUpdates(false));
        assert!(!new().updates.on);
        // asked for, so neither the switch nor a hidden version matters
        c.handle(Cmd::CheckedNow(None));
        assert_eq!(c.update, "");
        c.handle(Cmd::CheckedNow(Some(Latest { version: "v99".into(), changes: vec![] })));
        assert_eq!(c.update, "v99");
        std::fs::remove_dir_all(dir).unwrap();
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
