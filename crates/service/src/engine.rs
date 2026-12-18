//! O "cérebro" do serviço: guarda o estado, as assinaturas, o filtro web e atende os pedidos do app.

use crate::{elog, startupmon, util};
use ezguard_core::catalog::{Catalog, Category};
use ezguard_core::domains::{parse_list, DomainSet, WebFilter, WebVerdict};
use ezguard_core::ipc::{Event, Request, Response, StartupEntry};
use ezguard_core::quarantine::Quarantine;
use ezguard_core::scanner::{ScanResult, Scanner, BUILTIN_RULES};
use ezguard_core::sigdb::SigDb;
use ezguard_core::state::State;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
pub struct DnsLogEntry {
    pub t: u64,
    pub domain: String,
    pub verdict: WebVerdict,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListInfo {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub enabled: bool,
    pub domains: usize,
}

pub struct Engine {
    pub data: PathBuf,
    pub state: Mutex<State>,
    pub scanner: RwLock<Arc<Scanner>>,
    pub web: RwLock<WebFilter>,
    pub quarantine: Quarantine,
    pub events: broadcast::Sender<Event>,
    pub dns_log: Mutex<VecDeque<DnsLogEntry>>,
    pub scanning: AtomicBool,
    pub cancel_scan: AtomicBool,
    pub startup: Mutex<Vec<StartupEntry>>,
    pub catalog: Mutex<Catalog>,
    pub list_counts: Mutex<HashMap<String, usize>>,
    pub dns_active: AtomicBool,
    pub updating: AtomicBool,
    dirty: AtomicBool,
    upstream_override: Option<SocketAddr>,
    site_alerts: Mutex<HashMap<String, Instant>>,
    pub started: u64,
    pub update_kick: tokio::sync::Notify,
    pub dns_kick: tokio::sync::Notify,
    pub files_seen: AtomicU64,
}

impl Engine {
    pub fn new(data: PathBuf) -> Arc<Engine> {
        Self::build(data, None)
    }

    #[cfg(test)]
    pub fn new_for_test(dir: &Path, upstream: SocketAddr) -> Arc<Engine> {
        Self::build(dir.to_path_buf(), Some(upstream))
    }

    fn build(data: PathBuf, upstream_override: Option<SocketAddr>) -> Arc<Engine> {
        for sub in ["db", "lists", "quarantine", "log"] {
            let _ = std::fs::create_dir_all(data.join(sub));
        }
        let mut state = State::load(&data.join("state.json"));
        state.roll_day(&util::today());
        let catalog = std::fs::read_to_string(data.join("lists").join("catalog.txt"))
            .map(|t| Catalog::parse(&t))
            .ok()
            .filter(|c| !c.lists.is_empty())
            .unwrap_or_else(Catalog::builtin);
        let (tx, _) = broadcast::channel(256);
        let engine = Arc::new(Engine {
            quarantine: Quarantine::open(data.join("quarantine")).expect("pasta de quarentena"),
            data,
            state: Mutex::new(state),
            scanner: RwLock::new(Arc::new(Scanner::new(SigDb::with_builtin()))),
            web: RwLock::new(WebFilter::default()),
            events: tx,
            dns_log: Mutex::new(VecDeque::with_capacity(400)),
            scanning: AtomicBool::new(false),
            cancel_scan: AtomicBool::new(false),
            startup: Mutex::new(Vec::new()),
            catalog: Mutex::new(catalog),
            list_counts: Mutex::new(HashMap::new()),
            dns_active: AtomicBool::new(false),
            updating: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
            upstream_override,
            site_alerts: Mutex::new(HashMap::new()),
            started: util::now_secs(),
            update_kick: tokio::sync::Notify::new(),
            dns_kick: tokio::sync::Notify::new(),
            files_seen: AtomicU64::new(0),
        });
        engine.reload_scanner();
        engine.rebuild_web();
        engine
    }

    // ---------- estado ----------

    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Salva o estado se algo mudou (chamado de tempos em tempos e ao parar).
    pub fn flush(&self) {
        if self.dirty.swap(false, Ordering::Relaxed) {
            self.save_now();
        }
    }

    pub fn save_now(&self) {
        let s = self.state.lock().unwrap().clone();
        if let Err(e) = s.save(&self.data.join("state.json")) {
            elog!("falha ao salvar estado: {e}");
        }
    }

    pub fn emit(&self, ev: Event) {
        let _ = self.events.send(ev);
    }

    pub fn game_mode(&self) -> bool {
        self.state.lock().unwrap().game_mode
    }

    // ---------- web ----------

    pub fn upstream(&self) -> SocketAddr {
        if let Some(a) = self.upstream_override {
            return a;
        }
        let ip = self.state.lock().unwrap().upstream_dns.clone();
        format!("{ip}:53").parse().unwrap_or_else(|_| "1.1.1.1:53".parse().unwrap())
    }

    pub fn web_verdict(&self, name: &str) -> WebVerdict {
        if !self.state.lock().unwrap().web_protection {
            return WebVerdict::Allow;
        }
        self.web.read().unwrap().decide(name)
    }

    pub fn record_dns(&self, name: &str, v: WebVerdict) {
        {
            let mut s = self.state.lock().unwrap();
            s.roll_day(&util::today());
            s.today.dns_queries += 1;
            match v {
                WebVerdict::Threat => s.today.sites += 1,
                WebVerdict::Ad => s.today.ads += 1,
                WebVerdict::Allow => {}
            }
        }
        self.mark_dirty();
        let mut log = self.dns_log.lock().unwrap();
        if log.len() >= 400 {
            log.pop_front();
        }
        log.push_back(DnsLogEntry { t: util::now_secs(), domain: name.to_string(), verdict: v });
        drop(log);
        if v == WebVerdict::Threat && !self.game_mode() {
            let mut alerts = self.site_alerts.lock().unwrap();
            let fresh = alerts.get(name).map(|t| t.elapsed().as_secs() > 600).unwrap_or(true);
            if fresh {
                alerts.insert(name.to_string(), Instant::now());
                self.emit(Event::SiteBlocked { domain: name.to_string() });
            }
        }
    }

    fn list_path(&self, id: &str) -> PathBuf {
        self.data.join("lists").join(format!("{id}.txt"))
    }

    /// Monta o filtro web a partir das listas baixadas + escolhas do usuário.
    pub fn rebuild_web(&self) {
        let catalog = self.catalog.lock().unwrap().clone();
        let state = self.state.lock().unwrap().clone();
        let mut f = WebFilter::default();
        let mut counts = HashMap::new();
        for l in &catalog.lists {
            let text = std::fs::read_to_string(self.list_path(&l.id)).unwrap_or_default();
            let domains = parse_list(&text);
            counts.insert(l.id.clone(), domains.len());
            if !state.list_enabled(&l.id, l.enabled) {
                continue;
            }
            match l.category {
                Category::Ameacas => f.threats.extend(domains),
                Category::Anuncios => f.ads.extend(domains),
            }
        }
        if let Ok(t) = std::fs::read_to_string(self.list_path("_extra")) {
            f.ads.extend(parse_list(&t));
        }
        let mut allow = DomainSet::new();
        allow.extend(parse_list(include_str!("../../../catalog/allow.txt")));
        if let Ok(t) = std::fs::read_to_string(self.list_path("_allow")) {
            allow.extend(parse_list(&t));
        }
        for d in &state.user_allow {
            allow.insert(d);
        }
        for d in &state.user_block {
            f.user_block.insert(d);
        }
        f.allow = allow;
        elog!("filtro web: {} ameaças, {} anúncios", f.threats.len(), f.ads.len());
        *self.web.write().unwrap() = f;
        *self.list_counts.lock().unwrap() = counts;
    }

    // ---------- assinaturas ----------

    /// Recarrega assinaturas (cache binário) e regras YARA do disco.
    pub fn reload_scanner(&self) {
        let mut db = SigDb::with_builtin();
        if let Ok(b) = std::fs::read(self.data.join("db").join("sigs.bin")) {
            if let Some(cached) = SigDb::from_bytes(&b) {
                db.merge(cached);
            }
        }
        let mut sc = Scanner::new(db);
        let forge = std::fs::read_to_string(self.data.join("db").join("yara-forge.yar")).unwrap_or_default();
        let mut sources = vec![BUILTIN_RULES];
        if !forge.is_empty() {
            sources.push(&forge);
        }
        let ok = sc.set_yara_sources(&sources);
        elog!("assinaturas: {} hashes, {} regras YARA ({} fontes)", sc.db.len(), sc.yara_rule_count, ok);
        *self.scanner.write().unwrap() = Arc::new(sc);
    }

    pub fn scanner(&self) -> Arc<Scanner> {
        self.scanner.read().unwrap().clone()
    }

    /// Ameaça confirmada: quarentena + contadores + aviso. Retorna o texto da ação tomada.
    pub fn handle_threat(&self, path: &Path, name: &str) -> String {
        let action = match self.quarantine.add(path, name) {
            Ok(_) => "movido pra quarentena".to_string(),
            Err(e) => format!("não deu pra mover pra quarentena ({e})"),
        };
        {
            let mut s = self.state.lock().unwrap();
            s.roll_day(&util::today());
            s.today.threats += 1;
            s.total_threats += 1;
        }
        self.mark_dirty();
        elog!("AMEAÇA {name} em {}: {action}", path.display());
        self.emit(Event::Threat { path: path.to_path_buf(), name: name.to_string(), action: action.clone() });
        self.emit(Event::StatsChanged);
        action
    }

    pub fn is_trusted(&self, path: &Path) -> bool {
        let key = path.to_string_lossy().to_ascii_lowercase();
        self.state.lock().unwrap().trusted_files.contains(&key)
    }

    // ---------- scan manual ----------

    pub fn start_scan(self: &Arc<Self>, roots: Vec<PathBuf>) -> Result<(), String> {
        if self.scanning.swap(true, Ordering::SeqCst) {
            return Err("já tem um scan rodando".into());
        }
        self.cancel_scan.store(false, Ordering::SeqCst);
        let me = self.clone();
        std::thread::spawn(move || {
            crate::procmon::lower_priority();
            let start = Instant::now();
            let scanner = me.scanner();
            let (mut scanned, mut found) = (0u64, 0u64);
            let mut last = Instant::now();
            'outer: for root in roots {
                for entry in walkdir::WalkDir::new(&root).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                    if me.cancel_scan.load(Ordering::Relaxed) {
                        break 'outer;
                    }
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let p = entry.path();
                    if p.starts_with(&me.data) || me.is_trusted(p) {
                        continue;
                    }
                    scanned += 1;
                    match scanner.scan_file(p, None) {
                        ScanResult::Malicious { name } => {
                            found += 1;
                            me.handle_threat(p, &name);
                        }
                        ScanResult::Suspicious { reasons } => {
                            found += 1;
                            me.emit(Event::Suspicious { path: p.to_path_buf(), reasons });
                        }
                        _ => {}
                    }
                    if last.elapsed().as_millis() > 250 {
                        last = Instant::now();
                        me.emit(Event::ScanProgress { scanned, found, current: p.to_string_lossy().to_string() });
                    }
                }
            }
            let cancelled = me.cancel_scan.load(Ordering::Relaxed);
            {
                let mut s = me.state.lock().unwrap();
                s.today.files_scanned += scanned;
                if !cancelled {
                    s.last_full_scan = util::now_secs();
                }
            }
            me.mark_dirty();
            me.scanning.store(false, Ordering::SeqCst);
            me.emit(Event::ScanDone { scanned, found, seconds: start.elapsed().as_secs(), cancelled });
            me.emit(Event::StatsChanged);
        });
        Ok(())
    }

    /// Lugares onde vírus costuma estar: Downloads, Área de Trabalho, temporários, AppData\Roaming
    /// e pastas de Inicializar de todos os usuários.
    pub fn quick_scan_roots() -> Vec<PathBuf> {
        #[allow(unused_mut)]
        let mut roots = Vec::new();
        #[cfg(windows)]
        {
            let users = PathBuf::from(util::expand_env("%SystemDrive%\\Users"));
            if let Ok(rd) = std::fs::read_dir(&users) {
                for u in rd.flatten() {
                    let home = u.path();
                    for sub in [
                        "Downloads",
                        "Desktop",
                        "AppData\\Local\\Temp",
                        "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                    ] {
                        let p = home.join(sub);
                        if p.is_dir() {
                            roots.push(p);
                        }
                    }
                }
            }
            roots.push(PathBuf::from(util::expand_env(
                "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
            )));
            roots.push(PathBuf::from(util::expand_env("%SystemRoot%\\Temp")));
        }
        roots
    }

    // ---------- pedidos do app ----------

    pub async fn handle(self: &Arc<Self>, req: Request) -> Response {
        match req {
            Request::Status => Response::ok(self.status()),
            Request::Scan { path } => match self.start_scan(vec![path]) {
                Ok(()) => Response::ok(true),
                Err(e) => Response::err(e),
            },
            Request::QuickScan => match self.start_scan(Self::quick_scan_roots()) {
                Ok(()) => Response::ok(true),
                Err(e) => Response::err(e),
            },
            Request::CancelScan => {
                self.cancel_scan.store(true, Ordering::SeqCst);
                Response::ok(true)
            }
            Request::ListStartup => {
                let me = self.clone();
                let list = tokio::task::spawn_blocking(move || startupmon::refresh(&me)).await.unwrap_or_default();
                Response::ok(list)
            }
            Request::SetStartup { id, enabled } => self.startup_action(id, move |e, en| startupmon::set_enabled(e, en, enabled)).await,
            Request::RemoveStartup { id } => self.startup_action(id, startupmon::remove).await,
            Request::ListQuarantine => Response::ok(self.quarantine.list()),
            Request::RestoreQuarantine { id } => match self.quarantine.restore(&id) {
                Ok(p) => {
                    // quem restaurou confia no arquivo
                    self.state.lock().unwrap().trusted_files.insert(p.to_string_lossy().to_ascii_lowercase());
                    self.mark_dirty();
                    Response::ok(p)
                }
                Err(e) => Response::err(e.to_string()),
            },
            Request::DeleteQuarantine { id } => match self.quarantine.delete(&id) {
                Ok(()) => Response::ok(true),
                Err(e) => Response::err(e.to_string()),
            },
            Request::QuarantineFile { path } => {
                crate::procmon::kill_by_path(&path);
                match self.quarantine.add(&path, "Suspeito (escolha sua)") {
                    Ok(e) => Response::ok(e),
                    Err(e) => Response::err(e.to_string()),
                }
            }
            Request::TrustFile { path } => {
                self.state.lock().unwrap().trusted_files.insert(path.to_string_lossy().to_ascii_lowercase());
                self.mark_dirty();
                Response::ok(true)
            }
            Request::ListLists => Response::ok(self.lists_info()),
            Request::SetList { id, enabled } => {
                self.state.lock().unwrap().list_overrides.insert(id, enabled);
                self.mark_dirty();
                let me = self.clone();
                tokio::task::spawn_blocking(move || me.rebuild_web()).await.ok();
                Response::ok(self.lists_info())
            }
            Request::RecentDns => {
                let log: Vec<DnsLogEntry> = self.dns_log.lock().unwrap().iter().rev().cloned().collect();
                Response::ok(log)
            }
            Request::AllowDomain { domain } => self.edit_domains(domain, |s, d| {
                s.user_block.remove(&d);
                s.user_allow.insert(d);
            }),
            Request::BlockDomain { domain } => self.edit_domains(domain, |s, d| {
                s.user_allow.remove(&d);
                s.user_block.insert(d);
            }),
            Request::ForgetDomain { domain } => self.edit_domains(domain, |s, d| {
                s.user_allow.remove(&d);
                s.user_block.remove(&d);
            }),
            Request::SetWebProtection { on } => {
                self.state.lock().unwrap().web_protection = on;
                self.mark_dirty();
                self.dns_kick.notify_one();
                Response::ok(self.status())
            }
            Request::SetGameMode { on } => {
                self.state.lock().unwrap().game_mode = on;
                self.mark_dirty();
                Response::ok(self.status())
            }
            Request::SetProcessProtection { on } => {
                self.state.lock().unwrap().process_protection = on;
                self.mark_dirty();
                Response::ok(self.status())
            }
            Request::UpdateNow => {
                self.update_kick.notify_one();
                Response::ok(true)
            }
        }
    }

    async fn startup_action<F>(self: &Arc<Self>, id: String, f: F) -> Response
    where
        F: FnOnce(&Engine, &StartupEntry) -> Result<(), String> + Send + 'static,
    {
        let me = self.clone();
        let res = tokio::task::spawn_blocking(move || {
            let entry = me.startup.lock().unwrap().iter().find(|e| e.id == id).cloned();
            let Some(entry) = entry else { return Err("item não encontrado".to_string()) };
            f(&me, &entry)?;
            Ok(startupmon::refresh(&me))
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        match res {
            Ok(list) => Response::ok(list),
            Err(e) => Response::err(e),
        }
    }

    fn edit_domains(self: &Arc<Self>, domain: String, f: impl FnOnce(&mut State, String)) -> Response {
        let Some(d) = ezguard_core::domains::normalize(&domain) else {
            return Response::err("domínio inválido");
        };
        f(&mut self.state.lock().unwrap(), d);
        self.mark_dirty();
        let me = self.clone();
        std::thread::spawn(move || me.rebuild_web());
        Response::ok(true)
    }

    pub fn lists_info(&self) -> Vec<ListInfo> {
        let catalog = self.catalog.lock().unwrap().clone();
        let state = self.state.lock().unwrap();
        let counts = self.list_counts.lock().unwrap();
        catalog
            .lists
            .iter()
            .map(|l| ListInfo {
                id: l.id.clone(),
                name: l.name.clone(),
                category: l.category,
                enabled: state.list_enabled(&l.id, l.enabled),
                domains: counts.get(&l.id).copied().unwrap_or(0),
            })
            .collect()
    }

    pub fn status(&self) -> serde_json::Value {
        let s = self.state.lock().unwrap().clone();
        let sc = self.scanner();
        let web = self.web.read().unwrap();
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime": util::now_secs().saturating_sub(self.started),
            "web_protection": s.web_protection,
            "dns_active": self.dns_active.load(Ordering::Relaxed),
            "process_protection": s.process_protection,
            "startup_watch": s.startup_watch,
            "game_mode": s.game_mode,
            "today": s.today,
            "total_threats": s.total_threats,
            "signatures": sc.db.len(),
            "yara_rules": sc.yara_rule_count,
            "blocked_domains": web.total(),
            "quarantine": self.quarantine.list().len(),
            "last_update": s.last_update,
            "last_full_scan": s.last_full_scan,
            "scanning": self.scanning.load(Ordering::Relaxed),
            "updating": self.updating.load(Ordering::Relaxed),
            "user_allow": s.user_allow,
            "user_block": s.user_block,
            "upstream_dns": s.upstream_dns,
        })
    }
}
