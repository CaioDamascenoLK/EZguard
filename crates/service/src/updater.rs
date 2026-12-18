//! Atualiza assinaturas (MalwareBazaar, ClamAV, YARA Forge) e listas de sites sozinho.
//! Falhou o download? Fica com a última versão boa.

use crate::engine::Engine;
use crate::{elog, util};
use ezguard_core::catalog::Catalog;
use ezguard_core::domains::parse_list;
use ezguard_core::ipc::Event;
use ezguard_core::sigdb::SigDb;
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const BAZAAR_FULL: &str = "https://bazaar.abuse.ch/export/txt/sha256/full/";
const BAZAAR_RECENT: &str = "https://bazaar.abuse.ch/export/txt/sha256/recent/";
const CLAMAV_DAILY: &str = "https://database.clamav.net/daily.cvd";
const YARA_FORGE: &str = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
const CATALOG_URL: &str = "https://raw.githubusercontent.com/CaioDamascenoLK/EZguard/main/catalog/catalog.txt";

const SIG_EVERY: u64 = 6 * 3600;
const LIST_EVERY: u64 = 24 * 3600;

struct Fetcher {
    client: reqwest::Client,
    meta_path: PathBuf,
    meta: HashMap<String, (String, u64)>, // url -> (Last-Modified, quando baixou)
}

enum Got {
    New(Vec<u8>),
    NotModified,
}

impl Fetcher {
    fn new(engine: &Engine) -> Self {
        let meta_path = engine.data.join("db").join("meta.json");
        let meta = std::fs::read(&meta_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let client = reqwest::Client::builder()
            .user_agent(concat!("EZguard/", env!("CARGO_PKG_VERSION"), " (+https://github.com/CaioDamascenoLK/EZguard)"))
            .timeout(Duration::from_secs(300))
            .build()
            .expect("cliente http");
        Fetcher { client, meta_path, meta }
    }

    fn age(&self, url: &str) -> u64 {
        self.meta.get(url).map(|(_, t)| util::now_secs().saturating_sub(*t)).unwrap_or(u64::MAX)
    }

    async fn get(&mut self, url: &str) -> Result<Got, String> {
        let mut req = self.client.get(url);
        if let Some((lm, _)) = self.meta.get(url) {
            if !lm.is_empty() {
                req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm.clone());
            }
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            self.touch(url, None);
            return Ok(Got::NotModified);
        }
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        let lm = resp
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?.to_vec();
        self.touch(url, Some(lm));
        Ok(Got::New(bytes))
    }

    fn touch(&mut self, url: &str, lm: Option<String>) {
        let old = self.meta.get(url).map(|(l, _)| l.clone()).unwrap_or_default();
        self.meta.insert(url.to_string(), (lm.unwrap_or(old), util::now_secs()));
        if let Ok(b) = serde_json::to_vec_pretty(&self.meta) {
            let _ = std::fs::write(&self.meta_path, b);
        }
    }
}

/// Primeiro arquivo de dentro de um zip (com a extensão pedida, se houver).
fn unzip_first(bytes: &[u8], ext: &str) -> Option<Vec<u8>> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).ok()?;
    for i in 0..z.len() {
        let mut f = z.by_index(i).ok()?;
        if f.is_file() && f.name().ends_with(ext) {
            let mut out = Vec::new();
            f.read_to_end(&mut out).ok()?;
            return Some(out);
        }
    }
    None
}

async fn update_signatures(engine: &Arc<Engine>, f: &mut Fetcher, force: bool) {
    let db_dir = engine.data.join("db");
    let sigs_path = db_dir.join("sigs.bin");
    let mut db = std::fs::read(&sigs_path).ok().and_then(|b| SigDb::from_bytes(&b)).unwrap_or_default();
    let before = db.len();
    let mut changed = false;

    // base inteira do MalwareBazaar: uma vez por mês
    if force && f.age(BAZAAR_FULL) > 7 * 86400 || f.age(BAZAAR_FULL) > 30 * 86400 {
        match f.get(BAZAAR_FULL).await {
            Ok(Got::New(zip)) => match unzip_first(&zip, ".txt") {
                Some(txt) => {
                    let n = db.load_bazaar_txt(&String::from_utf8_lossy(&txt));
                    elog!("MalwareBazaar completo: {n} hashes");
                    changed = true;
                }
                None => elog!("MalwareBazaar completo: zip inválido"),
            },
            Ok(Got::NotModified) => {}
            Err(e) => elog!("MalwareBazaar completo falhou: {e}"),
        }
    }
    match f.get(BAZAAR_RECENT).await {
        Ok(Got::New(txt)) => {
            db.load_bazaar_txt(&String::from_utf8_lossy(&txt));
            changed = true;
        }
        Ok(Got::NotModified) => {}
        Err(e) => elog!("MalwareBazaar recentes falhou: {e}"),
    }
    match f.get(CLAMAV_DAILY).await {
        Ok(Got::New(cvd)) => match db.load_cvd(&cvd) {
            Ok(n) => {
                elog!("ClamAV daily: {n} hashes");
                changed = true;
            }
            Err(e) => elog!("ClamAV daily inválido: {e}"),
        },
        Ok(Got::NotModified) => {}
        Err(e) => elog!("ClamAV daily falhou: {e}"),
    }
    if changed {
        let tmp = db_dir.join("sigs.bin.tmp");
        if std::fs::write(&tmp, db.to_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, &sigs_path);
        }
    }

    let mut yara_changed = false;
    if force || f.age(YARA_FORGE) > 86400 {
        match f.get(YARA_FORGE).await {
            Ok(Got::New(zip)) => {
                if let Some(rules) = unzip_first(&zip, ".yar") {
                    let _ = std::fs::write(db_dir.join("yara-forge.yar"), rules);
                    yara_changed = true;
                }
            }
            Ok(Got::NotModified) => {}
            Err(e) => elog!("YARA Forge falhou: {e}"),
        }
    }

    if changed || yara_changed {
        let me = engine.clone();
        let _ = tokio::task::spawn_blocking(move || me.reload_scanner()).await;
    }
    elog!("assinaturas: {before} -> {}", db.len());
}

async fn update_lists(engine: &Arc<Engine>, f: &mut Fetcher) {
    let lists_dir = engine.data.join("lists");
    if let Ok(Got::New(b)) = f.get(CATALOG_URL).await {
        let text = String::from_utf8_lossy(&b).to_string();
        let c = Catalog::parse(&text);
        if !c.lists.is_empty() {
            let _ = std::fs::write(lists_dir.join("catalog.txt"), &text);
            *engine.catalog.lock().unwrap() = c;
        }
    }
    let catalog = engine.catalog.lock().unwrap().clone();
    let state = engine.state.lock().unwrap().clone();
    let mut jobs: Vec<(String, String, usize)> = catalog
        .lists
        .iter()
        .filter(|l| state.list_enabled(&l.id, l.enabled))
        .map(|l| (l.id.clone(), l.url.clone(), 100))
        .collect();
    jobs.extend(catalog.extra.first().map(|u| ("_extra".to_string(), u.clone(), 0)));
    jobs.extend(catalog.allow.first().map(|u| ("_allow".to_string(), u.clone(), 0)));
    for (id, url, min) in jobs {
        match f.get(&url).await {
            Ok(Got::New(b)) => {
                let text = String::from_utf8_lossy(&b).to_string();
                // lista que veio vazia/quebrada não substitui a boa que já temos
                if parse_list(&text).len() >= min {
                    let _ = std::fs::write(lists_dir.join(format!("{id}.txt")), text);
                } else {
                    elog!("lista {id} veio estranha, mantendo a anterior");
                }
            }
            Ok(Got::NotModified) => {}
            Err(e) => elog!("lista {id} falhou: {e}"),
        }
    }
    let me = engine.clone();
    let _ = tokio::task::spawn_blocking(move || me.rebuild_web()).await;
}

pub async fn run(engine: Arc<Engine>) {
    tokio::time::sleep(Duration::from_secs(15)).await;
    let mut f = Fetcher::new(&engine);
    let mut force = false;
    loop {
        engine.updating.store(true, Ordering::Relaxed);
        engine.emit(Event::StatsChanged);
        if force || f.age(BAZAAR_RECENT) >= SIG_EVERY {
            update_signatures(&engine, &mut f, force).await;
        }
        if force || f.age(CATALOG_URL) >= LIST_EVERY {
            update_lists(&engine, &mut f).await;
        }
        engine.state.lock().unwrap().last_update = util::now_secs();
        engine.mark_dirty();
        engine.updating.store(false, Ordering::Relaxed);
        let sigs = engine.scanner().db.len();
        let domains = engine.web.read().unwrap().total();
        engine.emit(Event::Updated { signatures: sigs, domains });
        engine.emit(Event::StatsChanged);

        force = tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1800)) => false,
            _ = engine.update_kick.notified() => true,
        };
    }
}
