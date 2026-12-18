//! Estado salvo em `%ProgramData%\EZguard\state.json`: ajustes, escolhas do usuário, contadores e
//! o DNS original das placas de rede (pra sempre poder devolver).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Dia (AAAA-MM-DD) a que os contadores se referem.
    pub day: String,
    pub threats: u64,
    pub sites: u64,
    pub ads: u64,
    pub dns_queries: u64,
    pub files_scanned: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub web_protection: bool,
    pub process_protection: bool,
    pub startup_watch: bool,
    pub game_mode: bool,
    pub upstream_dns: String,
    /// id da lista -> ligada? (sobrepõe o padrão do catálogo)
    pub list_overrides: BTreeMap<String, bool>,
    pub user_allow: BTreeSet<String>,
    pub user_block: BTreeSet<String>,
    /// Arquivos (caminho em minúsculas) que o usuário mandou confiar.
    pub trusted_files: BTreeSet<String>,
    /// Entradas de inicialização já conhecidas (não avisar de novo).
    pub known_startup: BTreeSet<String>,
    /// Entradas de inicialização desligadas pelo EZguard: id -> comando original.
    pub disabled_startup: BTreeMap<String, String>,
    /// Placa de rede -> servidores DNS que ela tinha antes do EZguard ("" = automático/DHCP).
    pub dns_original: BTreeMap<String, Vec<String>>,
    /// Verdadeiro enquanto o DNS das placas está apontado pro EZguard.
    pub dns_hijacked: bool,
    pub today: Counters,
    pub total_threats: u64,
    pub last_update: u64,
    pub last_full_scan: u64,
}

impl Default for State {
    fn default() -> Self {
        State {
            web_protection: true,
            process_protection: true,
            startup_watch: true,
            game_mode: false,
            upstream_dns: "1.1.1.1".to_string(),
            list_overrides: BTreeMap::new(),
            user_allow: BTreeSet::new(),
            user_block: BTreeSet::new(),
            trusted_files: BTreeSet::new(),
            known_startup: BTreeSet::new(),
            disabled_startup: BTreeMap::new(),
            dns_original: BTreeMap::new(),
            dns_hijacked: false,
            today: Counters::default(),
            total_threats: 0,
            last_update: 0,
            last_full_scan: 0,
        }
    }
}

impl State {
    pub fn load(path: &Path) -> State {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Grava num arquivo temporário e renomeia, pra nunca deixar o estado pela metade.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(tmp, path)
    }

    /// Zera os contadores se o dia mudou.
    pub fn roll_day(&mut self, today: &str) {
        if self.today.day != today {
            self.today = Counters { day: today.to_string(), ..Default::default() };
        }
    }

    pub fn list_enabled(&self, id: &str, default: bool) -> bool {
        self.list_overrides.get(id).copied().unwrap_or(default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.json");
        assert!(State::load(&p).web_protection);
        let mut s = State::default();
        s.dns_hijacked = true;
        s.dns_original.insert("Wi-Fi".into(), vec!["192.168.0.1".into()]);
        s.save(&p).unwrap();
        assert_eq!(State::load(&p), s);
        // arquivo antigo sem campos novos continua abrindo
        std::fs::write(&p, r#"{"game_mode":true}"#).unwrap();
        let s = State::load(&p);
        assert!(s.game_mode && s.web_protection);
    }

    #[test]
    fn counters_reset_on_new_day() {
        let mut s = State::default();
        s.roll_day("2026-12-18");
        s.today.ads = 5;
        s.roll_day("2026-12-18");
        assert_eq!(s.today.ads, 5);
        s.roll_day("2026-12-19");
        assert_eq!(s.today.ads, 0);
    }
}
