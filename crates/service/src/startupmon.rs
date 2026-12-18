//! Vigia da inicialização: chaves Run/RunOnce, pastas Inicializar, tarefas agendadas e serviços.
//! Ligar/desligar usa as mesmas chaves `StartupApproved` do Gerenciador de Tarefas, então o que o
//! EZguard desliga aparece desligado lá também (e vice-versa).

use crate::engine::Engine;
use crate::util;
use ezguard_core::ipc::{Event, StartupEntry};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Lê tudo que inicia com o Windows. `full` inclui tarefas e serviços (mais lento).
pub fn collect(full: bool) -> Vec<StartupEntry> {
    #[cfg(windows)]
    {
        win::collect(full)
    }
    #[cfg(not(windows))]
    {
        let _ = full;
        Vec::new()
    }
}

/// Atualiza a lista guardada no motor e devolve.
pub fn refresh(engine: &Engine) -> Vec<StartupEntry> {
    let list = collect(true);
    *engine.startup.lock().unwrap() = list.clone();
    list
}

pub fn set_enabled(engine: &Engine, entry: &StartupEntry, enabled: bool) -> Result<(), String> {
    let _ = engine;
    #[cfg(windows)]
    {
        win::set_enabled(entry, enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = (entry, enabled);
        Err("só no Windows".into())
    }
}

pub fn remove(engine: &Engine, entry: &StartupEntry) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::remove(engine, entry)
    }
    #[cfg(not(windows))]
    {
        let _ = (engine, entry);
        Err("só no Windows".into())
    }
}

/// Loop do vigia: registro e pastas a cada 5 s, tarefas e serviços a cada 60 s.
pub fn watch(engine: Arc<Engine>) {
    let mut last_full = Instant::now() - Duration::from_secs(3600);
    let mut full_list: Vec<StartupEntry> = Vec::new();
    loop {
        if engine.state.lock().unwrap().startup_watch {
            let full = last_full.elapsed() > Duration::from_secs(60);
            let list = if full {
                last_full = Instant::now();
                full_list = collect(true);
                full_list.clone()
            } else {
                // junta o rápido (registro/pastas) com o último completo (tarefas/serviços)
                let mut quick = collect(false);
                let ids: HashSet<String> = quick.iter().map(|e| e.id.clone()).collect();
                quick.extend(
                    full_list
                        .iter()
                        .filter(|e| {
                            matches!(e.kind, ezguard_core::ipc::StartupKind::Task | ezguard_core::ipc::StartupKind::Service)
                                && !ids.contains(&e.id)
                        })
                        .cloned(),
                );
                quick
            };
            check_new(&engine, &list);
            *engine.startup.lock().unwrap() = list;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn check_new(engine: &Engine, list: &[StartupEntry]) {
    let first_run = engine.state.lock().unwrap().known_startup.is_empty();
    let game = engine.game_mode();
    let install = util::install_dir().to_string_lossy().to_ascii_lowercase();
    for e in list {
        if engine.state.lock().unwrap().known_startup.contains(&e.id) {
            continue;
        }
        // o próprio EZguard iniciando com o Windows não é novidade
        let ours = util::expand_env(&e.command).to_ascii_lowercase().contains(&install);
        if !first_run && game {
            continue; // avisa quando sair do modo jogo
        }
        if !first_run && !ours {
            let target = util::exe_from_command(&util::expand_env(&e.command));
            let verdict = target.filter(|p| p.is_file()).map(|p| engine.scanner().scan_file(&p, None));
            crate::elog!("novo item na inicialização: {} -> {}", e.name, e.command);
            engine.emit(Event::NewStartup { entry: e.clone(), verdict });
        }
        engine.state.lock().unwrap().known_startup.insert(e.id.clone());
        engine.mark_dirty();
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::util::{powershell, ps_quote};
    use ezguard_core::ipc::StartupKind;
    use std::path::{Path, PathBuf};
    use winreg::enums::*;
    use winreg::{RegKey, RegValue};

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUNONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    const RUN32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    /// Uma origem de entradas no registro.
    struct RegSource {
        root_name: String, // "HKLM" ou "HKU\<SID>"
        sub: &'static str,
        approved: Option<&'static str>, // subchave dentro de StartupApproved
    }

    fn root_key(root_name: &str) -> Option<RegKey> {
        if root_name == "HKLM" {
            Some(RegKey::predef(HKEY_LOCAL_MACHINE))
        } else if let Some(sid) = root_name.strip_prefix("HKU\\") {
            RegKey::predef(HKEY_USERS).open_subkey_with_flags(sid, KEY_ALL_ACCESS).ok()
        } else {
            None
        }
    }

    /// SIDs de usuários com perfil carregado (HKEY_USERS\S-1-5-21-...).
    fn user_sids() -> Vec<String> {
        RegKey::predef(HKEY_USERS)
            .enum_keys()
            .flatten()
            .filter(|k| k.starts_with("S-1-5-21-") && !k.ends_with("_Classes"))
            .collect()
    }

    /// Pasta de perfil de um SID (ProfileList).
    fn profile_dir(sid: &str) -> Option<PathBuf> {
        let k = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"))
            .ok()?;
        let p: String = k.get_value("ProfileImagePath").ok()?;
        Some(PathBuf::from(util::expand_env(&p)))
    }

    fn user_label(root_name: &str) -> String {
        match root_name.strip_prefix("HKU\\") {
            Some(sid) => profile_dir(sid)
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                .unwrap_or_else(|| sid.to_string()),
            None => "todos os usuários".to_string(),
        }
    }

    fn sources() -> Vec<RegSource> {
        let mut v = vec![
            RegSource { root_name: "HKLM".into(), sub: RUN, approved: Some("Run") },
            RegSource { root_name: "HKLM".into(), sub: RUN32, approved: Some("Run32") },
            RegSource { root_name: "HKLM".into(), sub: RUNONCE, approved: None },
        ];
        for sid in user_sids() {
            let root = format!("HKU\\{sid}");
            v.push(RegSource { root_name: root.clone(), sub: RUN, approved: Some("Run") });
            v.push(RegSource { root_name: root, sub: RUNONCE, approved: None });
        }
        v
    }

    fn approved_enabled(root: &RegKey, approved: &str, name: &str) -> bool {
        root.open_subkey(format!(r"{APPROVED}\{approved}"))
            .ok()
            .and_then(|k| k.get_raw_value(name).ok())
            .map(|v| v.bytes.first().map(|b| b & 1 == 0).unwrap_or(true))
            .unwrap_or(true)
    }

    fn write_approved(root_name: &str, approved: &str, name: &str, enabled: bool) -> Result<(), String> {
        let root = root_key(root_name).ok_or("registro inacessível")?;
        let (k, _) = root
            .create_subkey(format!(r"{APPROVED}\{approved}"))
            .map_err(|e| e.to_string())?;
        let mut bytes = vec![if enabled { 2u8 } else { 3u8 }, 0, 0, 0];
        if enabled {
            bytes.extend_from_slice(&[0u8; 8]);
        } else {
            // FILETIME de agora (100 ns desde 1601)
            let ft = (util::now_secs() + 11_644_473_600) * 10_000_000;
            bytes.extend_from_slice(&ft.to_le_bytes());
        }
        k.set_raw_value(name, &RegValue { bytes, vtype: REG_BINARY }).map_err(|e| e.to_string())
    }

    fn reg_entries() -> Vec<StartupEntry> {
        let mut out = Vec::new();
        for src in sources() {
            let Some(root) = root_key(&src.root_name) else { continue };
            let Ok(key) = root.open_subkey_with_flags(src.sub, KEY_READ) else { continue };
            let label = user_label(&src.root_name);
            for (name, _) in key.enum_values().flatten() {
                if name.is_empty() {
                    continue;
                }
                let command: String = key.get_value(&name).unwrap_or_default();
                let location = format!("{}\\{}", src.root_name, src.sub);
                let enabled = src.approved.map(|a| approved_enabled(&root, a, &name)).unwrap_or(true);
                out.push(StartupEntry {
                    id: StartupEntry::make_id(&StartupKind::RunKey, &location, &name),
                    kind: StartupKind::RunKey,
                    name: format!("{name} ({label})"),
                    command,
                    location,
                    enabled,
                });
            }
        }
        out
    }

    /// (pasta, raiz do registro pra StartupApproved)
    fn startup_folders() -> Vec<(PathBuf, String)> {
        let mut v = vec![(
            PathBuf::from(util::expand_env(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp")),
            "HKLM".to_string(),
        )];
        for sid in user_sids() {
            if let Some(home) = profile_dir(&sid) {
                v.push((
                    home.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
                    format!("HKU\\{sid}"),
                ));
            }
        }
        v
    }

    fn folder_entries() -> Vec<StartupEntry> {
        let mut out = Vec::new();
        for (dir, root_name) in startup_folders() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            let root = root_key(&root_name);
            for f in rd.flatten() {
                let name = f.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") || !f.path().is_file() {
                    continue;
                }
                let location = dir.to_string_lossy().to_string();
                let enabled = root.as_ref().map(|r| approved_enabled(r, "StartupFolder", &name)).unwrap_or(true);
                out.push(StartupEntry {
                    id: StartupEntry::make_id(&StartupKind::StartupFolder, &location, &name),
                    kind: StartupKind::StartupFolder,
                    name: format!("{name} ({})", user_label(&root_name)),
                    command: f.path().to_string_lossy().to_string(),
                    location: format!("{location}|{root_name}"),
                    enabled,
                });
            }
        }
        out
    }

    fn json_array(text: &str) -> Vec<serde_json::Value> {
        match serde_json::from_str::<serde_json::Value>(text.trim()) {
            Ok(serde_json::Value::Array(a)) => a,
            Ok(v @ serde_json::Value::Object(_)) => vec![v],
            _ => Vec::new(),
        }
    }

    fn task_entries() -> Vec<StartupEntry> {
        let script = r#"Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { [pscustomobject]@{ p=$_.TaskPath; n=$_.TaskName; s=[string]$_.State; c=(($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; ') } } | ConvertTo-Json -Compress"#;
        let Ok(text) = powershell(script) else { return Vec::new() };
        json_array(&text)
            .into_iter()
            .filter_map(|v| {
                let p = v["p"].as_str()?.to_string();
                let n = v["n"].as_str()?.to_string();
                let location = format!("{p}{n}");
                Some(StartupEntry {
                    id: StartupEntry::make_id(&StartupKind::Task, &p, &n),
                    kind: StartupKind::Task,
                    name: n,
                    command: v["c"].as_str().unwrap_or("").to_string(),
                    location,
                    enabled: v["s"].as_str() != Some("Disabled"),
                })
            })
            .collect()
    }

    fn service_entries() -> Vec<StartupEntry> {
        let script = r#"Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '\\Windows\\' -and ($_.StartMode -eq 'Auto' -or $_.StartMode -eq 'Disabled') } | Select-Object Name,DisplayName,PathName,StartMode | ConvertTo-Json -Compress"#;
        let Ok(text) = powershell(script) else { return Vec::new() };
        json_array(&text)
            .into_iter()
            .filter_map(|v| {
                let name = v["Name"].as_str()?.to_string();
                if name.eq_ignore_ascii_case("EZguard") {
                    return None;
                }
                Some(StartupEntry {
                    id: StartupEntry::make_id(&StartupKind::Service, "services", &name),
                    kind: StartupKind::Service,
                    name: v["DisplayName"].as_str().unwrap_or(&name).to_string(),
                    command: v["PathName"].as_str().unwrap_or("").to_string(),
                    location: name,
                    enabled: v["StartMode"].as_str() != Some("Disabled"),
                })
            })
            .collect()
    }

    pub fn collect(full: bool) -> Vec<StartupEntry> {
        let mut v = reg_entries();
        v.extend(folder_entries());
        if full {
            v.extend(task_entries());
            v.extend(service_entries());
        }
        v
    }

    /// Separa "HKLM\Software\...\Run" em ("HKLM", "Software\...\Run").
    fn split_reg_location(loc: &str) -> (String, String) {
        if let Some(rest) = loc.strip_prefix("HKLM\\") {
            return ("HKLM".into(), rest.into());
        }
        if let Some(rest) = loc.strip_prefix("HKU\\") {
            if let Some(i) = rest.find('\\') {
                return (format!("HKU\\{}", &rest[..i]), rest[i + 1..].to_string());
            }
        }
        (String::new(), String::new())
    }

    fn value_name(entry: &StartupEntry) -> String {
        // o nome mostrado é "valor (usuário)"; o id guarda o nome do valor em minúsculas, então
        // pega do nome mostrado tirando o sufixo
        match entry.name.rfind(" (") {
            Some(i) => entry.name[..i].to_string(),
            None => entry.name.clone(),
        }
    }

    pub fn set_enabled(entry: &StartupEntry, enabled: bool) -> Result<(), String> {
        match entry.kind {
            StartupKind::RunKey => {
                let (root, sub) = split_reg_location(&entry.location);
                let approved = if sub.eq_ignore_ascii_case(RUN) {
                    "Run"
                } else if sub.eq_ignore_ascii_case(RUN32) {
                    "Run32"
                } else {
                    return Err("itens do RunOnce não dá pra desligar, só remover".into());
                };
                write_approved(&root, approved, &value_name(entry), enabled)
            }
            StartupKind::StartupFolder => {
                let (_, root) = entry.location.split_once('|').ok_or("local inválido")?;
                let file = Path::new(&entry.command).file_name().ok_or("arquivo inválido")?;
                write_approved(root, "StartupFolder", &file.to_string_lossy(), enabled)
            }
            StartupKind::Task => {
                let (path, name) = split_task(&entry.location);
                let verb = if enabled { "Enable" } else { "Disable" };
                powershell(&format!(
                    "{verb}-ScheduledTask -TaskPath {} -TaskName {} | Out-Null",
                    ps_quote(&path),
                    ps_quote(&name)
                ))
                .map(|_| ())
            }
            StartupKind::Service => {
                let mode = if enabled { "Automatic" } else { "Disabled" };
                powershell(&format!("Set-Service -Name {} -StartupType {mode}", ps_quote(&entry.location))).map(|_| ())
            }
        }
    }

    fn split_task(loc: &str) -> (String, String) {
        match loc.rfind('\\') {
            Some(i) => (loc[..=i].to_string(), loc[i + 1..].to_string()),
            None => ("\\".into(), loc.to_string()),
        }
    }

    pub fn remove(engine: &Engine, entry: &StartupEntry) -> Result<(), String> {
        match entry.kind {
            StartupKind::RunKey => {
                let (root, sub) = split_reg_location(&entry.location);
                let key = root_key(&root)
                    .ok_or("registro inacessível")?
                    .open_subkey_with_flags(&sub, KEY_ALL_ACCESS)
                    .map_err(|e| e.to_string())?;
                key.delete_value(value_name(entry)).map_err(|e| e.to_string())
            }
            StartupKind::StartupFolder => engine
                .quarantine
                .add(Path::new(&entry.command), "Removido da inicialização")
                .map(|_| ())
                .map_err(|e| e.to_string()),
            StartupKind::Task => {
                let (path, name) = split_task(&entry.location);
                powershell(&format!(
                    "Unregister-ScheduledTask -TaskPath {} -TaskName {} -Confirm:$false",
                    ps_quote(&path),
                    ps_quote(&name)
                ))
                .map(|_| ())
            }
            StartupKind::Service => Err("serviços só podem ser desligados, não removidos".into()),
        }
    }
}
