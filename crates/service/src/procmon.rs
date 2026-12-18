//! Vigia de processos: todo programa novo que abre tem o executável checado.

use crate::engine::Engine;
use crate::{elog, util};
use ezguard_core::heuristics;
use ezguard_core::ipc::Event;
use ezguard_core::scanner::ScanResult;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Baixa a prioridade da thread atual (modo "segundo plano" do Windows: CPU e disco com calma).
pub fn lower_priority() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
        SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    }
}

/// Pastas do sistema que não vale a pena escanear a cada processo (assinadas pela Microsoft e
/// protegidas pelo Windows).
fn skip_dir(p: &Path, install: &Path, data: &Path) -> bool {
    if p.starts_with(install) || p.starts_with(data) {
        return true;
    }
    let s = p.to_string_lossy().to_ascii_lowercase();
    let root = util::expand_env("%SystemRoot%").to_ascii_lowercase();
    if root.contains('%') {
        return false;
    }
    s.starts_with(&format!("{root}\\system32\\"))
        || s.starts_with(&format!("{root}\\syswow64\\"))
        || s.starts_with(&format!("{root}\\winsxs\\"))
        || s.starts_with(&format!("{root}\\systemapps\\"))
        || s.starts_with(&format!("{root}\\immersivecontrolpanel\\"))
}

/// Assinatura digital do arquivo (Authenticode). `None` se não deu pra saber.
pub fn is_signed(path: &Path) -> Option<bool> {
    if !cfg!(windows) {
        return None;
    }
    let out = util::powershell(&format!(
        "(Get-AuthenticodeSignature -LiteralPath {}).Status",
        util::ps_quote(&path.to_string_lossy())
    ))
    .ok()?;
    match out.trim() {
        "Valid" => Some(true),
        "NotSigned" | "HashMismatch" | "NotTrusted" | "Incompatible" => Some(false),
        _ => None,
    }
}

fn place_needs_signature_check(p: &Path) -> bool {
    !heuristics::check(p, Some(false)).is_empty() && heuristics::check(p, Some(true)).is_empty()
}

/// Mata todos os processos rodando a partir desse executável.
pub fn kill_by_path(path: &Path) -> usize {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    let mut n = 0;
    for p in sys.processes().values() {
        if p.exe().map(|e| same_path(e, path)).unwrap_or(false) && p.kill() {
            n += 1;
        }
    }
    n
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

fn file_key(p: &Path) -> Option<(u64, u64)> {
    let m = std::fs::metadata(p).ok()?;
    let t = m.modified().ok()?.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    Some((t, m.len()))
}

/// Checa um executável que acabou de abrir e age.
fn check_exe(engine: &Engine, exe: &Path) {
    if engine.is_trusted(exe) {
        return;
    }
    let scanner = engine.scanner();
    let mut result = scanner.scan_file(exe, None);
    if result == ScanResult::Clean && place_needs_signature_check(exe) {
        // só aqui paga o custo de checar a assinatura digital
        result = scanner.scan_file(exe, is_signed(exe));
    }
    engine.files_seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    match result {
        ScanResult::Malicious { name } => {
            let killed = kill_by_path(exe);
            elog!("processo malicioso {} ({name}), {killed} processo(s) encerrado(s)", exe.display());
            // o Windows demora um pouquinho pra soltar o arquivo depois que o processo morre
            for _ in 0..10 {
                if !exe.exists() || engine.quarantine.add(exe, &name).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            let action = if exe.exists() {
                format!("{killed} processo(s) encerrado(s), mas o arquivo está preso")
            } else {
                "processo encerrado e arquivo na quarentena".to_string()
            };
            {
                let mut s = engine.state.lock().unwrap();
                s.roll_day(&util::today());
                s.today.threats += 1;
                s.total_threats += 1;
            }
            engine.mark_dirty();
            engine.emit(Event::Threat { path: exe.to_path_buf(), name, action });
            engine.emit(Event::StatsChanged);
        }
        ScanResult::Suspicious { reasons } => {
            elog!("processo suspeito {}: {reasons:?}", exe.display());
            if !engine.game_mode() {
                engine.emit(Event::Suspicious { path: exe.to_path_buf(), reasons });
            }
        }
        _ => {}
    }
}

/// Loop do vigia. Roda numa thread própria até o processo acabar.
pub fn run(engine: Arc<Engine>) {
    let install = util::install_dir();
    let data = engine.data.clone();
    let (tx, rx) = mpsc::channel::<PathBuf>();

    // trabalhador que faz os scans, pra varredura de processos nunca travar
    let worker_engine = engine.clone();
    std::thread::spawn(move || {
        lower_priority();
        let mut cache: HashMap<PathBuf, (u64, u64)> = HashMap::new();
        while let Ok(exe) = rx.recv() {
            let key = file_key(&exe);
            if key.is_some() && cache.get(&exe) == key.as_ref() {
                continue;
            }
            check_exe(&worker_engine, &exe);
            if let Some(k) = key {
                if cache.len() > 20_000 {
                    cache.clear();
                }
                cache.insert(exe, k);
            }
        }
    });

    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let mut seen: HashSet<sysinfo::Pid> = sys.processes().keys().copied().collect();

    // no começo, checa o que já está rodando (uma vez por executável)
    let mut first: HashSet<PathBuf> = HashSet::new();
    for p in sys.processes().values() {
        if let Some(exe) = p.exe() {
            if !skip_dir(exe, &install, &data) && first.insert(exe.to_path_buf()) {
                let _ = tx.send(exe.to_path_buf());
            }
        }
    }
    elog!("vigia de processos ligado ({} processos)", seen.len());

    loop {
        std::thread::sleep(Duration::from_millis(700));
        if !engine.state.lock().unwrap().process_protection {
            continue;
        }
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        let now: HashSet<sysinfo::Pid> = sys.processes().keys().copied().collect();
        for pid in now.difference(&seen) {
            if let Some(exe) = sys.process(*pid).and_then(|p| p.exe()) {
                if !skip_dir(exe, &install, &data) {
                    let _ = tx.send(exe.to_path_buf());
                }
            }
        }
        seen = now;
    }
}
