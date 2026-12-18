//! Pastas, log e execução de comandos escondidos (PowerShell).

use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

/// `%ProgramData%\EZguard` no Windows; `./ezguard-data` em outros sistemas (pra testar).
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("EZguard")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("ezguard-data")
    }
}

/// Pasta onde o EZguard está instalado (a do próprio executável).
pub fn install_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

static LOG: Mutex<()> = Mutex::new(());

pub fn log(msg: &str) {
    let _g = LOG.lock();
    let dir = data_dir().join("log");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("ezguard.log");
    if std::fs::metadata(&path).map(|m| m.len() > 2_000_000).unwrap_or(false) {
        let _ = std::fs::rename(&path, dir.join("ezguard.old.log"));
    }
    let line = format!("{} {}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), msg);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
    if cfg!(debug_assertions) || std::env::var_os("EZGUARD_CONSOLE").is_some() {
        eprint!("{line}");
    }
}

#[macro_export]
macro_rules! elog {
    ($($t:tt)*) => { $crate::util::log(&format!($($t)*)) };
}

pub fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Roda um script PowerShell sem janela e devolve a saída padrão.
pub fn powershell(script: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]);
    // força saída em UTF-8 pra não estragar acentos dos nomes das placas
    cmd.arg(format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Coloca um texto entre aspas simples do PowerShell.
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Tira o caminho do executável de uma linha de comando (`"C:\x y\a.exe" -arg` ou `C:\a.exe -arg`).
pub fn exe_from_command(cmd: &str) -> Option<PathBuf> {
    let c = cmd.trim();
    if let Some(rest) = c.strip_prefix('"') {
        return rest.split('"').next().map(PathBuf::from);
    }
    let lower = c.to_ascii_lowercase();
    for ext in [".exe", ".com", ".bat", ".cmd", ".scr", ".vbs", ".js", ".ps1", ".lnk"] {
        if let Some(i) = lower.find(ext) {
            return Some(PathBuf::from(&c[..i + ext.len()]));
        }
    }
    c.split_whitespace().next().map(PathBuf::from)
}

/// Expande `%VAR%` usando as variáveis de ambiente.
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) => {
                let name = &after[..j];
                match std::env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[j + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_from_command_variants() {
        assert_eq!(exe_from_command(r#""C:\Program Files\A\a.exe" --min"#), Some(PathBuf::from(r"C:\Program Files\A\a.exe")));
        assert_eq!(exe_from_command(r"C:\Tools\b.exe /silent"), Some(PathBuf::from(r"C:\Tools\b.exe")));
        assert_eq!(exe_from_command(r"C:\Program Files\X\x.exe -y"), Some(PathBuf::from(r"C:\Program Files\X\x.exe")));
    }

    #[test]
    fn expand_env_keeps_unknown() {
        std::env::set_var("EZG_T", "ok");
        assert_eq!(expand_env("%EZG_T%\\a %NAO_EXISTE_EZG%"), "ok\\a %NAO_EXISTE_EZG%");
    }
}
