//! Heurísticas simples. Elas NUNCA matam nada: só geram motivos pra um aviso.

use std::path::Path;

const EXEC_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "msi", "lnk",
];
const BAIT_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp3", "mp4",
    "avi", "mkv", "zip", "rar",
];

pub fn is_executable_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| EXEC_EXT.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Motivos de suspeita para um arquivo. `signed` é o resultado da checagem de assinatura digital
/// (Windows), `None` quando não foi checado.
pub fn check(path: &Path, signed: Option<bool>) -> Vec<String> {
    let mut reasons = Vec::new();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();

    if name.contains('\u{202E}') {
        reasons.push("nome usa caractere invertido pra disfarçar a extensão".to_string());
    }

    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() >= 3 {
        let outer = parts[parts.len() - 1];
        let inner = parts[parts.len() - 2];
        if EXEC_EXT.contains(&outer) && BAIT_EXT.contains(&inner) {
            reasons.push(format!("extensão dupla (.{inner}.{outer}) disfarçando um executável"));
        }
    }

    if lower.ends_with(".scr") || lower.ends_with(".pif") {
        reasons.push("tipo de arquivo quase sempre usado por vírus (.scr/.pif)".to_string());
    }

    let full = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let risky_place = full.contains("\\appdata\\local\\temp\\")
        || full.contains("\\windows\\temp\\")
        || full.contains("\\appdata\\roaming\\")
        || full.contains("\\users\\public\\")
        || full.contains("\\programdata\\") && !full.contains("\\programdata\\microsoft\\");
    if risky_place && signed == Some(false) && is_executable_ext(path) {
        reasons.push("executável sem assinatura digital rodando de uma pasta temporária/oculta".to_string());
    }

    reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn double_extension_is_suspicious() {
        let r = check(&PathBuf::from("C:\\Users\\caio\\Downloads\\foto.pdf.exe"), None);
        assert!(r.iter().any(|m| m.contains("extensão dupla")));
    }

    #[test]
    fn unsigned_exe_in_temp_is_suspicious_signed_is_not() {
        let p = PathBuf::from("C:\\Users\\caio\\AppData\\Local\\Temp\\x7f\\update.exe");
        assert!(check(&p, Some(false)).iter().any(|m| m.contains("sem assinatura")));
        assert!(check(&p, Some(true)).is_empty());
        assert!(check(&p, None).is_empty());
    }

    #[test]
    fn normal_program_is_clean() {
        assert!(check(&PathBuf::from("C:\\Program Files\\App\\app.exe"), Some(false)).is_empty());
        assert!(check(&PathBuf::from("C:\\x\\relatorio.v2.pdf"), None).is_empty());
    }
}
