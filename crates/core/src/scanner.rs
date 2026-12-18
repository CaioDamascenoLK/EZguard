//! Scanner de arquivos: hash (MalwareBazaar/ClamAV) + regras YARA (feature `yara`) + heurísticas.

use crate::heuristics;
use crate::sigdb::{Hashes, SigDb};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Arquivos maiores que isso não passam pelo YARA (o hash sempre roda).
pub const YARA_MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScanResult {
    Clean,
    /// Assinatura confirmada: pode matar/quarentenar automático.
    Malicious { name: String },
    /// Só aviso: quem decide é o usuário.
    Suspicious { reasons: Vec<String> },
    Unreadable,
}

pub fn hash_file(path: &Path) -> io::Result<Hashes> {
    let mut f = File::open(path)?;
    let mut sha = sha2::Sha256::new();
    let mut md5 = md5::Md5::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        md5.update(&buf[..n]);
    }
    Ok(Hashes {
        sha256: hex::encode(sha.finalize()),
        md5: hex::encode(md5.finalize()),
    })
}

pub struct Scanner {
    pub db: SigDb,
    #[cfg(feature = "yara")]
    rules: Option<yara_x::Rules>,
    pub yara_rule_count: usize,
}

/// Regras próprias do EZguard (sempre embutidas).
pub const BUILTIN_RULES: &str = include_str!("../../../rules/ezguard.yar");

impl Scanner {
    pub fn new(db: SigDb) -> Self {
        Scanner {
            db,
            #[cfg(feature = "yara")]
            rules: None,
            yara_rule_count: 0,
        }
    }

    /// Compila as regras YARA. Cada fonte é compilada separada: se uma não compilar ela é
    /// pulada e o resto continua valendo. Retorna quantas fontes entraram.
    #[cfg(feature = "yara")]
    pub fn set_yara_sources(&mut self, sources: &[&str]) -> usize {
        let mut compiler = yara_x::Compiler::new();
        compiler.relaxed_re_syntax(true);
        let mut ok = 0;
        for (i, src) in sources.iter().enumerate() {
            compiler.new_namespace(&format!("ns{i}"));
            if compiler.add_source(*src).is_ok() {
                ok += 1;
            }
        }
        let rules = compiler.build();
        self.yara_rule_count = rules.iter().count();
        self.rules = Some(rules);
        ok
    }

    #[cfg(not(feature = "yara"))]
    pub fn set_yara_sources(&mut self, _sources: &[&str]) -> usize {
        0
    }

    /// Escaneia um arquivo. `signed` vem da checagem de assinatura digital do Windows.
    pub fn scan_file(&self, path: &Path, signed: Option<bool>) -> ScanResult {
        let hashes = match hash_file(path) {
            Ok(h) => h,
            Err(_) => return ScanResult::Unreadable,
        };
        if let Some(name) = self.db.lookup(&hashes) {
            return ScanResult::Malicious { name: name.to_string() };
        }

        #[allow(unused_mut)]
        let mut reasons = heuristics::check(path, signed);

        #[cfg(feature = "yara")]
        if let Some(rules) = &self.rules {
            let small = std::fs::metadata(path).map(|m| m.len() <= YARA_MAX_BYTES).unwrap_or(false);
            if small {
                let mut sc = yara_x::Scanner::new(rules);
                sc.set_timeout(std::time::Duration::from_secs(10));
                if let Ok(res) = sc.scan_file(path) {
                    for r in res.matching_rules() {
                        let kill = r.tags().any(|t| t.identifier() == "ezguard_kill");
                        if kill {
                            return ScanResult::Malicious { name: r.identifier().to_string() };
                        }
                        reasons.push(format!("regra YARA \"{}\"", r.identifier()));
                    }
                }
            }
        }

        if reasons.is_empty() {
            ScanResult::Clean
        } else {
            ScanResult::Suspicious { reasons }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    #[test]
    fn eicar_is_malicious_by_hash() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("eicar.com");
        std::fs::write(&p, EICAR).unwrap();
        let s = Scanner::new(SigDb::with_builtin());
        assert_eq!(s.scan_file(&p, None), ScanResult::Malicious { name: "EICAR-Test-File".into() });
    }

    #[test]
    fn missing_file_is_unreadable() {
        let s = Scanner::new(SigDb::with_builtin());
        assert_eq!(s.scan_file(Path::new("/nao/existe/x.exe"), None), ScanResult::Unreadable);
    }

    #[test]
    fn plain_file_is_clean_and_double_ext_suspicious() {
        let dir = tempfile::tempdir().unwrap();
        let ok = dir.path().join("notas.txt");
        std::fs::write(&ok, "oi").unwrap();
        let bad = dir.path().join("boleto.pdf.exe");
        std::fs::write(&bad, "MZ...").unwrap();
        let s = Scanner::new(SigDb::with_builtin());
        assert_eq!(s.scan_file(&ok, None), ScanResult::Clean);
        assert!(matches!(s.scan_file(&bad, None), ScanResult::Suspicious { .. }));
    }

    #[cfg(feature = "yara")]
    #[test]
    fn yara_kill_tag_is_malicious_and_bad_source_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.bin");
        std::fs::write(&p, format!("lixo {EICAR} lixo")).unwrap(); // hash diferente do EICAR puro
        let mut s = Scanner::new(SigDb::default());
        let ok = s.set_yara_sources(&[BUILTIN_RULES, "rule quebrada {"]);
        assert_eq!(ok, 1);
        assert!(matches!(s.scan_file(&p, None), ScanResult::Malicious { .. }));
    }
}
