//! Banco de assinaturas por hash: MalwareBazaar (SHA-256) e ClamAV (.hdb MD5, .hsb SHA-256).

use std::collections::HashMap;
use std::io::Read;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashes {
    pub sha256: String,
    pub md5: String,
}

#[derive(Debug, Clone, Default)]
pub struct SigDb {
    sha256: HashMap<String, String>,
    md5: HashMap<String, String>,
}

pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
pub const EICAR_MD5: &str = "44d88612fea8a8f36de82e1278abb02f";

impl SigDb {
    /// Banco vazio, só com o arquivo de teste EICAR (pra dar pra testar o antivírus).
    pub fn with_builtin() -> Self {
        let mut db = SigDb::default();
        db.add_sha256(EICAR_SHA256, "EICAR-Test-File");
        db.add_md5(EICAR_MD5, "EICAR-Test-File");
        db
    }

    pub fn len(&self) -> usize {
        self.sha256.len() + self.md5.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn add_sha256(&mut self, hash: &str, name: &str) {
        let h = hash.trim().to_ascii_lowercase();
        if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.sha256.insert(h, name.to_string());
        }
    }

    pub fn add_md5(&mut self, hash: &str, name: &str) {
        let h = hash.trim().to_ascii_lowercase();
        if h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.md5.insert(h, name.to_string());
        }
    }

    pub fn merge(&mut self, other: SigDb) {
        self.sha256.extend(other.sha256);
        self.md5.extend(other.md5);
    }

    /// Lista do MalwareBazaar: um SHA-256 por linha, `#` comenta. Retorna quantos entraram.
    pub fn load_bazaar_txt(&mut self, text: &str) -> usize {
        let before = self.len();
        for line in text.lines() {
            let l = line.trim().trim_matches('"');
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            self.add_sha256(l, "MalwareBazaar");
        }
        self.len() - before
    }

    /// `.hdb` do ClamAV: `md5:tamanho:nome`.
    pub fn load_clamav_hdb(&mut self, text: &str) -> usize {
        let before = self.len();
        for line in text.lines() {
            let mut f = line.splitn(3, ':');
            if let (Some(h), Some(_size), Some(name)) = (f.next(), f.next(), f.next()) {
                let name = name.split(':').next().unwrap_or(name);
                self.add_md5(h, name);
            }
        }
        self.len() - before
    }

    /// `.hsb` do ClamAV: `hash:tamanho:nome[:nivel]`; só usamos SHA-256 (SHA-1 é ignorado).
    pub fn load_clamav_hsb(&mut self, text: &str) -> usize {
        let before = self.len();
        for line in text.lines() {
            let mut f = line.splitn(3, ':');
            if let (Some(h), Some(_size), Some(name)) = (f.next(), f.next(), f.next()) {
                let name = name.split(':').next().unwrap_or(name);
                if h.len() == 64 {
                    self.add_sha256(h, name);
                }
            }
        }
        self.len() - before
    }

    /// Lê um `.cvd`/`.cld` do ClamAV (cabeçalho de 512 bytes + tar, gzip no .cvd) e carrega os
    /// `.hdb` e `.hsb` de dentro. Assinaturas de PUA (.hdu/.hsu) ficam de fora de propósito.
    pub fn load_cvd(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() < 512 || !bytes.starts_with(b"ClamAV-VDB") {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "não é um CVD"));
        }
        let body = &bytes[512..];
        let reader: Box<dyn Read> = if body.starts_with(&[0x1f, 0x8b]) {
            Box::new(flate2::read::GzDecoder::new(body))
        } else {
            Box::new(body)
        };
        let mut ar = tar::Archive::new(reader);
        let mut added = 0;
        for entry in ar.entries()? {
            let mut entry = entry?;
            let name = entry.path()?.to_string_lossy().to_string();
            let is_hdb = name.ends_with(".hdb");
            let is_hsb = name.ends_with(".hsb");
            if !(is_hdb || is_hsb) {
                continue;
            }
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            let text = String::from_utf8_lossy(&buf);
            added += if is_hdb {
                self.load_clamav_hdb(&text)
            } else {
                self.load_clamav_hsb(&text)
            };
        }
        Ok(added)
    }

    pub fn lookup(&self, h: &Hashes) -> Option<&str> {
        self.sha256
            .get(&h.sha256)
            .or_else(|| self.md5.get(&h.md5))
            .map(String::as_str)
    }

    /// Salva num formato simples (`s:hash:nome` / `m:hash:nome`) pra abrir rápido depois.
    pub fn to_cache(&self) -> String {
        let mut s = String::with_capacity(self.len() * 80);
        for (h, n) in &self.sha256 {
            s.push_str("s:");
            s.push_str(h);
            s.push(':');
            s.push_str(n);
            s.push('\n');
        }
        for (h, n) in &self.md5 {
            s.push_str("m:");
            s.push_str(h);
            s.push(':');
            s.push_str(n);
            s.push('\n');
        }
        s
    }

    pub fn from_cache(text: &str) -> SigDb {
        let mut db = SigDb::default();
        for line in text.lines() {
            let mut f = line.splitn(3, ':');
            match (f.next(), f.next(), f.next()) {
                (Some("s"), Some(h), Some(n)) => db.add_sha256(h, n),
                (Some("m"), Some(h), Some(n)) => db.add_md5(h, n),
                _ => {}
            }
        }
        db
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn hashes(sha: &str, md5: &str) -> Hashes {
        Hashes { sha256: sha.into(), md5: md5.into() }
    }

    #[test]
    fn bazaar_and_clamav_formats() {
        let mut db = SigDb::default();
        let sha = "a".repeat(64);
        assert_eq!(db.load_bazaar_txt(&format!("# cabecalho\n{sha}\nlixo\n")), 1);
        assert_eq!(db.load_clamav_hdb(&format!("{}:68:Win.Test.Foo-1\n", "b".repeat(32))), 1);
        assert_eq!(db.load_clamav_hsb(&format!("{}:*:Win.Test.Bar-2:73\n{}:10:Sha1\n", "c".repeat(64), "d".repeat(40))), 1);
        assert_eq!(db.lookup(&hashes(&sha, "")), Some("MalwareBazaar"));
        assert_eq!(db.lookup(&hashes("", &"b".repeat(32))), Some("Win.Test.Foo-1"));
        assert_eq!(db.lookup(&hashes(&"c".repeat(64), "")), Some("Win.Test.Bar-2"));
    }

    #[test]
    fn load_cvd_reads_hdb_inside_tar_gz() {
        let hdb = format!("{}:68:Win.Test.Cvd-1\n", "e".repeat(32));
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let mut h = tar::Header::new_gnu();
            h.set_size(hdb.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "daily.hdb", hdb.as_bytes()).unwrap();
            b.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_bytes).unwrap();
        let mut cvd = b"ClamAV-VDB:teste".to_vec();
        cvd.resize(512, b' ');
        cvd.extend(gz.finish().unwrap());

        let mut db = SigDb::default();
        assert_eq!(db.load_cvd(&cvd).unwrap(), 1);
        assert_eq!(db.lookup(&hashes("", &"e".repeat(32))), Some("Win.Test.Cvd-1"));
        assert!(db.load_cvd(b"nao sou cvd").is_err());
    }

    #[test]
    fn cache_round_trip() {
        let db = SigDb::with_builtin();
        let back = SigDb::from_cache(&db.to_cache());
        assert_eq!(back.len(), 2);
        assert!(back.lookup(&hashes(EICAR_SHA256, "")).is_some());
    }
}
