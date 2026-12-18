//! Banco de assinaturas por hash: MalwareBazaar (SHA-256) e ClamAV (.hdb MD5, .hsb SHA-256).
//!
//! Compacto de propósito: com a base inteira do MalwareBazaar são ~1 milhão de hashes, então
//! guardamos bytes crus em vetores ordenados (busca binária) e os nomes num catálogo separado.
//! Fica em torno de 36 bytes por assinatura.

use std::collections::HashMap;
use std::io::{self, Read};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashes {
    pub sha256: String,
    pub md5: String,
}

#[derive(Debug, Clone, Default)]
pub struct SigDb {
    sha256: Vec<([u8; 32], u32)>,
    md5: Vec<([u8; 16], u32)>,
    names: Vec<String>,
    name_idx: HashMap<String, u32>,
    sorted: bool,
}

pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
pub const EICAR_MD5: &str = "44d88612fea8a8f36de82e1278abb02f";

fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

impl SigDb {
    /// Banco só com o arquivo de teste EICAR (pra dar pra testar o antivírus).
    pub fn with_builtin() -> Self {
        let mut db = SigDb::default();
        db.add_sha256(EICAR_SHA256, "EICAR-Test-File");
        db.add_md5(EICAR_MD5, "EICAR-Test-File");
        db.finalize();
        db
    }

    pub fn len(&self) -> usize {
        self.sha256.len() + self.md5.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn name_id(&mut self, name: &str) -> u32 {
        if let Some(&i) = self.name_idx.get(name) {
            return i;
        }
        let i = self.names.len() as u32;
        self.names.push(name.to_string());
        self.name_idx.insert(name.to_string(), i);
        i
    }

    pub fn add_sha256(&mut self, hash: &str, name: &str) -> bool {
        match parse_hex::<32>(hash) {
            Some(h) => {
                let n = self.name_id(name);
                self.sha256.push((h, n));
                self.sorted = false;
                true
            }
            None => false,
        }
    }

    pub fn add_md5(&mut self, hash: &str, name: &str) -> bool {
        match parse_hex::<16>(hash) {
            Some(h) => {
                let n = self.name_id(name);
                self.md5.push((h, n));
                self.sorted = false;
                true
            }
            None => false,
        }
    }

    /// Ordena e tira repetidos. Os carregadores já chamam; só precisa chamar à mão depois de
    /// `add_*` soltos.
    pub fn finalize(&mut self) {
        self.sha256.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        self.sha256.dedup_by(|a, b| a.0 == b.0);
        self.md5.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        self.md5.dedup_by(|a, b| a.0 == b.0);
        self.sha256.shrink_to_fit();
        self.md5.shrink_to_fit();
        self.sorted = true;
    }

    pub fn merge(&mut self, other: SigDb) {
        for (h, n) in other.sha256 {
            let id = self.name_id(&other.names[n as usize]);
            self.sha256.push((h, id));
        }
        for (h, n) in other.md5 {
            let id = self.name_id(&other.names[n as usize]);
            self.md5.push((h, id));
        }
        self.finalize();
    }

    /// Lista do MalwareBazaar: um SHA-256 por linha (com ou sem aspas), `#` comenta.
    pub fn load_bazaar_txt(&mut self, text: &str) -> usize {
        let mut n = 0;
        for line in text.lines() {
            let l = line.trim().trim_matches('"');
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if self.add_sha256(l, "MalwareBazaar") {
                n += 1;
            }
        }
        self.finalize();
        n
    }

    /// `.hdb` do ClamAV: `md5:tamanho:nome`.
    pub fn load_clamav_hdb(&mut self, text: &str) -> usize {
        let mut n = 0;
        for line in text.lines() {
            let mut f = line.splitn(3, ':');
            if let (Some(h), Some(_size), Some(name)) = (f.next(), f.next(), f.next()) {
                let name = name.split(':').next().unwrap_or(name);
                if self.add_md5(h, name) {
                    n += 1;
                }
            }
        }
        self.finalize();
        n
    }

    /// `.hsb` do ClamAV: `hash:tamanho:nome[:nivel]`; só SHA-256 (SHA-1 é ignorado).
    pub fn load_clamav_hsb(&mut self, text: &str) -> usize {
        let mut n = 0;
        for line in text.lines() {
            let mut f = line.splitn(3, ':');
            if let (Some(h), Some(_size), Some(name)) = (f.next(), f.next(), f.next()) {
                let name = name.split(':').next().unwrap_or(name);
                if h.len() == 64 && self.add_sha256(h, name) {
                    n += 1;
                }
            }
        }
        self.finalize();
        n
    }

    /// Lê um `.cvd`/`.cld` do ClamAV (cabeçalho de 512 bytes + tar, gzip no .cvd) e carrega os
    /// `.hdb` e `.hsb` de dentro. Assinaturas de PUA (.hdu/.hsu) ficam de fora de propósito.
    pub fn load_cvd(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() < 512 || !bytes.starts_with(b"ClamAV-VDB") {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "não é um CVD"));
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
            added += if is_hdb { self.load_clamav_hdb(&text) } else { self.load_clamav_hsb(&text) };
        }
        Ok(added)
    }

    pub fn lookup(&self, h: &Hashes) -> Option<&str> {
        debug_assert!(self.sorted || self.is_empty(), "chame finalize() antes de lookup");
        if let Some(k) = parse_hex::<32>(&h.sha256) {
            if let Ok(i) = self.sha256.binary_search_by(|e| e.0.cmp(&k)) {
                return Some(&self.names[self.sha256[i].1 as usize]);
            }
        }
        if let Some(k) = parse_hex::<16>(&h.md5) {
            if let Ok(i) = self.md5.binary_search_by(|e| e.0.cmp(&k)) {
                return Some(&self.names[self.md5[i].1 as usize]);
            }
        }
        None
    }

    /// Formato binário pra abrir rápido: `EZSIG1`, nomes, SHA-256s, MD5s.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(16 + self.sha256.len() * 36 + self.md5.len() * 20);
        o.extend_from_slice(b"EZSIG1");
        o.extend_from_slice(&(self.names.len() as u32).to_le_bytes());
        for n in &self.names {
            let b = n.as_bytes();
            let len = b.len().min(u16::MAX as usize);
            o.extend_from_slice(&(len as u16).to_le_bytes());
            o.extend_from_slice(&b[..len]);
        }
        o.extend_from_slice(&(self.sha256.len() as u32).to_le_bytes());
        for (h, n) in &self.sha256 {
            o.extend_from_slice(h);
            o.extend_from_slice(&n.to_le_bytes());
        }
        o.extend_from_slice(&(self.md5.len() as u32).to_le_bytes());
        for (h, n) in &self.md5 {
            o.extend_from_slice(h);
            o.extend_from_slice(&n.to_le_bytes());
        }
        o
    }

    pub fn from_bytes(b: &[u8]) -> Option<SigDb> {
        let mut p = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(p..p + n)?;
            p += n;
            Some(s)
        };
        if take(6)? != b"EZSIG1" {
            return None;
        }
        let u32le = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        let mut db = SigDb::default();
        let nn = u32le(take(4)?);
        for _ in 0..nn {
            let l = take(2)?;
            let len = u16::from_le_bytes([l[0], l[1]]) as usize;
            let name = String::from_utf8_lossy(take(len)?).to_string();
            db.name_idx.insert(name.clone(), db.names.len() as u32);
            db.names.push(name);
        }
        let ns = u32le(take(4)?) as usize;
        db.sha256.reserve(ns);
        for _ in 0..ns {
            let mut h = [0u8; 32];
            h.copy_from_slice(take(32)?);
            let n = u32le(take(4)?);
            if n as usize >= db.names.len() {
                return None;
            }
            db.sha256.push((h, n));
        }
        let nm = u32le(take(4)?) as usize;
        db.md5.reserve(nm);
        for _ in 0..nm {
            let mut h = [0u8; 16];
            h.copy_from_slice(take(16)?);
            let n = u32le(take(4)?);
            if n as usize >= db.names.len() {
                return None;
            }
            db.md5.push((h, n));
        }
        db.finalize();
        Some(db)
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
        assert_eq!(db.load_bazaar_txt(&format!("# cabecalho\n{sha}\n\"{sha}\"\nlixo\n")), 2);
        assert_eq!(db.load_clamav_hdb(&format!("{}:68:Win.Test.Foo-1\n", "b".repeat(32))), 1);
        assert_eq!(
            db.load_clamav_hsb(&format!("{}:*:Win.Test.Bar-2:73\n{}:10:Sha1\n", "c".repeat(64), "d".repeat(40))),
            1
        );
        assert_eq!(db.len(), 3, "repetido não conta duas vezes");
        assert_eq!(db.lookup(&hashes(&sha, "")), Some("MalwareBazaar"));
        assert_eq!(db.lookup(&hashes(&sha.to_uppercase(), "")), Some("MalwareBazaar"));
        assert_eq!(db.lookup(&hashes("", &"b".repeat(32))), Some("Win.Test.Foo-1"));
        assert_eq!(db.lookup(&hashes(&"c".repeat(64), "")), Some("Win.Test.Bar-2"));
        assert_eq!(db.lookup(&hashes(&"f".repeat(64), &"f".repeat(32))), None);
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
    fn binary_cache_round_trip_and_merge() {
        let mut db = SigDb::with_builtin();
        let mut other = SigDb::default();
        other.load_clamav_hdb(&format!("{}:1:Outro\n", "1".repeat(32)));
        db.merge(other);
        let back = SigDb::from_bytes(&db.to_bytes()).unwrap();
        assert_eq!(back.len(), 3);
        assert_eq!(back.lookup(&hashes(EICAR_SHA256, "")), Some("EICAR-Test-File"));
        assert_eq!(back.lookup(&hashes("", &"1".repeat(32))), Some("Outro"));
        assert!(SigDb::from_bytes(b"EZSIG1\xff").is_none());
    }
}
