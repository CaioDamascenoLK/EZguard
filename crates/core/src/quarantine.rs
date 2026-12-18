//! Quarentena: o arquivo sai do lugar e fica guardado "embaralhado" (XOR) pra não rodar nem
//! disparar outros antivírus. Dá pra restaurar ou apagar.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const KEY: u8 = 0x5A;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub original_path: PathBuf,
    pub threat: String,
    pub when: u64,
    pub size: u64,
}

pub struct Quarantine {
    dir: PathBuf,
}

fn xor(data: &mut [u8]) {
    for b in data {
        *b ^= KEY;
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Quarantine {
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Quarantine { dir })
    }

    fn bin(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Move o arquivo pra quarentena. Se não der pra apagar o original (arquivo em uso), desfaz e
    /// devolve o erro.
    pub fn add(&self, path: &Path, threat: &str) -> io::Result<Entry> {
        let mut data = fs::read(path)?;
        let size = data.len() as u64;
        let id = format!("{}-{:08x}", now(), crc(&data));
        xor(&mut data);
        fs::write(self.bin(&id), &data)?;
        if let Err(e) = fs::remove_file(path) {
            let _ = fs::remove_file(self.bin(&id));
            return Err(e);
        }
        let entry = Entry {
            id: id.clone(),
            original_path: path.to_path_buf(),
            threat: threat.to_string(),
            when: now(),
            size,
        };
        fs::write(self.meta(&id), serde_json::to_vec_pretty(&entry)?)?;
        Ok(entry)
    }

    pub fn list(&self) -> Vec<Entry> {
        let mut out: Vec<Entry> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().map(|x| x == "json").unwrap_or(false))
            .filter_map(|e| fs::read(e.path()).ok())
            .filter_map(|b| serde_json::from_slice(&b).ok())
            .collect();
        out.sort_by(|a, b| b.when.cmp(&a.when));
        out
    }

    fn get(&self, id: &str) -> io::Result<Entry> {
        if id.contains(['/', '\\', '.']) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "id inválido"));
        }
        let b = fs::read(self.meta(id))?;
        Ok(serde_json::from_slice(&b)?)
    }

    /// Devolve o arquivo ao lugar. Se já existe algo lá, salva como `nome (restaurado).ext`.
    pub fn restore(&self, id: &str) -> io::Result<PathBuf> {
        let entry = self.get(id)?;
        let mut data = fs::read(self.bin(id))?;
        xor(&mut data);
        let mut target = entry.original_path.clone();
        if target.exists() {
            let stem = target.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            let name = match target.extension() {
                Some(ext) => format!("{stem} (restaurado).{}", ext.to_string_lossy()),
                None => format!("{stem} (restaurado)"),
            };
            target.set_file_name(name);
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, data)?;
        self.delete(id)?;
        Ok(target)
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        self.get(id)?;
        let _ = fs::remove_file(self.bin(id));
        fs::remove_file(self.meta(id))
    }
}

fn crc(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811C9DC5;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_then_restore_is_identical() {
        let d = tempfile::tempdir().unwrap();
        let q = Quarantine::open(d.path().join("q")).unwrap();
        let f = d.path().join("virus.exe");
        fs::write(&f, b"MZ conteudo malvado").unwrap();
        let e = q.add(&f, "Teste").unwrap();
        assert!(!f.exists());
        let stored = fs::read(d.path().join("q").join(format!("{}.bin", e.id))).unwrap();
        assert_ne!(stored, b"MZ conteudo malvado");
        assert_eq!(q.list().len(), 1);
        let back = q.restore(&e.id).unwrap();
        assert_eq!(back, f);
        assert_eq!(fs::read(&f).unwrap(), b"MZ conteudo malvado");
        assert!(q.list().is_empty());
    }

    #[test]
    fn restore_conflict_gets_new_name() {
        let d = tempfile::tempdir().unwrap();
        let q = Quarantine::open(d.path().join("q")).unwrap();
        let f = d.path().join("app.exe");
        fs::write(&f, b"velho").unwrap();
        let e = q.add(&f, "Teste").unwrap();
        fs::write(&f, b"novo").unwrap();
        let back = q.restore(&e.id).unwrap();
        assert_eq!(back, d.path().join("app (restaurado).exe"));
        assert_eq!(fs::read(&f).unwrap(), b"novo");
        assert_eq!(fs::read(&back).unwrap(), b"velho");
    }

    #[test]
    fn bad_id_is_rejected() {
        let d = tempfile::tempdir().unwrap();
        let q = Quarantine::open(d.path()).unwrap();
        assert!(q.delete("../../etc").is_err());
    }
}
