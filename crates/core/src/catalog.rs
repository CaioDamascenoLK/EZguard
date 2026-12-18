//! Catálogo de listas, no mesmo formato do Safeguard, com um campo extra opcional de categoria.
//!
//! ```text
//! list|id|nome|url|on/off|categoria   (categoria: ameacas | anuncios; padrão anuncios)
//! extra|url                           bloqueios extras mantidos pelo EZguard
//! allow|url                           domínios que nunca devem ser bloqueados
//! ```

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Ameacas,
    Anuncios,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogList {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub category: Category,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    pub lists: Vec<CatalogList>,
    pub extra: Vec<String>,
    pub allow: Vec<String>,
}

impl Catalog {
    pub fn parse(text: &str) -> Catalog {
        let mut c = Catalog::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('|').map(str::trim).collect();
            match f.as_slice() {
                ["list", id, name, url, onoff, rest @ ..] if url.starts_with("http") => {
                    let category = match rest.first() {
                        Some(&"ameacas") => Category::Ameacas,
                        _ => Category::Anuncios,
                    };
                    c.lists.push(CatalogList {
                        id: id.to_string(),
                        name: name.to_string(),
                        url: url.to_string(),
                        enabled: *onoff == "on",
                        category,
                    });
                }
                ["extra", url] if url.starts_with("http") => c.extra.push(url.to_string()),
                ["allow", url] if url.starts_with("http") => c.allow.push(url.to_string()),
                _ => {}
            }
        }
        c
    }

    /// O catálogo que vem embutido no programa (usado até baixar o do GitHub).
    pub fn builtin() -> Catalog {
        Catalog::parse(include_str!("../../../catalog/catalog.txt"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_reads_lists_and_categories() {
        let c = Catalog::parse(
            "# x\nlist|urlhaus|URLhaus|https://u/x.txt|on|ameacas\n\
             list|sb|StevenBlack|https://s/hosts|off\n\
             list|bad|Sem url|nada|on\n\
             extra|https://e/extra.txt\nallow|https://a/allow.txt\nlixo\n",
        );
        assert_eq!(c.lists.len(), 2);
        assert_eq!(c.lists[0].category, Category::Ameacas);
        assert!(c.lists[0].enabled);
        assert_eq!(c.lists[1].category, Category::Anuncios);
        assert!(!c.lists[1].enabled);
        assert_eq!(c.extra, vec!["https://e/extra.txt"]);
        assert_eq!(c.allow, vec!["https://a/allow.txt"]);
    }

    #[test]
    fn builtin_catalog_has_four_enabled_lists() {
        let c = Catalog::builtin();
        assert_eq!(c.lists.iter().filter(|l| l.enabled).count(), 4);
    }
}
